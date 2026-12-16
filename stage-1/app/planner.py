"""The plan optimizer (spec §1 rules 3-4, §10, §14).

The §14 starting policy is the correctness floor, not the target: it ranks
exposures by weight today, takes them greedily, and upgrades each deployment's
package to the oldest released version outside the one advisory it is chasing.
That leaves three losses on the table, and this planner closes them:

1. Multi-closure targeting. One upgrade per (deployment, package) can close
   every advisory on that package whose ranges exclude the target version.
   For each eligible pair we evaluate every released version newer than the
   running one and pick the version with the highest forward value: the
   horizon cost of the open exposures it closes, minus the horizon cost of any
   new exposure the version would open (a version inside another advisory's
   range opens one on the next scan).

2. Forward-looking ranking. An open exposure accrues its weight every day
   until it closes; a greedy max-weight-now ordering ignores what deferring
   costs. Each exposure is scored by its total weight over a horizon, with
   the exact known factors (exploited x10 once flagged, overdue x5 past
   fix_by) and the expected exploitation of unflagged advisories derived from
   their likelihood and publication day. Overdue and exploited escalation
   therefore pull an exposure up as its fix_by approaches, which pure
   greedy-now cannot see.

3. Exact daily allocation. Upgrades live on disjoint (deployment, package)
   pairs and each costs one slot, so the day's reduction is maximised by
   taking the highest-value pairs first — no sequential-greedy waste.

Rule 4 safety: a pair enters the candidate set exactly when it carries an
open exposure some released version would close. If the set is smaller than
`slots`, every candidate is taken, so no further legal upgrade would close an
open exposure and the plan may stay under the slot count; if it is at least
`slots`, the plan fills every slot and rule 4 does not bind. All arithmetic
is exact integers; identical inputs give identical plans (ties break to the
older version, then lower deployment_id, then lower package).
"""
from __future__ import annotations

from .rules import EXPLOITED_FACTOR, OVERDUE_FACTOR, band_days

# The horizon, in days, over which an exposure's cost-if-deferred is summed.
HORIZON = 6
# The expected exploitation of an unflagged advisory ramps in over this many
# days after publication (the generator draws it geometrically, mean +10 days,
# never on the publication day itself), and is treated as spent after this.
RAMP_DAYS = 12
RAMP_SPENT = 25
# Whether unflagged advisories carry an expected exploitation factor at all.
USE_RAMP = True


def _ramp_x1000(day: int, published: int) -> int:
    """P(the advisory is exploited by `day`), per mille, as an integer ramp."""
    elapsed = day - published
    if elapsed < 0:
        return 0
    if elapsed >= RAMP_SPENT:
        return 0
    ramp = (elapsed * 1000) // RAMP_DAYS
    return ramp if ramp < 1000 else 1000


def _ef_x100(advisory: dict, day: int) -> int:
    """The expected exploited factor on `day`, hundredths (100 = x1).

    A flagged advisory is exactly x10 from its exploitation day on. An
    unflagged one carries the expected value of its likelihood ramp; once the
    ramp is spent and it is still unflagged, the draw has effectively failed
    and no future factor is expected."""
    exploited_day = advisory["exploited_day"]
    if exploited_day is not None:
        return EXPLOITED_FACTOR * 100 if exploited_day <= day else 100
    if not USE_RAMP:
        return 100
    ramp = _ramp_x1000(day, advisory["published_day"])
    if ramp == 0:
        return 100
    return 100 + (9 * advisory["likelihood"] * ramp) // 1_000_000


def _exposure_cost_x10000(state, deployment_id: str, advisory_id: str, day: int,
                          horizon: int) -> int:
    """The total weight an open exposure accrues from `day` over `horizon` days.

    Scaled by 10000 (factor x100 of the exploited factor, x100 of the overdue
    factor) so every term is an exact integer. Criticality is constant over
    the horizon: every recorded change has a day at or below the plan day."""
    exposure = state.exposures[(deployment_id, advisory_id)]
    advisory = state.advisories[advisory_id]
    criticality = state.criticality_at(deployment_id, day)
    severity = advisory["severity"]
    fix_by = exposure["fix_by"]
    total = 0
    for offset in range(horizon + 1):
        probe = day + offset
        factor = _ef_x100(advisory, probe)
        late = OVERDUE_FACTOR * 100 if probe > fix_by else 100
        total += criticality * severity * factor * late
    return total


def compute_plan(state, day: int, slots: int) -> list:
    """The upgrades for one plan (spec §1 rules 3-4). Deterministic."""
    if slots <= 0:
        return []
    horizon = HORIZON
    # ---- collect the open exposures of every windowed deployment, by pair ----
    pairs = {}  # (deployment_id, package) -> {"version", "exposures": [(adv_id, cost)]}
    for (deployment_id, advisory_id), exposure in state.exposures.items():
        if not state.windowed(deployment_id, day):
            continue
        advisory = state.advisories[advisory_id]
        package = advisory["package"]
        running = state.deployments[deployment_id]["running"] or {}
        version = running.get(package)
        if version is None:
            continue
        pair = (deployment_id, package)
        entry = pairs.get(pair)
        if entry is None:
            entry = pairs[pair] = {"version": version, "exposures": []}
        cost = _exposure_cost_x10000(state, deployment_id, advisory_id, day, horizon)
        entry["exposures"].append((advisory_id, cost))

    candidates = []  # (value, deployment_id, package, version)
    opened_memo = {}  # (deployment_id, advisory_id) -> horizon cost of opening it
    for (deployment_id, package), entry in pairs.items():
        version = entry["version"]
        version_tuple = _version_tuple(version)
        released = state.releases.get(package, ())
        open_ids = {adv_id for adv_id, _ in entry["exposures"]}
        # advisories on this package that are NOT open on this deployment
        others = [adv_id for adv_id in state.adv_by_package.get(package, ())
                  if adv_id not in open_ids]
        others_data = [(adv_id, state.advisories[adv_id]) for adv_id in others]
        best_value = None
        best_version = None
        closable = False
        for released_tuple, released_text in released:
            if not released_tuple > version_tuple:
                continue
            closed_cost = 0
            has_closer = False
            for advisory_id, cost in entry["exposures"]:
                ranges = state.advisories[advisory_id]["ranges"]
                if _outside(released_tuple, ranges):
                    closed_cost += cost
                    has_closer = True
            if has_closer:
                closable = True
                opened_cost = 0
                for advisory_id, advisory in others_data:
                    if _inside(released_tuple, advisory["ranges"]):
                        memo = (deployment_id, advisory_id)
                        if memo not in opened_memo:
                            opened_memo[memo] = _opened_cost(
                                state, advisory, deployment_id, day, horizon)
                        opened_cost += opened_memo[memo]
                value = closed_cost - opened_cost
                if best_value is None or value > best_value:
                    best_value = value
                    best_version = released_text
        if closable and best_version is not None:
            candidates.append((best_value, deployment_id, package, best_version))

    if not candidates:
        return []
    # Rank by forward value (then deployment, then package — deterministic);
    # fill every slot when demand exceeds it, and take every closable pair
    # when it does not, so rule 4 holds in both cases: with the pair set under
    # the slot count, no further legal upgrade would close an open exposure.
    ranked = sorted(((-value, deployment_id, package), version)
                    for value, deployment_id, package, version in candidates)
    take = slots if len(candidates) >= slots else len(candidates)
    return [{"deployment_id": deployment_id, "package": package, "version": version}
            for (_neg_value, deployment_id, package), version in ranked[:take]]


def _opened_cost(state, advisory: dict, deployment_id: str, day: int,
                 horizon: int) -> int:
    """The horizon cost of the exposure an upgrade target would open (x10000)."""
    opened = day + 1
    fix_by = opened + band_days(advisory["severity"])
    criticality = state.criticality_at(deployment_id, day)
    severity = advisory["severity"]
    total = 0
    for offset in range(horizon):
        probe = opened + offset
        if probe > day + horizon:
            break
        factor = _ef_x100(advisory, probe)
        late = OVERDUE_FACTOR * 100 if probe > fix_by else 100
        total += criticality * severity * factor * late
    return total


def _version_tuple(text: str) -> tuple:
    major, minor, patch = text.split(".")
    return (int(major), int(minor), int(patch))


def _inside(version_tuple: tuple, ranges: list) -> bool:
    return any((one["_intro"] is None or version_tuple >= one["_intro"])
               and (one["_fixed"] is None or version_tuple < one["_fixed"])
               for one in ranges)


def _outside(version_tuple: tuple, ranges: list) -> bool:
    return not _inside(version_tuple, ranges)
