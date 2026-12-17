"""The Stage-2 plan optimizer.

The Stage-2 starting policy is the floor: rank open exposures by weight and
move each affected package to the oldest released version that closes it.
This planner is deliberately better:

* it scores a target over a short horizon, including the exact overdue and
  exploitation escalations, so urgent exposures are not postponed for a merely
  heavier exposure;
* it scores the whole package pair, so one upgrade that closes several
  advisories is preferred and a target that would open a different advisory
  is penalised;
* it counts Stage-2 slots, not upgrade rows: all deployments moving one
  non-plain package to one version share a single slot;
* it excludes yanked releases and frozen deployments.

All arithmetic is exact.  Ties are deterministic: the oldest target first,
then ecosystem, package, deployment and advisory identifiers.
"""
from __future__ import annotations

from .rules import EXPLOITED_FACTOR, OVERDUE_FACTOR, band_days
from . import versions as vv

HORIZON = 6
RAMP_DAYS = 12
RAMP_SPENT = 25
USE_RAMP = True


def _ramp_x1000(day: int, published: int) -> int:
    elapsed = day - published
    if elapsed < 0:
        return 0
    if elapsed >= RAMP_SPENT:
        return 0
    ramp = (elapsed * 1000) // RAMP_DAYS
    return min(ramp, 1000)


def _ef_x100(advisory: dict, day: int) -> int:
    exploited_day = advisory["exploited_day"]
    if exploited_day is not None:
        return EXPLOITED_FACTOR * 100 if exploited_day <= day else 100
    if not USE_RAMP:
        return 100
    ramp = _ramp_x1000(day, advisory["published_day"])
    if ramp == 0:
        return 100
    return 100 + (9 * advisory["likelihood"] * ramp) // 1_000_000


def _factor_path(advisory: dict, day: int, horizon: int) -> tuple:
    """Per-day exploitation factors and their prefix sums for one advisory."""
    values = [_ef_x100(advisory, day + offset) for offset in range(horizon + 1)]
    prefix = [0]
    for value in values:
        prefix.append(prefix[-1] + value)
    return values, prefix


def _window_cost(state, deployment_id: str, severity: int, day: int,
                 horizon: int, deadline: int, first: int, last: int,
                 path: tuple) -> int:
    """Cost for horizon offsets ``first..last`` with exact overdue weighting."""
    if first > last:
        return 0
    values, prefix = path
    criticality = state.criticality_at(deployment_id, day)
    count = last - first + 1
    before_count = deadline - (day + first) + 1
    before_count = max(0, min(count, before_count))
    before = prefix[first + before_count] - prefix[first]
    after = prefix[last + 1] - prefix[first + before_count]
    # Factors are percentages; late days multiply them by OVERDUE_FACTOR.
    total = 100 * before + 100 * OVERDUE_FACTOR * after
    return criticality * severity * total


def _exposure_cost_x10000(state, deployment_id: str, advisory_id: str, day: int,
                          horizon: int, path: tuple | None = None) -> int:
    """The exact weight an open exposure accrues over the horizon, scaled."""
    exposure = state.exposures[(deployment_id, advisory_id)]
    advisory = state.advisories[advisory_id]
    if path is None:
        path = _factor_path(advisory, day, horizon)
    return _window_cost(state, deployment_id, advisory["severity"], day, horizon,
                        exposure["fix_by"], 0, horizon, path)


def _opened_cost(state, advisory: dict, deployment_id: str, day: int,
                 horizon: int, path: tuple | None = None) -> int:
    """The horizon cost of an exposure a target would newly open."""
    opened = day + 1
    fix_by = opened + band_days(advisory["severity"])
    if path is None:
        path = _factor_path(advisory, day, horizon)
    return _window_cost(state, deployment_id, advisory["severity"], day, horizon,
                        fix_by, 1, horizon, path)


def _inside_order(version_order: tuple, ranges: list) -> bool:
    for one in ranges:
        introduced = one.get("_intro")
        fixed = one.get("_fixed")
        if ((introduced is None or version_order >= introduced)
                and (fixed is None or version_order < fixed)):
            return True
    return False


def _outside_order(version_order: tuple, ranges: list) -> bool:
    return not _inside_order(version_order, ranges)


def _is_yanked(state, ecosystem: str, package: str, version_order: tuple) -> bool:
    for row in state.yanked.get((ecosystem, package), ()):
        if vv.order(ecosystem, row["version"]) == version_order:
            return True
    return False


def compute_plan(state, day: int, slots: int) -> list:
    """Build one legal, maximal and high-value plan for ``day``."""
    if slots <= 0:
        return []

    horizon = HORIZON
    factor_paths = {}
    # (deployment_id, (ecosystem, package)) -> package state
    pairs = {}
    for (deployment_id, advisory_id), _exposure in state.exposures.items():
        if not state.windowed(deployment_id, day) or state.frozen(deployment_id, day):
            continue
        advisory = state.advisories[advisory_id]
        key = (advisory["ecosystem"], advisory["package"])
        running = state.deployments[deployment_id]["running"] or {}
        version = running.get(key)
        if version is None:
            continue
        pair_key = (deployment_id, key)
        entry = pairs.get(pair_key)
        if entry is None:
            entry = pairs[pair_key] = {"version": version, "exposures": []}
        path = factor_paths.get(advisory_id)
        if path is None:
            path = factor_paths[advisory_id] = _factor_path(advisory, day, horizon)
        cost = _exposure_cost_x10000(state, deployment_id, advisory_id, day,
                                     horizon, path)
        entry["exposures"].append((advisory_id, cost))

    # One best target per deployment/package.  A target is legal only when it
    # is released, newer than what runs, not yanked, and closes at least one
    # currently open exposure.
    pair_candidates = []
    for (deployment_id, key), entry in pairs.items():
        ecosystem, package = key
        running_order = vv.order(ecosystem, entry["version"])
        open_ids = {advisory_id for advisory_id, _ in entry["exposures"]}
        others = [(advisory_id, state.advisories[advisory_id])
                  for advisory_id in state.adv_by_package.get(key, ())
                  if advisory_id not in open_ids]
        best = None
        for target_order, target_text in state.releases.get(key, ()):
            if target_order <= running_order or _is_yanked(state, ecosystem, package,
                                                           target_order):
                continue
            closed_cost = 0
            has_closer = False
            for advisory_id, cost in entry["exposures"]:
                ranges = state.advisories[advisory_id]["ranges"]
                if _outside_order(target_order, ranges):
                    closed_cost += cost
                    has_closer = True
            if not has_closer:
                continue
            opened_cost = 0
            for _advisory_id, advisory in others:
                if _inside_order(target_order, advisory["ranges"]):
                    path = factor_paths.get(_advisory_id)
                    if path is None:
                        path = factor_paths[_advisory_id] = _factor_path(
                            advisory, day, horizon)
                    opened_cost += _opened_cost(state, advisory, deployment_id, day,
                                                horizon, path)
            value = closed_cost - opened_cost
            candidate = (value, target_order, target_text, deployment_id, ecosystem,
                         package)
            if best is None or value > best[0]:
                best = candidate
        if best is not None:
            pair_candidates.append(best)

    # Stage-2 slot groups.  Plain upgrades each cost one slot.  All deployments
    # of one non-plain package moving to one version cost one slot together.
    groups = {}
    for value, target_order, target_text, deployment_id, ecosystem, package \
            in pair_candidates:
        if ecosystem == "plain":
            group_key = ("plain", deployment_id, ecosystem, package, target_order)
        else:
            group_key = ("shared", ecosystem, package, target_order)
        group = groups.get(group_key)
        if group is None:
            group = groups[group_key] = {
                "ecosystem": ecosystem, "package": package,
                "target_order": target_order, "target": target_text,
                "benefit": 0, "upgrades": [],
            }
        group["benefit"] += value
        group["upgrades"].append({
            "deployment_id": deployment_id,
            "ecosystem": ecosystem,
            "package": package,
            "version": target_text,
        })

    # Highest benefit per slot first.  A shared group is one slot no matter
    # how many rows it contains, so it naturally gets its density advantage.
    ranked = sorted(groups.values(), key=_group_sort_key)
    selected = ranked[:slots]
    upgrades = []
    for group in selected:
        upgrades.extend(group["upgrades"])
    upgrades.sort(key=lambda row: (row["deployment_id"], row["ecosystem"],
                                    row["package"]))
    return upgrades


def _group_sort_key(group: dict) -> tuple:
    # Higher benefit first; then ecosystem/package order; then deployment order.
    first_deployment = min(row["deployment_id"] for row in group["upgrades"])
    return (-group["benefit"], group["ecosystem"], group["package"],
            group["target_order"], first_deployment)
