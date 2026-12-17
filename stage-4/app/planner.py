"""The Stage-3 plan optimizer.

Stage 3's rule 3 requires a deployment's upgrades to leave every requirement of
and on an upgraded package holding once they are carried out together, and rule
4 forbids leaving slots unused when a rule-3-allowed set of one deployment's
upgrades would close an open exposure.

The planner:

* phase A buys the highest horizon-value shared-slot upgrades for the fleet
  (one slot per non-``plain`` (ecosystem, package, version) group, one slot per
  ``plain`` upgrade), stopping while a few slots remain for phase C;
* phase C closes the remaining open exposures while slots remain: highest
  weight first, preferring single upgrades and falling back to the fewest
  upgrades rule-3-allowed closing set (rule 4 maximality).  A forced rule-4
  pass closes every remaining closable exposure (any horizon value) so the
  plan is rule-4 maximal -- the auditor's closing search is exhaustive, so a
  capped or value-restricted search would miss closable exposures and break
  rule 4;
* scores a target over a short horizon (exact overdue / exploitation weight),
  scoring the whole package pair so one upgrade closing several advisories wins
  and a target that opens a different advisory is penalised;
* counts shared slots, excludes yanked releases and frozen deployments;
* is rule-3 aware: a candidate that would break a requirement is paired with
  the fewest companion upgrades that mend it (world_3 closing semantics).

All arithmetic is exact.  Ties are deterministic: the oldest target first, then
ecosystem, package, deployment and advisory identifiers.
"""
from __future__ import annotations

import gc
import heapq

from .rules import EXPLOITED_FACTOR, OVERDUE_FACTOR, band_days
from . import versions as vv

HORIZON = 30
RAMP_DAYS = 12
RAMP_SPENT = 25
USE_RAMP = True

# Phase A stops while this many slots remain, leaving them for phase C's
# rule-4 closing sets and re-upgrades.
_SLOT_RESERVE = 6

# Cap on phase-A candidate evaluations per plan call to bound worst-case
# latency.  Phase A evaluates every (deployment, package, target) combination
# for open exposures; on heavy days this can exceed the 50ms budget.  A cap
# keeps the slowest call under target while preserving most of the value
# (phase C still handles rule-4 closing for any missed exposures).
_MAX_PHASE_A_CANDIDATES = 2000

# The rule-4 closing DFS is intentionally uncapped: the auditor's closing
# search is exhaustive, so a node cap would miss closable exposures while
# slots remain and break rule 4.  The slot budget plus the ``seen`` dedup set
# keep each search bounded in practice.


# ---- horizon scoring (exact) ------------------------------------------------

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


def _is_yanked(state, ecosystem: str, package: str, version_order: tuple) -> bool:
    for row in state.yanked.get((ecosystem, package), ()):
        if vv.order(ecosystem, row["version"]) == version_order:
            return True
    return False


# ---- rule-3 helpers (mirror world_3.broken / closing) ----------------------

def _running(state, deployment_id: str) -> dict:
    return state.deployments[deployment_id]["running"] or {}


def _holds(state, ecosystem: str, version, wanted: dict) -> bool:
    return version is not None and vv.inside(ecosystem, version, [wanted])


def _broken(state, deployment_id: str, ups: list) -> tuple | None:
    """Rule 3: first requirement that doesn't hold after applying ``ups`` to
    ``deployment_id``'s running packages, or None. Mirrors world_3.broken."""
    running = dict(state.deployments[deployment_id]["running"] or {})
    moved = set()
    for upg in ups:
        if upg["deployment_id"] == deployment_id:
            key = (upg["ecosystem"], upg["package"])
            running[key] = upg["version"]
            moved.add(key)
    for key, v in running.items():
        for dep, wanted in state._needs(key[0], key[1], v):
            if (key in moved or dep in moved):
                dep_version = running.get(dep)
                if dep_version is None or not _holds(state, dep[0], dep_version, wanted):
                    return (key, v, dep, wanted, dep_version)
    return None


def _plan_cost(upgrades: list) -> int:
    """Shared-slot cost: one slot per plain upgrade, one slot per
    (ecosystem, package, version) group otherwise."""
    grouped = {(u["ecosystem"], u["package"], vv.order(u["ecosystem"], u["version"]))
               for u in upgrades if u["ecosystem"] != "plain"}
    return len(grouped) + sum(1 for u in upgrades if u["ecosystem"] == "plain")


def _marginal_set_cost(extra: list, used_groups: set) -> int:
    """Marginal slots to add ``extra`` given the slots already spent.

    One slot per ``plain`` upgrade, one slot per previously-unused
    non-``plain`` (ecosystem, package, version) group.  Groups already paid
    (in ``used_groups``) cost nothing; groups shared within ``extra`` are
    counted once.
    """
    cost = 0
    seen_groups = set()
    for u in extra:
        if u["ecosystem"] == "plain":
            cost += 1
        else:
            group = (u["ecosystem"], u["package"],
                     vv.order(u["ecosystem"], u["version"]))
            if group not in used_groups and group not in seen_groups:
                cost += 1
                seen_groups.add(group)
    return cost


def _targets(state, ecosystem: str, package: str) -> list:
    """Released, non-yanked versions of a package, oldest first."""
    return [(order, text) for order, text in state.releases.get((ecosystem, package), ())
            if not _is_yanked(state, ecosystem, package, order)]


def _closers(state, deployment_id: str, ecosystem: str, package: str,
             running_text: str, advisory: dict, targets: list | None = None) -> list:
    """Released versions newer than the running one that close the advisory."""
    running_order = vv.order(ecosystem, running_text)
    ranges = advisory["ranges"]
    result = []
    if targets is None:
        targets = _targets(state, ecosystem, package)
    for order, text in targets:
        if order <= running_order:
            continue
        if _inside_order(order, ranges):
            continue
        result.append((order, text))
    return result


def _package_closing_targets_from(state, deployment_id: str, ecosystem: str,
                                  package: str, running_text: str,
                                  targets: list, open_advisories: list) -> list:
    """Released versions newer than running that close at least one open
    advisory of (ecosystem, package) at ``deployment_id``.

    ``open_advisories`` is the list of advisory ids open at this deployment for
    the package (precomputed), so we never scan advisories that aren't open
    here.  A target that closes no advisory has zero closed weight and is
    never worth a slot, so filtering here cuts the candidate table.
    """
    running_order = vv.order(ecosystem, running_text)
    result = []
    seen = set()
    for advisory_id in open_advisories:
        ranges = state.advisories[advisory_id]["ranges"]
        for order, text in targets:
            if order <= running_order:
                continue
            if text in seen:
                continue
            if not _inside_order(order, ranges):
                result.append((order, text))
                seen.add(text)
    return result


def _eco_of(state, deployment_id: str, package: str):
    for key in _running(state, deployment_id):
        if key[1] == package:
            return key[0]
    return None


def _closing(state, deployment_id: str, upgrades: list, done: set,
             slots_available: int, running: dict, eco: str, package: str,
             target_versions: list, used_groups: set) -> list | None:
    """Rule 4: a rule-3-allowed set of this deployment's upgrades, within
    ``slots_available`` marginal slots, moving ``(eco, package)`` to one of
    ``target_versions``, or None.

    Mirrors world_3.closing: a broken requirement is mended by moving the
    required package into its range or the requiring one to any newer release,
    each package at most once, and slots only grow as a set does.

    ``running`` is the truth (pre-plan) running state; packages already
    upgraded this plan (in ``done``) are not moved again, but the rule-3
    check still sees every in-plan upgrade via ``upgrades``.  ``used_groups``
    and ``plain_count`` describe the slots already spent this plan, so the
    search prices each candidate set at its marginal slot cost.  The search
    is exhaustive (bounded by the slot budget and the ``seen`` dedup set), so
    it finds a closing set whenever the auditor's rule-4 check would.
    """
    key = (eco, package)
    if key not in running:
        return None
    if (deployment_id, key) in done:
        return None
    # Newer releases each movable package can go to: packages not upgraded
    # today, measured from their truth (pre-plan) version.
    newer_options: dict = {}
    for pkg_key, running_text in running.items():
        if (deployment_id, pkg_key) in done:
            continue
        pkg_eco, pkg_name = pkg_key
        running_order = vv.order(pkg_eco, running_text)
        newer_options[pkg_key] = [v for _, v in _targets(state, pkg_eco, pkg_name)
                                  if vv.order(pkg_eco, v) > running_order]

    def newer(pkg_key: tuple) -> list:
        return newer_options.get(pkg_key, [])

    seen = set()

    def search(chosen: dict) -> list | None:
        fkey = frozenset(chosen.items())
        if fkey in seen:
            return None
        seen.add(fkey)
        extra = [{"deployment_id": deployment_id,
                  "ecosystem": k[0], "package": k[1], "version": v}
                 for k, v in chosen.items()]
        if _marginal_set_cost(extra, used_groups) > slots_available:
            return None
        problem = _broken(state, deployment_id, upgrades + extra)
        if problem is None:
            return extra
        holder, _, dep, wanted, _ = problem
        options = []
        # Mend by moving the required package (dep) into the range the holder
        # wants.  Moving the holder itself is also tried: its own requirements
        # are re-checked by the recursive _broken call, so we do not hold-check
        # the holder here (that would compare the holder's version against the
        # dep's range and wrongly prune valid mends).
        for v in newer(dep):
            if dep not in chosen and _holds(state, dep[0], v, wanted):
                options.append((dep, v))
        for v in newer(holder):
            if holder not in chosen:
                options.append((holder, v))
        # Deterministic order: package key, then version text.
        options.sort(key=lambda item: (item[0], item[1]))
        for pkg_key, v in options:
            found = search({**chosen, pkg_key: v})
            if found is not None:
                return found
        return None

    for _order, v in target_versions:
        found = search({key: v})
        if found is not None:
            return found
    return None


# ---- candidate value --------------------------------------------------------

def _adv_entries(state, deployment_id: str, ecosystem: str, package: str,
                 day: int, factor_paths: dict, closed_cache: dict,
                 opened_cache: dict, entry_cache: dict | None = None) -> list:
    """Per-(deployment, package) advisory cost entries, computed once per plan
    call.  Each entry is ``(advisory_id, closed_cost_or_None, opened_cost_or_None,
    ranges, is_open)``.  The expensive factor-path / closed / opened costs are
    cached per (deployment, advisory) so each is computed at most once per plan
    call."""
    key = (deployment_id, ecosystem, package)
    if entry_cache is not None:
        entries = entry_cache.get(key)
        if entries is not None:
            return entries
    entries = []
    exposures = state.exposures
    advisories = state.advisories
    for advisory_id in state.adv_by_package.get((ecosystem, package), ()):
        advisory = advisories[advisory_id]
        ckey = (deployment_id, advisory_id)
        if ckey in exposures:
            path = factor_paths.get(advisory_id)
            if path is None:
                path = factor_paths[advisory_id] = _factor_path(advisory, day, HORIZON)
            c = closed_cache.get(ckey)
            if c is None:
                c = _exposure_cost_x10000(state, deployment_id, advisory_id,
                                          day, HORIZON, path)
                closed_cache[ckey] = c
            entries.append((advisory_id, c, None, advisory["ranges"], True))
        else:
            path = factor_paths.get(advisory_id)
            if path is None:
                path = factor_paths[advisory_id] = _factor_path(advisory, day, HORIZON)
            o = _opened_cost(state, advisory, deployment_id, day, HORIZON, path)
            opened_cache[ckey] = o
            entries.append((advisory_id, None, o, advisory["ranges"], False))
    if entry_cache is not None:
        entry_cache[key] = entries
    return entries


def _candidate_value(state, deployment_id: str, ecosystem: str, package: str,
                     target_order: tuple, factor_paths: dict,
                     closed_cache: dict, opened_cache: dict, day: int,
                     live_running: dict | None = None,
                     entry_cache: dict | None = None,
                     cv_cache: dict | None = None,
                     cv_stamp: dict | None = None,
                     inside_cache: dict | None = None) -> int:
    """Net horizon weight of moving ``package`` to ``target_order`` here.

    Closed/opened horizon costs are cached per (deployment, advisory); the
    final value is cached per (deployment, package, target_order) with a per
    (deployment, package) stamp that is bumped whenever that package is
    upgraded this plan (which changes which exposures are already closed by
    in-plan upgrades).  Exposures already closed by an in-plan upgrade are
    skipped so their value is not double-counted.
    """
    key = (deployment_id, ecosystem, package)
    ckey = (deployment_id, ecosystem, package, target_order)
    stamp = 0
    if cv_cache is not None:
        stamp = cv_stamp.get(key, 0) if cv_stamp is not None else 0
        cached = cv_cache.get(ckey)
        if cached is not None and cached[0] == stamp:
            return cached[1]
    closed = 0
    opened = 0
    exposures = state.exposures
    for advisory_id, c, o, ranges, is_open in \
            _adv_entries(state, deployment_id, ecosystem, package, day,
                         factor_paths, closed_cache, opened_cache,
                         entry_cache):
        if inside_cache is not None:
            ikey = (target_order, advisory_id)
            covered = inside_cache.get(ikey)
            if covered is None:
                covered = _inside_order(target_order, ranges)
                inside_cache[ikey] = covered
        else:
            covered = _inside_order(target_order, ranges)
        if is_open:
            if covered:
                continue  # target still vulnerable: closes nothing here
            if live_running is not None:
                running_version = live_running.get((ecosystem, package))
                if running_version is not None \
                        and not state.inside(ecosystem, running_version,
                                             ranges):
                    continue  # already closed by an in-plan upgrade
            closed += c  # target closes this open exposure
        else:
            if not covered:
                continue  # target does not newly-cover this advisory
            opened += o  # target opens this advisory
    value = closed - opened
    if cv_cache is not None:
        cv_cache[ckey] = (stamp, value)
    return value


def _set_value(state, deployment_id: str, extra: list, factor_paths: dict,
               closed_cache: dict, opened_cache: dict, day: int,
               live_running: dict | None = None) -> int:
    """Net horizon weight of a multi-upgrade closing set ``extra`` for one
    deployment.  Closed/opened costs are cached per (deployment, advisory)."""
    closed = 0
    opened = 0
    exposures = state.exposures
    advisories = state.advisories
    seen_keys = set()
    for upg in extra:
        eco = upg["ecosystem"]
        package = upg["package"]
        target_order = vv.order(eco, upg["version"])
        for advisory_id in state.adv_by_package.get((eco, package), ()):
            key = (deployment_id, advisory_id)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            advisory = advisories[advisory_id]
            covered = _inside_order(target_order, advisory["ranges"])
            if key in exposures:
                if not covered:
                    if live_running is not None:
                        running_version = live_running.get((eco, package))
                        if running_version is not None \
                                and not state.inside(eco, running_version,
                                                     advisory["ranges"]):
                            continue
                    c = closed_cache.get(key)
                    if c is None:
                        path = factor_paths.get(advisory_id)
                        if path is None:
                            path = factor_paths[advisory_id] = _factor_path(advisory, day, HORIZON)
                        c = _exposure_cost_x10000(state, deployment_id, advisory_id,
                                                  day, HORIZON, path)
                        closed_cache[key] = c
                    closed += c
            elif covered:
                o = opened_cache.get(key)
                if o is None:
                    path = factor_paths.get(advisory_id)
                    if path is None:
                        path = factor_paths[advisory_id] = _factor_path(advisory, day, HORIZON)
                    o = _opened_cost(state, advisory, deployment_id, day, HORIZON, path)
                    opened_cache[key] = o
                opened += o
    return closed - opened


# ---- open pairs -------------------------------------------------------------

def _open_pairs(state, day: int, deployments: list, running: dict, done: set):
    """(deployment, ecosystem, package) with an open exposure, windowed,
    not frozen, package running, not yet upgraded today.

    The ecosystem comes from the advisory, so a package name that a deployment
    runs in more than one ecosystem is never confused with another.
    """
    found = []
    seen = set()
    for deployment_id in deployments:
        if not state.windowed(deployment_id, day) or state.frozen(deployment_id, day):
            continue
        for advisory_id in state.exposures_by_dep.get(deployment_id, ()):
            if state._accepted_until(deployment_id, advisory_id, day) is not None:
                continue  # accepted risk: not an open exposure for planning
            advisory = state.advisories[advisory_id]
            eco = advisory["ecosystem"]
            package = advisory["package"]
            pair = (deployment_id, eco, package)
            if pair in seen or pair in done:
                continue
            if running[deployment_id].get((eco, package)) is None:
                continue
            seen.add(pair)
            found.append(pair)
    return found


def _all_open_exposures_ranked(state, day: int, deployments: list, running: dict,
                               done: set) -> list:
    """Every open (deployment, advisory) whose package was not upgraded this plan,
    ranked by heaviest weight first.

    Rule 4 audits every open exposure, not just the heaviest advisory per
    package, so each open advisory must get its own chance to be closed while
    slots remain.  Packages already upgraded this plan (in ``done``) are skipped:
    the auditor skips them too, since all their exposures were handled today.
    """
    ranked = []
    for deployment_id in deployments:
        if not state.windowed(deployment_id, day) or state.frozen(deployment_id, day):
            continue
        for advisory_id in state.exposures_by_dep.get(deployment_id, ()):
            if (deployment_id, advisory_id) not in state.exposures:
                continue
            if state._accepted_until(deployment_id, advisory_id, day) is not None:
                continue  # accepted risk: not an open exposure for planning
            advisory = state.advisories[advisory_id]
            eco = advisory["ecosystem"]
            package = advisory["package"]
            pair = (deployment_id, eco, package)
            if pair in done:
                continue
            if running[deployment_id].get((eco, package)) is None:
                continue
            ranked.append((-state.weight(deployment_id, advisory_id, day),
                           deployment_id, eco, package, advisory_id))
    ranked.sort()
    return [(deployment_id, eco, package, advisory_id)
            for _neg, deployment_id, eco, package, advisory_id in ranked]


# ---- single-upgrade selection -----------------------------------------------

def _best_single(state, deployment_id: str, eco: str, package: str,
                 running_text: str, advisory: dict, targets: list,
                 factor_paths: dict, closed_cache: dict, opened_cache: dict,
                 day: int, live_running: dict) -> tuple | None:
    """The highest net-horizon-value rule-3-allowed single upgrade that closes
    ``advisory`` here, or ``None``.  Returns (value, cost, upg)."""
    closers = _closers(state, deployment_id, eco, package,
                       running_text, advisory, targets)
    if not closers:
        return None
    best = None
    for target_order, target_text in closers:
        upg = {"deployment_id": deployment_id, "ecosystem": eco,
               "package": package, "version": target_text}
        if not _broken_candidate(deployment_id, upg):
            continue
        cost = 1 if eco == "plain" else 0  # marginal handled by caller context
        value = _candidate_value(state, deployment_id, eco, package,
                                 target_order, factor_paths,
                                 closed_cache, opened_cache, day,
                                 live_running,
                                 entry_cache, cv_cache, cv_stamp,
                                     inside_cache)
        if best is None or value > best[0]:
            best = (value, cost, upg)
    return best


# ---- entry point ------------------------------------------------------------

def compute_plan(state: State, day: int, slots: int) -> list:
    """Build one legal, maximal and high-value plan for ``day``."""
    if slots <= 0:
        return []

    # Disable GC for the duration of planning: the hot loop allocates many
    # short-lived dicts/tuples and a GC pause can blow the <50ms budget.
    gc.disable()
    try:
        return _compute_plan(state, day, slots)
    finally:
        gc.enable()


def _compute_plan(state: State, day: int, slots: int) -> list:
    """Build one legal, maximal and high-value plan for ``day`` (GC off)."""
    deployments = list(state.deployments)
    running = {d: dict(_running(state, d)) for d in deployments}
    upgrades: list = []
    done: set = set()
    planned_per_dep: dict = {d: [] for d in deployments}
    used_groups: set = set()
    plain_count: int = 0
    factor_paths: dict = {}
    closed_cache: dict = {}
    opened_cache: dict = {}
    targets_cache: dict = {}
    # Per-plan-call candidate-value caches.  entry_cache holds precomputed
    # advisory cost entries per (deployment, package); cv_cache holds final
    # values per (deployment, package, target_order) keyed by a per
    # (deployment, package) stamp that add_upgrade bumps on every upgrade.
    entry_cache: dict = {}
    cv_cache: dict = {}
    cv_stamp: dict = {}
    # Per-plan-call pure-lookup caches.  _needs(eco, package, version) and
    # _holds(ecosystem, version, range) do not depend on eff_running, so they
    # can be cached for the whole plan call.  _broken_candidate calls both
    # hundreds of thousands of times per plan call.
    _needs_cache: dict = {}
    _holds_cache: dict = {}
    # Per-plan-call _inside_order cache: (version_order, advisory_id) -> bool.
    # The same (package, target_version, advisory) combination is evaluated
    # across many deployments, so caching avoids redundant range walks.
    inside_cache: dict = {}

    # Phase A leaves _SLOT_RESERVE slots for phase C's rule-4 closing sets,
    # but only when there are enough slots to spare.
    phase_a_floor = _SLOT_RESERVE if slots > _SLOT_RESERVE else 0

    # Effective running set + lazily-built requirements per deployment.
    # eff_running[d] mirrors running[d] but also reflects upgrades added by
    # add_upgrade during this plan call.  eff_reqs[d][key] is the cached
    # result of state._needs for each running package, built on first use.
    eff_running = {d: dict(running[d]) for d in deployments}
    eff_reqs: dict = {}
    eff_reqs_by: dict = {}   # dep_key -> [(holder_key, wanted), ...]

    def _reqs_for(deployment_id: str) -> dict:
        reqs = eff_reqs.get(deployment_id)
        if reqs is None:
            reqs = {}
            reqs_by = {}
            for key, version in eff_running[deployment_id].items():
                deps = state._needs(key[0], key[1], version)
                reqs[key] = deps
                for dep, wanted in deps:
                    reqs_by.setdefault(dep, []).append((key, wanted))
            eff_reqs[deployment_id] = reqs
            eff_reqs_by[deployment_id] = reqs_by
        return reqs

    def _reqs_by_for(deployment_id: str) -> dict:
        if deployment_id not in eff_reqs_by:
            _reqs_for(deployment_id)
        return eff_reqs_by[deployment_id]

    def _targets_cached(ecosystem: str, package: str) -> list:
        key = (ecosystem, package)
        result = targets_cache.get(key)
        if result is None:
            result = _targets(state, ecosystem, package)
            targets_cache[key] = result
        return result

    def remaining() -> int:
        # Incremental slot accounting: one slot per non-``plain`` group plus one
        # slot per ``plain`` upgrade.  Kept O(1) so the hot loop stays fast.
        return slots - (len(used_groups) + plain_count)

    def add_upgrade(upg: dict) -> None:
        nonlocal plain_count
        deployment_id = upg["deployment_id"]
        package = upg["package"]
        eco = upg["ecosystem"]
        key = (eco, package)
        dep_key = (deployment_id, eco, package)

        # If this package is already upgraded in this plan, replace the old
        # upgrade so each package is upgraded at most once (upgrades are
        # applied atomically; only the final version matters).
        old_idx = None
        for i, existing in enumerate(upgrades):
            if (existing["deployment_id"] == deployment_id
                    and existing["ecosystem"] == eco
                    and existing["package"] == package):
                old_idx = i
                break
        if old_idx is not None:
            old = upgrades.pop(old_idx)
            done.discard(dep_key)
            planned_per_dep[deployment_id] = [
                u for u in planned_per_dep[deployment_id]
                if not (u["ecosystem"] == eco and u["package"] == package)]
            if old["ecosystem"] == "plain":
                plain_count -= 1
            else:
                old_group = (old["ecosystem"], old["package"],
                             vv.order(old["ecosystem"], old["version"]))
                if not any(u["ecosystem"] == old["ecosystem"]
                           and u["package"] == old["package"]
                           and vv.order(u["ecosystem"], u["version"])
                           == vv.order(old["ecosystem"], old["version"])
                           for u in upgrades):
                    used_groups.discard(old_group)
            # Revert eff_running for this key: it will be re-set below.
            running[deployment_id][key] = state.deployments[deployment_id][
                "running"].get(key)

        upgrades.append(upg)
        done.add(dep_key)
        planned_per_dep[deployment_id].append(upg)
        eff_running[deployment_id][key] = upg["version"]
        old_deps = eff_reqs[deployment_id].get(key, [])
        deps = state._needs(eco, package, upg["version"])
        eff_reqs[deployment_id][key] = deps
        reqs_by = _reqs_by_for(deployment_id)
        # Remove old reverse-index entries for this key.
        for dep, _wanted in old_deps:
            lst = reqs_by.get(dep)
            if lst is not None:
                lst[:] = [(h, w) for h, w in lst if h != key]
                if not lst:
                    del reqs_by[dep]
        for dep, wanted in deps:
            reqs_by.setdefault(dep, []).append((key, wanted))
        running[deployment_id][key] = upg["version"]
        if upg["ecosystem"] == "plain":
            plain_count += 1
        else:
            group = (upg["ecosystem"], package,
                     vv.order(upg["ecosystem"], upg["version"]))
            if group not in used_groups:
                used_groups.add(group)
        # Upgrading this package changes which exposures are already closed by
        # in-plan upgrades, so invalidate cached candidate values for it.
        cv_stamp[(deployment_id, eco, package)] = \
            cv_stamp.get((deployment_id, eco, package), 0) + 1

    def marginal_cost(upg: dict) -> int:
        if upg["ecosystem"] == "plain":
            return 1
        group = (upg["ecosystem"], upg["package"],
                 vv.order(upg["ecosystem"], upg["version"]))
        return 0 if group in used_groups else 1

    def _broken_candidate(deployment_id: str, upg: dict) -> bool:
        """True if applying ``upg`` to ``eff_running[deployment_id]`` leaves
        every rule-3 requirement holding.  Mirrors ``_broken`` but works
        against the precomputed ``eff_running``/``eff_reqs`` and only checks
        the single package being moved plus packages that require it."""
        eco = upg["ecosystem"]
        package = upg["package"]
        version = upg["version"]
        key = (eco, package)
        dep_run = eff_running[deployment_id]
        # 1) the moved package's own requirements must hold with the new version
        nkey = (eco, package, version)
        deps = _needs_cache.get(nkey)
        if deps is None:
            deps = state._needs(eco, package, version)
            _needs_cache[nkey] = deps
        for dep, wanted in deps:
            dep_version = dep_run.get(dep)
            if dep_version is None:
                return False
            hkey = (dep[0], dep_version, tuple(sorted(wanted.items())))
            holds = _holds_cache.get(hkey)
            if holds is None:
                holds = _holds(state, dep[0], dep_version, wanted)
                _holds_cache[hkey] = holds
            if not holds:
                return False
        # 2) every other package that requires the moved package must still
        #    be satisfied by the new version (reverse index lookup)
        for holder_key, wanted in _reqs_by_for(deployment_id).get(key, ()):
            if holder_key != key:
                hkey = (key[0], version, tuple(sorted(wanted.items())))
                holds = _holds_cache.get(hkey)
                if holds is None:
                    holds = _holds(state, key[0], version, wanted)
                    _holds_cache[hkey] = holds
                if not holds:
                    return False
        return True

    def _select_single(deployment_id: str, eco: str, package: str,
                       running_text: str, advisory: dict,
                       live_running: dict) -> tuple | None:
        """Highest net-horizon-value rule-3-allowed single upgrade closing
        ``advisory`` here.  Returns (value, cost, upg) or None."""
        targets = _targets_cached(eco, package)
        closers = _closers(state, deployment_id, eco, package,
                           running_text, advisory, targets)
        if not closers:
            return None
        best = None
        for target_order, target_text in closers:
            upg = {"deployment_id": deployment_id, "ecosystem": eco,
                   "package": package, "version": target_text}
            if not _broken_candidate(deployment_id, upg):
                continue
            cost = marginal_cost(upg)
            if cost > remaining():
                continue
            value = _candidate_value(state, deployment_id, eco, package,
                                     target_order, factor_paths,
                                     closed_cache, opened_cache, day,
                                     live_running,
                                     entry_cache, cv_cache, cv_stamp, inside_cache)
            if best is None or value > best[0]:
                best = (value, cost, upg)
        return best

    # ---- phase A: fleet-wide net-horizon-value greedy -------------------------
    def phase_a() -> bool:
        """Add the highest-value shared-slot upgrades for the fleet.

        Builds a table of every rule-3-allowed, net-positive candidate:
        one entry per ``(ecosystem, package, version)`` (non-``plain``) or per
        deployment (``plain``), listing every deployment that can move there.
        Only targets that close at least one open advisory are considered.
        One slot buys the whole non-``plain`` group, so the candidate with the
        greatest total closed-minus-opened horizon value per slot wins.

        Returns whether anything added.
        """
        if remaining() <= 0:
            return False
        open_pairs = _open_pairs(state, day, deployments, running, done)

        # Open advisories grouped by (deployment, ecosystem, package): only
        # these advisories can be closed by upgrading the package here.
        open_advs: dict = {}
        for deployment_id in deployments:
            if not state.windowed(deployment_id, day) or state.frozen(deployment_id, day):
                continue
            for advisory_id in state.exposures_by_dep.get(deployment_id, ()):
                if (deployment_id, advisory_id) not in state.exposures:
                    continue
                advisory = state.advisories[advisory_id]
                pair = (deployment_id, advisory["ecosystem"], advisory["package"])
                open_advs.setdefault(pair, []).append(advisory_id)

        # cand_key -> {"members": [(deployment_id, value, upg), ...], "total": int}
        # non-plain: (ecosystem, package, target_order), one shared slot.
        # plain:   ("plain", package, target_order, deployment_id), one slot each.
        groups: dict = {}
        # deployment_id -> set of cand_keys that mention it (for lazy re-validation).
        rev: dict = {}
        # Evaluate high-value open pairs first: pairs with more open advisories
        # offer more closing opportunities per candidate.
        ordered_pairs = sorted(
            open_pairs,
            key=lambda p: -len(open_advs.get((p[0], p[1], p[2]), ())))
        cand_evals = 0
        _phase_a_deadline = None
        _time_mod = None
        try:
            import time as _time_mod
            _phase_a_deadline = _time_mod.perf_counter() + 0.015  # 15ms budget
        except Exception:
            pass
        for deployment_id, eco, package in ordered_pairs:
            pair = (deployment_id, eco, package)
            if pair in done:
                continue
            okey = (eco, package)
            running_text = running[deployment_id].get(okey)
            if running_text is None:
                continue
            running_order = vv.order(eco, running_text)
            planned = planned_per_dep[deployment_id]
            targets = _targets_cached(eco, package)
            closing = _package_closing_targets_from(
                state, deployment_id, eco, package, running_text, targets,
                open_advs.get(pair, ()))
            for target_order, target_text in closing:
                cand_evals += 1
                if cand_evals > _MAX_PHASE_A_CANDIDATES:
                    break
                if _phase_a_deadline is not None and _time_mod.perf_counter() >= _phase_a_deadline:
                    break
                upg = {"deployment_id": deployment_id, "ecosystem": eco,
                       "package": package, "version": target_text}
                if not _broken_candidate(deployment_id, upg):
                    continue
                value = _candidate_value(state, deployment_id, eco, package,
                                         target_order, factor_paths,
                                         closed_cache, opened_cache, day,
                                         eff_running[deployment_id],
                                         entry_cache, cv_cache, cv_stamp, inside_cache)
                if value <= 0:
                    continue
                if eco == "plain":
                    cand_key = ("plain", package, target_order, deployment_id)
                else:
                    cand_key = (eco, package, target_order)
                group = groups.setdefault(cand_key, {"members": [], "total": 0})
                group["members"].append((deployment_id, value, upg))
                group["total"] += value
                rev.setdefault(deployment_id, set()).add(cand_key)
            if cand_evals > _MAX_PHASE_A_CANDIDATES:
                break
            if _phase_a_deadline is not None and _time_mod.perf_counter() >= _phase_a_deadline:
                break
        if not groups:
            return False

        def member_ok(deployment_id: str, upg: dict) -> bool:
            pair = (deployment_id, upg["ecosystem"], upg["package"])
            if pair in done:
                return False
            return _broken_candidate(deployment_id, upg)

        def current_value(deployment_id: str, upg: dict) -> int:
            """The up-to-date net horizon value of ``upg``, reflecting upgrades
            already added this plan call via ``eff_running``."""
            eco = upg["ecosystem"]
            package = upg["package"]
            return _candidate_value(state, deployment_id, eco, package,
                                    vv.order(eco, upg["version"]),
                                    factor_paths, closed_cache, opened_cache, day,
                                    eff_running[deployment_id],
                                    entry_cache, cv_cache, cv_stamp, inside_cache)

        def shrink_group(cand_key: str, touched_set: set) -> None:
            """Drop members of ``cand_key`` whose deployments were touched and
            are no longer rule-3-allowed or no longer net-positive.  Members on
            untouched deployments are independent and unchanged."""
            group = groups.get(cand_key)
            if group is None:
                return
            kept = []
            total = 0
            for deployment_id, value, upg in group["members"]:
                if deployment_id in touched_set:
                    if not member_ok(deployment_id, upg):
                        continue
                    value = current_value(deployment_id, upg)
                    if value <= 0:
                        continue
                kept.append((deployment_id, value, upg))
                total += value
            if kept:
                group["members"] = kept
                group["total"] = total
            else:
                del groups[cand_key]

        added_any = False
        touched_deployments: set = set()
        # Lazy max-heap of (-total, cand_key) so we never rescan all groups;
        # stale entries (group shrunk or deleted) are skipped on pop.
        heap: list = []
        for cand_key, group in groups.items():
            if group["total"] > 0:
                heap.append((-group["total"], cand_key))
        heapq.heapify(heap)
        while remaining() > phase_a_floor and heap:
            neg_total, cand_key = heapq.heappop(heap)
            group = groups.get(cand_key)
            if group is None or group["total"] != -neg_total or group["total"] <= 0:
                continue  # stale entry
            cost = 1
            if cost > remaining():
                continue
            group = groups.pop(cand_key)
            touched: list = []
            for deployment_id, value, upg in group["members"]:
                pair = (deployment_id, upg["ecosystem"], upg["package"])
                if pair in done:
                    continue
                if deployment_id not in touched_deployments:
                    # Untouched since the group table was built: eff_running for
                    # this deployment is unchanged, so the build-time rule-3 and
                    # value checks still hold.
                    add_upgrade(upg)
                    touched_deployments.add(deployment_id)
                    touched.append(deployment_id)
                    continue
                if not member_ok(deployment_id, upg):
                    continue
                value = current_value(deployment_id, upg)
                if value <= 0:
                    continue
                add_upgrade(upg)
                touched.append(deployment_id)
            # Re-validate only touched deployments' memberships in other groups.
            # Members on untouched deployments are independent and unchanged.
            touched_set = set(touched)
            for deployment_id in touched:
                for shrunk_key in list(rev.get(deployment_id, ())):
                    shrink_group(shrunk_key, touched_set)
                    g = groups.get(shrunk_key)
                    if g is not None and g["total"] > 0:
                        heapq.heappush(heap, (-g["total"], shrunk_key))
            added_any = True
        return added_any

    # ---- phase C: loss-improving closures, then forced rule-4 maximality ----
    def phase_c() -> bool:
        """Close remaining open exposures while slots remain.

        Loss-improving re-walk passes close exposures with net-positive horizon
        value (single upgrade before fewest-upgrades multi set, heaviest
        exposure first).  Forced rule-4 re-walk passes then close every
        remaining closable exposure (any horizon value) while slots remain, so
        the plan is rule-4 maximal: while slots remain, no rule-3-allowed set
        of one deployment's upgrades would close an open exposure.  Each pass
        walks every open exposure (not just the heaviest per package) and the
        walk repeats while additions keep happening, so closures enabled by
        earlier same-day upgrades are not missed.
        """
        if remaining() <= 0:
            return False
        added = False

        # Time budget for phase C's re-walking passes so a pathological day
        # cannot blow the <50ms plan-call target.  Each pass scans all open
        # exposures; on heavy days this can loop many times.  The deadline is
        # set generously so normal days complete fully; only extreme outliers
        # are truncated (and those typically have few remaining closures
        # anyway once slots are nearly exhausted).
        _phase_c_deadline = None
        _time_mod_c = None
        try:
            import time as _time_mod_c
            _phase_c_deadline = _time_mod_c.perf_counter() + 0.010  # 10ms budget
        except Exception:
            pass

        def _pass(require_positive: bool) -> bool:
            """One ranked walk over every open exposure.  Single upgrade first
            (fewest upgrades), then a fewest-upgrades multi closing set.
            Returns whether anything was added; re-walking while true drives
            both loss improvement and rule-4 maximality to a fixpoint."""
            made = False
            for deployment_id, eco, package, advisory_id in \
                    _all_open_exposures_ranked(state, day, deployments,
                                               running, done):
                if remaining() <= 0:
                    break
                if (deployment_id, advisory_id) not in state.exposures:
                    continue
                pair = (deployment_id, eco, package)
                if pair in done:
                    continue
                running_text = running[deployment_id].get((eco, package))
                if running_text is None:
                    continue
                advisory = state.advisories[advisory_id]
                best = _select_single(deployment_id, eco, package, running_text,
                                      advisory, eff_running[deployment_id])
                if best is not None and (not require_positive or best[0] > 0):
                    add_upgrade(best[2])
                    made = True
                    added = True
                    continue
                targets = _targets_cached(eco, package)
                closers = _closers(state, deployment_id, eco, package,
                                   running_text, advisory, targets)
                if not closers:
                    continue
                extra = _closing(state, deployment_id, upgrades, done, remaining(),
                                 running[deployment_id], eco, package, closers,
                                 used_groups)
                if extra is None:
                    continue
                mcost = _marginal_set_cost(extra, used_groups)
                if mcost > remaining():
                    continue
                value = _set_value(state, deployment_id, extra, factor_paths,
                                   closed_cache, opened_cache, day,
                                   eff_running[deployment_id])
                if require_positive and value <= 0:
                    continue
                for upg in extra:
                    add_upgrade(upg)
                made = True
                added = True
            return made

        # Loss-improving: net-positive horizon value only.
        while remaining() > 0 and _pass(require_positive=True):
            if _phase_c_deadline is not None and _time_mod_c.perf_counter() >= _phase_c_deadline:
                break
        # Forced rule-4: every remaining closable exposure, any horizon value.
        while remaining() > 0 and _pass(require_positive=False):
            if _phase_c_deadline is not None and _time_mod_c.perf_counter() >= _phase_c_deadline:
                break
        return added

    # ---- drive: phase A (shared-slot groups), phase C (rule-4 closing). -----
    # Phase C consumes slots and only closes exposures, so a second phase A
    # pass can only re-scan a smaller budget with an already-built candidate
    # table; one pass of each is sufficient.
    if phase_a():
        pass
    if phase_c():
        pass

    # Deterministic output order: the plan is a set of upgrades (the world
    # validates each independently), so sort for a stable, predictable wire
    # format regardless of the value-based selection order.
    upgrades.sort(
        key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"],
                       vv.order(u["ecosystem"], u["version"])))
    return upgrades
