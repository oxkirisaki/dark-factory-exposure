#!/usr/bin/env python3
"""Stage-3 benchmark: optimizer against the stage-3 starting policy.

Plays seeded quarters of the official Stage-3 simulator (``world_3.py``)
against the service's own state machine, in process through the same
``dispatch()`` the HTTP layer uses - with two planner bindings swapped in
turn:

* ``mine``     - the Stage-3 optimizer in ``app/planner.py``;
* ``baseline`` - the Stage-3 starting policy, implemented here: open
  exposures are ranked by weight, and each takes the oldest released,
  non-yanked version that closes it, keeps rule 3 holding, and still fits
  the day's shared-slot budget.  Rule 4 maximality is enforced by adding
  fewest-upgrades closing sets while slots remain.

The world keeps the truth and audits the service every day (fabrication rule,
plan legality and plan maximality), so a completed run is also a correctness
proof of the state machine on that quarter. The metric is the quarter's loss
(Stage 1 section 11): lower is better; the baseline is the floor.

Usage (from anywhere, with the kickoff repo present)::

    python bench/compare_world3.py --world "<path>/challenges/exposure/test" \
        --seeds 1-8 [--profile standard|shared|staggered] [--max]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import sys
import time

STAGE_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(STAGE_ROOT))

import app.core as core_mod                      # noqa: E402
from app.core import State                       # noqa: E402
from app.planner import compute_plan as my_plan  # noqa: E402
from app.versions import order                   # noqa: E402


def load_world(world_dir: str):
    """Import ``world_3.py`` and its dependencies."""
    directory = pathlib.Path(world_dir).resolve()
    world3_path = directory / "world_3.py"
    if not world3_path.is_file():
        raise SystemExit(f"no world_3.py at {world3_path}")
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))
    spec = importlib.util.spec_from_file_location("world_3", str(world3_path))
    module = importlib.util.module_from_spec(spec)
    sys.modules["world_3"] = module
    spec.loader.exec_module(module)
    # world_3 imports world_2 and world_1; make sure they resolve too.
    for name in ("world_1", "world_2"):
        p = directory / f"{name}.py"
        if name not in sys.modules and p.is_file():
            s = importlib.util.spec_from_file_location(name, str(p))
            m = importlib.util.module_from_spec(s)
            sys.modules[name] = m
            s.loader.exec_module(m)
    return module


class Shim:
    """The service as the simulator plays against it, without HTTP."""

    def __init__(self, state: State):
        self.state = state
        self.calls = 0

    def reset(self, body: dict) -> None:
        self.calls += 1
        status, out = self.state.dispatch(
            "POST", "/_test/reset", None, {}, json.dumps(body).encode(), None)
        if status != 204:
            raise RuntimeError(f"reset answered {status}: {out}")

    def post(self, path: str, token: str, body: dict, idem: str):
        self.calls += 1
        raw = json.dumps(body).encode()
        return self.state.dispatch("POST", path, f"Bearer {token}", {}, raw, idem)

    def get(self, path: str, token: str, **params) -> dict:
        self.calls += 1
        query = {name: str(value) for name, value in params.items()}
        status, out = self.state.dispatch("GET", path, f"Bearer {token}", query,
                                          b"", None)
        if status != 200:
            raise RuntimeError(f"GET {path} answered {status}: {out}")
        return out

    def close(self) -> None:
        pass


# ---- the Stage-3 starting policy --------------------------------------------

def _is_yanked(state: State, ecosystem: str, package: str, version_order: tuple) -> bool:
    for row in state.yanked.get((ecosystem, package), ()):
        if order(ecosystem, row["version"]) == version_order:
            return True
    return False


def _inside(version_order: tuple, ranges: list) -> bool:
    for one in ranges:
        introduced = one.get("_intro")
        fixed = one.get("_fixed")
        if ((introduced is None or version_order >= introduced)
                and (fixed is None or version_order < fixed)):
            return True
    return False


def _broken(state: State, deployment_id: str, upgrades: list):
    """Rule 3: first requirement that doesn't hold after applying upgrades."""
    running = dict(state.deployments[deployment_id]["running"] or {})
    moved = set()
    for upg in upgrades:
        if upg["deployment_id"] == deployment_id:
            key = (upg["ecosystem"], upg["package"])
            running[key] = upg["version"]
            moved.add(key)
    for key, v in running.items():
        for dep, wanted in state._needs(key[0], key[1], v):
            if (key in moved or dep in moved) and not _holds(state, dep[0], running.get(dep), wanted):
                return (key, v, dep, wanted, running.get(dep))
    return None


def _holds(state: State, ecosystem: str, version, wanted: dict) -> bool:
    if version is None:
        return False
    v = order(ecosystem, version)
    return (wanted.get("_intro") is None or v >= wanted["_intro"]) \
        and (wanted.get("_fixed") is None or v < wanted["_fixed"])


def _cost(upgrades: list) -> int:
    grouped = {(u["ecosystem"], u["package"], order(u["ecosystem"], u["version"]))
               for u in upgrades if u["ecosystem"] != "plain"}
    return len(grouped) + sum(1 for u in upgrades if u["ecosystem"] == "plain")


def _targets(state: State, ecosystem: str, package: str) -> list:
    return [(o, t) for o, t in state.releases.get((ecosystem, package), ())
            if not _is_yanked(state, ecosystem, package, o)]


def _closers(state: State, deployment_id: str, ecosystem: str, package: str,
             running_text: str, advisory: dict) -> list:
    running_order = order(ecosystem, running_text)
    ranges = advisory["ranges"]
    result = []
    for o, t in _targets(state, ecosystem, package):
        if o <= running_order:
            continue
        if _inside(o, ranges):
            continue
        result.append((o, t))
    return result


def _closing(state: State, deployment_id: str, upgrades: list, done: set,
             slots: int, eco: str, package: str, target_versions: list) -> list | None:
    """Rule 4: fewest-upgrades rule-3-allowed set within ``slots``."""
    running = state.deployments[deployment_id]["running"] or {}
    key = (eco, package)
    if key not in running:
        return None
    seen = set()
    nodes = 0

    def newer(pkg_key: tuple) -> list:
        pe, pn = pkg_key
        return [v for _, v in _targets(state, pe, pn)
                if (deployment_id, pe, pn) not in done
                and pkg_key in running
                and order(pe, running[pkg_key]) < order(pe, v)]

    def search(chosen: dict) -> list | None:
        nonlocal nodes
        nodes += 1
        if nodes > 4096:
            return None
        fkey = frozenset(chosen.items())
        if fkey in seen:
            return None
        seen.add(fkey)
        extra = [{"deployment_id": deployment_id, "ecosystem": k[0], "package": k[1],
                  "version": v} for k, v in chosen.items()]
        if _cost(upgrades + extra) > slots:
            return None
        problem = _broken(state, deployment_id, upgrades + extra)
        if problem is None:
            return extra
        holder, _, dep, wanted, _ = problem
        options = [(dep, v) for v in newer(dep)
                   if dep not in chosen and _holds(state, dep[0], v, wanted)]
        options += [(holder, v) for v in newer(holder) if holder not in chosen]
        for pkg_key, v in options:
            found = search({**chosen, pkg_key: v})
            if found is not None:
                return found
        return None

    for _o, v in target_versions:
        found = search({key: v})
        if found is not None:
            return found
    return None


def baseline_plan(state: State, day: int, slots: int) -> list:
    """Stage-3 starting policy: rule-3-aware greedy with rule-4 maximality."""
    if slots <= 0:
        return []

    rows = []
    for (deployment_id, advisory_id), exposure in state.exposures.items():
        if not state.windowed(deployment_id, day) or state.frozen(deployment_id, day):
            continue
        advisory = state.advisories[advisory_id]
        ecosystem = advisory["ecosystem"]
        package = advisory["package"]
        running = state.deployments[deployment_id]["running"] or {}
        running_text = running.get((ecosystem, package))
        if running_text is None:
            continue
        running_order = order(ecosystem, running_text)
        closers = []
        for target_order, target_text in state.releases.get((ecosystem, package), ()):
            if target_order <= running_order or _is_yanked(state, ecosystem, package,
                                                           target_order):
                continue
            if not _inside(target_order, advisory["ranges"]):
                closers.append((target_order, target_text))
        if not closers:
            continue
        weight = state.weight(deployment_id, advisory_id, day)
        rows.append((-weight, deployment_id, advisory_id, ecosystem, package, closers))

    rows.sort(key=lambda row: row[:3])
    upgrades = []
    done = set()
    shared_groups = set()
    used = 0

    def _rule3_ok(dep_id: str, cand_upgrades: list) -> bool:
        return _broken(state, dep_id, cand_upgrades) is None

    for _neg_weight, deployment_id, _advisory_id, ecosystem, package, closers in rows:
        pair = (deployment_id, ecosystem, package)
        if pair in done:
            continue
        planned = [u for u in upgrades if u["deployment_id"] == deployment_id]
        chosen = None
        for target_order, target_text in closers:
            group = (ecosystem, package, target_order)
            cost = 0 if ecosystem != "plain" and group in shared_groups else 1
            if used + cost > slots:
                continue
            upg = {"deployment_id": deployment_id, "ecosystem": ecosystem,
                   "package": package, "version": target_text}
            if not _rule3_ok(deployment_id, planned + [upg]):
                continue
            chosen = (group, target_text, cost, upg)
            break
        if chosen is None:
            continue
        group, target_text, cost, upg = chosen
        upgrades.append(upg)
        done.add(pair)
        shared_groups.add(group)
        used += cost

    # Rule 4: while slots remain, add fewest-upgrades closing sets.
    while used < slots:
        added = False
        # Re-scan remaining open exposures ranked by weight.
        remaining_rows = []
        for (deployment_id, advisory_id), exposure in state.exposures.items():
            if not state.windowed(deployment_id, day) or state.frozen(deployment_id, day):
                continue
            advisory = state.advisories[advisory_id]
            ecosystem = advisory["ecosystem"]
            package = advisory["package"]
            running = state.deployments[deployment_id]["running"] or {}
            running_text = running.get((ecosystem, package))
            if running_text is None:
                continue
            if (deployment_id, ecosystem, package) in done:
                continue
            if (deployment_id, advisory_id) not in state.exposures:
                continue
            closers = _closers(state, deployment_id, ecosystem, package,
                               running_text, advisory)
            if not closers:
                continue
            weight = state.weight(deployment_id, advisory_id, day)
            remaining_rows.append((-weight, deployment_id, ecosystem, package, closers))
        remaining_rows.sort(key=lambda r: r[:2])
        for _neg_w, deployment_id, eco, package, closers in remaining_rows:
            running = state.deployments[deployment_id]["running"] or {}
            running_text = running.get((eco, package))
            if running_text is None:
                continue
            extra = _closing(state, deployment_id, upgrades, done, slots - used,
                             eco, package, closers)
            if extra is None:
                continue
            for upg in extra:
                upgrades.append(upg)
                done.add((upg["deployment_id"], upg["ecosystem"], upg["package"]))
                if upg["ecosystem"] != "plain":
                    shared_groups.add((upg["ecosystem"], upg["package"],
                                       order(upg["ecosystem"], upg["version"])))
                else:
                    used += 1
            used = _cost(upgrades)
            added = True
            break
        if not added:
            break

    return upgrades


# ---- playing -----------------------------------------------------------------

TIMINGS = {"calls": 0, "max_ms": 0.0, "total_ms": 0.0}


def timed_planner(inner):
    def plan(state, day, slots):
        started = time.perf_counter()
        result = inner(state, day, slots)
        elapsed_ms = (time.perf_counter() - started) * 1000
        TIMINGS["calls"] += 1
        TIMINGS["max_ms"] = max(TIMINGS["max_ms"], elapsed_ms)
        TIMINGS["total_ms"] += elapsed_ms
        return result
    return plan


def play(world_mod, quarter: dict, use_baseline: bool):
    inner = baseline_plan if use_baseline else my_plan
    core_mod.compute_plan = timed_planner(inner)
    state = State()
    shim = Shim(state)
    played = world_mod.World(quarter, shim, 3)
    try:
        result = played.play()
        world_mod.audit(played)
    except world_mod.WorldError as exc:
        if use_baseline:
            return None, shim.calls  # baseline failed audit
        raise RuntimeError(f"my planner failed audit: {exc}") from exc
    return result.loss, shim.calls


def parse_seeds(spec: str) -> list:
    seeds = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            low, high = part.split("-", 1)
            seeds.extend(range(int(low), int(high) + 1))
        elif part:
            seeds.append(int(part))
    return seeds


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--world", required=True,
                        help="folder holding world_3.py (challenges/exposure/test)")
    parser.add_argument("--seeds", default="1-8", help="seeds, e.g. 1-8 or 1,2,7")
    parser.add_argument("--max", action="store_true",
                        help="the largest quarter inside the spec's data volume")
    parser.add_argument("--profile", default="standard",
                        help="stage-3 profile: standard, shared, staggered")
    parser.add_argument("--deployments", type=int, default=200)
    parser.add_argument("--teams", type=int, default=8)
    parser.add_argument("--packages", type=int, default=60)
    parser.add_argument("--advisories", type=int, default=400)
    parser.add_argument("--days", type=int, default=90)
    args = parser.parse_args()

    world_mod = load_world(args.world)
    seeds = parse_seeds(args.seeds)
    if args.max:
        sizes = world_mod.largest(args.profile)
        sizes["days"] = args.days if args.days != 90 else sizes["days"]
        args.deployments = sizes["deployments"]
        args.teams = sizes["teams"]
        args.packages = sizes["packages"]
        args.advisories = sizes["advisories"]
        args.days = sizes["days"]

    print(f"quarter sizes: deployments={args.deployments} teams={args.teams} "
          f"packages={args.packages} advisories={args.advisories} days={args.days} "
          f"profile={args.profile}")
    print(f"{'seed':>6} {'baseline loss':>14} {'stage-3 loss':>13} {'delta':>12} "
          f"{'better':>7}")
    total_base = total_mine = 0
    wins = ties = losses = 0
    slowest_base = slowest_mine = 0.0
    for seed in seeds:
        quarter = world_mod.make_quarter(
            seed, deployments=args.deployments, teams=args.teams,
            packages=args.packages, advisories=args.advisories, days=args.days,
            profile=args.profile)
        TIMINGS.update(calls=0, max_ms=0.0, total_ms=0.0)
        loss_base, _calls = play(world_mod, quarter, use_baseline=True)
        slowest_base = max(slowest_base, TIMINGS["max_ms"])
        if loss_base is None:
            print(f"  !! seed {seed}: baseline failed rule-4 audit (illegal plan), skipping")
            TIMINGS.update(calls=0, max_ms=0.0, total_ms=0.0)
            loss_mine, _calls = play(world_mod, quarter, use_baseline=False)
            slowest_mine = max(slowest_mine, TIMINGS["max_ms"])
            print(f"{seed:>6} {'ILLEGAL':>14} {loss_mine:>13} {'N/A':>12} {'N/A':>7}")
            continue
        TIMINGS.update(calls=0, max_ms=0.0, total_ms=0.0)
        loss_mine, _calls = play(world_mod, quarter, use_baseline=False)
        slowest_mine = max(slowest_mine, TIMINGS["max_ms"])
        total_base += loss_base
        total_mine += loss_mine
        delta = loss_base - loss_mine
        wins += delta > 0
        ties += delta == 0
        losses += delta < 0
        print(f"{seed:>6} {loss_base:>14} {loss_mine:>13} {delta:>+12} "
              f"{'yes' if delta > 0 else 'tie' if delta == 0 else 'NO':>7}")
        if delta < 0:
            print(f"  !! seed {seed}: the stage-3 planner lost to the baseline",
                  file=sys.stderr)
    print(f"{'total':>6} {total_base:>14} {total_mine:>13} "
          f"{total_base - total_mine:>+12}")
    print(f"seeds better: {wins}, ties: {ties}, worse: {losses}")
    print(f"slowest single plan call: baseline {slowest_base:.1f} ms, "
          f"stage-3 {slowest_mine:.1f} ms")
    reduction = 100.0 * (total_base - total_mine) / total_base if total_base else 0.0
    print(f"loss reduction vs baseline: {reduction:.1f}%")
    return 1 if losses else 0


if __name__ == "__main__":
    raise SystemExit(main())
