#!/usr/bin/env python3
"""Multi-seed Stage-2 benchmark: optimizer against the starting policy.

Plays seeded quarters of the official Stage-2 simulator (``world_2.py``)
against the service's own state machine - in process, through the same
``dispatch()`` the HTTP layer uses - with two planner bindings swapped in
turn:

* ``mine``     - the Stage-2 optimizer in ``app/planner.py``;
* ``baseline`` - the Stage-2 starting policy, implemented here: open
  exposures are ranked by weight, and each takes the oldest released,
  non-yanked version that closes it and still fits the day's shared-slot
  budget.

The world keeps the truth and audits the service every day (fabrication rule,
plan legality and plan maximality), so a completed run is also a correctness
proof of the state machine on that quarter. The metric is the quarter's loss
(Stage 1 section 11): lower is better; the baseline is the floor.

Usage (from anywhere, with the kickoff repo present)::

    python bench/compare.py --world "<path>/challenges/exposure/test" \
        --seeds 1-8 [--max] [--sizes ...]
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
    """Import ``world_2.py`` and its ``world_1.py`` dependency."""
    directory = pathlib.Path(world_dir).resolve()
    world2_path = directory / "world_2.py"
    if not world2_path.is_file():
        raise SystemExit(f"no world_2.py at {world2_path}")
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))
    spec = importlib.util.spec_from_file_location("world_2", str(world2_path))
    module = importlib.util.module_from_spec(spec)
    sys.modules["world_2"] = module
    spec.loader.exec_module(module)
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


# ---- the Stage-2 starting policy ------------------------------------------------------------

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


def baseline_plan(state: State, day: int, slots: int) -> list:
    """The Stage-2 starting policy, including shared slots and exclusions."""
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
    for _neg_weight, deployment_id, _advisory_id, ecosystem, package, closers in rows:
        pair = (deployment_id, ecosystem, package)
        if pair in done:
            continue
        chosen = None
        for target_order, target_text in closers:
            group = (ecosystem, package, target_order)
            cost = 0 if ecosystem != "plain" and group in shared_groups else 1
            if used + cost <= slots:
                chosen = (group, target_text, cost)
                break
        if chosen is None:
            continue
        group, target_text, cost = chosen
        upgrades.append({"deployment_id": deployment_id, "ecosystem": ecosystem,
                         "package": package, "version": target_text})
        done.add(pair)
        shared_groups.add(group)
        used += cost
    return upgrades


# ---- playing --------------------------------------------------------------------------------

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
    played = world_mod.World(quarter, shim, 2)
    result = played.play()
    world_mod.audit(played)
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
                        help="folder holding world_2.py (challenges/exposure/test)")
    parser.add_argument("--seeds", default="1-8", help="seeds, e.g. 1-8 or 1,2,7")
    parser.add_argument("--max", action="store_true",
                        help="the largest quarter inside the spec's data volume")
    parser.add_argument("--horizon", type=int, default=0,
                        help="override the planner's horizon (days); 0 keeps the default")
    parser.add_argument("--deployments", type=int, default=200)
    parser.add_argument("--teams", type=int, default=8)
    parser.add_argument("--packages", type=int, default=60)
    parser.add_argument("--advisories", type=int, default=400)
    parser.add_argument("--days", type=int, default=90)
    args = parser.parse_args()

    world_mod = load_world(args.world)
    seeds = parse_seeds(args.seeds)
    if args.horizon:
        import app.planner as planner_mod
        planner_mod.HORIZON = args.horizon
        print(f"planner horizon: {args.horizon} days")
    if args.max:
        sizes = world_mod.largest()
        sizes["days"] = args.days if args.days != 90 else sizes["days"]
        args.deployments = sizes["deployments"]
        args.teams = sizes["teams"]
        args.packages = sizes["packages"]
        args.advisories = sizes["advisories"]
        args.days = sizes["days"]

    print(f"quarter sizes: deployments={args.deployments} teams={args.teams} "
          f"packages={args.packages} advisories={args.advisories} days={args.days}")
    print(f"{'seed':>6} {'baseline loss':>14} {'stage-2 loss':>13} {'delta':>12} "
          f"{'better':>7}")
    total_base = total_mine = 0
    wins = ties = losses = 0
    slowest_base = slowest_mine = 0.0
    for seed in seeds:
        quarter = world_mod.make_quarter(
            seed, deployments=args.deployments, teams=args.teams,
            packages=args.packages, advisories=args.advisories, days=args.days)
        TIMINGS.update(calls=0, max_ms=0.0, total_ms=0.0)
        loss_base, _calls = play(world_mod, quarter, use_baseline=True)
        slowest_base = max(slowest_base, TIMINGS["max_ms"])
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
            print(f"  !! seed {seed}: the stage-2 planner lost to the baseline",
                  file=sys.stderr)
    print(f"{'total':>6} {total_base:>14} {total_mine:>13} "
          f"{total_base - total_mine:>+12}")
    print(f"seeds better: {wins}, ties: {ties}, worse: {losses}")
    print(f"slowest single plan call: baseline {slowest_base:.1f} ms, "
          f"stage-2 {slowest_mine:.1f} ms")
    reduction = 100.0 * (total_base - total_mine) / total_base if total_base else 0.0
    print(f"loss reduction vs baseline: {reduction:.1f}%")
    return 1 if losses else 0


if __name__ == "__main__":
    raise SystemExit(main())
