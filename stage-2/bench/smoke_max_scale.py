#!/usr/bin/env python3
"""Max-scale latency and durability smoke (spec §2 budgets).

Plays the largest quarter inside the spec's data volume (300 deployments,
20 teams, 100 packages, 600 advisories, 180 days) against the real HTTP
service, then fires barrier-synchronized batches of 50 concurrent requests
(the harness's own burst pattern) at the warmed state and reports the
latency distribution. Also times the 10 s-budget operations at max scale:
reset, export and import.

Usage:
    python bench/smoke_max_scale.py --world "<path>/challenges/exposure/test" \
        [--port 18090] [--state-dir <path>] [--batches 10]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time

import httpx

STAGE_ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_world(world_dir: str):
    directory = pathlib.Path(world_dir).resolve()
    path = directory / "world_2.py"
    if not path.is_file():
        raise SystemExit(f"no world_2.py at {path}")
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))
    spec = importlib.util.spec_from_file_location("world_2", str(path))
    module = importlib.util.module_from_spec(spec)
    sys.modules["world_2"] = module
    spec.loader.exec_module(module)
    return module


def start_server(port: int, state_dir: str):
    env = dict(os.environ, PORT=str(port), STATE_DIR=state_dir,
               PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.Popen([sys.executable, "-m", "app.main"], cwd=str(STAGE_ROOT),
                            env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            if httpx.get(f"http://127.0.0.1:{port}/health",
                         timeout=2).status_code == 200:
                return proc
        except httpx.HTTPError:
            pass
        if proc.poll() is not None:
            raise SystemExit(f"server died:\n{(proc.stdout.read() or '')[-3000:]}")
        time.sleep(0.2)
    raise SystemExit("server never became healthy")


def percentiles(values: list) -> dict:
    ordered = sorted(values)

    def at(fraction):
        return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))]

    return {"n": len(ordered), "p50": at(0.50), "p95": at(0.95),
            "p99": at(0.99), "max": ordered[-1],
            "mean": statistics.fmean(ordered)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--world", required=True)
    parser.add_argument("--port", type=int, default=18090)
    parser.add_argument("--state-dir",
                        default=os.path.join(tempfile.gettempdir(),
                                             "stage2-smoke-state"))
    parser.add_argument("--batches", type=int, default=10,
                        help="concurrent bursts of 50 to fire after the quarter")
    args = parser.parse_args()

    world_mod = load_world(args.world)
    shutil.rmtree(args.state_dir, ignore_errors=True)
    shutil.rmtree(args.state_dir + "-import", ignore_errors=True)
    base = f"http://127.0.0.1:{args.port}"

    proc = start_server(args.port, args.state_dir)
    print(f"server up (pid {proc.pid})")
    failures = 0
    try:
        # ---- the largest quarter inside the spec's data volume, over HTTP ----
        sizes = world_mod.largest()
        quarter = world_mod.make_quarter(
            99, deployments=sizes["deployments"], teams=sizes["teams"],
            packages=sizes["packages"], advisories=sizes["advisories"],
            days=sizes["days"])
        print(f"quarter: {sizes}")
        service = world_mod.Http(base)
        started = time.monotonic()
        played = world_mod.World(quarter, service, 2)
        played.play()
        world_mod.audit(played)
        quarter_seconds = time.monotonic() - started
        print(f"quarter played+audited in {quarter_seconds:.1f}s: "
              f"{service.calls} requests, slowest {service.slowest * 1000:.1f} ms, "
              f"loss={played.result.loss}")
        if service.slowest > 1.0:
            print("!! a request exceeded the 1 s per-request limit", file=sys.stderr)
            failures += 1
        service.close()

        # ---- reset at max scale (10 s budget) ----
        client = httpx.Client(base_url=base, timeout=10.0)
        fresh = json.loads(json.dumps(quarter["reset"]))
        started = time.monotonic()
        resp = client.post("/_test/reset", json=fresh, timeout=10)
        reset_seconds = time.monotonic() - started
        print(f"reset at max scale: {resp.status_code} in {reset_seconds:.2f}s")
        if resp.status_code != 204 or reset_seconds > 10:
            failures += 1

        # ---- rebuild a warm max-scale state, then burst ----
        service = world_mod.Http(base)
        warm = world_mod.World(quarter, service, 2)
        warm.play()
        service.close()

        deployment_ids = [row["deployment_id"] for row in fresh["deployments"]]
        # the warm quarter may have rotated tokens; follow the rename chain
        ops = warm.now(fresh["ops_token"])
        feed = warm.now(fresh["feed_token"])
        scanner = warm.now(fresh["scanner_token"])
        latencies = []
        status_tally = {}
        lock = threading.Lock()
        counter = {"n": 0}

        def one_request(local: httpx.Client, index: int):
            roll = index % 10
            try:
                started = time.perf_counter()
                if roll < 4:
                    resp = local.get("/exposures",
                                     headers={"Authorization": f"Bearer {ops}"},
                                     params={"limit": 500})
                elif roll == 4:
                    resp = local.get("/summary",
                                     headers={"Authorization": f"Bearer {ops}"})
                elif roll == 5:
                    target = deployment_ids[index % len(deployment_ids)]
                    resp = local.get(f"/deployments/{target}",
                                     headers={"Authorization": f"Bearer {ops}"})
                elif roll == 6:
                    target = deployment_ids[index % len(deployment_ids)]
                    resp = local.get("/exposures",
                                     headers={"Authorization": f"Bearer {ops}"},
                                     params={"deployment_id": target, "limit": 500})
                elif roll == 7:
                    target = deployment_ids[index % len(deployment_ids)]
                    with lock:
                        counter["n"] += 1
                        number = counter["n"]
                    resp = local.post(f"/deployments/{target}/changes",
                                      headers={"Authorization": f"Bearer {ops}",
                                               "Idempotency-Key": f"smoke-c-{number}"},
                                      json={"day": 179, "criticality": 1 + index % 5})
                elif roll == 8:
                    with lock:
                        counter["n"] += 1
                        number = counter["n"]
                    resp = local.post("/releases",
                                      headers={"Authorization": f"Bearer {feed}",
                                               "Idempotency-Key": f"smoke-r-{number}"},
                                      json={"package": "smoke-pkg",
                                            "version": f"1.0.{number}", "day": 179})
                else:
                    target = deployment_ids[index % len(deployment_ids)]
                    record = local.get(f"/deployments/{target}",
                                       headers={"Authorization": f"Bearer {ops}"}).json()
                    resp = local.post(f"/deployments/{target}/scans",
                                      headers={"Authorization": f"Bearer {scanner}",
                                               "Idempotency-Key": f"smoke-s-{index}"},
                                      json={"day": 179, "packages": record["deployment"]["packages"]})
                elapsed = (time.perf_counter() - started) * 1000
                with lock:
                    latencies.append(elapsed)
                    status_tally[resp.status_code] = status_tally.get(resp.status_code, 0) + 1
                return resp.status_code
            except Exception as error:  # a transport error is a measured failure
                with lock:
                    status_tally["transport"] = status_tally.get("transport", 0) + 1
                print(f"transport error: {error!r}", file=sys.stderr)
                return 0

        barrier_batches = args.batches
        for batch in range(barrier_batches):
            barrier = threading.Barrier(50)
            local = httpx.Client(base_url=base, timeout=10.0)

            def worker(index: int):
                try:
                    barrier.wait(timeout=30)
                except threading.BrokenBarrierError:
                    pass
                return one_request(local, batch * 1000 + index)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(50)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            local.close()
        stats = percentiles(latencies)
        print(f"burst of {barrier_batches * 50} requests (50 at a time): "
              f"p50 {stats['p50']:.1f} ms, p95 {stats['p95']:.1f} ms, "
              f"p99 {stats['p99']:.1f} ms, max {stats['max']:.1f} ms, "
              f"mean {stats['mean']:.1f} ms")
        print(f"status tally: {status_tally}")
        if stats["p99"] > 150:
            print(f"!! p99 {stats['p99']:.1f} ms exceeds the 150 ms smoke target",
                  file=sys.stderr)
            failures += 1
        if any(isinstance(status, int) and status >= 500 for status in status_tally):
            print("!! 5xx under load", file=sys.stderr)
            failures += 1
        bad = {code: count for code, count in status_tally.items()
               if code not in (200, 201)}
        if bad:
            print(f"!! unexpected statuses: {bad}", file=sys.stderr)
            failures += 1

        # ---- export at max scale (1 s budget for a normal request) ----
        started = time.perf_counter()
        document = client.get("/_test/export", timeout=10).json()
        export_seconds = time.perf_counter() - started
        print(f"export at max scale: {export_seconds:.2f}s "
              f"({len(json.dumps(document)) // 1024} KiB)")
        if export_seconds > 1.0:
            print("!! export exceeded the 1 s per-request budget", file=sys.stderr)
            failures += 1

        # ---- import into a fresh store (10 s budget) ----
        proc2 = start_server(args.port + 1, args.state_dir + "-import")
        try:
            started = time.perf_counter()
            resp = httpx.post(f"http://127.0.0.1:{args.port + 1}/_test/import",
                              json=document, timeout=10)
            import_seconds = time.perf_counter() - started
            print(f"import at max scale: {resp.status_code} in {import_seconds:.2f}s")
            if resp.status_code != 204 or import_seconds > 10:
                failures += 1
        finally:
            proc2.send_signal(signal.SIGTERM)
            try:
                proc2.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc2.kill()

        # ---- unclean restart: an acknowledged response must replay exactly ----
        probe = {"package": "restart-probe", "version": "1.0.0", "day": 179}
        headers = {"Authorization": f"Bearer {feed}",
                   "Idempotency-Key": "restart-probe-key"}
        before = httpx.post(f"{base}/releases", json=probe, headers=headers,
                            timeout=10)
        if before.status_code != 201:
            failures += 1
        proc.kill()
        proc.wait(timeout=10)
        proc = start_server(args.port, args.state_dir)
        after = httpx.post(f"{base}/releases", json=probe, headers=headers,
                           timeout=10)
        if after.status_code != before.status_code or after.json() != before.json():
            failures += 1
        print(f"unclean restart replay: {before.status_code} -> "
              f"{after.status_code}, exact={after.json() == before.json()}")
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()

    print("SMOKE OK" if not failures else f"SMOKE FAILED ({failures} problems)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
