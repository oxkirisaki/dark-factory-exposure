#!/usr/bin/env python3
"""Container-level crash-durability check (spec §2.3).

Builds the service image, starts it under the harness's own limits, drives it
with concurrent requests, kills the container the way the graded checks do
(`docker restart --signal KILL` — no chance to shut down), waits for health,
and verifies:

* every idempotent repeat of a pre-kill request returns its first response;
* the highest accepted day is exactly what the sent responses imply;
* the state the sent responses described is still true afterwards.

Run from the kickoff repo's harness package on sys.path (or via WSL with the
dark-factory venv):

    python bench/durability_docker.py --stage-root . [--keep]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import threading
import time

import httpx

FLEET = {
    "teams": [{"team_id": "t1", "token": "tt1"}, {"team_id": "t2", "token": "tt2"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
    ],
    "feed_token": "ft", "scanner_token": "st", "ops_token": "ot",
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage-root", required=True, help="the stage-1 folder")
    parser.add_argument("--keep", action="store_true", help="keep the image")
    args = parser.parse_args()
    stage_root = pathlib.Path(args.stage_root).resolve()

    from harness import docker_driver as dd

    image = dd.build_image(str(stage_root))
    container, base_url, _ = dd.start_service(image, mode="host")
    print(f"container {container} at {base_url}")
    failures = 0
    try:
        dd.wait_healthy(base_url, container=container, timeout=60)
        client = httpx.Client(base_url=base_url, timeout=5.0)

        assert client.post("/_test/reset", json=FLEET, timeout=10).status_code == 204
        # a few acknowledged mutations with their keys
        first_responses = []
        mutations = [
            ("/releases", "ft", "k-r1", {"package": "libz", "version": "1.0.0", "day": 0}),
            ("/releases", "ft", "k-r2", {"package": "libz", "version": "1.2.0", "day": 1}),
            ("/advisories", "ft", "k-a1", {"advisory_id": "A1", "package": "libz",
                                           "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                           "severity": 75, "likelihood": 10, "day": 2}),
            ("/deployments/d1/scans", "st", "k-s1",
             {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}),
        ]
        for path, bearer, idem, body in mutations:
            resp = client.post(path, json=body,
                               headers={"Authorization": f"Bearer {bearer}",
                                        "Idempotency-Key": idem})
            first_responses.append((path, idem, body, resp.status_code, resp.json()))
            if resp.status_code not in (200, 201):
                print(f"!! setup mutation failed: {resp.status_code} {resp.text}")
                failures += 1
        # the exposure the scan opened, and the summary as of day 3
        exposures = client.get("/exposures", headers={"Authorization": "Bearer ot"}).json()
        summary = client.get("/summary", headers={"Authorization": "Bearer ot"}).json()
        assert len(exposures["exposures"]) == 1, exposures
        assert summary == {"day": 3, "open_exposures": 1, "overdue": 0,
                           "exploited_open": 0, "risk": 3 * 75}, summary

        # concurrent load while the container is killed
        stop = threading.Event()
        errors = []

        def hammer():
            local = httpx.Client(base_url=base_url, timeout=5.0)
            counter = 0
            while not stop.is_set():
                counter += 1
                try:
                    local.get("/exposures", headers={"Authorization": "Bearer ot"},
                              params={"limit": 500})
                    local.get("/summary", headers={"Authorization": "Bearer ot"})
                except httpx.HTTPError:
                    pass   # the kill window: connections drop; that is expected
            local.close()

        hammers = [threading.Thread(target=hammer, daemon=True) for _ in range(8)]
        for thread in hammers:
            thread.start()
        time.sleep(1.0)
        print("killing the container with SIGKILL (docker restart --signal KILL)")
        proc = dd._run(["docker", "restart", "--signal", "KILL", container], 120)
        if proc.returncode != 0:
            print(f"!! docker restart failed: {proc.stderr}")
            failures += 1
        time.sleep(1.0)
        stop.set()
        for thread in hammers:
            thread.join(timeout=10)
        dd.wait_healthy(base_url, container=container, timeout=60)
        client.close()
        client = httpx.Client(base_url=base_url, timeout=5.0)
        print("service healthy again after the kill")

        # every pre-kill request replays its first response
        for path, idem, body, status, body_json in first_responses:
            bearer = {"k-r1": "ft", "k-r2": "ft", "k-a1": "ft", "k-s1": "st"}[idem]
            resp = client.post(path, json=body,
                               headers={"Authorization": f"Bearer {bearer}",
                                        "Idempotency-Key": idem})
            if (resp.status_code, resp.json()) != (status, body_json):
                print(f"!! replay of {idem} changed: {(resp.status_code, resp.text[:200])} "
                      f"vs {(status, str(body_json)[:200])}")
                failures += 1
        # the state the sent responses described is still true
        exposures = client.get("/exposures", headers={"Authorization": "Bearer ot"}).json()
        summary = client.get("/summary", headers={"Authorization": "Bearer ot"}).json()
        if len(exposures["exposures"]) != 1:
            print(f"!! exposures after restart: {exposures}")
            failures += 1
        if summary != {"day": 3, "open_exposures": 1, "overdue": 0,
                       "exploited_open": 0, "risk": 3 * 75}:
            print(f"!! summary after restart: {summary}")
            failures += 1
        # and the watermark still refuses stale days
        stale = client.post("/releases", json={"package": "libq", "version": "1.0.0", "day": 1},
                            headers={"Authorization": "Bearer ft", "Idempotency-Key": "k-stale"})
        if stale.status_code != 409 or stale.json()["error"]["code"] != "stale_time":
            print(f"!! stale_time after restart: {stale.status_code} {stale.text}")
            failures += 1
        print("replays, watermark and state all survived the kill" if not failures
              else "DURABILITY FAILED")
    finally:
        dd.stop(container)
        if not args.keep:
            dd.remove_image(image)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
