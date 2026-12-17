"""Phase B (architect seat) focused checks: lifecycle edges, crash durability
across a real persistence boundary, and a max-scale latency smoke assertion.

These complement tests/test_engine.py (backend seat). Where that suite pins the
spec at the state-machine level, this one exercises the durable store itself:
mutate, "crash" (drop the process handle without any shutdown step, the OS-level
result of a kill), restart a fresh State over the same store, and pin that every
acknowledged response still holds (spec §2, §12.5) — including the crash-window
edges the journal design names: torn tails and journal lines a snapshot left
behind. The last test is the engine-level max-scale latency smoke; the real
HTTP max-scale budget is bench/smoke_max_scale.py.
"""
import json
import threading
import time

import pytest

from app import persist
from app.core import State

FEED = "feed-token"
SCANNER = "scanner-token"
OPS = "ops-token"
T1 = "team-token-t1"
T2 = "team-token-t2"

FLEET = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1,
         "windows": [0, 1, 2, 3, 4, 5, 6]},
    ],
    "feed_token": FEED,
    "scanner_token": SCANNER,
    "ops_token": OPS,
}


def attach(tmp_path):
    """A State wired to a durable store under `tmp_path`, the way app.main does."""
    state = State()
    persist.attach(state, str(tmp_path / "store"))
    return state


def crash(state):
    """Drop the process: close the journal handle only, never a shutdown step.

    append() flushes every acknowledged batch to the OS before the response
    goes out, so this is exactly the OS-level state a kill -9 leaves behind."""
    state.journal.close()


def call(state, method, path, bearer=None, body=None, idem=None, query=None):
    raw = json.dumps(body).encode() if body is not None else b""
    auth = f"Bearer {bearer}" if bearer else None
    return state.dispatch(method, path, auth, query or {}, raw, idem)


def reset(state, payload=None):
    status, _ = call(state, "POST", "/_test/reset", None, payload or FLEET)
    assert status == 204


def error_of(response):
    status, body = response
    assert status >= 400, body
    return body["error"]["code"]


# ---- §9/§10 lifecycle edges --------------------------------------------------------------------

def test_fix_by_tiers_and_overdue_flip():
    """fix_by tiers are set at open and never move; overdue flips with the
    watermark only while the exposure is open."""
    state = State()
    reset(state)
    for package in ("liba", "libb", "libc", "libd"):
        for version in ("1.0.0", "1.1.0"):
            assert call(state, "POST", "/releases", FEED,
                        {"package": package, "version": version, "day": 0},
                        f"rel-{package}-{version}")[0] == 201
    tiers = {"A1": ("liba", 90), "A2": ("libb", 70),
             "A3": ("libc", 40), "A4": ("libd", 39)}        # +7, +30, +90, +180
    for advisory_id, (package, severity) in tiers.items():
        assert call(state, "POST", "/advisories", FEED,
                    {"advisory_id": advisory_id, "package": package,
                     "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                     "severity": severity, "likelihood": 100, "day": 0},
                    "adv-" + advisory_id)[0] == 201
    assert call(state, "POST", "/deployments/d3/scans", SCANNER,
                {"day": 0, "packages": [{"package": "liba", "version": "1.0.0"},
                                        {"package": "libb", "version": "1.0.0"},
                                        {"package": "libc", "version": "1.0.0"},
                                        {"package": "libd", "version": "1.0.0"}]},
                "scan-1")[0] == 200
    _, body = call(state, "GET", "/exposures", OPS)
    opened = {row["advisory_id"]: row for row in body["exposures"]}
    assert {aid: row["fix_by"] for aid, row in opened.items()} == \
        {"A1": 7, "A2": 30, "A3": 90, "A4": 180}
    assert all(row["overdue"] is False for row in opened.values())
    # a change to the deployment does not move an already-open fix_by (§8)
    assert call(state, "POST", "/deployments/d3/changes", OPS,
                {"day": 8, "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                "chg-1")[0] == 200
    _, body = call(state, "GET", "/exposures", OPS)
    after = {row["advisory_id"]: row for row in body["exposures"]}
    assert {aid: row["fix_by"] for aid, row in after.items()} == \
        {"A1": 7, "A2": 30, "A3": 90, "A4": 180}
    # watermark 8 > 7: A1 is overdue, the rest are not
    overdue = {row["advisory_id"] for row in after.values() if row["overdue"]}
    assert overdue == {"A1"}
    # closing A1 (scan past the range) removes it; a later reopen is a new exposure
    assert call(state, "POST", "/deployments/d3/scans", SCANNER,
                {"day": 9, "packages": [{"package": "liba", "version": "1.1.0"},
                                        {"package": "libb", "version": "1.0.0"},
                                        {"package": "libc", "version": "1.0.0"},
                                        {"package": "libd", "version": "1.0.0"}]},
                "scan-2")[0] == 200
    _, body = call(state, "GET", "/exposures", OPS, query={"deployment_id": "d3"})
    assert {row["advisory_id"] for row in body["exposures"]} == {"A2", "A3", "A4"}


# ---- §2/§12.5 durability across a real persistence boundary ------------------------------------

def test_restart_replays_first_response_including_a_refusal(tmp_path):
    state = attach(tmp_path)
    reset(state)
    ok = call(state, "POST", "/releases", FEED,
              {"package": "libz", "version": "1.0.0", "day": 5}, "r1")
    assert ok == (201, {"release": {"ecosystem": "plain", "package": "libz",
                                    "version": "1.0.0", "day": 5}})
    # a first response that is itself a refusal, under its own key: the same
    # package and version again is already_released
    refusal = call(state, "POST", "/releases", FEED,
                   {"package": "libz", "version": "1.0.0", "day": 5}, "r2")
    assert refusal[0] == 409 and refusal[1]["error"]["code"] == "already_released"
    assert call(state, "POST", "/advisories", FEED,
                {"advisory_id": "A1", "package": "libz",
                 "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                 "severity": 75, "likelihood": 120, "day": 5}, "a1")[0] == 201
    assert call(state, "POST", "/deployments/d1/scans", SCANNER,
                {"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "s1")[0] == 200
    assert state.watermark == 5
    crash(state)

    revived = attach(tmp_path)                      # fresh process over the same store
    assert revived.watermark == 5
    # the accepted first response replays exactly ...
    assert call(revived, "POST", "/releases", FEED,
                {"package": "libz", "version": "1.0.0", "day": 5}, "r1") == ok
    # ... and so does the first refusal (spec §12), with no state change
    assert call(revived, "POST", "/releases", FEED,
                {"package": "libz", "version": "1.0.0", "day": 5}, "r2") == refusal
    # a genuinely stale request (fresh key, old day) is still refused after
    # the restart ...
    assert error_of(call(revived, "POST", "/releases", FEED,
                         {"package": "libq", "version": "1.0.0", "day": 4}, "r3")) \
        == "stale_time"
    assert revived.watermark == 5                   # ... and a refusal moves no watermark
    # ... but a replay of an earlier request still answers (replay precedes stale_time)
    assert call(revived, "POST", "/releases", FEED,
                {"package": "libz", "version": "1.0.0", "day": 5}, "r1") == ok
    # the exposure the responses described is still true
    _, body = call(revived, "GET", "/exposures", OPS)
    assert [(row["deployment_id"], row["advisory_id"], row["opened_day"], row["fix_by"])
            for row in body["exposures"]] == [("d1", "A1", 5, 35)]
    # a same-key different-body reuse is still caught after the restart
    assert error_of(call(revived, "POST", "/releases", FEED,
                         {"package": "libz", "version": "3.0.0", "day": 5}, "r1")) \
        == "idempotency_key_reuse"


def test_token_rotation_and_caller_scoped_keys_survive_restart(tmp_path):
    state = attach(tmp_path)
    reset(state)
    rotated = call(state, "POST", "/tokens", OPS,
                   {"role": "feed", "token": "feed-2", "day": 1}, "tk1")
    assert rotated[0] == 200
    assert call(state, "POST", "/releases", "feed-2",
                {"package": "libz", "version": "1.0.0", "day": 1}, "after-rot")[0] == 201
    # the old feed token is unknown from now on
    assert error_of(call(state, "POST", "/releases", FEED,
                         {"package": "libq", "version": "1.0.0", "day": 1}, "x")) \
        == "unauthenticated"
    crash(state)

    revived = attach(tmp_path)
    assert revived.watermark == 1
    # the new token acts as feed after the restart
    assert call(revived, "POST", "/releases", "feed-2",
                {"package": "liby", "version": "1.0.0", "day": 1}, "after-rot2")[0] == 201
    assert error_of(call(revived, "POST", "/releases", FEED,
                         {"package": "libq", "version": "1.0.0", "day": 1}, "x")) \
        == "unauthenticated"
    # a key the caller held before rotation still replays under the new token
    # (keys are scoped to the caller, not the token — spec §12)
    assert call(revived, "POST", "/tokens", OPS,
                {"role": "feed", "token": "feed-2", "day": 1}, "tk1")[0] == 200
    # and a previously held token can never be re-issued
    assert error_of(call(revived, "POST", "/tokens", OPS,
                         {"role": "feed", "token": FEED, "day": 1}, "tk2")) \
        == "token_taken"


def test_torn_tail_is_discarded_and_the_journal_stays_contiguous(tmp_path):
    state = attach(tmp_path)
    reset(state)
    assert call(state, "POST", "/releases", FEED,
                {"package": "libz", "version": "1.0.0", "day": 3}, "r1")[0] == 201
    assert call(state, "POST", "/releases", FEED,
                {"package": "libq", "version": "1.0.0", "day": 4}, "r2")[0] == 201
    crash(state)
    # a kill mid-write leaves a torn, unparsable final line
    with open(state.journal.path, "ab") as handle:
        handle.write(b'{"seq": 99, "m": [["release", {"package": "ghost"')

    revived = attach(tmp_path)
    # the torn batch is gone with everything after the last good line; state is intact
    assert revived.watermark == 4
    _, body = call(revived, "GET", "/summary", OPS)
    assert body["day"] == 4
    _, body = call(revived, "GET", "/deployments/d1", OPS)  # sanity: store readable
    assert body["deployment"]["deployment_id"] == "d1"
    crash(revived)
    # the journal continues contiguously after truncation: the next batch replays too
    third = attach(tmp_path)
    third_response = call(third, "POST", "/releases", FEED,
                          {"package": "libc", "version": "1.0.0", "day": 5}, "r3")
    assert third_response[0] == 201
    crash(third)
    fourth = attach(tmp_path)
    assert fourth.watermark == 5
    assert call(fourth, "POST", "/releases", FEED,
                {"package": "libc", "version": "1.0.0", "day": 5}, "r3") == third_response


def test_snapshot_boundary_skips_lines_the_snapshot_already_covered(tmp_path):
    state = attach(tmp_path)
    reset(state)
    assert call(state, "POST", "/releases", FEED,
                {"package": "libz", "version": "1.0.0", "day": 2}, "r1")[0] == 201
    # reset snapshots and truncates the journal in one step
    reset(state)
    assert state.journal.offset == 0
    with open(state.journal.path, "rb") as handle:
        assert handle.read() == b""
    # simulate the crash window: a line the snapshot already covers, left behind
    with open(state.journal.path, "ab") as handle:
        handle.write(json.dumps({"seq": 1, "m": [["release",
            {"package": "ghost", "version": "9.9.9"}]], "idem": None}).encode() + b"\n")
    crash(state)

    revived = attach(tmp_path)
    # the stale line is skipped (seq <= the snapshot's base), not replayed
    assert revived.watermark == 0
    assert call(revived, "GET", "/deployments/d1", OPS)[0] == 200
    # and the store keeps working: a fresh batch is journaled and replays
    assert call(revived, "POST", "/releases", FEED,
                {"package": "libz", "version": "1.0.0", "day": 1}, "r2")[0] == 201
    crash(revived)
    again = attach(tmp_path)
    assert again.watermark == 1
    assert call(again, "GET", "/exposures", OPS)[0] == 200


def test_snapshot_cannot_truncate_a_concurrently_acknowledged_batch(tmp_path,
                                                                  monkeypatch):
    """A snapshot and a request may overlap, but the request must survive.

    The snapshot deliberately pauses after capturing its state.  With the old
    capture-then-truncate sequence, the request appended to the journal while
    the snapshot was paused and the later truncation silently discarded that
    acknowledged batch.
    """
    state = attach(tmp_path)
    reset(state)

    snapshot_started = threading.Event()
    finish_snapshot = threading.Event()
    original_atomic_write = persist._atomic_write

    def pausing_atomic_write(path, data, fsync=True):
        if path == state.journal.snapshot_path and not snapshot_started.is_set():
            snapshot_started.set()
            assert finish_snapshot.wait(5)
        return original_atomic_write(path, data, fsync=fsync)

    monkeypatch.setattr(persist, "_atomic_write", pausing_atomic_write)

    snapshot_thread = threading.Thread(
        target=state.journal._take_snapshot, args=(state,))
    snapshot_thread.start()
    assert snapshot_started.wait(5)

    mutation_done = threading.Event()
    mutation_result = []

    def mutate():
        mutation_result.append(call(state, "POST", "/releases", FEED,
                                    {"package": "libafter", "version": "1.0.0",
                                     "day": 1}, "during-snapshot"))
        mutation_done.set()

    mutation_thread = threading.Thread(target=mutate)
    mutation_thread.start()
    # A safe implementation holds the state lock, so the mutation waits.  The
    # old implementation lets it complete during this pause and then loses it.
    mutation_done.wait(0.2)
    finish_snapshot.set()
    snapshot_thread.join(5)
    mutation_thread.join(5)

    assert not snapshot_thread.is_alive()
    assert not mutation_thread.is_alive()
    assert mutation_result == [(201, {"release": {"ecosystem": "plain",
                                                 "package": "libafter",
                                                 "version": "1.0.0", "day": 1}})]
    crash(state)

    revived = attach(tmp_path)
    assert ("plain", "libafter") in revived.releases
    assert revived.watermark == 1
    assert call(revived, "POST", "/releases", FEED,
                {"package": "libafter", "version": "1.0.0", "day": 1},
                "during-snapshot") == mutation_result[0]


def test_export_import_across_stores_and_tamper_rejected(tmp_path):
    source = attach(tmp_path / "src")
    reset(source)
    first = call(source, "POST", "/releases", FEED,
                 {"package": "libz", "version": "1.0.0", "day": 6}, "r1")
    assert first[0] == 201
    assert call(source, "POST", "/advisories", FEED,
                {"advisory_id": "A1", "package": "libz",
                 "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                 "severity": 80, "likelihood": 200, "day": 6}, "a1")[0] == 201
    assert call(source, "POST", "/deployments/d2/scans", SCANNER,
                {"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "s1")[0] == 200
    document = call(source, "GET", "/_test/export")[1]
    crash(source)

    target = attach(tmp_path / "dst")
    assert call(target, "POST", "/_test/import", None, document)[0] == 204
    assert target.watermark == 6
    # the imported store behaves as the exporting one would have
    assert call(target, "POST", "/releases", FEED,
                {"package": "libz", "version": "1.0.0", "day": 6}, "r1") == first
    assert call(target, "GET", "/summary", OPS)[1]["day"] == 6
    _, body = call(target, "GET", "/exposures", OPS)
    assert [(row["deployment_id"], row["advisory_id"]) for row in body["exposures"]] \
        == [("d2", "A1")]

    # a document the service did not produce changes nothing
    tampered = json.loads(json.dumps(document))
    tampered["checksum"] = "0" * 64
    victim = attach(tmp_path / "victim")
    reset(victim)
    assert error_of(call(victim, "POST", "/_test/import", None, tampered)) \
        == "validation_failed"
    assert victim.watermark == 0
    assert call(victim, "GET", "/summary", OPS)[1]["day"] == 0


# ---- §2 max-scale latency smoke (engine level; the HTTP budget is bench/smoke_max_scale.py) ----

def test_max_scale_latency_smoke(tmp_path):
    """Build the spec's largest data volume (20 teams, 300 deployments,
    100 packages, 150 advisories) and play 30 planned days plus reads and a
    50-thread burst. Every request must stay inside the 1 s per-request limit
    and the burst must show no 5xx; the p99 guard pins the ~100 ms smoke
    target with headroom for in-process journal writes."""
    teams = [{"team_id": f"t{i:02d}", "token": f"team-token-{i:02d}"} for i in range(20)]
    deployments = [
        {"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20:02d}",
         "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]}
        for i in range(300)
    ]
    fleet = {"teams": teams, "deployments": deployments,
             "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
    state = attach(tmp_path)
    reset(state, fleet)

    latencies = []
    tally = {}
    lock = threading.Lock()

    def timed(method, path, bearer=None, body=None, idem=None, query=None):
        started = time.perf_counter()
        result = call(state, method, path, bearer, body, idem, query)
        elapsed = time.perf_counter() - started
        with lock:
            latencies.append(elapsed)
            tally[result[0]] = tally.get(result[0], 0) + 1
        return result

    # 100 packages, two released versions each
    for index in range(100):
        for version in ("1.0.0", "1.1.0"):
            assert timed("POST", "/releases", FEED,
                         {"package": f"p{index:03d}", "version": version, "day": 0},
                         f"rel-{index}-{version}")[0] == 201
    # 150 advisories whose ranges expose 1.0.0 and close on 1.1.0
    for index in range(150):
        assert timed("POST", "/advisories", FEED,
                     {"advisory_id": f"A{index:03d}", "package": f"p{index % 100:03d}",
                      "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                      "severity": 40 + index % 60, "likelihood": 100 + index % 800,
                      "day": 0}, f"adv-{index}")[0] == 201
    # every deployment scans: two exposed packages each
    for index in range(300):
        assert timed("POST", f"/deployments/d{index:03d}/scans", SCANNER,
                     {"day": 0, "packages": [{"package": f"p{index % 100:03d}",
                                              "version": "1.0.0"},
                                             {"package": f"p{(index + 1) % 100:03d}",
                                              "version": "1.0.0"}]},
                     f"scan-{index}")[0] == 200
    # 30 planned days at 50 slots, then reads
    for day in range(30):
        assert timed("POST", "/plans", OPS, {"day": day, "slots": 50},
                     f"plan-{day}")[0] == 201
    assert timed("GET", "/summary", OPS)[0] == 200
    assert timed("GET", "/exposures", OPS, query={"limit": 500})[0] == 200
    for index in range(0, 300, 6):
        assert timed("GET", f"/deployments/d{index:03d}", OPS)[0] == 200

    # a wave of 50 concurrent requests (the harness's burst pattern) on the warm state
    barrier = threading.Barrier(50)
    results = []

    def worker(index):
        barrier.wait(timeout=30)
        if index % 5 == 0:
            results.append(timed("POST", f"/deployments/d{index % 300:03d}/changes", OPS,
                                 {"day": 29, "criticality": 1 + index % 5},
                                 f"burst-c-{index}")[0])
        elif index % 5 == 1:
            results.append(timed("POST", "/releases", FEED,
                                 {"package": "burst-pkg",
                                  "version": f"1.0.{index}", "day": 29},
                                 f"burst-r-{index}")[0])
        elif index % 5 == 2:
            record = call(state, "GET", f"/deployments/d{index % 300:03d}", OPS)[1]
            results.append(timed("POST", f"/deployments/d{index % 300:03d}/scans",
                                 SCANNER,
                                 {"day": 29,
                                  "packages": record["deployment"]["packages"]},
                                 f"burst-s-{index}")[0])
        elif index % 5 == 3:
            results.append(timed("GET", "/exposures", OPS,
                                 query={"limit": 500})[0])
        else:
            results.append(timed("GET", "/summary", OPS)[0])

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(50)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    ordered = sorted(latencies)
    p99 = ordered[min(len(ordered) - 1, int(0.99 * len(ordered)))]
    slowest = ordered[-1]
    print(f"\nmax-scale smoke: {len(latencies)} dispatches, "
          f"p50 {ordered[len(ordered) // 2] * 1000:.1f} ms, "
          f"p99 {p99 * 1000:.1f} ms, max {slowest * 1000:.1f} ms, tally {tally}")

    assert not [code for code in tally if code >= 500], tally
    assert set(results) <= {200, 201}, set(results)
    assert slowest < 1.0, f"a request took {slowest:.3f} s (limit 1 s)"
    assert p99 < 0.5, f"p99 {p99 * 1000:.0f} ms exceeds the smoke guard"
    crash(state)
