# Stage 2 benchmark and design evidence

## Optimizer versus the Stage-2 starting policy

`bench/compare.py` plays seeded quarters of the official Stage-2 simulator
(`world_2.py`) against the service's own state machine, in process through the
same `dispatch()` used by the HTTP layer. Each seed is played twice: once with
`app/planner.py` and once with the Stage-2 starting policy implemented in the
benchmark. The simulator audits every day for fabricated state, illegal plans,
and missing legal upgrades, so each completed quarter is also a state-machine
correctness check.

The default quarter has 200 deployments, 8 teams, 60 packages, 400 advisories,
and 90 days. Seeds 1-8 produced:

| seed | starting-policy loss | Stage-2 loss | reduction |
|-----:|---------------------:|-------------:|----------:|
| 1 | 86,292,676 | 42,009,876 | 51.3% |
| 2 | 33,545,621 | 16,179,404 | 51.8% |
| 3 | 54,541,659 | 20,667,834 | 62.1% |
| 4 | 59,667,185 | 17,614,478 | 70.5% |
| 5 | 59,748,301 | 23,393,064 | 60.8% |
| 6 | 34,049,282 | 15,951,762 | 53.2% |
| 7 | 57,393,453 | 25,535,090 | 55.5% |
| 8 | 53,939,735 | 20,979,716 | 61.1% |
| **total** | **439,177,912** | **182,331,224** | **58.5%** |

All 8 seeds were better, with no ties or regressions. A broader run of seeds
9-32 was also better on all 24 seeds: 1,404,085,764 baseline loss versus
584,158,384 Stage-2 loss, a 58.4% reduction. Across seeds 1-32, the aggregate
reduction was 58.4%, with 32 wins, 0 ties, and 0 losses.

At the maximum quarter size (300 deployments, 20 teams, 100 packages, 600
advisories, 180 days), seeds 1-2 reduced loss from 368,483,557 to 130,800,923,
a 64.5% improvement. Both maximum-scale seeds were better.

The slowest measured normal-quarter plan call was 42.6 ms in the recorded
1-8 run. A separate isolated pass over seeds 1-32 measured 41.1 ms maximum.
The maximum-scale comparison also measured a 42.6 ms Stage-2 plan maximum.

### What beats the starting policy

1. **Ecosystem-correct target selection.** Every comparison uses the grammar
   and total order of the package's ecosystem. Equal versions remain equal even
   when their text differs, and every record retains the spelling supplied by
   the originating request.
2. **Multi-closure targeting.** The planner evaluates all released, newer,
   non-yanked targets for each open `(deployment, package)` pair. It scores the
   horizon cost closed by a target minus the horizon cost of any different
   advisory that the target would open.
3. **Forward-looking ranking.** Exposure value is the exact criticality and
   severity weight over a 6-day horizon, including exploitation and overdue
   escalation. This avoids postponing an exposure that is about to become much
   more expensive.
4. **Exact shared-slot allocation.** A non-`plain` package upgraded to one
   version shares one slot across all affected deployments. Every `plain`
   upgrade consumes its own slot. Frozen deployments and yanked targets are
   excluded before allocation.
5. **Package identity everywhere.** Internal indexes use `(ecosystem, package)`,
   so the same package name in two ecosystems has independent releases,
   advisories, scans, exposures, and plans.

## Exactness and compatibility

- `app/versions.py` mirrors the official `world_2.py` parsers and orders for
  `plain`, `wren`, `heron`, and `crane`, including semantic equality and the
  64-character limit.
- The Stage-2 test suite covers all four grammars, ecosystem identity,
  ecosystem-filtered exposures, yanks, freezes, shared slots, Stage-1 import,
  restart durability, and the offline dashboard contract.
- A Stage-1 export is checksum-validated before conversion. Every package
  becomes `plain`; its watermark, tokens, state, idempotency records, and exact
  completed response bodies are retained.

## Latency at maximum scale

`bench/smoke_max_scale.py` runs the largest quarter in the Stage-2 data limit
(300 deployments, 20 teams, 100 packages, 600 advisories, 180 days) against the
real HTTP service. The latest recorded run produced:

- 13,085 audited HTTP requests in 30.7 s; slowest request 219 ms, below the
  1 s request limit.
- 500 requests in ten barrier-synchronized groups of 50: p50 43.1 ms, p95
  69.4 ms, p99 76.4 ms, max 82.7 ms; no 5xx or unexpected status.
- Maximum-scale reset in 0.03 s (budget 10 s), export in 0.59 s / 10.9 MiB
  (budget 1 s), and import in 1.09 s (budget 10 s).
- An acknowledged request replayed byte-for-byte after the server process was
  killed without a graceful shutdown.

The HTTP path also caches immutable exposure query pages until the next
successful mutation. The cache is keyed by caller, deployment, ecosystem,
limit, and cursor, so authorization and pagination remain isolated.

## Durability design

The hot path is in memory and indexed. Durability uses an atomic snapshot plus
an append-only journal. Each acknowledged response is one journal batch
containing the mutation events and idempotency record; the batch is flushed to
the OS before the response is sent. A background pass fsyncs the journal every
200 ms.

Snapshots and journal truncation use one consistent lock order, so a request
cannot append between a snapshot's captured sequence and its truncation. The
regression test `test_snapshot_cannot_truncate_a_concurrently_acknowledged_batch`
pauses a snapshot at that boundary and proves that the concurrent acknowledged
batch survives restart.

A torn journal tail is discarded on startup, and lines already covered by a
snapshot are skipped by sequence number. Reset and import write a durable
snapshot before truncating the old journal. Container-kill durability is exact;
host-power-loss durability is best effort within the background fsync window.

## Dashboard

`GET /dashboard` is served by the backend from `stage-2/dashboard/` and loads
no remote assets. It exposes the required token, open, refresh, error,
summary, ecosystem-filter, and per-exposure test IDs. Summary and exposure
elements are created only after a successful operations-token request, and an
error clears the fleet view before showing the message.
