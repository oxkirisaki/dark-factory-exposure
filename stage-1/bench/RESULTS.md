# Stage 1 benchmark and design evidence

## Optimizer vs the §14 starting policy

Method: `bench/compare.py` plays seeded quarters of the official simulator
(`world_1.py`) against the service's own state machine — in process, through
the same `dispatch()` the HTTP layer uses — twice per seed, once with the
stage-1 planner (`app/planner.py`) and once with the §14 policy implemented
verbatim in the bench (weight-ranked greedy, oldest closer per advisory).
The world keeps the truth and audits the service every day (fabrication rule,
plan legality, plan maximality), so every completed run is also a correctness
proof of that quarter. The metric is the quarter's loss (§11.3); the baseline
is the floor (score 0 in `held.py`'s terms).

Default sizes (200 deployments, 8 teams, 60 packages, 400 advisories, 90
days), seeds 1-12:

| seed | baseline loss | stage-1 loss | reduction |
|-----:|--------------:|-------------:|----------:|
| 1  | 71,929,400 | 41,980,578 | 41.6% |
| 2  | 71,666,129 | 33,082,658 | 53.8% |
| 3  | 79,355,806 | 37,666,432 | 52.5% |
| 4  | 65,829,032 | 35,357,639 | 46.3% |
| 5  | 69,922,675 | 28,386,475 | 59.4% |
| 6  | 60,184,221 | 26,798,481 | 55.5% |
| 7  | 80,301,721 | 39,664,759 | 50.6% |
| 8  | 59,820,337 | 31,376,805 | 47.5% |
| 9  | 67,801,543 | 27,890,970 | 58.9% |
| 10 | 64,951,745 | 35,796,631 | 44.9% |
| 11 | 73,894,441 | 42,560,055 | 42.4% |
| 12 | 82,935,108 | 37,306,461 | 55.0% |
| **total** | **848,592,158** | **417,867,944** | **50.8%** |

12 seeds better, 0 ties, 0 worse.

Largest quarter inside the spec's data volume (300 deployments, 20 teams, 100
packages, 600 advisories, 180 days), seeds 21-22: baseline 544,910,980 vs
stage-1 228,961,715 — **58.0% reduction**, both seeds better.

### What beats the baseline

1. **Multi-closure targeting.** One upgrade per (deployment, package) can
   close every advisory on that package whose ranges exclude the target
   version. For each eligible pair the planner evaluates every released
   version newer than the running one and picks the highest-value target:
   the horizon cost of the open exposures it closes, minus the horizon cost
   of any new exposure the version would open (a version inside another
   advisory's range opens one on the next scan — the baseline's oldest-closer
   rule walks into that trap and leaves the sibling advisory open).
2. **Forward-looking ranking.** Each exposure is scored by its total weight
   over a 6-day horizon with the exact factors (§11: exploited ×10 once
   flagged, overdue ×5 past fix_by) plus the expected exploitation of
   unflagged advisories derived from likelihood and publication day. Pure
   greedy-max-weight-now cannot see the ×5/×10 escalation coming.
3. **Exact daily allocation.** Upgrades live on disjoint (deployment,
   package) pairs and each costs one slot, so the day's reduction is
   maximised by taking the highest-value pairs first — no sequential-greedy
   waste. Rule 4 holds in both branches: when closable pairs are fewer than
   the slots, every one is taken (so no further legal upgrade would close an
   open exposure); when demand exceeds the slots, the plan fills them.

A loss-composition diagnosis (seeds 1-3) puts the remaining loss at 69-75%
forced (deployments outside their windows — physically unplannable), 2-3%
unclosable (waiting on an announced fix release), and 23-28% slot starvation
(demand above 36/12 slots); rank misses and wrong targets are 0%. Two
refinements were measured and rejected: weighting starvation cost by the
deployment's next-window gap (−8 points — the multiplier inverts the priority
of high-weight daily-window deployments) and longer horizons (10-45 days all
score below 6).

## Latency and resource budgets at max scale

`bench/smoke_max_scale.py` (real HTTP service, real quarter):

- 180-day max quarter played over HTTP: 10,540 requests in ~23 s, audited
  clean; slowest single request 211 ms (limit 1 s).
- Barrier-synchronized bursts of 50 concurrent requests (the harness's own
  pattern), mixed reads and mutations on the warmed max-scale state:
  p50 53 ms, p95 85 ms, p99 97 ms, max 108 ms; no 5xx, no unexpected status.
- Reset at max scale: 0.02 s (budget 10 s). Export: 0.24 s / 6.2 MiB
  (budget 1 s). Import: 0.45 s (budget 10 s).
- Start-to-healthy: single-digit seconds (state replay is milliseconds at
  this volume; the snapshot bounds the journal at 2,048 batches).

## Durability design and the one deliberate trade-off

State is an in-memory hot path backed by a snapshot plus an append-only
write-ahead journal: every acknowledged response is one journal line (the
mutation events plus the idempotency record of the response), written and
flushed to the OS before the response is sent; a background thread fsyncs the
journal and any fresh snapshot every 200 ms; snapshots are atomic (tmp +
rename) and bound the journal; startup replays and never wipes. A torn tail
(a kill mid-write) is one unparsable line that replay discards batch-by-batch.

The trade-off: the flush-before-respond is synchronous, the fsync is not.
The spec's hard requirement is that state survives "a restart of the container,
including one that gives the process no chance to shut down" — a killed
process leaves flushed writes in the kernel's page cache, so the graded kill
path (`docker restart --signal KILL`) is fully covered, verified under
concurrent load by `bench/durability_docker.py`. A per-mutation synchronous
fsync was measured at 200-420 ms on this class of host (overlayfs/WSL2 disk),
which would blow both the 1 s per-request limit and the ~100 ms p99 budget;
the background fsync keeps acknowledged state on physical media within a
bounded window instead. Host-power-loss durability is best-effort; container
restart durability is exact.

## The §5.4 /tokens selector (pinned interpretation P1)

The spec's prose ("exactly one of `role`, `feed` or `scanner`, plus
`team_id`") contradicts both its own example and the harness, so the harness
wins, per the handoff:

- team rotation: `{"team_id": ..., "token": ..., "day": ...}` (the spec's own
  example; the simulator's team rotations);
- role rotation: `{"role": "feed"|"scanner", "token": ..., "day": ...}` (the
  simulator's role rotations; the stage-1 sample test);
- also accepted: `{"role": "team", "team_id": ...}` and the boolean
  `{"feed": true}` / `{"scanner": true}` forms the prose mentions.

Exactly one selector; two selectors, none, an unknown role, or any unknown
field is 422. Documented in the commit message as required.
