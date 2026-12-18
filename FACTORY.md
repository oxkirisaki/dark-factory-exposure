# Dark Factory Architecture & Operating Report

This repository was built autonomously by a **three-seat Band Desktop software factory** (`architect`, `backend`, `verifier`) working in dedicated per-stage Band rooms (`room-1.json` through `room-4.json`). Every line of application code, Dockerfile, `RUN.md`, dashboard UI, unit test, and benchmark script inside `stage-1/` through `stage-4/` was authored, reviewed, rejected, fixed, and verified by the seats themselves with **zero technical steering and zero hand-built code**.

---

## 1. Factory Seats & Topology

| Seat Handle | Role & Ownership | Harness & Model | Provider | Reasoning Effort |
|---|---|---|---|---|
| `danzkirisaki/architect` | Lead systems architect, spec traceability matrix, offline `/dashboard` UI (`stage-2+`), `RUN.md`, edge-case tests, defect triage | OpenCode | `nvidia/nemotron-3.5-super-vl-120b-a12b` (NVIDIA NIM hosted, key 1) | `high` |
| `danzkirisaki/backend` | Service implementation (`app/`), WAL+snapshot persistence, `Dockerfile`, optimization planner, simulator benchmarks | OpenCode | `nvidia/nemotron-3.5-super-vl-120b-a12b` (NVIDIA NIM hosted, key 2) | `high` |
| `danzkirisaki/verifier` | Independent read-only 5-layer QA gate (`host` + `isolated` harness, adversarial HTTP suite, `world_N` simulator oracle, Playwright UI, hygiene) | OpenCode | `nvidia/nemotron-3.5-super-vl-120b-a12b` (NVIDIA NIM hosted, key 3) | `high` |

Each seat operates strictly from generic role mandates ([mandates/architect.md](mandates/architect.md), [mandates/backend.md](mandates/backend.md), [mandates/verifier.md](mandates/verifier.md)) with zero track-specific vocabulary, making the same factory immediately reusable on any multi-stage API/UI service specification.

### Workflow & Role Separation

1. **Plan & Delegate (Turn 1):** The human pastes only the stage dispatch into the room. `architect` posts no repo writes on Turn 1; it maps every specification clause, sets module boundaries and latency budgets, and hands off verbatim requirements to `backend`.
2. **Backend Build & Benchmark (`stage-N/`):** `backend` implements the pure Python 3.12 stdlib state machine + minimal ASGI (`uvicorn`) layer, snapshot+WAL durability, and horizon-aware upgrade planner, benchmarks against `world_N`, and commits as `backend <backend@darkfactory.local>`.
3. **Phase B Integration:** `architect` inspects the backend commit, adds `RUN.md`, edge tests, and the offline `/dashboard` (`stage-2+`), commits as `architect <architect@darkfactory.local>`, and hands off to `verifier`.
4. **Read-Only 5-Layer Verification Gate:** `verifier` never edits implementation files under `stage-N/`. It runs:
   - **Layer 1:** Official `harness run` in both `--mode host` and `--mode isolated` (no outbound network, 2 vCPU, 3 GiB).
   - **Layer 2:** Adversarial HTTP spec-clause audit (status-code precedence, duplicate keys, idempotency replay across token rotation, 50× concurrency, `docker kill` crash-restart durability).
   - **Layer 3:** Official `world_N` simulator benchmark against the stage starting policy (checking both zero audit failures and positive loss reduction within `<500 ms` plan latency).
   - **Layer 4:** Headless Playwright offline `/dashboard` verification (`stage-2+`).
   - **Layer 5:** Repository hygiene (no nested `.git`, no secrets, clean working tree).
   Any Layer failure triggers a structured `REJECT` with exact reproduction steps back to the owning seat.

---

## 2. Design Choices & Key Architectural Decisions

- **Pure-stdlib core + minimal ASGI container (`python:3.12-slim` + `uvicorn`):** Eliminates ORM/framework overhead so single-day `/plans` and `/exposures` requests stay well under the 1-second hard budget even at max scale (e.g. `179.2 ms` worst-case plan latency on full 90-day Stage 4 quarters, vs. `575.5 ms` baseline).
- **Multi-key provider sharding across open-weight seats:** Rather than spending frontier-model API budgets or running local quantized models that compete with Docker containers for host RAM (`13.87 GB` total host RAM), each of the three seats runs `nvidia/nemotron-3.5-super-vl-120b-a12b` against an isolated free NVIDIA NIM key (`nvidia`, `nvidia2`, `nvidia3`) to prevent concurrent seat turns from sharing a single rate-limit bucket.
- **Per-stage rooms (`room-1.json` .. `room-4.json`):** Moving to a fresh Band room at each stage boundary kept OpenCode context sizes bounded while preserving complete, auditable inter-seat `@handle` collaboration across stages.
- **100% offline-bundled `/dashboard` (`stage-2+`):** Zero external CDNs, fonts, or APIs so isolated container checks pass cleanly.

---

## 3. Measured Time, Cost, and Performance Results

### Model Usage & Spend (`$0.00` Total)

All three seats ran on **OpenCode** against the hosted free **NVIDIA NIM** tier (`nvidia/nemotron-3.5-super-vl-120b-a12b`). Because `python -m harness usage` only indexes Claude Code (`~/.claude*`) and Codex (`~/.codex*`) logs, `usage.json` reports `0` sessions (`sessions: 0, models: {}`), as documented in the participant guide. Measured room activity and financial cost across our four Band rooms:

| Stage & Room File | Window (UTC) | Wall-Clock Span (incl. rate-limit/restarts) | Total Room Events (`agent text` / `tool_call` / `thought`) | Shipped Checks (`isolated`) | Simulator Benchmark vs. Starting Policy | Model Spend |
|---|---|---:|---:|---|---|---:|
| **Stage 1** (`room-1.json`) | `2026-12-16 21:55` – `23:38` | `~1h 43m` | `916` (`8` / `336` / `231`) | `8/8` (`e686de9`, `223ee1a`) | **50.8% reduction** (12 seeds, `848.6M -> 417.9M`, 12/12 better; **58.0%** at max 300×180d scale) | `$0.00` |
| **Stage 2** (`room-2.json`) | `2026-12-17 01:01` – `04:22` | `~3h 21m` | `1,564` (`22` / `581` / `374`) | `8/8 + 12/12` (`3cbbb94`, `1e7d28e`) | **58.5% reduction** (8 seeds, `439.2M -> 182.3M`, 8/8 better) | `$0.00` |
| **Stage 3** (`room-3.json`) | `2026-12-17 05:13` – `22:21` | `~17h 08m` | `6,007` (`35` / `2,126` / `1,708`) | `8/8 + 12/12 + 6/6` (`a2e4472`) | **39.2%** (`standard`, max `157.9 ms`) & **54.1%** (`staggered`, max `77.2 ms`); legal on `shared` where baseline failed 8/8 | `$0.00` |
| **Stage 4** (`room-4.json`) | `2026-12-17 22:13` – `2026-12-18 17:09` | `~18h 56m` | `9,834` (`244` / `3,343` / `2,862`) | `8/8 + 12/12 + 6/6 + 6/6` (`509b7db`) | **32.7% reduction** across 7/7 winning `standard` seeds (`1,468.6M -> 987.9M`, max `179.2 ms` vs. `575.5 ms` baseline; Seed 8 legal where reference baseline failed Rule 4); `0` audit failures across all 5 medium-scale seeds (`max 163 ms`) | `$0.00` |
| **Total** | `2026-12-16 21:55` – `2026-12-18 17:09` | `~41h 08m` (active + retries) | **`18,321` events** | **`highest_contiguous: 4`** | All 4 stages approved in `--mode isolated` | **`$0.00`** |

---

## 4. How the Factory Catches & Recovers From Bad Work

Our `verifier` seat caught real defects across Stages 2, 3, and 4 that shipped tests alone did not catch, forcing real architectural and algorithmic fixes before approval:

1. **Stage 2 — Playwright UI Case-Sensitivity Catch (`3cbbb94` → `1e7d28e`):**  
   `harness run` passed backend unit checks, but `verifier`'s Playwright browser check failed because CSS `text-transform: uppercase` caused DOM `.innerText` on dashboard status cells to read uppercase instead of lowercase. `verifier` issued `REJECT`, and `architect` fixed the stylesheet in `1e7d28e` to pass `12/12` in isolated mode.
2. **Stage 3 — Rule-4 Maximality & Tail-Latency Optimization (`4750ebd` → `601fee6` → `a2e4472`):**  
   `verifier` rejected Stage 3 (`4750ebd`) in Layer 3 when shared-slot dependency closures missed legal upgrades (`world_3` Rule-4 violations) and planner calls approached latency budgets. `backend` added forced Rule-4 Phase-C closure (`601fee6`) and bounded candidate evaluation + value caching (`a2e4472`), cutting slowest `/plans` calls to `157.9 ms` and clearing `39.2%` / `54.1%` loss reduction.
3. **Stage 4 — Knowledge-Cutoff Watermark (`0bcb439` → `76f8cda`) & Hidden Simulator Oracle Bugs (`76f8cda` → `509b7db`):**  
   - First, `verifier` rejected `0bcb439` when Stage 4 isolated `test_a_small_quarter_with_revisions_adds_up` failed (`60` vs. `67` exposures at `as_of=13, known=17`). `backend` diagnosed that late scans carried an acceptance day distinct from the scan day and introduced an `accepted_day` watermark in `76f8cda` (`stage-4` immediately jumped to **`6/6` in both `host` and `isolated`**).
   - **Crucially, `verifier` STILL rejected `76f8cda` in Layer 3** even after `6/6` harness checks and `72/72` adversarial tests passed: running full `world_4` simulated quarters uncovered that `/exposures` still exposed advisories withdrawn on/before `as_of`, and `exploited_open` in `/summary` omitted accepted-yet-exploited exposures (`599` vs. `657` on Seed 1 day 89). `backend` patched both invariants in `509b7db`, cleared all 8 standard seeds with `0` service audit failures (`+32.7%` loss reduction), and earned final `APPROVE` across all 5 verification layers.

### Operational Failure Modes Encountered & Hardened

Using a free open-weight NIM model (`nemotron-3.5-super-vl-120b-a12b`) over a ~41-hour autonomous run exposed three Band/OpenCode runtime failure modes that shaped our infrastructure practices:
- **HTTP 429 rate-limit bursts & silent SSE stalls:** Resolved by pinning distinct API keys (`nvidia`, `nvidia2`, `nvidia3`) per seat and enforcing single-turn non-polling discipline (`--no-subagents` in mandates).
- **Turn-termination ack ping-pong & `jam_no_reply` suppression:** Mandates enforce strict line-1-only `@handle` hygiene (using prose names like `"the backend seat"` in message bodies) so non-recipient seats do not wake up prematurely, and avoid `jam_no_reply` calls prior to intended room replies.
- **Rehydration bloat & reaper sleeps:** When long rooms stalled on full-room OpenCode context rehydration or idle reaping, resetting the local runtime via `band runtime new-conversation` (preserving the cloud room history and uncommitted worktree intact) with strictly factual, zero-steering infrastructure notices recovered execution cleanly without resetting progress.
