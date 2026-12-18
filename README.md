# Exposure — Dark Factory Hackathon Submission (`danzkirisaki`)

**Track:** `exposure`  
**Builder / Team:** `danzkirisaki` (solo builder + 3-seat autonomous Band Desktop software factory)  
**Final Approved Stage:** **Stage 4** (`highest_contiguous: 4`, `claimed_stage: "4"`, `8/8` + `12/12` + `6/6` + `6/6` in isolated container grading)  
**Model Runtime & Spend:** OpenCode + `nvidia/nemotron-3.5-super-vl-120b-a12b` (hosted free tier via NVIDIA NIM API) — **USD 0.00 (`$0.00`) model spend**

## Repository Layout

```text
.
├── README.md        # Track overview, deliverables index, and reproduction commands
├── FACTORY.md       # Factory architecture, seat ownership, costs, and failure recovery
├── LICENSE          # MIT License
├── usage.json       # Output of `python -m harness usage` (OpenCode usage detailed in FACTORY.md)
├── mandates/        # Generic role mandates for each Band Desktop seat
│   ├── architect.md
│   ├── backend.md
│   └── verifier.md
├── room-1.json      # Unchanged Band full-room export for Stage 1 (916 messages)
├── room-2.json      # Unchanged Band full-room export for Stage 2 (1,564 messages)
├── room-3.json      # Unchanged Band full-room export for Stage 3 (6,007 messages)
├── room-4.json      # Unchanged Band full-room export for Stage 4 (9,834 messages)
├── stage-1/         # Stage 1 complete service (pure Python 3.12 stdlib + uvicorn)
├── stage-2/         # Stage 2 service (+ 4 package ecosystems, shared-slot upgrades, offline dashboard)
├── stage-3/         # Stage 3 service (+ dependency closures, via top-level packages, as_of history)
└── stage-4/         # Stage 4 service (+ amendments, withdrawals, late scans, acceptances, failed plans)
```

## How to Verify Offline & Isolated

From the kickoff repository `starfield-buildathon-2026/`:

```sh
# Offline gate checks (layout, mandates, room-1..4.json, credential scan)
python -m harness check <path-to-this-repo> --track exposure

# Full isolated Docker build & test across all 4 stages
python -m harness run --track exposure --repo <path-to-this-repo> --all --mode isolated
```

Each `stage-N/` directory also contains a standalone `Dockerfile` and `RUN.md` with a single copy-pasteable command to build and serve on `PORT=8080`.
