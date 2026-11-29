---
name: governed-campaign
description: Run a resource-bounded compute campaign with host CPU/RAM leases, SHA-256 preflight stamping, canary wall-clock calibration, and immutable Dual-ETA reporting.
---

# Governed Compute Campaign Runbook

Use this protocol whenever running multi-unit training, numerical simulation, or benchmark sweeps in a repository configured with `.agents/harness.json`.

## Step 1: Stamp a Fresh Preflight Receipt
Before launching heavy compute, run the fast verification suite through `stamp-preflight` so the source-tree SHA-256 digest matches the working tree:

```bash
execution-governor stamp-preflight -- python3 -m unittest discover -s tests -q
```

Confirm the current tree digest at any time:

```bash
execution-governor digest
```

## Step 2: Run a 1-Unit Canary Under a Host Lease
Measure single-unit wall-clock seconds and peak RSS before scaling to a full sweep:

```bash
execution-governor reserve run canary-check --cores 1 --limit-gib 2.0 --member-limit-mib 1024 \
  -- python3 train_stage.py --units 1
```

`PostToolUse` records `measured_sec_per_unit` in `.agents/state/canary_receipts.json`. Populate specification timing tables with the measured canary numbers (never bare `ESTIMATE` or `TBD` tokens).

## Step 3: Launch the Full Governed Campaign
Inspect host lease capacity before scaling:

```bash
execution-governor reserve status --json
```

Launch the multi-unit run inside the host-singleton CPU/RAM lease broker and live RSS watchdog:

```bash
execution-governor reserve run full-sweep --cores 4 --limit-gib 8.0 --member-limit-mib 2048 \
  -- python3 train_stage.py --units 16
```

- Exit `0`: workload completed within CPU, per-worker RSS, group RSS, and free-RAM bounds.
- Exit `3`: RSS or host free-memory watchdog terminated the process group safely.
- Exit `4`: host lease admission timed out waiting for `--max-wait` seconds.

## Step 4: Report Progress Using the Immutable Dual-ETA Clock
Inspect the locked roadmap clock:

```bash
execution-governor clock status
```

If wall clock has passed `original_eta_utc`, every status or ETA update MUST cite:
- **Original Target:** the immutable `original_eta_utc` timestamp.
- **Live Measured Finish:** derived from `measured_sec_per_unit * remaining_units / authorized_cores`.
- **Cumulative Slip:** elapsed delay past `original_eta_utc` (`+Xh YYm`).

Reset `roadmap_clock.json` only when starting an explicitly authorized new campaign:

```bash
execution-governor clock reset --original-eta 2026-12-01T18:00:00Z --campaign-id phase2
```
