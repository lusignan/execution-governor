<p align="left">
  <a href="#readme"><img alt="execution-governor" src="assets/logo.svg" height="72"></a>
</p>

# Execution Governor

Parallel coding agents fail on physical host limits long before model capability saturates: concurrent worktrees oversubscribe CPU and RAM, collide on ports, launch multi-hour runs on dirty source trees, flood context windows with unredirected stdout, or hang on bare REPLs. **`execution-governor`** is a zero-dependency Python 3.9+ stdlib control plane enforcing cross-repo `fcntl`/`msvcrt` CPU and RAM leases, Apple Silicon P-core detection, a live RSS `SIGTERM -> SIGKILL` memory watchdog, SHA-256 dirty-tree preflight gates, non-voluntary ratchet trial/discard circuit breakers, and actionable JSON tool-boundary denials at **`0.146 ms` warm p50** and **`0` LLM tokens**.

<p align="left">
  <a href="https://github.com/lusignan/execution-governor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lusignan/execution-governor/ci.yml?branch=main&style=flat-square&label=ci&labelColor=1E292D&color=9FBBCD" alt="CI"></a>
  <a href="#quickstart--hook-setup"><img src="https://img.shields.io/badge/harnesses-Claude%20Code%20%7C%20Antigravity%20%7C%20Gemini%20CLI-9FBBCD?style=flat-square&labelColor=1E292D" alt="Harnesses: Claude Code | Antigravity | Gemini CLI"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.9%2B-9FBBCD?style=flat-square&labelColor=1E292D" alt="Python 3.9+"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-9FBBCD?style=flat-square&labelColor=1E292D" alt="Zero Dependencies"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-9FBBCD?style=flat-square&labelColor=1E292D" alt="MIT License"></a>
</p>

Runs deterministically across `UserPromptSubmit` / `PreInvocation`, `PreToolUse` / `BeforeTool`, `PostToolUse` / `AfterTool`, and `Stop` hooks in **Claude Code**, **Google Antigravity**, and **Gemini CLI** with zero external packages.

---

## Benchmarks & Runtime Overhead

<!-- BENCHMARK_TABLE_START -->
Measured live on **Python 3.14.3 (`Darwin arm64`)** via `python3 benchmarks/bench_governor.py --assert-p50-ms 5.0 --assert-p99-ms 50.0` (`52` unit tests, `7,806` `src/` LOC, `mypy --strict` across `9` modules, **`0` LLM tokens**). Warm in-process `decide()` evaluates absent-config no-ops in `0.031 ms` median (`p50`; `0.036 ms` `p99`) and aggregates **`0.146 ms` median (`p50`)** (`0.726 ms` `p95`, **`0.791 ms` `p99`**) across `1,800` iterations, versus **`140.216 ms` median (`p50`)** for cold standalone subprocess hooks:

| Workload | Iterations | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | LLM Tokens |
|---|---:|---:|---:|---:|---:|---:|
| PreToolUse: warm no-op (absent `.agents/harness.json`) | 300 | 0.031 | 0.033 | 0.036 | 32,377 | 0 |
| PreToolUse: shell hang guard (blocks bare `python3` REPL) | 300 | 0.015 | 0.015 | 0.023 | 67,195 | 0 |
| PreToolUse: required env-var injection (Antigravity `overwrite`) | 300 | 0.218 | 0.236 | 0.273 | 4,528 | 0 |
| PreToolUse: required env-var injection (Claude Code `updatedInput`) | 300 | 0.163 | 0.169 | 0.174 | 6,127 | 0 |
| PreToolUse: SHA-256 source-tree preflight check (12 `.py` files) | 300 | 0.718 | 0.837 | 1.566 | 1,349 | 0 |
| Stop: Dual-ETA (original vs. revised) slip check + uncovered-process scan | 300 | 0.069 | 0.074 | 0.090 | 14,295 | 0 |
| **Aggregate warm in-process (`decide()`)** | **1,800** | **0.146** | **0.726** | **0.791** | **4,835** | **0** |
| Cold hook subprocess (`python3 ./hooks/governor_hook.py`) | 15 | 140.216 | 154.703 | 162.955 | 7 | 0 |
<!-- BENCHMARK_TABLE_END -->

---

## Quickstart & Hook Setup

### 1. Install (Zero Dependencies)

```bash
git clone https://github.com/lusignan/execution-governor.git && cd execution-governor
pip install -e .
```

### 2. Verify from Your Shell

```bash
python3 hooks/governor_hook.py --self-test
execution-governor explain --pretty --harness claude-code --command "python3"
```

### 3. Configure a Repository (`.agents/harness.json`)

Copy [`examples/harness.example.json`](examples/harness.example.json) to `.agents/harness.json` in your repository root (linked git worktrees inherit the main repository's `.agents/harness.json` automatically and may layer overrides on top). Match heavy scripts with `heavy_command_patterns` or `heavy_script_globs`, and set `"require_lease_for_heavy_commands": true` to block unleased heavy runs (`lease.unleased_heavy_command_denied`). Optional hard wall-clock deadlines live in `.agents/swarm_budget.json` (see [`examples/swarm-budget.example.json`](examples/swarm-budget.example.json)).

### 4. Register in Claude Code, Google Antigravity & Gemini CLI

- **Claude Code (`.claude/settings.json`):**
  ```json
  {
    "hooks": {
      "UserPromptSubmit": [
        {
          "matcher": ".*",
          "hooks": [{"type": "command", "command": "python3 /path/to/execution-governor/hooks/governor_hook.py", "timeout": 10}]
        }
      ],
      "PreToolUse": [
        {
          "matcher": "Bash|Edit|MultiEdit|Write",
          "hooks": [{"type": "command", "command": "python3 /path/to/execution-governor/hooks/governor_hook.py", "timeout": 10}]
        }
      ],
      "PostToolUse": [
        {
          "matcher": "Bash|Edit|MultiEdit|Write",
          "hooks": [{"type": "command", "command": "python3 /path/to/execution-governor/hooks/governor_hook.py", "timeout": 10}]
        }
      ],
      "Stop": [
        {
          "matcher": ".*",
          "hooks": [{"type": "command", "command": "python3 /path/to/execution-governor/hooks/governor_hook.py", "timeout": 10}]
        }
      ]
    }
  }
  ```
- **Google Antigravity:** Clone into `~/.gemini/config/plugins/execution-governor`. Antigravity loads `plugin.json`, `hooks.json`, `rules/AGENTS.md`, and `skills/governed-campaign/SKILL.md` automatically.
- **Gemini CLI (`.gemini/settings.json`):**
  ```json
  {
    "hooks": {
      "BeforeTool": [
        {
          "matcher": ".*",
          "hooks": [{"type": "command", "command": "python3 /path/to/execution-governor/hooks/governor_hook.py", "timeout": 10}]
        }
      ],
      "AfterTool": [
        {
          "matcher": ".*",
          "hooks": [{"type": "command", "command": "python3 /path/to/execution-governor/hooks/governor_hook.py", "timeout": 10}]
        }
      ]
    }
  }
  ```

---

## CLI Reference

| Command | Purpose |
|---|---|
| `execution-governor` (stdin JSON) | Evaluate Claude Code, Google Antigravity, or Gemini CLI lifecycle hook event and write wire JSON to stdout |
| `execution-governor --self-test` | Run deterministic built-in self-check (no-op allow + REPL hang guard) |
| `execution-governor reserve run <NAME> [opts] -- <CMD...>` | Acquire host CPU/RAM lease, spawn child process group, and run live RSS watchdog (exit `3` on watchdog kill, `4` on timeout) |
| `execution-governor reserve adopt <NAME> [opts] <PGID...>` | Adopt running process groups by process group ID (PGID) into the host lease store and RSS watchdog |
| `execution-governor reserve status [--json]` | Inspect active host-singleton leases and remaining CPU/RAM headroom |
| `execution-governor stamp-preflight [--root DIR] -- <CMD...>` | Execute preflight verification and atomically write `.agents/state/preflight_receipt.json` |
| `execution-governor clock status [--root DIR] [--json]` | Inspect immutable `roadmap_clock.json` and cumulative slip banner |
| `execution-governor clock reset --original-eta <ISO>` | Explicitly reset `roadmap_clock.json` for a new campaign |
| `execution-governor record-ratchet --status keep\|discard\|infra\|reset [opts]` | Persist optimization verdict (`typo` aliases `infra`) in `.agents/state/ratchet_state.json` for discard and trial-budget circuit breaking |
| `execution-governor digest [--root DIR] [--glob PAT...]` | Print deterministic SHA-256 source-tree digest |
| `execution-governor explain [opts]` | Inspect structured `GovernorDecision`, rule ID, wire payload, and `config_warnings` |

---

## Architecture & Internals Deep Dive

```mermaid
flowchart LR
    CC["Claude Code\nUserPromptSubmit / PreToolUse\nPostToolUse / Stop"] --> AD["Cross-Harness Adapter\nadapters.py\n(+ transcript fallback)"]
    AGY["Google Antigravity\nPreInvocation / PreToolUse\nPostToolUse / Stop"] --> AD
    GCLI["Gemini CLI\nBeforeTool / AfterTool\nBeforeToolSelection"] --> AD

    AD --> SH["Shell Hang Firewall\nshell_safety.py\n(REPL, open-stdin hooks,\ndarwin Polars+fork, nohup &)"]
    AD --> CFG["Config Discovery\nconfig.py\n(.agents/harness.json +\ngit worktree inheritance)"]

    CFG --> PF["Preflight Digest Gate\npreflight.py\n(SHA-256 watched globs)"]
    CFG --> SC["Dual-ETA Clock, Canaries & Ratchet\nschedule.py\n(roadmap_clock.json, wall ceiling,\nswarm_budget.json, ratchet_state.json)"]
    CFG --> BR["Host-Singleton Lease Broker\nbroker.py\n(host_leases.json, P-core/RAM\nbudgets, live RSS watchdog)"]
    CFG --> AR["Artifact, Stdout & Loop Guards\nshell_safety.py\n(protected dirs, stdout redirect,\nroot-safe loop breaker, required_env +\nworktree port isolation)"]
```

### Control Surfaces

1. **Cross-Repo CPU/RAM Lease Broker & RSS Watchdog (`broker.py`):**
   - Coordinates concurrent jobs across multiple repositories and worktrees via a single host-scoped `host_leases.json` and cross-platform `host_leases.lock` (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows), never sleeping while holding the lock.
   - Auto-detects Apple Silicon performance cores (`hw.perflevel0.logicalcpu`) and physical RAM (`0.75 * RAM`), reaps dead PIDs automatically, enforces consecutive free-RAM start gates, and terminates process groups (`SIGTERM` -> `SIGKILL`, exit `3`) on per-worker RSS, group RSS, or host free-RAM floor breaches.
   - `Stop` hook blocks (`lease.uncovered_heavy_process`) when uncovered heavy workspace processes exceed RSS limits outside the lease broker.
2. **SHA-256 Dirty-Tree Preflight Gate (`preflight.py`):**
   - `stamp-preflight` runs your fast verification command, records wall duration and peak RSS MiB, computes a deterministic SHA-256 digest over `watched_source_globs`, and atomically writes `.agents/state/preflight_receipt.json`.
   - `PreToolUse` denies (`preflight.dirty_tree_denied`) any heavy command matched by `heavy_command_patterns` or `heavy_script_globs` whenever the receipt is missing, failed, older than `preflight_max_age_seconds`, or mismatched against the live source tree.
3. **Immutable Dual-ETA Clock (Original vs. Revised ETA), Canary Wall Ceiling, Swarm Budgets & Ratchet Stall Breaker (`schedule.py`):**
   - Locks `original_eta_utc` once in `.agents/state/roadmap_clock.json` and injects a `[HARNESS CLOCK]` banner at `UserPromptSubmit`/`PreInvocation`.
   - Blocks Markdown timing/memory/ETA tables containing bare `ESTIMATE`, `TBD`, or `MISSING` placeholders (`schedule.unmeasured_estimate_denied`), projects multi-unit runs from recorded `canary_receipts.json` against `max_stage_wall_minutes` (`schedule.wall_ceiling_denied`), enforces `.agents/swarm_budget.json` cutoffs (`budget.cutoff_exceeded`), and blocks slipped `Stop` replies claiming unnegated `"on track"`/`"on schedule"` or ETA without citing both `"original"` and `"slip"` (`schedule.unreported_slip_denied`).
   - Automatically tracks heavy probe launches (`unrecorded_heavy_runs`) and `keep`/`discard`/`infra`/`reset` verdicts in `.agents/state/ratchet_state.json` via `record-ratchet`. Auto-refunds sub-5s non-OOM CLI/syntax failures (`rc != 0`), rejects `--status infra` laundering on passing or `>= 5s` runs, blocks agent shell self-resets (`ratchet.self_override_denied`), and pauses heavy commands once consecutive discards hit `max_ratchet_discards` (`ratchet.stall_human_review_required`) or total trials since reset hit `max_ratchet_trials_per_reset` (default `6` when discards are enabled; `ratchet.trial_budget_human_review_required`).
4. **Shell Hang Firewall, Heavy Stdout Guard, Artifact Safety & Worktree Port Isolation (`shell_safety.py`):**
   - Active globally even without `.agents/harness.json`: blocks bare Python REPLs (`shell.interactive_repl_denied`), open-stdin hook invocations (`shell.hook_stdin_hang_denied`), macOS Polars + `fork` deadlocks (`shell.macos_polars_fork_denied`), and detached `nohup`/`setsid ... &` or `disown` without `wait` (`shell.detached_background_denied`).
   - Workspace protections block unleased heavy runs when `require_lease_for_heavy_commands` is enabled (`lease.unleased_heavy_command_denied`, override `[allow-unleased]`), forbidden `--force` rebuild flags (`artifact.force_flag_denied`), `rm -rf` and `shutil.rmtree` targeting `protected_output_dirs` or inside `finally:` blocks (`artifact.protected_dir_delete_denied`), inline sweeps over `frozen_eval_metrics` (`budget.inline_outcome_sweep_denied`), unredirected heavy command stdout when `require_heavy_log_redirect` is enabled (`heavy_cmd.unredirected_stdout`), runaway unedited worker probe loops (`solo_loop.circuit_breaker`, with line-0 root-prompt protection and brain transcript fallback), and auto-inject missing `required_env` thread caps plus deterministic linked-worktree `COMPOSE_PROJECT_NAME` / `GOVERNOR_WORKTREE_PORT_OFFSET` isolation (`env.required_injected`).

### Cloud CI/CD, JSONL Transcripts & MCP Interoperability

- **Containerized CI/CD & Multi-Worktree Isolation:** Pure Python 3.9+ stdlib (`dependencies = []`, `mypy --strict` across `9` source modules) runs identically across local macOS/Linux/Windows hosts and `GitHub Actions`, `Azure DevOps`, or `Docker` CI runners. When `isolate_worktree_ports` is enabled, linked git worktrees automatically receive deterministic `COMPOSE_PROJECT_NAME` and `GOVERNOR_WORKTREE_PORT_OFFSET` injections to prevent container and port collisions.
- **JSONL Session Inspection & Structured Outputs:** Parses Claude Code and Antigravity `JSONL` transcripts (`transcript.jsonl` / `transcript_full.jsonl`) to distinguish root prompts from worker probe loops and audit slipped `Stop` updates, while exposing `--json` telemetry on `reserve status`, `clock status`, and `explain`.
- **MCP Tool-Server Coexistence:** Enforces shell, preflight, and artifact boundaries alongside `MCP` tool servers either standalone via `hooks/governor_hook.py` or in-process inside [`eutectic/hooks/suite_dispatch.py`](https://github.com/lusignan/eutectic/blob/main/hooks/suite_dispatch.py).

### Verification & Development

```bash
python3 -m compileall -q src hooks benchmarks tests
ruff check src tests benchmarks hooks
mypy --strict src tests benchmarks hooks
python3 -m unittest discover -s tests -v
python3 benchmarks/bench_governor.py --assert-p50-ms 10.0 --assert-p99-ms 100.0  # cross-OS CI gate (5.0 / 50.0 on local Darwin arm64)
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the complete control-plane topology, host lease protocol, Dual-ETA state machine, and cross-harness wire schemas.

---

## Composable Control-Plane Suite ([`github.com/lusignan`](https://github.com/lusignan))

| Package | Lifecycle Boundary | What It Enforces (`0` LLM Tokens) | Median Latency (p50) & Tests |
|---|---|---|---|
| [`eutectic`](https://github.com/lusignan/eutectic) | `PreToolUse` / `PostToolUse` / `BeforeTool` | Configurable multi-model routing, prompt-cache preservation, bounded worker horizons, read/test sandboxes, isolated AST diff audits & JSONL replay | `0.264 ms` p50 · `183` tests |
| [`ast-merge-gate`](https://github.com/lusignan/ast-merge-gate) | `PreToolUse` / `BeforeTool` / Merge CLI | Docstring-invariant AST symbol diffing, mock-aware reverse test selection, test-tampering guard & isolated `git worktree` trial merges | `<25 ms` gate (`1.225 ms` p50) · `49` tests |
| [`epistemic-hooks`](https://github.com/lusignan/epistemic-hooks) | `PreToolUse` / `PostToolUse` / `Stop` / CI | Holdout-directory locks, `git reset`-proof multi-trial hurdles, stdout numeric/citation provenance checks & 15-check Git eval auditing | `0.430 ms` p50 · `94` tests |
| **[`execution-governor`](https://github.com/lusignan/execution-governor)** | `UserPromptSubmit` / `PreToolUse` / `Stop` | Cross-repo `fcntl`/`msvcrt` CPU/RAM lease broker, live RSS watchdog, SHA-256 preflight gate, trial/discard stall breaker & worktree port isolation | `0.146 ms` p50 · `52` tests |
| [`git-ledger-rotate`](https://github.com/lusignan/git-ledger-rotate) | `PreToolUse` / `BeforeTool` / `pre-commit` | Lossless `merge=union` ledger rotation preserving unmerged branch anchors, path-safe manifest checks & SHA-256 frozen-shard seals | `<15 ms` gate (`0.649 ms` hook p50) · `32` tests |

---

## License

MIT (see [`LICENSE`](LICENSE)).
