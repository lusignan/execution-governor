<p align="left">
  <a href="#readme"><img alt="execution-governor" src="assets/logo.svg" height="72"></a>
</p>

# Execution governor

Parallel coding agents fail on physical host limits long before model capability saturates. Concurrent worktrees oversubscribe CPU and RAM, collide on service ports, launch long jobs on dirty source trees, flood context windows with unredirected stdout, or hang on bare read-eval-print loops (REPLs). **`execution-governor` (`v0.2.1`)** is a zero-dependency Python 3.9+ standard-library control plane for **Claude Code**, **Google Antigravity**, and **Gemini CLI**. It enforces cross-repo `fcntl`/`msvcrt` CPU and RAM leases, Apple Silicon performance-core (P-core) detection, a live resident set size (RSS) `SIGTERM -> SIGKILL` memory watchdog, SHA-256 dirty-tree preflight gates, executed-entrypoint heavy-command matching, non-voluntary trial and discard circuit breakers, and actionable JSON tool-boundary denials at **`0.331 ms` warm median (`p50`)** and **`0` LLM tokens**.

<p align="left">
  <a href="https://github.com/lusignan/execution-governor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lusignan/execution-governor/ci.yml?branch=main&style=flat-square&label=ci&labelColor=1E292D&color=9FBBCD" alt="CI"></a>
  <a href="#quickstart-and-hook-setup"><img src="https://img.shields.io/badge/harnesses-Claude%20Code%20%7C%20Google%20Antigravity%20%7C%20Gemini%20CLI-9FBBCD?style=flat-square&labelColor=1E292D" alt="Harnesses: Claude Code | Google Antigravity | Gemini CLI"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.9%2B-9FBBCD?style=flat-square&labelColor=1E292D" alt="Python 3.9+"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-9FBBCD?style=flat-square&labelColor=1E292D" alt="Zero dependencies"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-9FBBCD?style=flat-square&labelColor=1E292D" alt="MIT license"></a>
</p>

Hooks run deterministically across `UserPromptSubmit` / `PreInvocation`, `PreToolUse` / `BeforeTool`, `PostToolUse` / `AfterTool`, and `Stop` events with zero external packages.

---

## Benchmarks and runtime overhead

<!-- BENCHMARK_TABLE_START -->
Measured live on **Python 3.14.3 (`Darwin arm64`)** via `python3 benchmarks/bench_governor.py --assert-p50-ms 5.0 --assert-p99-ms 50.0` for `execution-governor v0.2.1` (`8,580` lines of code (LOC) across `9` `.py` modules in `src/execution_governor/`, `56` unit tests, `mypy --strict`, **`0` LLM tokens**). Warm in-process `decide()` handles absent-config no-ops in `0.055 ms` median (`p50`, `0.073 ms` `p99`) and reaches **`0.331 ms` median (`p50`)** (`1.720 ms` `p95`, **`2.128 ms` `p99`**, `2,038` ops/s) across `1,800` combined iterations:

| Workload | Iterations | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|
| PreToolUse warm no-op (absent config) | 300 | 0.055 | 0.060 | 0.073 |
| PreToolUse universal shell hang guard (`python3` REPL block) | 300 | 0.026 | 0.029 | 0.035 |
| PreToolUse `required_env` rewrite (Google Antigravity `overwrite`) | 300 | 0.553 | 0.738 | 0.820 |
| PreToolUse `required_env` rewrite (Claude Code `updatedInput`) | 300 | 0.411 | 0.510 | 0.584 |
| PreToolUse SHA-256 tree-digest preflight check (`12` `.py` files) | 300 | 1.688 | 2.155 | 2.518 |
| Stop Dual-ETA (original vs. revised) slip check and uncovered-process scan | 300 | 0.118 | 0.149 | 0.165 |
| **Combined warm in-process `decide()` (`2,038` ops/s, `0` LLM tokens)** | **1,800** | **0.331** | **1.720** | **2.128** |
| Cold hook subprocess (`./hooks/governor_hook.py` via `/usr/bin/python3` shim) | 15 | 287.164 | 338.837 | 344.509 |

The cold subprocess row invokes macOS `/usr/bin/python3`, whose Apple developer-tools shim adds `194.2 ms` over direct `Python 3.14.3` cold hook startup (`92.965 ms` p50).
<!-- BENCHMARK_TABLE_END -->

---

## Quickstart and hook setup

### 1. Install with zero dependencies

```bash
git clone https://github.com/lusignan/execution-governor.git && cd execution-governor
pip install -e .
```

### 2. Verify from your shell

```bash
python3 hooks/governor_hook.py --self-test
execution-governor explain --pretty --harness claude-code --command "python3"
```

### 3. Configure a repository

Copy [`examples/harness.example.json`](examples/harness.example.json) to `.agents/harness.json` in your repository root. Linked git worktrees inherit the main repository `.agents/harness.json` automatically and can layer local overrides on top. Match heavy scripts with `heavy_command_patterns` or `heavy_script_globs`, and set `"require_lease_for_heavy_commands": true` to deny unleased heavy runs (`lease.unleased_heavy_command_denied`). Put optional wall-clock compute cutoffs in `.agents/swarm_budget.json` (see [`examples/swarm-budget.example.json`](examples/swarm-budget.example.json)).

### 4. Register in Claude Code, Google Antigravity, and Gemini CLI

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

## CLI reference

| Command | Purpose |
|---|---|
| `execution-governor` (stdin JSON) | Process a Claude Code, Google Antigravity, or Gemini CLI lifecycle hook event and write wire JSON to stdout |
| `execution-governor --self-test` | Run deterministic built-in self-check (no-op allow and REPL hang guard) |
| `execution-governor reserve run <NAME> [opts] -- <CMD...>` | Reserve a host CPU and RAM lease, spawn a child process group, and run the live RSS watchdog (exit `3` on watchdog kill, `4` on timeout) |
| `execution-governor reserve adopt <NAME> [opts] <PGID...>` | Adopt running process groups by process group ID (PGID) into the host lease store and RSS watchdog |
| `execution-governor reserve status [--json]` | Inspect active host-singleton leases and remaining CPU and RAM headroom |
| `execution-governor stamp-preflight [--root DIR] -- <CMD...>` | Run preflight verification and atomically write `.agents/state/preflight_receipt.json` |
| `execution-governor clock status [--root DIR] [--json]` | Inspect immutable `roadmap_clock.json` and the cumulative slip banner |
| `execution-governor clock reset --original-eta <ISO>` | Explicitly reset `roadmap_clock.json` for a new campaign |
| `execution-governor record-ratchet --status keep\|discard\|infra\|reset [opts]` | Persist a trial verdict (`typo` aliases `infra`) in `.agents/state/ratchet_state.json` for discard and trial-budget circuit breaking |
| `execution-governor digest [--root DIR] [--glob PAT...]` | Print a deterministic SHA-256 source-tree digest |
| `execution-governor explain [opts]` | Inspect structured `GovernorDecision`, rule ID, wire payload, and `config_warnings` |

---

## Architecture and internals

```mermaid
flowchart LR
    CC["Claude Code\nUserPromptSubmit / PreToolUse\nPostToolUse / Stop"] --> AD["Cross-Harness Adapter\nadapters.py\n(+ transcript fallback)"]
    AGY["Google Antigravity\nPreInvocation / PreToolUse\nPostToolUse / Stop"] --> AD
    GCLI["Gemini CLI\nBeforeTool / AfterTool\nBeforeToolSelection"] --> AD

    AD --> SH["Shell Hang Firewall\nshell_safety.py\n(REPL, open-stdin hooks,\ndarwin Polars+fork, nohup &)"]
    AD --> CFG["Config Discovery\nconfig.py\n(29-key .agents/harness.json +\ngit worktree inheritance)"]

    CFG --> EP["Executed-Entrypoint Parser\nshell_safety.py\n(extract_executed_entrypoints,\nis_excluded_non_heavy_command)"]
    EP --> PF["Preflight Digest Gate\npreflight.py\n(SHA-256 watched globs)"]
    EP --> SC["Dual-ETA Clock, Canaries & Trial Limits\nschedule.py\n(roadmap_clock.json, wall ceiling,\nswarm_budget.json, ratchet_state.json)"]
    CFG --> BR["Host-Singleton Lease Broker\nbroker.py\n(host_leases.json, P-core/RAM\nbudgets, live RSS watchdog)"]
    EP --> AR["Artifact, Stdout & Loop Guards\nshell_safety.py\n(protected dirs, stdout redirect,\nroot-safe loop breaker, required_env +\nworktree port isolation)"]
```

### Control surfaces

1. **Executed-entrypoint heavy-command matching (`shell_safety.py`, `preflight.py`, `schedule.py`):**
   - `extract_executed_entrypoints()` strips heredoc bodies, splits shell segments and pipelines, and unwraps transparent execution wrappers (`VAR=val`, `env`, `command`, `time`, `nice`, `timeout`, `nohup`, `setsid`, `stdbuf`, `caffeinate`, `uv run`, `uvx`, `execution-governor reserve run ... --`, `*heavy_reservation.py run ... --`, Python startup flags, and bounded `sh -c` recursion) into structured `SegmentEntrypoint` records.
   - `heavy_script_globs` restricts matching to executed script paths or `-m <module>` entrypoints rather than raw command substrings, preventing false denials when a command prints or inspects a heavy script path.
   - `is_excluded_non_heavy_command()` excludes version-control, inspection, lint, type-check, test-runner, and merge-gate tools (`git`, `gh`, `ls`, `stat`, `wc`, `rg`, `grep`, `cat`, `head`, `tail`, `pytest`, `unittest`, `py_compile`, `compileall`, `mypy`, `ruff`, `ast-merge-gate`) from `heavy_script_globs` matching and `unrecorded_heavy_runs` increments.
2. **Cross-repo CPU and RAM lease broker and RSS watchdog (`broker.py`):**
   - Coordinates concurrent jobs across repositories and worktrees through one host-scoped `host_leases.json` and cross-platform `host_leases.lock` (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows), never sleeping while holding the lock.
   - Detects Apple Silicon performance cores (`hw.perflevel0.logicalcpu`) and physical RAM (`0.75 * RAM`), reaps dead PIDs automatically, enforces consecutive free-RAM start gates, and terminates process groups (`SIGTERM -> SIGKILL`, exit `3`) when per-worker RSS, group RSS, or host free-RAM floors breach limits.
   - `Stop` hooks block (`lease.uncovered_heavy_process`) when uncovered heavy workspace processes exceed RSS limits outside the lease broker.
3. **SHA-256 dirty-tree preflight gate (`preflight.py`):**
   - `stamp-preflight` runs your fast verification command, records wall duration and peak RSS MiB, computes a deterministic SHA-256 digest over `watched_source_globs`, and atomically writes `.agents/state/preflight_receipt.json`.
   - `PreToolUse` denies (`preflight.dirty_tree_denied`) any heavy command matched by `heavy_command_patterns` or `heavy_script_globs` when the receipt is missing, failed, older than `preflight_max_age_seconds`, or mismatched against the live source tree.
4. **Immutable Dual-ETA clock, canary wall ceiling, swarm budgets, and discard/trial limits (`schedule.py`):**
   - Locks `original_eta_utc` once in `.agents/state/roadmap_clock.json` and injects a `[HARNESS CLOCK]` banner at `UserPromptSubmit` / `PreInvocation`.
   - Blocks Markdown timing, memory, or ETA tables containing bare `ESTIMATE`, `TBD`, or `MISSING` placeholders (`schedule.unmeasured_estimate_denied`), projects multi-unit runs from `canary_receipts.json` against `max_stage_wall_minutes` (`schedule.wall_ceiling_denied`), enforces `.agents/swarm_budget.json` cutoffs (`budget.cutoff_exceeded`), and blocks slipped `Stop` replies claiming unnegated `"on track"`, `"on schedule"`, or an ETA without citing both `"original"` and `"slip"` (`schedule.unreported_slip_denied`).
   - Tracks heavy probe launches (`unrecorded_heavy_runs`) and `keep`/`discard`/`infra`/`reset` verdicts in `.agents/state/ratchet_state.json` via `record-ratchet`. Auto-refunds non-OOM failures faster than `min_ratchet_heavy_duration_seconds` (default `5.0` s), rejects `--status infra` on zero-exit runs, watchdog stops, runs at or above `5.0` s, or beyond `max_consecutive_ratchet_infra` (default `3`), blocks agent shell self-resets (`ratchet.self_override_denied`), and pauses heavy runs once consecutive discards reach `max_ratchet_discards` (`ratchet.stall_human_review_required`) or total trials since reset reach `max_ratchet_trials_per_reset` (default `6` when discards are enabled, `ratchet.trial_budget_human_review_required`).
5. **Shell hang firewall, stdout redirect guard, artifact safety, and worktree port isolation (`shell_safety.py`):**
   - Runs globally even without `.agents/harness.json`. Blocks bare Python REPLs (`shell.interactive_repl_denied`), open-stdin hook invocations (`shell.hook_stdin_hang_denied`), macOS Polars + `fork` deadlocks (`shell.macos_polars_fork_denied`), and detached `nohup`/`setsid ... &` or `disown` without `wait` (`shell.detached_background_denied`).
   - Workspace protections deny unleased heavy runs when `require_lease_for_heavy_commands` is enabled (`lease.unleased_heavy_command_denied`, override `[allow-unleased]`), forbidden `--force` rebuild flags (`artifact.force_flag_denied`), `rm -rf` and `shutil.rmtree` targeting `protected_output_dirs` or inside `finally:` blocks (`artifact.protected_dir_delete_denied`), inline sweeps over `frozen_eval_metrics` (`budget.inline_outcome_sweep_denied`), unredirected heavy stdout when `require_heavy_log_redirect` is enabled (`heavy_cmd.unredirected_stdout`), and runaway unedited worker probe loops (`solo_loop.circuit_breaker`, with line-0 root-prompt protection and brain transcript fallback). Auto-injects missing `required_env` thread caps and deterministic linked-worktree `COMPOSE_PROJECT_NAME` / `GOVERNOR_WORKTREE_PORT_OFFSET` isolation (`env.required_injected`).

### Cloud CI/CD, JSONL transcripts, and MCP interoperability

- **Containerized CI/CD and worktree isolation:** Pure Python 3.9+ stdlib (`dependencies = []`, `mypy --strict` across `9` modules) runs identically on local macOS, Linux, and Windows hosts as well as GitHub Actions, Azure DevOps, and Docker continuous integration and delivery (CI/CD) runners. When `isolate_worktree_ports` is enabled, linked git worktrees receive deterministic `COMPOSE_PROJECT_NAME` and `GOVERNOR_WORKTREE_PORT_OFFSET` assignments to avoid container and port collisions.
- **JSONL session inspection and structured outputs:** Parses Claude Code and Google Antigravity JSONL transcripts (`transcript.jsonl` / `transcript_full.jsonl`) to distinguish root prompts from worker probe loops and audit slipped `Stop` updates. Exposes `--json` output on `reserve status`, `clock status`, and `explain`.
- **Model Context Protocol (MCP) coexistence:** Enforces shell, preflight, and artifact boundaries alongside MCP tool servers either standalone via `hooks/governor_hook.py` or in-process inside [`eutectic/hooks/suite_dispatch.py`](https://github.com/lusignan/eutectic/blob/main/hooks/suite_dispatch.py).

### Verification and development

```bash
python3 -m compileall -q src hooks benchmarks tests
ruff check src tests benchmarks hooks
mypy --strict src tests benchmarks hooks
python3 -m unittest discover -s tests -v
python3 benchmarks/bench_governor.py --assert-p50-ms 10.0 --assert-p99-ms 100.0  # cross-OS CI gate (5.0 / 50.0 on local Darwin arm64)
```

Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the complete control-plane topology, executed-entrypoint parser, host lease protocol, Dual-ETA state machine, and cross-harness wire schemas.

---

## Composable control-plane suite

All five packages under [`github.com/lusignan`](https://github.com/lusignan) total **`67,226` LOC**, **`61` modules**, and **`454` unit tests** with zero external runtime dependencies and `0` LLM tokens:

| Package | Lifecycle boundary | What it enforces (`0` LLM tokens) | Canonical `src/` size | Warm median (p50) and tests |
|---|---|---|---|---|
| [`eutectic`](https://github.com/lusignan/eutectic) | `PreToolUse` / `PostToolUse` / `BeforeTool` | Configurable multi-model routing, prompt-cache preservation, bounded worker horizons, read/test sandboxes, isolated AST diff audits, and JSONL replay | `23,312` LOC, `18` modules | `0.293 ms` warm router (`2.744 ms` 5-stage C-shim CLI), `204` tests |
| [`ast-merge-gate`](https://github.com/lusignan/ast-merge-gate) | `PreToolUse` / `BeforeTool` / Merge CLI | Docstring-invariant AST symbol diffing, mock-aware reverse test selection, test-tampering guard, and isolated `git worktree` trial merges | `10,248` LOC, `9` modules | `2.227 ms` warm 3-module p50, `56` tests |
| [`epistemic-hooks`](https://github.com/lusignan/epistemic-hooks) | `PreToolUse` / `PostToolUse` / `Stop` / CI | Holdout-directory locks, `git reset`-proof multi-trial hurdles, stdout numeric/citation provenance checks, and 15-check Git eval auditing | `17,429` LOC, `15` modules | `0.433 ms` warm p50, `106` tests |
| **[`execution-governor`](https://github.com/lusignan/execution-governor)** | `UserPromptSubmit` / `PreToolUse` / `Stop` | Cross-repo `fcntl`/`msvcrt` CPU/RAM lease broker, live RSS watchdog, executed-entrypoint preflight gate, trial/discard circuit breaker, and worktree port isolation | `8,580` LOC, `9` modules | `0.331 ms` warm `decide()` p50, `56` tests |
| [`git-ledger-rotate`](https://github.com/lusignan/git-ledger-rotate) | `PreToolUse` / `BeforeTool` / `pre-commit` | Lossless `merge=union` ledger rotation preserving unmerged branch anchors, path-safe manifest checks, and SHA-256 frozen-shard seals | `7,657` LOC, `10` modules | `0.649 ms` warm p50, `32` tests |
| **Suite total** | **All hook and CI boundaries** | **Zero-dependency Python 3.9+ stdlib control plane** | **`67,226` LOC, `61` modules** | **`454` unit tests** |

---

## License

MIT (see [`LICENSE`](LICENSE)).
