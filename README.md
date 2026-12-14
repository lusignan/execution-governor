<p align="left">
  <a href="#readme"><img alt="execution-governor" src="assets/logo.svg" height="72"></a>
</p>

# Execution governor

Parallel coding agents fail on physical host limits long before model capability saturates. Concurrent worktrees oversubscribe CPU and RAM, collide on service ports, launch long jobs on dirty source trees, flood context windows with unredirected stdout, or hang on bare read-eval-print loops (REPLs). **`execution-governor` (`v0.2.3`)** is a zero-dependency Python 3.9+ standard-library control plane for **Claude Code**, **Google Antigravity**, and **Gemini CLI**. It enforces cross-repo `fcntl`/`msvcrt` CPU and RAM leases, Apple Silicon performance-core (P-core) detection, a live resident set size (RSS) and lifetime-peak-sum `SIGTERM -> SIGKILL` memory watchdog (`--guard-mode`), SHA-256 dirty-tree preflight gates, executed-entrypoint heavy-command matching with dry-run and pre-confirmation `--*fast-fail*` exemptions, AST-aware inline outcome-sweep and read-only Python introspection guards, per-worker and persistent repo-level campaign probe circuit breakers, non-voluntary trial and discard circuit breakers with plain-English and inherited human clearance, and actionable JSON tool-boundary denials at **`0.404 ms` warm median (`p50`)** and **`0` LLM tokens**.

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
Measured live on **Python 3.14.3 (`Darwin arm64`)** via `python3 benchmarks/bench_governor.py --assert-p50-ms 5.0 --assert-p99-ms 50.0` for `execution-governor v0.2.3` (`12,360` lines of code (LOC) across `9` `.py` modules in `src/execution_governor/`, `72` unit tests, `mypy --strict`, **`0` LLM tokens**). Warm in-process `decide()` handles absent-config no-ops in `0.082 ms` median (`p50`, `0.159 ms` `p99`) and reaches **`0.404 ms` median (`p50`)** (`2.970 ms` `p95`, **`3.562 ms` `p99`**, `1,343` ops/s) across `1,800` combined iterations:

| Workload | Iterations | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|
| PreToolUse warm no-op (absent config) | 300 | 0.082 | 0.121 | 0.159 |
| PreToolUse universal shell hang guard (`python3` REPL block) | 300 | 0.031 | 0.033 | 0.038 |
| PreToolUse `required_env` rewrite (Google Antigravity `overwrite`) | 300 | 0.825 | 1.064 | 1.168 |
| PreToolUse `required_env` rewrite (Claude Code `updatedInput`) | 300 | 0.573 | 0.732 | 0.805 |
| PreToolUse SHA-256 tree-digest preflight check (`12` `.py` files) | 300 | 2.716 | 3.603 | 4.351 |
| Stop Dual-ETA (original vs. revised) slip check and uncovered-process scan | 300 | 0.135 | 0.155 | 0.271 |
| **Combined warm in-process `decide()` (`1,343` ops/s, `0` LLM tokens)** | **1,800** | **0.404** | **2.970** | **3.562** |
| Cold hook subprocess (`./hooks/governor_hook.py`, `3` ops/s) | 15 | 304.463 | 315.169 | 322.733 |

*Scope: measured on `Python 3.14.3` (`Darwin arm64`) with zero LLM calls or tokens. Warm timings run `300` iterations per workload (`1,800` total) in-process, while the cold subprocess row spawns `15` standalone hook processes (`3` ops/s), dominated by Python interpreter startup.*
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
| `execution-governor reserve run <NAME> [--guard-mode live-rss\|lifetime-peak-sum] [opts] -- <CMD...>` | Reserve a host CPU and RAM lease, spawn a child process group, run the RSS watchdog (`live-rss` default or `lifetime-peak-sum`), and write `.agents/state/last_lease_summary.json` (exit `3` on watchdog kill, `4` on timeout) |
| `execution-governor reserve adopt <NAME> [--guard-mode live-rss\|lifetime-peak-sum] [opts] <PGID...>` | Adopt running process groups by process group ID (PGID) into the host lease store, RSS watchdog, and `last_lease_summary.json` qualification tracker |
| `execution-governor reserve status [--json]` | Inspect active host-singleton leases and remaining CPU and RAM headroom |
| `execution-governor stamp-preflight [--root DIR] -- <CMD...>` | Run preflight verification and atomically write `.agents/state/preflight_receipt.json` |
| `execution-governor clock status [--root DIR] [--json]` | Inspect immutable `roadmap_clock.json` and the cumulative slip banner |
| `execution-governor clock reset --original-eta <ISO>` | Explicitly reset `roadmap_clock.json` for a new campaign |
| `execution-governor record-ratchet --status keep\|discard\|infra\|reset [opts]` | Persist a trial verdict (`typo` aliases `infra`) in `.agents/state/ratchet_state.json` for discard and trial-budget circuit breaking |
| `execution-governor reset-probe-loop [--root DIR]` | Reset persistent repo-level campaign probe counter in `.agents/state/probe_loop_state.json` |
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
    AD --> CFG["Config Discovery\nconfig.py\n(30-key .agents/harness.json +\ngit worktree inheritance)"]

    CFG --> EP["Executed-Entrypoint Parser\nshell_safety.py\n(extract_executed_entrypoints,\nis_excluded_non_heavy_command,\nis_dry_run_exempt_command)"]
    EP --> PF["Preflight Digest Gate\npreflight.py\n(SHA-256 watched globs)"]
    EP --> SC["Dual-ETA Clock, Canaries & Loop/Trial Limits\nschedule.py\n(roadmap_clock.json, bounded canary_receipts.json,\nswarm_budget.json, ratchet_state.json,\nprobe_loop_state.json)"]
    CFG --> BR["Host-Singleton Lease Broker\nbroker.py\n(host_leases.json, P-core/RAM\nbudgets, live-rss / lifetime-peak-sum\nwatchdog & last_lease_summary.json)"]
    EP --> AR["Artifact, Stdout & Loop Guards\nshell_safety.py\n(protected dirs, stdout redirect,\nrole/workload-aware loop breaker,\nrequired_env + worktree port isolation)"]
```

### Control surfaces

1. **Executed-entrypoint heavy-command matching and dry-run exemptions (`shell_safety.py`, `preflight.py`, `schedule.py`):**
   - `extract_executed_entrypoints()` strips heredoc bodies, splits shell segments and pipelines, and unwraps transparent execution wrappers (`VAR=val`, `env`, `command`, `time`, `nice`, `timeout`, `nohup`, `setsid`, `stdbuf`, `caffeinate`, `uv run`, `uvx`, `execution-governor reserve run ... --`, `*heavy_reservation.py run ... --`, Python startup flags, and bounded `sh -c` recursion) into structured `SegmentEntrypoint` records.
   - `heavy_script_globs` restricts matching to executed script paths or `-m <module>` entrypoints rather than raw command substrings, preventing false denials when a command prints or inspects a heavy script path.
   - `is_excluded_non_heavy_command()` excludes version-control, inspection, lint, type-check, test-runner, and merge-gate tools (`git`, `gh`, `ls`, `stat`, `wc`, `rg`, `grep`, `cat`, `head`, `tail`, `pytest`, `unittest`, `py_compile`, `compileall`, `mypy`, `ruff`, `ast-merge-gate`) from `heavy_script_globs` matching and `unrecorded_heavy_runs` increments.
   - `is_dry_run_exempt_command()` (backed by `DRY_RUN_EXEMPT_FLAGS`) exempts executed heavy segments carrying lightweight non-compute flags (`--dry-run`, `--dry-check`, `--stage dry-run`, `--stage=dry-run`, `--list`, `--help`, `-h`, `--version`, `--check`, `--explain`) across all four heavy-command gates (`lease`, `preflight`, `unredirected_stdout`, and `ratchet`), while genuine compute invocations still enforce every gate.
   - `is_fast_fail_exempt_command()` exempts pre-confirmation screening commands carrying `--*fast-fail*` flags (or `--stage *fast-fail*`) from ratchet stall blocks and `unrecorded_heavy_runs` increments so fast-fail diagnostic checks do not burn trial budget before confirmation, while lease, preflight, and stdout-redirect gates remain enforced.
2. **Cross-repo CPU and RAM lease broker, `--guard-mode`, and `last_lease_summary.json` (`broker.py`):**
   - Coordinates concurrent jobs across repositories and worktrees through one host-scoped `host_leases.json` and cross-platform `host_leases.lock` (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows), never sleeping while holding the lock.
   - Detects Apple Silicon performance cores (`hw.perflevel0.logicalcpu`) and physical RAM (`0.75 * RAM`), reaps dead PIDs automatically, enforces consecutive free-RAM start gates, and terminates process groups (`SIGTERM -> SIGKILL`, exit `3`) when per-worker RSS, group RSS, or host free-RAM floors breach limits.
   - Supports `--guard-mode {live-rss,lifetime-peak-sum}` (default `live-rss`) on `reserve run` and `reserve adopt`. In `lifetime-peak-sum` mode, the watchdog also fails and stops the process group when the sum of live members' kernel lifetime peak footprints exceeds `limit_gib`. Every leased run writes qualification telemetry (`qualified`, `did_not_qualify`, or `measured_overrun`, plus `top_lifetime_peak_sum_gib` and `guard_mode`) to `.agents/state/last_lease_summary.json` (accessible via `last_lease_summary_path()` and `read_last_lease_summary()`).
   - `Stop` hooks block (`lease.uncovered_heavy_process`) when uncovered heavy workspace processes exceed RSS limits outside the lease broker.
3. **SHA-256 dirty-tree preflight gate (`preflight.py`):**
   - `stamp-preflight` runs your fast verification command, records wall duration and peak RSS MiB, computes a deterministic SHA-256 digest over `watched_source_globs`, and atomically writes `.agents/state/preflight_receipt.json`.
   - `PreToolUse` denies (`preflight.dirty_tree_denied`) any heavy command matched by `heavy_command_patterns` or `heavy_script_globs` when the receipt is missing, failed, older than `preflight_max_age_seconds`, or mismatched against the live source tree.
4. **Immutable Dual-ETA clock, canary wall ceiling, swarm budgets, and discard/trial limits (`schedule.py`):**
   - Locks `original_eta_utc` once in `.agents/state/roadmap_clock.json` and injects a `[HARNESS CLOCK]` banner at `UserPromptSubmit` / `PreInvocation`.
   - Blocks Markdown timing, memory, or ETA tables containing bare `ESTIMATE`, `TBD`, or `MISSING` placeholders (`schedule.unmeasured_estimate_denied`), projects multi-unit runs from bounded and lock-protected `canary_receipts.json` (truncating `cmd` to `300` characters with `cmd_sha256`, skipping trivial read-only shell inspections, and capping `receipts` at `200` and `by_script` at `64` LRU entries) against `max_stage_wall_minutes` (`schedule.wall_ceiling_denied`), enforces `.agents/swarm_budget.json` cutoffs (`budget.cutoff_exceeded`), and blocks slipped `Stop` replies claiming unnegated `"on track"`, `"on schedule"`, or an ETA without citing both `"original"` and `"slip"` (`schedule.unreported_slip_denied`).
   - Enforces a persistent repo-level cross-worker unedited heavy-probe circuit breaker (`solo_loop.campaign_circuit_breaker`) in lock-protected `.agents/state/probe_loop_state.json`, configured via `max_campaign_unedited_probes` (auto-derived as `max(12, 3 * max_worker_unedited_probes)` when omitted, or `0` to disable). Auto-resets on watched tree-digest changes, git `HEAD` changes, non-state source edits, active or parent (`sender=<uuid>`) human prompt changes or clearance (`"continue"`, `"proceed"`, `"allow probes"`, `[allow-probes]`, `[allow-ratchet]`, `[bypass-governor]`), or `execution-governor reset-probe-loop`.
   - Tracks heavy probe launches (`unrecorded_heavy_runs`) and `keep`/`discard`/`infra`/`reset` verdicts in `.agents/state/ratchet_state.json` via `record-ratchet`. Auto-refunds non-OOM failures faster than `min_ratchet_heavy_duration_seconds` (default `5.0` s), rejects `--status infra` on zero-exit runs, watchdog stops, runs at or above `5.0` s, or beyond `max_consecutive_ratchet_infra` (default `3`), and pauses heavy runs once consecutive discards reach `max_ratchet_discards` (`ratchet.stall_human_review_required`) or total trials since reset reach `max_ratchet_trials_per_reset` (default `6` when discards are enabled, `ratchet.trial_budget_human_review_required`).
   - **Zero-approval-friction ratchet clearance (`resolve_ratchet_clearance()`):** Collects multi-message human turn windows across all messages since the last assistant `Stop` boundary (`turn_context_from_transcript()` and `combine_turn_window()`). Accepts literal `[allow-ratchet]`, direct plain-English clearance (`"allow ratchet"`, `"reset the ratchet"`, `"clear ratchet"`, `"ratchet reset"`), and contextual approvals (`"approved"`, `"proceed"`) when the immediately preceding assistant message cited a ratchet stall, trial-budget limit, or `record-ratchet --status reset`, strictly outside code spans and negated clauses. Root coordinators with verified human clearance may execute `execution-governor record-ratchet --status reset`, while dispatched workers inherit bounded parent-to-worker clearance (up to `2` hops via `sender=<uuid>` headers) for leased heavy runs but remain blocked from invoking `record-ratchet --status reset` directly (`ratchet.self_override_denied`).
5. **Shell hang firewall, stdout redirect guard, artifact safety, and worktree port isolation (`shell_safety.py`):**
   - Runs globally even without `.agents/harness.json`. Blocks bare Python REPLs (`shell.interactive_repl_denied`), open-stdin hook invocations (`shell.hook_stdin_hang_denied`), macOS Polars + `fork` deadlocks (`shell.macos_polars_fork_denied`), and detached `nohup`/`setsid ... &` or `disown` without `wait` (`shell.detached_background_denied`).
   - Workspace protections deny unleased heavy runs when `require_lease_for_heavy_commands` is enabled (`lease.unleased_heavy_command_denied`, override `[allow-unleased]`), forbidden `--force` rebuild flags (`artifact.force_flag_denied`), `rm -rf` and `shutil.rmtree` targeting `protected_output_dirs` or inside `finally:` blocks (`artifact.protected_dir_delete_denied`), AST-verified inline sweeps over `frozen_eval_metrics` (`budget.inline_outcome_sweep_denied`, ignoring imports, comments, docstrings, and strict read-only Python introspection while reporting only matched metrics), unredirected heavy stdout when `require_heavy_log_redirect` is enabled (`heavy_cmd.unredirected_stdout`), and runaway unedited worker probe loops (`solo_loop.circuit_breaker`, which protects root prompts, exempts read-only and verification roles `[scout]`, `[q-scout]`, `[scout-low]`, `[cross-audit]`, `[triad-audit]`, `[forensic]`, `[grunt]`, and `[grunt-low]`, exempts strict AST-allowlisted read-only Python introspection for all roles, and counts only heavy or iterative evaluation probes for `[builder*]` and `[dyad]` workers). Auto-injects missing `required_env` thread caps and deterministic linked-worktree `COMPOSE_PROJECT_NAME` / `GOVERNOR_WORKTREE_PORT_OFFSET` isolation (`env.required_injected`).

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

All five packages under [`github.com/lusignan`](https://github.com/lusignan) total **`78,326` LOC**, **`61` modules**, and **`511` unit tests** with zero external runtime dependencies and `0` LLM tokens:

| Package | Lifecycle boundary | What it enforces (`0` LLM tokens) | Canonical `src/` size | Warm median (p50) and tests |
|---|---|---|---|---|
| [`eutectic`](https://github.com/lusignan/eutectic) (`v0.4.2`) | `PreToolUse` / `PostToolUse` / `BeforeTool` | Configurable multi-model routing, prompt-cache preservation, monotonic Turn-1 delta worker horizons, `16 MiB` C11 daemon transport with fallback, read/test sandboxes, isolated AST diff audits, and JSONL replay | `27,053` LOC (`+530` shim), `18` modules | `0.292 ms` warm router (`2.455 ms` 5-stage C-shim CLI), `227` tests |
| [`ast-merge-gate`](https://github.com/lusignan/ast-merge-gate) (`v0.2.1`) | `PreToolUse` / `BeforeTool` / Merge CLI | Docstring-invariant AST symbol diffing, mock-aware reverse test selection, test-tampering guard, and isolated `git worktree` trial merges | `10,347` LOC, `9` modules | `2.227 ms` warm 3-module p50, `57` tests |
| [`epistemic-hooks`](https://github.com/lusignan/epistemic-hooks) (`v0.3.2`) | `PreToolUse` / `PostToolUse` / `Stop` / CI | Holdout-directory locks, entity- and metric-scoped numeric lineage, `git reset`-proof multi-trial hurdles with executed-entrypoint recording and delta `brief_hashes` compaction, scientific loop, harvester PDF title guards, and 15-check Git eval auditing | `20,871` LOC, `15` modules | `0.627 ms` warm `decide()` p50, `122` tests |
| **[`execution-governor`](https://github.com/lusignan/execution-governor)** (`v0.2.3`) | `UserPromptSubmit` / `PreToolUse` / `Stop` | Cross-repo `fcntl`/`msvcrt` CPU/RAM lease broker, `live-rss` and `lifetime-peak-sum` watchdog, executed-entrypoint preflight gate with dry-run and `--*fast-fail*` exemptions, AST-aware outcome sweep and read-only introspection guards, per-worker and repo-level campaign probe breakers, trial/discard circuit breaker with plain-English and inherited clearance, and worktree port isolation | `12,360` LOC, `9` modules | `0.404 ms` warm `decide()` p50, `72` tests |
| [`git-ledger-rotate`](https://github.com/lusignan/git-ledger-rotate) (`v0.2.1`) | `PreToolUse` / `BeforeTool` / `pre-commit` | Lossless `merge=union` ledger rotation preserving unmerged branch anchors, path-safe manifest checks, `HEAD`-verified shard grandfathering, and SHA-256 frozen-shard seals | `7,695` LOC, `10` modules | `2.766 ms` repository verify p50, `33` tests |
| **Suite total** | **All hook and CI boundaries** | **Zero-dependency Python 3.9+ stdlib control plane** | **`78,326` LOC, `61` modules** | **`511` unit tests** |

---

## License

MIT (see [`LICENSE`](LICENSE)).
