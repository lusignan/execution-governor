<p align="left">
  <a href="#readme"><img alt="execution-governor" src="assets/logo.svg" height="72"></a>
</p>

# Execution Governor

Zero-dependency Python 3.9+ stdlib host-resource lease broker and preflight guard (`v0.2.3`, `mypy --strict`, `0` LLM tokens) for **Claude Code** and **Google Antigravity (`agy`)** that enforces cross-repo `fcntl`/`msvcrt` CPU and RAM leases, RSS `SIGTERM -> SIGKILL` memory watchdogs, SHA-256 dirty-tree preflight gates, worktree port isolation, and retry circuit breakers.

## Why this exists

- **Host CPU/RAM oversubscription across parallel worktrees:** Running multiple coding agents concurrently across separate repositories or `git worktree` checkouts routinely spawns overlapping training, benchmark, or full-test jobs that thrash unified memory and trigger OS out-of-memory kills.
- **Unedited retry loops & stdout context flooding:** Agents frequently re-run failing heavy jobs without modifying watched source files (or dump megabytes of unredirected training logs directly into tool stdout), burning context windows and wall-clock time.
- **Local port collisions & dirty-tree benchmark pollution:** Concurrent worktree servers collide on hardcoded localhost ports, and agents launching benchmarks on uncommitted working trees produce non-reproducible timings detached from any Git SHA.

## Benchmarks and runtime overhead

Measured on **Python 3.14.3 (`Darwin arm64`)** via `python3 benchmarks/bench_governor.py --assert-p50-ms 5.0 --assert-p99-ms 50.0` (`72` unit tests, `mypy --strict`, `0` LLM tokens):

| Execution Mode | Runs | Median (p50) | p95 | p99 |
| --- | ---: | ---: | ---: | ---: |
| Warm resident in-process `decide()` across 6 hook workloads | 1,800 | `0.184 ms` | `1.369 ms` | `1.447 ms` |
| Cold CLI subprocess invocation (includes OS spawn and CPython startup) | 20 | `168.571 ms` | `179.495 ms` | `193.398 ms` |

| Workload | Iterations | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|
| PreToolUse: warm no-op (absent `.agents/harness.json`) | 300 | 0.034 | 0.037 | 0.038 |
| PreToolUse: universal shell hang guard (`python3` REPL block) | 300 | 0.017 | 0.018 | 0.023 |
| PreToolUse: `required_env` rewrite (Antigravity `overwrite`) | 300 | 0.403 | 0.427 | 0.494 |
| PreToolUse: `required_env` rewrite (Claude Code `updatedInput`) | 300 | 0.272 | 0.283 | 0.297 |
| PreToolUse: SHA-256 tree-digest preflight check (12 `.py` files) | 300 | 1.333 | 1.485 | 1.699 |
| Stop: Dual-ETA slip check and uncovered-process scan | 300 | 0.067 | 0.075 | 0.098 |
| **Combined warm in-process `decide()`** | **1,800** | **0.184** | **1.369** | **1.447** |

## How it works

1. **Cross-repo advisory file-lock lease broker (`fcntl` / `msvcrt`):** Coordinates host-wide CPU core budgets (including Apple Silicon P-core detection) and RAM reservations across independent repositories via non-inheritable (`close_fds=True`) advisory lockfiles before heavy commands execute.
2. **Process-group RSS memory watchdog:** Monitors active child process groups by PGID against configured RSS ceilings, issuing graceful `SIGTERM` followed by bounded `SIGKILL` escalation before runaway allocations destabilize the host.
3. **Dirty-tree SHA-256 preflight, port hashing & retry circuit breaker:** Hashes `watched_source_globs` to block repeated heavy runs when source state has not changed (`max_ratchet_discards`), requires log redirection on heavy scripts, and maps each git worktree deterministically to an isolated localhost port range.

```mermaid
flowchart LR
    CC["Claude Code\nUserPromptSubmit / PreToolUse\nPostToolUse / Stop"] --> AD["Cross-Harness Adapter\nadapters.py"]
    AGY["Google Antigravity\nPreInvocation / PreToolUse\nPostToolUse / Stop"] --> AD
    AD --> SH["Shell Hang Firewall\nshell_safety.py"]
    AD --> CFG["Config Discovery\nconfig.py\n(.agents/harness.json and worktree inheritance)"]
    CFG --> EP["Executed-Entrypoint Parser\nshell_safety.py"]
    EP --> PF["Preflight Digest Gate\npreflight.py\n(SHA-256 watched globs)"]
    EP --> SC["Dual-ETA Clock and Loop Limits\nschedule.py\n(roadmap_clock, ratchet_state, probe_loop_state)"]
    CFG --> BR["Host-Singleton Lease Broker\nbroker.py\n(host_leases.json, RSS watchdog)"]
    EP --> AR["Artifact and Stdout Guards\nshell_safety.py\n(protected dirs, log redirect, port isolation)"]
```

Every command below was checked against `execution-governor --help`. Rule IDs appear in the `reason` field of each decision.

| Command or rule ID | Boundary | What it does |
| --- | --- | --- |
| `execution-governor` (stdin JSON) | Hook | Reads one hook event and writes one decision JSON |
| `execution-governor --self-test` | Shell | Runs the built-in no-op allow and REPL hang-guard check |
| `execution-governor reserve run <NAME> -- <CMD...>` | Shell | Leases CPU and RAM, runs the command, and watches RSS (exit `3` on watchdog kill, `4` on timeout) |
| `execution-governor reserve adopt <NAME> <PGID...>` | Shell | Adopts running process groups into the lease store and watchdog |
| `execution-governor reserve status [--json]` | Shell | Shows active leases and remaining CPU and RAM headroom |
| `execution-governor stamp-preflight -- <CMD...>` | Shell | Runs the preflight command and writes a SHA-256 receipt |
| `execution-governor clock status\|reset` | Shell | Inspects or resets the immutable `roadmap_clock.json` |
| `execution-governor record-ratchet --status <S>` | Shell | Records `keep`, `discard`, `infra`, or `reset` trial verdicts |
| `execution-governor reset-probe-loop` | Shell | Resets the repo-level probe counter |
| `execution-governor digest [--glob PATTERN...]` | Shell | Prints the deterministic SHA-256 source-tree digest |
| `execution-governor explain [--pretty]` | Shell | Shows decision, rule ID, wire response, and warnings |
| `lease.unleased_heavy_command_denied` | `PreToolUse` | Denies heavy commands run without a lease (override `[allow-unleased]`) |
| `lease.uncovered_heavy_process` | `Stop` | Blocks when heavy processes run outside the lease broker |
| `preflight.dirty_tree_denied` | `PreToolUse` | Denies heavy runs when the preflight receipt is missing, stale, or mismatched |
| `heavy_cmd.unredirected_stdout` | `PreToolUse` | Denies heavy commands whose stdout is not redirected to a log |
| `ratchet.stall_human_review_required` | `PreToolUse` | Pauses heavy runs after `max_ratchet_discards` consecutive discards |
| `solo_loop.circuit_breaker` | `PreToolUse` | Stops worker probe loops that run without editing watched sources |
| `shell.interactive_repl_denied` | `PreToolUse` | Denies a bare Python REPL that would hang the shell |
| `env.required_injected` | `PreToolUse` | Injects thread caps and per-worktree port offsets |

## Quickstart and hook setup

### 1. Install (`pip` or `uv`, zero runtime dependencies)

```bash
git clone https://github.com/lusignan/execution-governor.git && cd execution-governor
python3 -m pip install -e .
```

### 2. Configure repository resource rules (`.agents/harness.json`)

Drop `.agents/harness.json` in your repository root (linked git worktrees inherit the main repository configuration automatically):

```json
{
  "require_lease_for_heavy_commands": true,
  "heavy_script_globs": ["scripts/train_*.py", "benchmarks/bench_*.py"],
  "watched_source_globs": ["src/**/*.py"],
  "require_heavy_log_redirect": true,
  "max_ratchet_discards": 3,
  "isolate_worktree_ports": true
}
```

### 3. Register hooks in Claude Code and Google Antigravity

**Claude Code (`.claude/settings.json`):**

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

**Google Antigravity:** clone into `~/.gemini/config/plugins/execution-governor`. Antigravity loads `plugin.json`, `rules/AGENTS.md`, and the root `hooks.json` below automatically:

```json
{
  "execution-governor": {
    "PreInvocation": [
      {"type": "command", "command": "python3 ./hooks/governor_hook.py", "timeout": 10}
    ],
    "PreToolUse": [
      {
        "matcher": "run_command|execute_command|Bash|edit_file|write_file|write_to_file|replace_file_content|multi_replace_file_content|Edit|Write|MultiEdit",
        "hooks": [{"type": "command", "command": "python3 ./hooks/governor_hook.py", "timeout": 10}]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "run_command|execute_command|Bash|edit_file|write_file|write_to_file|replace_file_content|multi_replace_file_content|Edit|Write|MultiEdit",
        "hooks": [{"type": "command", "command": "python3 ./hooks/governor_hook.py", "timeout": 10}]
      }
    ],
    "Stop": [
      {"type": "command", "command": "python3 ./hooks/governor_hook.py", "timeout": 10}
    ]
  }
}
```

Run a heavy job under a lease and inspect a decision from your shell:

```bash
execution-governor reserve run train-job --cores 4 --limit-gib 24 -- python3 scripts/train_model.py > logs/train.log 2>&1
execution-governor reserve status --json
execution-governor explain --pretty --harness claude-code --command "python3"
```

## Explicit non-goals and limitations

- **Cooperative advisory leases vs. kernel `cgroups` / hypervisor quotas:** `fcntl` (POSIX) and `msvcrt.locking` (Windows) enforce cooperative admission across governed agent hooks and CLI wrappers, not kernel scheduler `cgroups v2` throttling; processes launched outside the harness or spawning background daemons without `close_fds=True` can bypass or persist past parent file-descriptor closure on `SIGKILL`.
- **Polling-interval RSS granularity:** User-space RSS sampling enforces memory ceilings at discrete polling intervals (`SIGTERM -> SIGKILL`), so an instantaneous multi-gigabyte C-extension `malloc` spike shorter than one poll tick can still hit the OS allocator before user-space termination fires.
- **POSIX vs. Windows lock semantics:** POSIX `fcntl.flock` associates locks with open file descriptions released automatically on process death (provided child processes do not inherit open lock FDs), whereas Windows `msvcrt` byte-range locks follow distinct handle-inheritance semantics tested via platform-conditional branches.

## Architecture docs and provenance

See [`docs/`](docs/) and [`examples/`](examples/) for multi-repo swarm budget configurations, lease state recovery, and exit-code tables.

Architected and specified by Zac de Lusignan under deterministic AST, `mypy --strict`, and invariant test gates. Zero-dependency Python 3.9+ stdlib implementation synthesized with coding-agent assistance and verified against reproducible local benchmarks.
