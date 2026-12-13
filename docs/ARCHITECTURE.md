# Execution governor architecture (`v0.2.1`)

`execution-governor` (`v0.2.1`) is a pure standard-library (`Python >= 3.9`, `0` external dependencies, `0` LLM tokens) physical-execution control plane for **Claude Code**, **Google Antigravity**, and **Gemini CLI**. It prevents long-running multi-agent compute sessions from deadlocking shells, thrashing host RAM across parallel repositories, running stale unverified code, flooding context with unredirected build output, colliding on worktree service ports, spinning in open-loop optimization stalls, deleting protected artifacts, or masking schedule slip.

## Module topology

The package spans `8,580` lines of code (LOC) across `9` `.py` modules in `src/execution_governor/` (verified by `56` unit tests and `mypy --strict`):

```text
src/execution_governor/
├── __init__.py      # Public API re-exports, __version__ ("0.2.1"), and __all__ surface
├── __main__.py      # `python3 -m execution_governor` entry shim delegating to cli.main()
├── config.py        # 29-key HarnessConfig validation, fast os.path upward discovery, worktree inheritance, hardware caps
├── broker.py        # Host-singleton CPU/RAM lease store (host_leases.json), cross-platform flock/msvcrt, RSS watchdog, Stop guard
├── preflight.py     # Deterministic SHA-256 tree digest, executed-entrypoint heavy-command matching, dirty-tree PreToolUse gate, atomic stamp-preflight CLI
├── schedule.py      # Immutable Dual-ETA roadmap_clock.json, canary receipts, wall-clock ceiling, swarm_budget.json, discard/trial-budget circuit breaker
├── shell_safety.py  # Universal shell hang blockers, executed-entrypoint parser (extract_executed_entrypoints, is_excluded_non_heavy_command), stdout redirect guard, artifact protection, root-safe solo-loop breaker, required_env + worktree port isolation
├── adapters.py      # Cross-harness wire normalization (Claude Code, Google Antigravity, Gemini CLI), transcript fallback resolver, GovernorDecision, decide()/explain_decision()
└── cli.py           # Hook stdin/stdout mode + reserve, stamp-preflight, clock, record-ratchet, digest, explain, --self-test
```

## Control-plane execution flow

```mermaid
flowchart TD
    IN["Hook JSON Event (stdin)\nClaude Code, Google Antigravity, or Gemini CLI"] --> AD["adapters.py\nSchema Detection, Transcript Resolver & Config Discovery"]
    AD --> HANG["Universal Shell Hang Guard\nshell_safety.py (active without config)"]
    HANG -- "Hazard Found" --> DENY["Deny Wire Decision\n(permissionDecision: deny / decision: deny)"]
    HANG -- "Safe" --> CFG{"`.agents/harness.json`\nfound (or worktree main repo)?"}
    CFG -- "No (< 0.5 ms warm)" --> NOOP["Fast No-Op Allow"]
    CFG -- "Yes" --> EV{"Lifecycle Event"}

    EV -- "UserPromptSubmit / PreInvocation" --> CLK["schedule.py\nInject [HARNESS CLOCK] Banner"]
    EV -- "PreToolUse / BeforeTool (Edit)" --> ED["Spec Unmeasured Table +\nrmtree in finally/protected dir"]
    EV -- "PreToolUse / BeforeTool (Command)" --> CMD["Force Flags -> Protected Dir Delete ->\nOutcome Sweep -> Swarm Budget ->\nSolo Loop (Root-Safe) -> Trial/Discard Ceiling ->\nLease Required -> Heavy Stdout Redirect ->\nExecuted-Entrypoint Preflight -> Canary Wall Ceiling ->\nrequired_env + Worktree Ports"]
    EV -- "PostToolUse / AfterTool" --> POST["Stamp Immutable Clock, Record Canary Receipt &\nTrack Non-Excluded Unleased Heavy Runs"]
    EV -- "Stop" --> STOP["broker.py Uncovered Heavy Procs +\nschedule.py Dual-ETA Anti-Spin"]
```

## Executed-entrypoint heavy-command matching (`shell_safety.py`, `preflight.py`, `schedule.py`)

Substring matching against raw shell commands creates false positives when an agent runs `git diff`, `rg`, or `pytest` against a path that happens to match `heavy_script_globs`, or when a heredoc body mentions a script name. Starting in `v0.2.1`, heavy-command classification parses executed entrypoints first:

1. **Heredoc stripping and stage splitting:** `extract_executed_entrypoints()` strips heredoc bodies via `strip_heredoc_bodies()`, splits chained shell segments (`&&`, `||`, `;`, newlines) and pipeline stages (`|`), removes outer grouping (`(...)`, `{ ...; }`) and redirections, and tokenizes each stage.
2. **Transparent wrapper unwrapping:** `_unwrap_execution_wrappers()` iteratively strips leading environment assignments (`VAR=val`), `env` (including `-S`), `command`, `time`, `nice`, `timeout`, `nohup`, `setsid`, `stdbuf`, `caffeinate`, `uv run` (including `--module` and `--script`), `uv tool run`, `uvx`, `poetry run`, `pipenv run`, `execution-governor reserve run ... --`, `*heavy_reservation.py run ... --`, Python startup flags (`-u`, `-B`, `-O`, `-W`, `-X`, and combined short flags), and bounded `sh -c` / `bash -c` / `zsh -c` recursion (depth `< 3`).
3. **Structured entrypoint classification:** Each stage produces a `SegmentEntrypoint` recording `head_binary`, `head_tokens`, `script_entrypoint`, `module_entrypoint` (from `-m <module>`), `is_excluded`, `is_passive`, `is_governor_admin`, `used_reserve_run`, `used_uv_run`, and `is_inline_python`.
4. **Non-heavy tool exclusions:** `is_excluded_non_heavy_command()` returns `True` when every executed stage belongs to version-control, inspection, lint, type-check, test-runner, merge-gate, or governor-admin binaries and Python modules (`git`, `gh`, `ls`, `stat`, `wc`, `rg`, `grep`, `cat`, `head`, `tail`, `pytest`, `unittest`, `py_compile`, `compileall`, `mypy`, `ruff`, `ast-merge-gate`). `matches_heavy_command()` skips excluded stages for `heavy_script_globs` (restricting glob matching to `script_entrypoint` and `module_entrypoint` rather than raw argument strings), and `record_post_tool_ratchet_run()` plus `check_ratchet_stall()` skip excluded, passive, and governor-admin stages so inspection and test commands never increment `unrecorded_heavy_runs`.

## Cross-repo host-singleton lease protocol (`broker.py`)

Repositories and linked git worktrees running on the same workstation share one physical host CPU and RAM envelope. Storing locks inside a single repository fails when two concurrent workspaces each assume exclusive access to host memory and cores.

1. **Lease directory precedence:**
   1. `$EXECUTION_GOVERNOR_LEASE_DIR`
   2. `$PLUGIN_DATA`
   3. `~/.gemini/antigravity/cache/execution_governor`
   4. `<tempdir>/execution_governor_<uid>`
2. **Locking discipline (zero sleep under lock):**
   - `host_leases.lock` uses `fcntl.flock(..., LOCK_EX)` on POSIX and `msvcrt.locking(..., LK_LOCK, 1)` on Windows.
   - The lock stays held strictly for atomic read -> dead-PID reap -> budget check -> temp-file + `os.replace` write (`< 1 ms`) and releases **before** any retry sleep.
3. **Admission invariants:**
   - Start gate: `reads` consecutive live free-RAM readings `>= min_free_ram_gb` (skipped with `reads=0` for `reserve adopt`).
   - Core budget: `sum(active.cores) + req_cores <= effective_host_max_cores(cfg)` (on macOS `darwin` with `prefer_performance_cores=true`, queries `sysctl -n hw.perflevel0.logicalcpu`).
   - RAM budget: `sum(active.limit_gib) + req_limit_gib <= effective_host_max_ram_gib(cfg)` (defaults to `0.75 * physical_ram_gib`).
4. **Live process-group RSS watchdog:**
   - Collects all live members in covered process group IDs (PGIDs) plus transitive descendants via `ppid`.
   - Samples physical footprint (`proc_pid_rusage` v4 on macOS with `ps` fallback, `/proc/<pid>/statm` + `VmHWM` on Linux, `GetProcessMemoryInfo` on Windows).
   - Escalates `SIGTERM` -> grace period -> `SIGKILL` (exit `3`) if any worker exceeds `max_worker_rss_mib`, group total exceeds `max_group_rss_gib`, or host free RAM drops below `stop_floor_free_ram_gb`.

## Dual-ETA clock state machine (`schedule.py`)

```mermaid
stateDiagram-v2
    [*] --> Unlocked
    Unlocked --> Active: "First spec/charter write or heavy PostToolUse\n(locks original_eta_utc once)"
    Active --> Active: "Subsequent edits/runs preserve original_eta_utc"
    Active --> Slipped: "now > original_eta_utc"
    Slipped --> StopBlocked: "Reply claims on-track/on-schedule or ETA\nwithout both 'original' and 'slip'"
    Slipped --> StopAllowed: "Negated 'not on track' OR reply cites\nboth 'original' and 'slip'"
    Active --> Active: "[reset-roadmap-clock] or clock reset CLI"
    Slipped --> Active: "[reset-roadmap-clock] or clock reset CLI"
```

## Cross-harness wire contract (`adapters.py`)

| Event / action | Claude Code wire JSON | Google Antigravity wire JSON | Gemini CLI wire JSON |
|---|---|---|---|
| `PreToolUse` / `BeforeTool` allow or no-op | `{}` | `{"decision": "allow"}` | `{}` |
| `PreToolUse` / `BeforeTool` deny | `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "..."}}` | `{"decision": "deny", "reason": "..."}` | `{"decision": "deny", "reason": "..."}` |
| `PreToolUse` / `BeforeTool` rewrite (`required_env` / worktree ports) | `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow", "updatedInput": {"command": "...", ...}}}` | `{"decision": "allow", "overwrite": {"CommandLine": "..."}}` | `{"decision": "allow", "hookSpecificOutput": {"hookEventName": "BeforeTool", "tool_input": {"command": "...", ...}}}` |
| `UserPromptSubmit` / `PreInvocation` / `BeforeAgent` banner | `{"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": "[HARNESS CLOCK] ..."}}` | `{"injectSteps": [{"systemMessage": {"systemMessage": "[HARNESS CLOCK] ..."}}]}` | `{"hookSpecificOutput": {"hookEventName": "BeforeAgent", "additionalContext": "[HARNESS CLOCK] ..."}}` |
| `PostToolUse` / `AfterTool` / `BeforeToolSelection` | `{}` | `{}` | `{}` |
| `Stop` block | `{"decision": "block", "reason": "..."}` | `{"decision": "continue", "reason": "..."}` | `{"decision": "deny", "reason": "..."}` |
| `Stop` allow | `{}` | `{}` | `{}` |

## Transcript resolution and root-prompt protection (`adapters.py`, `shell_safety.py`)

`resolve_transcript_path(payload)` checks `agentTranscriptPath`, `transcriptPath`, `transcript_path`, and `agent_transcript_path` first. If absent, it falls back to `<brain_dir>/<conversationId|session_id>/.system_generated/logs/{transcript.jsonl, transcript_full.jsonl}`, reading `GOVERNOR_BRAIN_DIR`, `EUTECTIC_BRAIN_DIR`, `MODEL_ROUTER_BRAIN_DIR`, or `~/.gemini/antigravity/brain` while rejecting path traversal characters (`/`, `\`, and `..`). In `check_solo_loop_breaker()`, line 0 JSON is parsed first so root user transcripts (`type == "USER_INPUT"`, `source == "USER_EXPLICIT"`, or non-sidechain Claude `user` rows without `<swarm_worker>`) pass cleanly even when quoting swarm markers. Transcripts starting with `step_index == 0 and type == "SYSTEM_MESSAGE"` or `isSidechain == true` are enforced as workers.

## Worktree inheritance, port isolation, and trial/discard state (`config.py`, `shell_safety.py`, `schedule.py`)

- **Worktree inheritance and 29-key schema validation:** Walking upward from (1) edited target file parent, (2) `cwd`, and (3) `workspacePaths`, discovery stops at the first `.git` boundary. When `.git` is a linked worktree pointer file (`gitdir: ...`), `<main_repo>/.agents/harness.json` loads as the base layer and `<worktree>/.agents/harness.json` merges on top, keeping `workspace_root` bound to the active worktree. All `29` keys in `CANONICAL_KEYS` are type-checked. Unknown keys and wrong-typed values (including booleans passed for numeric fields) never crash the hook: they keep safe defaults and emit structured `config_warnings` visible through `execution-governor explain`.
- **Deterministic worktree port isolation:** When `isolate_worktree_ports` is enabled in a linked worktree, `inject_required_env()` injects `COMPOSE_PROJECT_NAME=wt_<8hex>` and `GOVERNOR_WORKTREE_PORT_OFFSET` (`1000..8999`, derived from SHA-256 of the resolved worktree path) if absent.
- **Non-voluntary discard and trial-budget circuit breaker:** Configured by `max_ratchet_discards`, `max_ratchet_trials_per_reset` (auto-defaults to `6` when `max_ratchet_discards > 0`), `min_ratchet_heavy_duration_seconds` (default `5.0`), and `max_consecutive_ratchet_infra` (default `3`). `reserve run` and `record_post_tool_ratchet_run()` atomically increment `unrecorded_heavy_runs` in `.agents/state/ratchet_state.json` under an exclusive file lock (skipping non-heavy commands classified by `is_excluded_non_heavy_command()` and `extract_executed_entrypoints()`). When a reserved run exits non-zero without a watchdog stop in under `min_ratchet_heavy_duration_seconds`, `finalize_ratchet_heavy_run()` auto-refunds the slot as `infra_auto`. `record_ratchet_outcome()` rejects `--status infra` after a zero-exit run, an RSS watchdog kill, a run lasting at least `min_ratchet_heavy_duration_seconds`, or once `consecutive_infra` reaches `max_consecutive_ratchet_infra`. `check_ratchet_stall()` pauses heavy commands once `consecutive_discards + unrecorded_heavy_runs >= max_ratchet_discards` (`ratchet.stall_human_review_required`) or `trials_since_reset + unrecorded_heavy_runs >= effective_max_ratchet_trials_per_reset` (`ratchet.trial_budget_human_review_required`), while `check_ratchet_self_override()` blocks agent shell attempts to inject `EXECUTION_GOVERNOR_ALLOW_RATCHET` or `--allow-ratchet` without explicit human `[allow-ratchet]` turn authorization.
