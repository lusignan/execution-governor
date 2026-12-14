# Execution governor architecture (`v0.2.3`)

`execution-governor` (`v0.2.3`) is a pure standard-library (`Python >= 3.9`, `0` external dependencies, `0` LLM tokens) physical-execution control plane for **Claude Code**, **Google Antigravity**, and **Gemini CLI**. It prevents long-running multi-agent compute sessions from deadlocking shells, thrashing host RAM across parallel repositories, running stale unverified code, flooding context with unredirected build output, colliding on worktree service ports, spinning in open-loop optimization stalls, deleting protected artifacts, or masking schedule slip.

## Module topology

The package spans `12,360` lines of code (LOC) across `9` `.py` modules in `src/execution_governor/` (verified by `72` unit tests and `mypy --strict`):

```text
src/execution_governor/
├── __init__.py      # Public API re-exports, __version__ ("0.2.3"), and __all__ surface
├── __main__.py      # `python3 -m execution_governor` entry shim delegating to cli.main()
├── config.py        # 30-key HarnessConfig validation, fast os.path upward discovery, worktree inheritance, hardware caps
├── broker.py        # Host-singleton CPU/RAM lease store (host_leases.json), cross-platform flock/msvcrt, live-rss/lifetime-peak-sum watchdog, last_lease_summary.json, Stop guard
├── preflight.py     # Deterministic SHA-256 tree digest, executed-entrypoint heavy-command matching with dry-run exemptions, dirty-tree PreToolUse gate, atomic stamp-preflight CLI
├── schedule.py      # Immutable Dual-ETA roadmap_clock.json, bounded locked canary receipts, wall-clock ceiling, swarm_budget.json, discard/trial-budget and repo-level campaign probe circuit breakers
├── shell_safety.py  # Universal shell hang blockers, executed-entrypoint parser (extract_executed_entrypoints, is_excluded_non_heavy_command, is_dry_run_exempt_command, is_fast_fail_exempt_command), AST-aware outcome sweep & strict read-only Python introspection allowlist, multi-message turn-window clearance & parent inheritance, stdout redirect guard, artifact protection, role- and workload-aware solo-loop breaker, required_env + worktree port isolation
├── adapters.py      # Cross-harness wire normalization (Claude Code, Google Antigravity, Gemini CLI), transcript fallback resolver, GovernorDecision, decide()/explain_decision()
└── cli.py           # Hook stdin/stdout mode + reserve (--guard-mode), stamp-preflight, clock, record-ratchet, reset-probe-loop, digest, explain, --self-test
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
    EV -- "PreToolUse / BeforeTool (Command)" --> CMD["Force Flags -> Protected Dir Delete ->\nAST Outcome Sweep -> Swarm Budget ->\nSolo Loop + Campaign Probe Breaker -> Trial/Discard Ceiling ->\nLease Required -> Heavy Stdout Redirect ->\nExecuted-Entrypoint Preflight -> Canary Wall Ceiling ->\nrequired_env + Worktree Ports"]
    EV -- "PostToolUse / AfterTool" --> POST["Stamp Immutable Clock, Record Bounded Canary Receipt,\nReset Campaign Probes on Source Edit &\nTrack Heavy/Probe Runs"]
    EV -- "Stop" --> STOP["broker.py Uncovered Heavy Procs +\nschedule.py Dual-ETA Anti-Spin"]
```

## Executed-entrypoint heavy-command matching and dry-run exemptions (`shell_safety.py`, `preflight.py`, `schedule.py`)

Substring matching against raw shell commands creates false positives when an agent runs `git diff`, `rg`, or `pytest` against a path that happens to match `heavy_script_globs`, or when a heredoc body mentions a script name. Heavy-command classification parses executed entrypoints first and recognizes lightweight dry-run or help invocations:

1. **Heredoc stripping and stage splitting:** `extract_executed_entrypoints()` strips heredoc bodies via `strip_heredoc_bodies()`, splits chained shell segments (`&&`, `||`, `;`, newlines) and pipeline stages (`|`), removes outer grouping (`(...)`, `{ ...; }`) and redirections, and tokenizes each stage.
2. **Transparent wrapper unwrapping:** `_unwrap_execution_wrappers()` iteratively strips leading environment assignments (`VAR=val`), `env` (including `-S`), `command`, `time`, `nice`, `timeout`, `nohup`, `setsid`, `stdbuf`, `caffeinate`, `uv run` (including `--module` and `--script`), `uv tool run`, `uvx`, `poetry run`, `pipenv run`, `execution-governor reserve run ... --`, `*heavy_reservation.py run ... --`, Python startup flags (`-u`, `-B`, `-O`, `-W`, `-X`, and combined short flags), and bounded `sh -c` / `bash -c` / `zsh -c` recursion (depth `< 3`).
3. **Structured entrypoint classification:** Each stage produces a `SegmentEntrypoint` recording `head_binary`, `head_tokens`, `script_entrypoint`, `module_entrypoint` (from `-m <module>`), `is_excluded`, `is_passive`, `is_governor_admin`, `used_reserve_run`, `used_uv_run`, `is_inline_python`, `is_dry_run_exempt`, and `is_fast_fail_exempt`.
4. **Non-heavy tool exclusions, dry-run exemptions, and `--*fast-fail*` ratchet exemptions:** `is_excluded_non_heavy_command()` returns `True` when every executed stage belongs to version-control, inspection, lint, type-check, test-runner, merge-gate, or governor-admin binaries and Python modules (`git`, `gh`, `ls`, `stat`, `wc`, `rg`, `grep`, `cat`, `head`, `tail`, `pytest`, `unittest`, `py_compile`, `compileall`, `mypy`, `ruff`, `ast-merge-gate`). Since `v0.2.2` and `v0.2.3`, `is_dry_run_exempt_command()` and `DRY_RUN_EXEMPT_FLAGS` (`--dry-run`, `--dry-check`, `--stage dry-run`, `--stage=dry-run`, `--list`, `--help`, `-h`, `--version`, `--check`, `--explain`) exempt non-compute heavy segments across all four gates (`lease.unleased_heavy_command_denied`, `preflight.dirty_tree_denied`, `heavy_cmd.unredirected_stdout`, and `ratchet` `unrecorded_heavy_runs` increments), while genuine non-dry-run heavy commands continue enforcing every gate. Separately, `is_fast_fail_exempt_command()` (matching `--*fast-fail*` flags or `--stage *fast-fail*` on every non-excluded heavy segment) exempts pre-confirmation fast-fail screening runs from ratchet stall denials and `unrecorded_heavy_runs` increments without weakening lease, preflight, or stdout-redirect guards.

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
4. **Live process-group RSS and lifetime-peak-sum watchdog (`--guard-mode`):**
   - Collects all live members in covered process group IDs (PGIDs) plus transitive descendants via `ppid`.
   - Samples physical footprint (`proc_pid_rusage` v4 on macOS with `ps` fallback, `/proc/<pid>/statm` + `VmHWM` on Linux, `GetProcessMemoryInfo` on Windows).
   - Supports `--guard-mode {live-rss,lifetime-peak-sum}` (`GUARD_MODES`, default `live-rss`) on `reserve run` and `reserve adopt`. In `live-rss` mode, escalates `SIGTERM` -> grace period -> `SIGKILL` (exit `3`) if any worker exceeds `max_worker_rss_mib`, live group total exceeds `max_group_rss_gib`, or host free RAM drops below `stop_floor_free_ram_gb`. In `lifetime-peak-sum` mode, also fails and stops the group if the sum of live members' kernel lifetime peak footprints exceeds `limit_gib`.
   - Persists qualification status (`qualified`, `did_not_qualify`, or `measured_overrun`), `guard_mode`, and `top_lifetime_peak_sum_gib` to `.agents/state/last_lease_summary.json` via `_write_lease_summary_json()` (read back through `last_lease_summary_path()` and `read_last_lease_summary()`).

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

## Transcript resolution, root-prompt protection, and role-aware loop breaking (`adapters.py`, `shell_safety.py`)

`resolve_transcript_path(payload)` checks `agentTranscriptPath`, `transcriptPath`, `transcript_path`, and `agent_transcript_path` first. If absent, it falls back to `<brain_dir>/<conversationId|session_id>/.system_generated/logs/{transcript.jsonl, transcript_full.jsonl}`, reading `GOVERNOR_BRAIN_DIR`, `EUTECTIC_BRAIN_DIR`, `MODEL_ROUTER_BRAIN_DIR`, or `~/.gemini/antigravity/brain` while rejecting path traversal characters (`/`, `\`, and `..`). In `check_solo_loop_breaker()`, line 0 JSON is parsed first so root user transcripts (`type == "USER_INPUT"`, `source == "USER_EXPLICIT"`, or non-sidechain Claude `user` rows without `<swarm_worker>`) pass cleanly even when quoting swarm markers. Transcripts starting with `step_index == 0 and type == "SYSTEM_MESSAGE"` or `isSidechain == true` are enforced as workers with `v0.2.3` role, AST introspection, and campaign-level filtering:

- **Role exemptions:** `_detect_worker_role()` inspects the worker prompt and transcript header for bracketed role tags. Read-only and verification worker roles (`[scout]`, `[q-scout]`, `[scout-low]`, `[cross-audit]`, `[triad-audit]`, `[forensic]`, `[grunt]`, `[grunt-low]`) are exempt from `solo_loop.circuit_breaker`.
- **AST-aware outcome sweep and strict read-only introspection exemption:** `check_inline_outcome_sweep()` parses inline and temp Python via `ast.parse`, ignoring imports, comments, and docstrings, tracking metric-module aliases, excluding reflection calls, and reporting only matched metrics. `_is_readonly_python_introspection()` enforces a strict positive-introspection AST allowlist (`inspect.*`, `ast.*`, Parquet/Arrow schema or metadata reads, `json`/`tomllib` loads, read-only `Path`/`open` metadata calls, `dir`/`getattr`/`vars`/`hasattr`; rejecting writes, subprocesses, compute verbs, `ParquetFile.read`, `Path.replace`, and indirect calls) to exempt pure inspection from `check_inline_outcome_sweep()`, `_is_inline_python_eval_loop()`, and `check_solo_loop_breaker()` across all worker roles.
- **Builder and dyad workload filtering and persistent repo-level campaign breaker:** For `[builder*]` and `[dyad]` roles, `_is_builder_counted_probe()` counts only non-exempt heavy commands (`_has_non_exempt_heavy_stage()`) or non-introspection inline Python iterative evaluation loops (`_is_inline_python_eval_loop()`), reporting accurate probe labels and the last 3 counted command previews on denial. Across worker kills and respawns, `check_campaign_probe_loop_breaker()` persists counted heavy runs in lock-protected `.agents/state/probe_loop_state.json` with `reserve run` deduplication, fast-pathing when missing or below `effective_max_campaign_unedited_probes` and auto-resetting on watched tree-digest changes, git `HEAD` changes, non-state source edits, active or parent (`sender=<uuid>`) human prompt changes or clearance (`resolve_effective_human_turn_input()`, `has_human_probe_clearance()`, `has_turn_probe_bypass_token()`), or `execution-governor reset-probe-loop`.

## Worktree inheritance, port isolation, and trial/discard state (`config.py`, `shell_safety.py`, `schedule.py`)

- **Worktree inheritance and 30-key schema validation:** Walking upward from (1) edited target file parent, (2) `cwd`, and (3) `workspacePaths`, discovery stops at the first `.git` boundary. When `.git` is a linked worktree pointer file (`gitdir: ...`), `<main_repo>/.agents/harness.json` loads as the base layer and `<worktree>/.agents/harness.json` merges on top, keeping `workspace_root` bound to the active worktree. All `30` keys in `CANONICAL_KEYS` are type-checked (including `max_campaign_unedited_probes`, which auto-derives `max(12, 3 * max_worker_unedited_probes)` when omitted and disables when `0`). Unknown keys and wrong-typed values (including booleans passed for numeric fields) never crash the hook: they keep safe defaults and emit structured `config_warnings` visible through `execution-governor explain`.
- **Bounded, lock-protected canary receipts (`schedule.py`):** `script_key_from_cmd()` strips shell redirections before extracting module subcommands. `record_inflight_cmd()` and `record_canary_receipt()` serialize writes under `_exclusive_state_lock()`, truncate stored `cmd` strings to `300` characters alongside `cmd_sha256`, skip persisting trivial read-only shell inspections (`ls`, `grep`, `rg`, `nl`, read-only `sed`, `cat`, `head`, `tail`, `wc`, `stat`, and read-only `git` subcommands) with zero heavy or canary matches, cap `receipts` to the most recent `200` entries, and cap `by_script` to `64` LRU entries.
- **Deterministic worktree port isolation:** When `isolate_worktree_ports` is enabled in a linked worktree, `inject_required_env()` injects `COMPOSE_PROJECT_NAME=wt_<8hex>` and `GOVERNOR_WORKTREE_PORT_OFFSET` (`1000..8999`, derived from SHA-256 of the resolved worktree path) if absent.
- **Non-voluntary discard and trial-budget circuit breaker:** Configured by `max_ratchet_discards`, `max_ratchet_trials_per_reset` (auto-defaults to `6` when `max_ratchet_discards > 0`), `min_ratchet_heavy_duration_seconds` (default `5.0`), and `max_consecutive_ratchet_infra` (default `3`). `reserve run` and `record_post_tool_ratchet_run()` atomically increment `unrecorded_heavy_runs` in `.agents/state/ratchet_state.json` under an exclusive file lock (skipping non-heavy, dry-run, and `--*fast-fail*` screening commands classified by `extract_executed_entrypoints()`). When a reserved run exits non-zero without a watchdog stop in under `min_ratchet_heavy_duration_seconds`, `finalize_ratchet_heavy_run()` auto-refunds the slot as `infra_auto`. `record_ratchet_outcome()` rejects `--status infra` after a zero-exit run, an RSS watchdog kill, a run lasting at least `min_ratchet_heavy_duration_seconds`, or once `consecutive_infra` reaches `max_consecutive_ratchet_infra`. `check_ratchet_stall()` pauses heavy commands once `consecutive_discards + unrecorded_heavy_runs >= max_ratchet_discards` (`ratchet.stall_human_review_required`) or `trials_since_reset + unrecorded_heavy_runs >= effective_max_ratchet_trials_per_reset` (`ratchet.trial_budget_human_review_required`).
- **Multi-message turn windows, plain-English and contextual ratchet clearance, and bounded worker inheritance (`shell_safety.py`):** `turn_context_from_transcript()` and `combine_turn_window()` collect all genuine human messages since the last assistant `Stop` boundary across Claude Code, Google Antigravity, and Gemini CLI transcripts (never bleeding prior-turn text across a `Stop` boundary). `has_human_ratchet_clearance()` strips system envelopes and Markdown code spans, rejects negated clauses, and recognizes literal `[allow-ratchet]`, direct plain-English phrases (`"allow ratchet"`, `"reset the ratchet"`, `"clear ratchet"`, `"ratchet reset"`), and contextual approvals (`"approved"`, `"proceed"`) when `assistant_cited_ratchet_block()` confirms the immediately preceding assistant message cited `ratchet.stall_human_review_required`, `ratchet.trial_budget_human_review_required`, or `record-ratchet --status reset`. `resolve_ratchet_clearance()` authorizes root coordinators to run `execution-governor record-ratchet --status reset` when human clearance is active and lets dispatched workers inherit parent clearance across up to `2` bounded hops via `sender=<uuid>` envelope headers (`_parent_chain_has_ratchet_clearance()`) for heavy runs while still denying worker-side `record-ratchet --status reset` and unauthorized `EXECUTION_GOVERNOR_ALLOW_RATCHET` / `--allow-ratchet` overrides (`ratchet.self_override_denied`).
