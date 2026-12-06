# Execution Governor Architecture

`execution-governor` is a pure-stdlib (`Python >= 3.9`, `0` external dependencies, `0` LLM tokens) physical-execution control plane for **Google Antigravity**, **Claude Code**, and **Gemini CLI**. It prevents long-running multi-agent compute sessions from deadlocking shells, thrashing host RAM across parallel repositories, running stale unverified code, flooding context with unredirected build output, colliding on worktree service ports, spinning in open-loop optimization stalls, deleting protected artifacts, or masking schedule slip.

## Module Topology

```text
src/execution_governor/
├── config.py        # 24-key HarnessConfig validation, fast os.path upward discovery, worktree inheritance, hardware caps
├── broker.py        # Host-singleton CPU/RAM lease store (host_leases.json), cross-platform flock/msvcrt, RSS watchdog, Stop guard
├── preflight.py     # Deterministic SHA-256 tree digest, dirty-tree PreToolUse gate, atomic stamp-preflight CLI
├── schedule.py      # Immutable Dual-ETA roadmap_clock.json, canary receipts, wall-clock ceiling, swarm_budget.json, ratchet stall breaker
├── shell_safety.py  # Universal shell hang blockers, heavy stdout redirect guard, artifact protection, root-safe solo-loop breaker, required_env + worktree port isolation
├── adapters.py      # Cross-harness wire normalization (Antigravity, Claude Code & Gemini CLI), transcript fallback resolver, GovernorDecision, decide()/explain_decision()
└── cli.py           # Hook stdin/stdout mode + reserve, stamp-preflight, clock, record-ratchet, digest, explain, --self-test
```

## Control-Plane Execution Flow

```mermaid
flowchart TD
    IN["Hook JSON Event (stdin)\nAntigravity, Claude Code, or Gemini CLI"] --> AD["adapters.py\nSchema Detection, Transcript Resolver & Config Discovery"]
    AD --> HANG["Universal Shell Hang Guard\nshell_safety.py (active even w/o config)"]
    HANG -- "Hazard Found" --> DENY["Deny Wire Decision\n(decision: deny / permissionDecision: deny)"]
    HANG -- "Safe" --> CFG{"`.agents/harness.json`\nfound (or worktree main repo)?"}
    CFG -- "No (< 0.5 ms warm)" --> NOOP["Fast No-Op Allow"]
    CFG -- "Yes" --> EV{"Lifecycle Event"}

    EV -- "PreInvocation / UserPromptSubmit" --> CLK["schedule.py\nInject [HARNESS CLOCK] Banner"]
    EV -- "PreToolUse / BeforeTool (Edit)" --> ED["Spec Unmeasured Table +\nrmtree in finally/protected dir"]
    EV -- "PreToolUse / BeforeTool (Command)" --> CMD["Force Flags -> Protected Dir Delete ->\nOutcome Sweep -> Swarm Budget ->\nSolo Loop (Root-Safe) -> Ratchet Stall ->\nHeavy Stdout Redirect -> Preflight Digest ->\nCanary Wall Ceiling -> required_env + Worktree Ports"]
    EV -- "PostToolUse / AfterTool" --> POST["Stamp Immutable Clock &\nRecord Canary Receipt"]
    EV -- "Stop" --> STOP["broker.py Uncovered Heavy Procs +\nschedule.py Dual-ETA Anti-Spin"]
```

## Cross-Repo Host-Singleton Lease Protocol (`broker.py`)

Multiple repositories or linked git worktrees running on the same workstation share one physical host CPU and RAM envelope. Storing locks inside a single repository fails when two concurrent workspaces each believe they own the machine.

1. **Lease Directory Precedence:**
   1. `$EXECUTION_GOVERNOR_LEASE_DIR`
   2. `$PLUGIN_DATA`
   3. `~/.gemini/antigravity/cache/execution_governor`
   4. `<tempdir>/execution_governor_<uid>`
2. **Locking Discipline (Zero Sleep Under Lock):**
   - `host_leases.lock` uses `fcntl.flock(..., LOCK_EX)` on POSIX and `msvcrt.locking(..., LK_LOCK, 1)` on Windows.
   - The lock is held strictly for atomic read -> dead-PID reap -> budget check -> temp-file + `os.replace` write (`< 1 ms`) and released **before** any retry sleep.
3. **Admission Invariants:**
   - Start gate: `reads` consecutive live free-RAM readings `>= min_free_ram_gb` (skipped with `reads=0` for `reserve adopt`).
   - Core budget: `sum(active.cores) + req_cores <= effective_host_max_cores(cfg)` (on macOS `darwin` with `prefer_performance_cores=true`, queries `sysctl -n hw.perflevel0.logicalcpu`).
   - RAM budget: `sum(active.limit_gib) + req_limit_gib <= effective_host_max_ram_gib(cfg)` (defaults to `0.75 * physical_ram_gib`).
4. **Live Process-Group RSS Watchdog:**
   - Collects all live members in covered `pgids` plus transitive descendants via `ppid`.
   - Samples physical footprint (`proc_pid_rusage` v4 on macOS with `ps` fallback, `/proc/<pid>/statm` + `VmHWM` on Linux, `GetProcessMemoryInfo` on Windows).
   - Escalates `SIGTERM` -> grace period -> `SIGKILL` (exit `3`) if any worker exceeds `max_worker_rss_mib`, group total exceeds `max_group_rss_gib`, or host free RAM drops below `stop_floor_free_ram_gb`.

## Dual-ETA Clock State Machine (`schedule.py`)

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

## Cross-Harness Wire Contract (`adapters.py`)

| Event / Action | Google Antigravity Wire JSON | Claude Code Wire JSON | Gemini CLI Wire JSON |
|---|---|---|---|
| `PreToolUse` / `BeforeTool` Allow / No-op | `{"decision": "allow"}` | `{}` | `{}` |
| `PreToolUse` / `BeforeTool` Deny | `{"decision": "deny", "reason": "..."}` | `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "..."}}` | `{"decision": "deny", "reason": "..."}` |
| `PreToolUse` / `BeforeTool` Rewrite (`required_env` / worktree ports) | `{"decision": "allow", "overwrite": {"CommandLine": "..."}}` | `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow", "updatedInput": {"command": "...", ...}}}` | `{"decision": "allow", "hookSpecificOutput": {"hookEventName": "BeforeTool", "tool_input": {"command": "...", ...}}}` |
| `PreInvocation` / `UserPromptSubmit` / `BeforeAgent` Banner | `{"injectSteps": [{"systemMessage": {"systemMessage": "[HARNESS CLOCK] ..."}}]}` | `{"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": "[HARNESS CLOCK] ..."}}` | `{"hookSpecificOutput": {"hookEventName": "BeforeAgent", "additionalContext": "[HARNESS CLOCK] ..."}}` |
| `PostToolUse` / `AfterTool` / `BeforeToolSelection` | `{}` | `{}` | `{}` |
| `Stop` Block | `{"decision": "continue", "reason": "..."}` | `{"decision": "block", "reason": "..."}` | `{"decision": "deny", "reason": "..."}` |
| `Stop` Allow | `{}` | `{}` | `{}` |

## Transcript Resolution & Root-Prompt Protection (`adapters.py`, `shell_safety.py`)

`resolve_transcript_path(payload)` checks `agentTranscriptPath`, `transcriptPath`, `transcript_path`, and `agent_transcript_path` first, then falls back to `<brain_dir>/<conversationId|session_id>/.system_generated/logs/{transcript.jsonl, transcript_full.jsonl}` (honoring `GOVERNOR_BRAIN_DIR`, `EUTECTIC_BRAIN_DIR`, `MODEL_ROUTER_BRAIN_DIR`, or `~/.gemini/antigravity/brain`, while rejecting path traversal characters `/`, `\`, and `..`). In `check_solo_loop_breaker()`, line 0 JSON is parsed first so root user transcripts (`type == "USER_INPUT"`, `source == "USER_EXPLICIT"`, or non-sidechain Claude `user` rows without `<swarm_worker>`) always pass cleanly even when quoting swarm markers, while `step_index == 0 and type == "SYSTEM_MESSAGE"` or `isSidechain == true` transcripts are enforced as workers.

## Worktree Inheritance, Port Isolation & Ratchet State (`config.py`, `shell_safety.py`, `schedule.py`)

Walking upward from (1) edited target file parent, (2) `cwd`, and (3) `workspacePaths`, discovery stops at the first `.git` boundary. When `.git` is a linked worktree pointer file (`gitdir: ...`), `<main_repo>/.agents/harness.json` loads as the base layer and `<worktree>/.agents/harness.json` merges on top, keeping `workspace_root` bound to the active worktree. When `isolate_worktree_ports` is enabled in a linked worktree, `inject_required_env()` deterministically injects `COMPOSE_PROJECT_NAME=wt_<8hex>` and `GOVERNOR_WORKTREE_PORT_OFFSET` (`1000..8999`, derived from SHA-256 of the resolved worktree path) if absent. When `max_ratchet_discards > 0`, `record_ratchet_outcome()` persists consecutive discard counts in `.agents/state/ratchet_state.json`, and `check_ratchet_stall()` pauses heavy commands once the discard ceiling is reached until a `reset`/`keep` outcome or `[allow-ratchet]` turn override. Unknown keys and wrong-typed values (including booleans passed for numeric fields) never crash the hook; they retain safe defaults and emit structured `config_warnings` visible through `execution-governor explain`.
