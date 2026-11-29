# Execution Governor Architecture

`execution-governor` is a pure-stdlib (`Python >= 3.9`, `0` external dependencies, `0` LLM tokens) physical-execution control plane for **Google Antigravity** and **Claude Code**. It prevents long-running multi-agent compute sessions from deadlocking shells, thrashing host RAM across parallel repositories, running stale unverified code, deleting protected artifacts, or masking schedule slip.

## Module Topology

```text
src/execution_governor/
├── config.py        # 21-key HarnessConfig validation, fast os.path upward discovery, worktree inheritance, hardware caps
├── broker.py        # Host-singleton CPU/RAM lease store (host_leases.json), cross-platform flock/msvcrt, RSS watchdog, Stop guard
├── preflight.py     # Deterministic SHA-256 tree digest, dirty-tree PreToolUse gate, atomic stamp-preflight CLI
├── schedule.py      # Immutable Dual-ETA roadmap_clock.json, canary receipts, wall-clock ceiling, swarm_budget.json cutoffs
├── shell_safety.py  # Universal shell hang blockers, artifact protection, outcome-sweep & solo-loop breakers, required_env injection
├── adapters.py      # Cross-harness wire normalization (Antigravity & Claude Code), GovernorDecision, unified decide()/explain_decision()
└── cli.py           # Hook stdin/stdout mode + reserve, stamp-preflight, clock, digest, explain, --self-test
```

## Control-Plane Execution Flow

```mermaid
flowchart TD
    IN["Hook JSON Event (stdin)\nAntigravity or Claude Code"] --> AD["adapters.py\nSchema Detection & Config Discovery"]
    AD --> HANG["Universal Shell Hang Guard\nshell_safety.py (active even w/o config)"]
    HANG -- "Hazard Found" --> DENY["Deny Wire Decision\n(decision: deny / permissionDecision: deny)"]
    HANG -- "Safe" --> CFG{"`.agents/harness.json`\nfound (or worktree main repo)?"}
    CFG -- "No (< 0.5 ms warm)" --> NOOP["Fast No-Op Allow"]
    CFG -- "Yes" --> EV{"Lifecycle Event"}

    EV -- "PreInvocation / UserPromptSubmit" --> CLK["schedule.py\nInject [HARNESS CLOCK] Banner"]
    EV -- "PreToolUse (Edit)" --> ED["Spec Unmeasured Table +\nrmtree in finally/protected dir"]
    EV -- "PreToolUse (Command)" --> CMD["Force Flags -> Protected Dir Delete ->\nOutcome Sweep -> Swarm Budget ->\nSolo Loop -> Preflight Digest ->\nCanary Wall Ceiling -> required_env"]
    EV -- "PostToolUse" --> POST["Stamp Immutable Clock &\nRecord Canary Receipt"]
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

| Event / Action | Google Antigravity Wire JSON | Claude Code Wire JSON |
|---|---|---|
| `PreToolUse` Allow / No-op | `{"decision": "allow"}` | `{}` |
| `PreToolUse` Deny | `{"decision": "deny", "reason": "..."}` | `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "..."}}` |
| `PreToolUse` Rewrite (`required_env`) | `{"decision": "allow", "overwrite": {"CommandLine": "..."}}` | `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow", "updatedInput": {"command": "...", ...}}}` |
| `PreInvocation` / `UserPromptSubmit` Banner | `{"injectSteps": [{"systemMessage": {"systemMessage": "[HARNESS CLOCK] ..."}}]}` | `{"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": "[HARNESS CLOCK] ..."}}` |
| `PostToolUse` | `{}` | `{}` |
| `Stop` Block | `{"decision": "continue", "reason": "..."}` | `{"decision": "block", "reason": "..."}` |
| `Stop` Allow | `{}` | `{}` |

## Worktree Inheritance & Config Validation (`config.py`)

Walking upward from (1) edited target file parent, (2) `cwd`, and (3) `workspacePaths`, discovery stops at the first `.git` boundary. When `.git` is a linked worktree pointer file (`gitdir: ...`), `<main_repo>/.agents/harness.json` loads as the base layer and `<worktree>/.agents/harness.json` merges on top, keeping `workspace_root` bound to the active worktree. Unknown keys and wrong-typed values (including booleans passed for numeric fields) never crash the hook; they retain safe defaults and emit structured `config_warnings` visible through `execution-governor explain`.
