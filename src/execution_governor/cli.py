"""Command-line interface and hook stdin/stdout entrypoint for `execution-governor`."""
from __future__ import annotations

import argparse
import contextlib
import importlib
import json
import math
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from execution_governor.adapters import ALLOW_ANTIGRAVITY, ALLOW_EMPTY, decide, explain_decision
from execution_governor.broker import (
    DEFAULT_GUARD_MODE,
    GUARD_MODES,
    reserve_adopt,
    reserve_run,
    reserve_status_summary,
    resolve_lease_dir,
)
from execution_governor.config import (
    HarnessConfig,
    discover_harness_config,
)
from execution_governor.preflight import compute_tree_digest, stamp_preflight
from execution_governor.schedule import (
    build_clock_banner,
    read_roadmap_clock,
    record_ratchet_outcome,
    reset_probe_loop_state,
    reset_roadmap_clock,
    utc_now,
)

VERSION = "0.2.3"

_USAGE_SUMMARY = """usage: execution-governor [--version] [--self-test] <command> [options]
       execution-governor  (reads hook JSON from stdin and writes decision JSON to stdout)

commands:
  reserve run <NAME> [options] -- <CMD...>   Run command under host CPU/RAM lease and RSS watchdog
  reserve adopt <NAME> [options] <PGID...>   Adopt running process groups into host lease and watchdog
  reserve status [--json]                    Show active host-singleton compute leases
  stamp-preflight [--root DIR] -- <CMD...>   Run preflight command and write SHA-256 digest receipt
  clock status [--root DIR] [--json]         Inspect immutable Dual-ETA roadmap clock state
  clock reset --original-eta <ISO> [opts]    Explicitly reset roadmap_clock.json original target
  record-ratchet --status <S> [opts]         Record keep/discard/reset outcome (--note/--reason; bridges to sibling stores)
  reset-probe-loop [--root DIR]              Reset repo-level cross-worker campaign probe loop state
  digest [--root DIR] [--glob PATTERN...]    Compute deterministic SHA-256 source-tree digest
  explain [options]                          Inspect decision, rule ID, wire response, and warnings
"""


def _resolve_root_and_cfg(raw_root: str | None) -> tuple[Path, HarnessConfig]:
    root = Path(raw_root).expanduser().resolve() if raw_root else Path.cwd().resolve()
    discovered = discover_harness_config(cwd=str(root))
    if discovered is not None and discovered.workspace_root is not None:
        return discovered.workspace_root, discovered
    return root, HarnessConfig(workspace_root=root)


def _cmd_reserve(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(
            "usage: execution-governor reserve {run|adopt|status} ...\n"
            "  run <NAME> [--cores N] [--limit-gib G] [--member-limit-mib M] "
            "[--guard-mode {live-rss,lifetime-peak-sum}] [--max-wait S] [--poll-seconds P] "
            "[--watchdog-poll-seconds W] [--reads R] [--allow-ratchet] [--root DIR] -- <CMD...>\n"
            "  adopt <NAME> [--cores N] [--limit-gib G] [--member-limit-mib M] "
            "[--guard-mode {live-rss,lifetime-peak-sum}] [--watchdog-poll-seconds W] "
            "[--root DIR] <PGID...>\n"
            "  status [--json] [--root DIR] [--lease-dir DIR]"
        )
        return 0

    sub = argv[0]
    rest = argv[1:]

    if sub == "status":
        parser = argparse.ArgumentParser(prog="execution-governor reserve status")
        parser.add_argument("--json", action="store_true", dest="as_json")
        parser.add_argument("--root", "--cwd", dest="root", default=None)
        parser.add_argument("--lease-dir", default=None)
        args = parser.parse_args(rest)
        lease_dir = Path(args.lease_dir).expanduser() if args.lease_dir else resolve_lease_dir()
        search_dir = Path(args.root).expanduser().resolve() if args.root else Path.cwd().resolve()
        cfg = discover_harness_config(cwd=str(search_dir)) or HarnessConfig(workspace_root=search_dir)
        summary = reserve_status_summary(lease_dir=lease_dir, cfg=cfg, reap=True)
        active_leases: list[dict[str, Any]] = summary["active_leases"]
        if args.as_json:
            print(json.dumps(summary, indent=2, sort_keys=True))
        else:
            print(
                f"Lease Dir: {summary['lease_dir']} | "
                f"Cores: {summary['used_cores']}/{summary['host_core_budget']} | "
                f"RAM: {summary['used_ram_gib']:.2f}/{summary['host_ram_budget_gib']:.2f} GiB"
            )
            if not active_leases:
                print("Active leases: none")
            else:
                for item in active_leases:
                    print(
                        f"  - {item['name']} (id={item['lease_id']}, pid={item['holder_pid']}, "
                        f"cores={item['cores']}, limit={float(item['limit_gib']):g} GiB, "
                        f"mode={item.get('guard_mode', DEFAULT_GUARD_MODE)}, "
                        f"pgids={item['covered_pgids']}, repo={item['repo_root']})"
                    )
        return 0

    if sub == "run":
        if "--" in rest:
            sep = rest.index("--")
            head = rest[:sep]
            child_cmd = rest[sep + 1 :]
        else:
            head = rest
            child_cmd = []
        parser = argparse.ArgumentParser(prog="execution-governor reserve run", allow_abbrev=False)
        parser.add_argument("name")
        parser.add_argument("--cores", type=int, default=None)
        parser.add_argument("--limit-gib", type=float, default=None)
        parser.add_argument("--member-limit-mib", type=float, default=None)
        parser.add_argument("--guard-mode", choices=GUARD_MODES, default=DEFAULT_GUARD_MODE)
        parser.add_argument("--max-wait", type=float, default=None)
        parser.add_argument("--poll-seconds", type=float, default=None)
        parser.add_argument("--watchdog-poll-seconds", type=float, default=0.2)
        parser.add_argument("--reads", type=int, default=4)
        parser.add_argument("--allow-ratchet", action="store_true")
        parser.add_argument("--root", default=None)
        parser.add_argument("--lease-dir", default=None)
        args = parser.parse_args(head)
        if not child_cmd:
            print("execution-governor reserve run: missing command after '--'", file=sys.stderr)
            return 2
        root, cfg = _resolve_root_and_cfg(args.root)
        opt_lease_dir: Path | None = Path(args.lease_dir).expanduser() if args.lease_dir else None
        return reserve_run(
            args.name,
            child_cmd,
            root=root,
            cfg=cfg,
            cores=args.cores,
            limit_gib=args.limit_gib,
            member_limit_mib=args.member_limit_mib,
            guard_mode=args.guard_mode,
            max_wait_s=args.max_wait,
            poll_seconds=args.poll_seconds,
            watchdog_poll_seconds=args.watchdog_poll_seconds,
            reads=args.reads,
            allow_ratchet=args.allow_ratchet,
            lease_dir=opt_lease_dir,
            log=lambda msg: print(msg, file=sys.stderr),
        )

    if sub == "adopt":
        parser = argparse.ArgumentParser(prog="execution-governor reserve adopt")
        parser.add_argument("name")
        parser.add_argument("--cores", type=int, default=None)
        parser.add_argument("--limit-gib", type=float, default=None)
        parser.add_argument("--member-limit-mib", type=float, default=None)
        parser.add_argument("--guard-mode", choices=GUARD_MODES, default=DEFAULT_GUARD_MODE)
        parser.add_argument("--watchdog-poll-seconds", type=float, default=0.2)
        parser.add_argument("--root", default=None)
        parser.add_argument("--lease-dir", default=None)
        parser.add_argument("pgids", nargs="+", type=int)
        args = parser.parse_args(rest)
        root, cfg = _resolve_root_and_cfg(args.root)
        adopt_lease_dir: Path | None = Path(args.lease_dir).expanduser() if args.lease_dir else None
        report = reserve_adopt(
            args.name,
            args.pgids,
            root=root,
            cfg=cfg,
            cores=args.cores,
            limit_gib=args.limit_gib,
            member_limit_mib=args.member_limit_mib,
            guard_mode=args.guard_mode,
            watchdog_poll_seconds=args.watchdog_poll_seconds,
            lease_dir=adopt_lease_dir,
            log=lambda msg: print(msg, file=sys.stderr),
        )
        return 3 if report.get("stopped") or report.get("failed") else 0

    print(f"execution-governor reserve: unknown subcommand {sub!r}", file=sys.stderr)
    return 2


def _cmd_stamp_preflight(argv: list[str]) -> int:
    if "--" in argv:
        sep = argv.index("--")
        head = argv[:sep]
        child_cmd = argv[sep + 1 :]
    else:
        head = argv
        child_cmd = []
    parser = argparse.ArgumentParser(prog="execution-governor stamp-preflight")
    parser.add_argument("--root", default=None)
    parser.add_argument("cmd", nargs="*")
    args = parser.parse_args(head)
    final_cmd = child_cmd if child_cmd else list(args.cmd)
    if not final_cmd:
        print("execution-governor stamp-preflight: command is required after '--'", file=sys.stderr)
        return 2
    root, cfg = _resolve_root_and_cfg(args.root)
    rc, receipt = stamp_preflight(final_cmd, root, cfg)
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return rc


def _cmd_clock(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(
            "usage: execution-governor clock {status|reset} ...\n"
            "  status [--root DIR] [--json]\n"
            "  reset --original-eta <ISO> [--budget-minutes N] [--campaign-id ID] [--root DIR]"
        )
        return 0
    sub = argv[0]
    rest = argv[1:]
    if sub == "status":
        parser = argparse.ArgumentParser(prog="execution-governor clock status")
        parser.add_argument("--root", default=None)
        parser.add_argument("--json", action="store_true", dest="as_json")
        args = parser.parse_args(rest)
        root, _ = _resolve_root_and_cfg(args.root)
        clock = read_roadmap_clock(root)
        banner = build_clock_banner(root, utc_now())
        if args.as_json:
            print(json.dumps({"root": str(root), "clock": clock, "banner": banner}, indent=2, sort_keys=True))
        elif banner:
            print(banner)
        else:
            print(f"No active roadmap clock at {root}")
        return 0
    if sub == "reset":
        parser = argparse.ArgumentParser(prog="execution-governor clock reset")
        parser.add_argument("--original-eta", required=True)
        parser.add_argument("--budget-minutes", type=int, default=None)
        parser.add_argument("--campaign-id", default="campaign")
        parser.add_argument("--root", default=None)
        args = parser.parse_args(rest)
        root, _ = _resolve_root_and_cfg(args.root)
        try:
            rec = reset_roadmap_clock(
                root,
                original_eta_utc=args.original_eta,
                budget_minutes=args.budget_minutes,
                campaign_id=args.campaign_id,
            )
        except ValueError as exc:
            print(f"execution-governor clock reset: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(rec, indent=2, sort_keys=True))
        return 0

    print(f"execution-governor clock: unknown subcommand {sub!r}", file=sys.stderr)
    return 2


_BRIDGE_OUTCOME_STATUSES: tuple[str, ...] = ("keep", "discard")
_CURRICULUM_SCOPE_ID: str = "execution-governor:ratchet"
_CURRICULUM_VERIFIER_ID: str = "execution-governor:record-ratchet"
_DEFAULT_TRIAL_LEDGER: str = ".agents/state/epistemic_trials.jsonl"

try:  # POSIX advisory locking shared with `epistemic-hooks` trial ledger writers.
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    _fcntl = None  # type: ignore[assignment]


def _resolve_trial_ledger_path(root: Path) -> Path:
    """Resolve the `epistemic-hooks` trial ledger path, honoring its config when installed."""
    rel = _DEFAULT_TRIAL_LEDGER
    shared_root: Path | None = None
    try:
        cfg_mod = importlib.import_module("epistemic_hooks.config")
        conf = cfg_mod.load_config(cwd=str(root))
        raw = str(conf.trial_ledger_path).strip()
        if raw:
            rel = raw
        shared_root = cfg_mod.resolve_shared_state_root(str(root))
    except Exception:
        shared_root = None
    cand = Path(rel)
    if cand.is_absolute():
        return cand
    return (shared_root if shared_root is not None else root) / cand


def _label_latest_unlabeled_trial(ledger: Path, status: str, note: str) -> bool:
    """Atomically label the newest unlabeled ledger row; no-op when absent or already labeled."""
    if not ledger.is_file():
        return False
    lock_path = ledger.parent / f".{ledger.name}.lock"
    with lock_path.open("a+b") as lock_fh:
        if _fcntl is not None:
            _fcntl.flock(lock_fh.fileno(), _fcntl.LOCK_EX)
        try:
            lines = ledger.read_bytes().splitlines(keepends=True)
            target_idx = -1
            target_row: dict[str, Any] = {}
            for idx in range(len(lines) - 1, -1, -1):
                stripped = lines[idx].strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped.decode("utf-8", errors="replace"))
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    target_idx, target_row = idx, obj
                    break
            if target_idx < 0:
                return False
            current = target_row.get("status")
            if current is not None and not (isinstance(current, str) and not current.strip()):
                return False
            target_row["status"] = status
            if note:
                target_row["note"] = note
            ending = b"\n" if lines[target_idx].endswith(b"\n") else b""
            lines[target_idx] = json.dumps(target_row, separators=(",", ":")).encode("utf-8") + ending
            mode = ledger.stat().st_mode & 0o777
            fd, tmp_name = tempfile.mkstemp(dir=str(ledger.parent), prefix=".epistemic_trials_label_")
            try:
                with os.fdopen(fd, "wb") as tmp_fh:
                    tmp_fh.write(b"".join(lines))
                    tmp_fh.flush()
                    os.fsync(tmp_fh.fileno())
                os.chmod(tmp_name, mode)
                os.replace(tmp_name, ledger)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_name)
                raise
            return True
        finally:
            if _fcntl is not None:
                _fcntl.flock(lock_fh.fileno(), _fcntl.LOCK_UN)


def _record_null_memory(root: Path, status: str, metric: float | None, note: str) -> bool:
    """Record a falsified `discard` into the `epistemic-hooks` loop `null_memory` via its public API.

    Only fires when exactly one fit-consumed, unfinished case is open and the observed
    loss (`--metric`) does not clear that case's hurdle, so the loop's own outcome
    classification agrees with the recorded ratchet status.
    """
    if status != "discard" or not note or metric is None or not math.isfinite(metric):
        return False
    loop_mod = importlib.import_module("epistemic_hooks.scientific_loop")
    store_mod = importlib.import_module("epistemic_hooks._state_store")
    snap = store_mod.read_state(
        root, env_var="EPISTEMIC_LOOP_DIR", subdir="loop", filename="loop_store.json"
    )
    cases = snap.get("cases") if isinstance(snap, dict) else None
    if not isinstance(cases, dict):
        return False
    active: list[tuple[str, dict[str, Any]]] = []
    for case_id, case in cases.items():
        gate = case.get("fit_gate") if isinstance(case, dict) else None
        if (
            isinstance(case, dict)
            and case.get("trial") is None
            and isinstance(case.get("spec"), dict)
            and isinstance(gate, dict)
            and gate.get("consumed") is True
        ):
            active.append((str(case_id), case))
    if len(active) != 1:
        return False
    case_id, case = active[0]
    baseline = float(case["baseline_loss"])
    hurdle = float(case["hurdle"])
    improvement = (baseline - metric) if case.get("lower_is_better", True) else (metric - baseline)
    if improvement >= hurdle if hurdle > 0.0 else improvement > 0.0:
        return False
    loop_mod.finish_trial(
        root, case_id, split=str(case["split"]), metric=str(case["metric"]), loss=metric, notes=note
    )
    return True


def _record_curriculum_outcome(root: Path, status: str, metric: float | None, note: str, ts_str: str) -> bool:
    """Journal a verified ratchet outcome as a sealed/ingested wave in `eutectic`'s CurriculumStore."""
    if status not in _BRIDGE_OUTCOME_STATUSES or not note:
        return False
    store_mod = importlib.import_module("eutectic.store")
    store = store_mod.CurriculumStore(root)
    snap = store.read_snapshot()
    waves = snap.get("waves")
    scope = waves.get(_CURRICULUM_SCOPE_ID) if isinstance(waves, dict) else None
    journal = scope.get("journal") if isinstance(scope, dict) else None
    wave_index = len(journal) if isinstance(journal, list) else 0
    proposal: dict[str, Any] = {
        "kind": "ratchet_outcome",
        "status": status,
        "metric": metric if metric is not None and math.isfinite(metric) else None,
        "note": note,
        "recorded_at_utc": ts_str,
    }
    seal = store.seal_wave(_CURRICULUM_SCOPE_ID, wave_index, [proposal])
    store.ingest_verified_wave(
        _CURRICULUM_SCOPE_ID, seal, [{"accepted": status == "keep"}], _CURRICULUM_VERIFIER_ID
    )
    # Rejected waves are not admitted, so persist keep AND discard as labeled lessons for cross-session memory.
    record_lessons = getattr(store, "record_lessons", None)
    if callable(record_lessons):
        record_lessons([{"status": status, "note": note, "ts": ts_str, "metric": metric, "source": "execution-governor"}])
    return True


def _run_bridge_step(step: Any, *args: Any) -> bool:
    """Run one optional bridge step; any failure (missing sibling package, corrupt state) is swallowed."""
    try:
        return bool(step(*args))
    except Exception:
        return False


def apply_ratchet_outcome_bridge(
    root: Path, status: str, metric: float | None, note: str, ts_str: str
) -> dict[str, bool]:
    """Propagate a recorded `keep`/`discard` outcome to optional sibling stores (fail-open per step)."""
    summary = {"trial_labeled": False, "null_memory_recorded": False, "curriculum_recorded": False}
    if status not in _BRIDGE_OUTCOME_STATUSES:
        return summary
    note_text = note.strip()
    ledger = _resolve_trial_ledger_path(root)
    summary["trial_labeled"] = _run_bridge_step(_label_latest_unlabeled_trial, ledger, status, note_text)
    summary["null_memory_recorded"] = _run_bridge_step(_record_null_memory, root, status, metric, note_text)
    summary["curriculum_recorded"] = _run_bridge_step(
        _record_curriculum_outcome, root, status, metric, note_text, ts_str
    )
    return summary


def _cmd_record_ratchet(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="execution-governor record-ratchet", allow_abbrev=False)
    parser.add_argument("--status", required=True, choices=("keep", "discard", "reset", "infra", "typo"))
    parser.add_argument("--metric", type=float, default=None)
    parser.add_argument("--note", "--reason", dest="note", default="")
    parser.add_argument("--json", action="store_true", help="accepted for compatibility; output is always JSON")
    parser.add_argument("--cwd", "--root", dest="cwd", default=None)
    args = parser.parse_args(argv)
    root, cfg = _resolve_root_and_cfg(args.cwd)
    try:
        rec = record_ratchet_outcome(root, args.status, metric=args.metric, note=args.note, cfg=cfg)
    except ValueError as exc:
        print(f"execution-governor record-ratchet: {exc}", file=sys.stderr)
        return 2
    out = dict(rec)
    out["bridge_summary"] = apply_ratchet_outcome_bridge(
        root, str(rec.get("last_status", "")), args.metric, args.note, str(rec.get("updated_at_utc", ""))
    )
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def _cmd_reset_probe_loop(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="execution-governor reset-probe-loop", allow_abbrev=False)
    parser.add_argument("--root", "--cwd", dest="root", default=None)
    parser.add_argument("--reason", default="cli_reset")
    args = parser.parse_args(argv)
    root, cfg = _resolve_root_and_cfg(args.root)
    rec = reset_probe_loop_state(root, cfg, reason=args.reason)
    print(json.dumps(rec, indent=2, sort_keys=True))
    return 0


def _cmd_digest(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="execution-governor digest")
    parser.add_argument("--root", default=None)
    parser.add_argument("--glob", action="append", dest="globs", default=None)
    args = parser.parse_args(argv)
    root, cfg = _resolve_root_and_cfg(args.root)
    globs = tuple(args.globs) if args.globs else cfg.watched_source_globs
    print(compute_tree_digest(root, globs))
    return 0


def _cmd_explain(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="execution-governor explain")
    parser.add_argument(
        "--harness",
        choices=("antigravity", "claude-code", "gemini-cli"),
        default="antigravity",
    )
    parser.add_argument(
        "--event",
        choices=(
            "PreToolUse",
            "PostToolUse",
            "PreInvocation",
            "UserPromptSubmit",
            "Stop",
            "BeforeTool",
            "AfterTool",
            "BeforeToolSelection",
        ),
        default="PreToolUse",
    )
    parser.add_argument("--tool", default="")
    parser.add_argument("--command", default="")
    parser.add_argument("--path", default="")
    parser.add_argument("--content", default="")
    parser.add_argument("--cwd", default=str(Path.cwd()))
    parser.add_argument("--last-user-input", default="")
    parser.add_argument("--last-assistant-message", default="")
    parser.add_argument("--platform", default="")
    parser.add_argument("--payload-file", default=None)
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)

    if args.payload_file:
        payload = json.loads(Path(args.payload_file).read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            print("execution-governor explain: payload file must contain a JSON object", file=sys.stderr)
            return 2
    else:
        tool = args.tool
        if not tool and args.command:
            if args.harness == "claude-code":
                tool = "Bash"
            elif args.harness == "gemini-cli":
                tool = "run_shell_command"
            else:
                tool = "run_command"
        elif not tool and args.path:
            tool = "Write" if args.harness == "claude-code" else "write_file"

        if args.harness in ("claude-code", "gemini-cli"):
            tool_input: dict[str, Any] = {}
            if args.command:
                tool_input["command"] = args.command
            if args.path:
                tool_input["file_path"] = args.path
            if args.content:
                tool_input["content"] = args.content
            if args.harness == "gemini-cli":
                event_map = {
                    "PreToolUse": "BeforeTool",
                    "PostToolUse": "AfterTool",
                    "PreInvocation": "BeforeAgent",
                    "UserPromptSubmit": "BeforeAgent",
                    "Stop": "AfterAgent",
                }
                hook_ev = event_map.get(args.event, args.event)
            else:
                hook_ev = "UserPromptSubmit" if args.event == "PreInvocation" else args.event
            payload = {
                "hook_event_name": hook_ev,
                "cwd": args.cwd,
                "last_user_input": args.last_user_input,
                "last_assistant_message": args.last_assistant_message,
            }
            if tool:
                payload["tool_name"] = tool
                payload["tool_input"] = tool_input
        else:
            tc_args: dict[str, Any] = {}
            if args.command:
                tc_args["CommandLine"] = args.command
            if args.path:
                tc_args["Path"] = args.path
            if args.content:
                tc_args["Content"] = args.content
            payload = {
                "hookEventName": "PreInvocation" if args.event == "UserPromptSubmit" else args.event,
                "cwd": args.cwd,
                "lastUserInput": args.last_user_input,
                "lastAssistantMessage": args.last_assistant_message,
            }
            if tool:
                payload["toolCall"] = {"name": tool, "args": tc_args}

    decision = explain_decision(payload, platform_override=args.platform)
    indent = 2 if args.pretty else None
    print(json.dumps(decision.to_dict(), indent=indent, sort_keys=True))
    return 0


def _run_self_test() -> int:
    noop = decide(
        {
            "hookEventName": "PreToolUse",
            "cwd": "/nonexistent_execution_governor_self_test_dir",
            "toolCall": {"name": "run_command", "args": {"CommandLine": "echo ok"}},
        }
    )
    blocked_repl = explain_decision(
        {
            "hookEventName": "PreToolUse",
            "cwd": "/nonexistent_execution_governor_self_test_dir",
            "toolCall": {"name": "run_command", "args": {"CommandLine": "python3"}},
        }
    )
    ok = noop == {"decision": "allow"} and blocked_repl.rule_id == "shell.interactive_repl_denied"
    print(
        json.dumps(
            {
                "status": "ok" if ok else "failed",
                "version": VERSION,
                "noop": noop,
                "repl_guard_rule": blocked_repl.rule_id,
            },
            sort_keys=True,
        )
    )
    return 0 if ok else 1


def _run_hook_stdin() -> int:
    raw = ""
    try:
        raw = sys.stdin.read()
        parsed = json.loads(raw) if raw.strip() else {}
        out = decide(parsed if isinstance(parsed, dict) else {})
    except Exception:
        is_empty_failopen = (
            '"PostToolUse"' in raw
            or '"Stop"' in raw
            or '"PreInvocation"' in raw
            or '"UserPromptSubmit"' in raw
            or '"BeforeTool"' in raw
            or '"AfterTool"' in raw
            or '"BeforeToolSelection"' in raw
            or '"hook_event_name"' in raw
            or '"tool_name"' in raw
        )
        out = ALLOW_EMPTY if is_empty_failopen else ALLOW_ANTIGRAVITY
    print(json.dumps(out))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Unified CLI and hook stdin/stdout entrypoint."""
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list:
        return _run_hook_stdin()

    first = args_list[0]
    if first in ("-h", "--help"):
        print(_USAGE_SUMMARY, end="")
        return 0
    if first == "--version":
        print(f"execution-governor {VERSION}")
        return 0
    if first == "--self-test":
        return _run_self_test()
    if first == "reserve":
        return _cmd_reserve(args_list[1:])
    if first == "stamp-preflight":
        return _cmd_stamp_preflight(args_list[1:])
    if first == "clock":
        return _cmd_clock(args_list[1:])
    if first == "record-ratchet":
        return _cmd_record_ratchet(args_list[1:])
    if first == "reset-probe-loop":
        return _cmd_reset_probe_loop(args_list[1:])
    if first == "digest":
        return _cmd_digest(args_list[1:])
    if first == "explain":
        return _cmd_explain(args_list[1:])

    print(f"execution-governor: unknown argument {first!r}\n{_USAGE_SUMMARY}", file=sys.stderr)
    return 2
