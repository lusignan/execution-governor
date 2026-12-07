"""Cross-harness lifecycle adapters (Google Antigravity, Claude Code & Gemini CLI) and decision engine."""
from __future__ import annotations

import datetime as dt
import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from execution_governor.broker import check_uncovered_heavy_processes
from execution_governor.config import discover_harness_config
from execution_governor.preflight import check_preflight_gate, matches_heavy_command
from execution_governor.schedule import (
    build_clock_banner,
    check_canary_wall_clock,
    check_ratchet_stall,
    check_swarm_budget,
    check_unmeasured_spec_table,
    check_unreported_slip,
    is_spec_or_charter_path,
    record_canary_receipt,
    record_inflight_cmd,
    script_key_from_cmd,
    stamp_roadmap_clock,
    utc_now,
)
from execution_governor.shell_safety import (
    check_forbid_force_flags,
    check_inline_outcome_sweep,
    check_protected_dir_delete_cmd,
    check_protected_dir_delete_edit,
    check_shell_hang_hazards,
    check_solo_loop_breaker,
    check_unleased_heavy_command,
    check_unredirected_heavy_stdout,
    inject_required_env,
)

ALLOW_ANTIGRAVITY: dict[str, Any] = {"decision": "allow"}
ALLOW_EMPTY: dict[str, Any] = {}

GEMINI_CLI_EVENTS: frozenset[str] = frozenset(
    {"BeforeTool", "AfterTool", "BeforeToolSelection", "BeforeAgent", "AfterAgent"}
)
COMMAND_TOOLS: frozenset[str] = frozenset({"run_command", "execute_command", "Bash", "run_shell_command"})
EDIT_TOOLS: frozenset[str] = frozenset(
    {
        "edit_file",
        "write_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "Edit",
        "Write",
        "MultiEdit",
        "replace",
    }
)


@dataclass(frozen=True)
class GovernorDecision:
    """Structured audit record for a single hook evaluation."""

    harness: str
    event: str
    action: str
    rule_id: str
    reason: str = ""
    wire_response: dict[str, Any] = field(default_factory=dict)
    workspace_root: str | None = None
    config_warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "harness": self.harness,
            "event": self.event,
            "action": self.action,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "wire_response": self.wire_response,
            "workspace_root": self.workspace_root,
            "config_warnings": list(self.config_warnings),
        }


def resolve_transcript_path(payload: Mapping[str, Any]) -> str:
    """Resolve transcript JSONL path from payload keys or Antigravity brain directory fallback."""
    first_nonempty = ""
    for key in ("agentTranscriptPath", "transcriptPath", "transcript_path", "agent_transcript_path"):
        raw = payload.get(key)
        if isinstance(raw, str) and raw.strip():
            cleaned = raw.strip()
            if not first_nonempty:
                first_nonempty = cleaned
            if Path(cleaned).expanduser().is_file():
                return cleaned

    conv_id = ""
    for key in ("conversationId", "conversation_id", "session_id", "sessionId"):
        raw = payload.get(key)
        if isinstance(raw, str) and raw.strip():
            conv_id = raw.strip()
            break

    if (
        conv_id
        and conv_id not in (".", "..")
        and "/" not in conv_id
        and "\\" not in conv_id
        and ".." not in conv_id
        and "\x00" not in conv_id
    ):
        brain_env = (
            os.environ.get("GOVERNOR_BRAIN_DIR")
            or os.environ.get("EUTECTIC_BRAIN_DIR")
            or os.environ.get("MODEL_ROUTER_BRAIN_DIR")
            or ""
        ).strip()
        brain_dir = (
            Path(brain_env).expanduser()
            if brain_env
            else (Path.home() / ".gemini" / "antigravity" / "brain")
        )
        logs_dir = brain_dir / conv_id / ".system_generated" / "logs"
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            cand = logs_dir / fname
            if cand.is_file():
                return str(cand)

    return first_nonempty


def detect_harness(payload: dict[str, Any]) -> str:
    """Detect whether `payload` follows Google Antigravity, Claude Code, or Gemini CLI hook schema."""
    raw_event = str(payload.get("hook_event_name") or payload.get("hookEventName") or "").strip()
    if raw_event in GEMINI_CLI_EVENTS:
        return "gemini-cli"
    if (
        "toolCall" in payload
        or "hookEventName" in payload
        or "workspacePaths" in payload
        or "continuationActive" in payload
        or "lastUserInput" in payload
    ):
        return "antigravity"
    if (
        "tool_name" in payload
        or "hook_event_name" in payload
        or "tool_input" in payload
        or "stop_hook_active" in payload
    ):
        return "claude-code"
    return "antigravity"


def _noop_response(harness: str, event_name: str) -> dict[str, Any]:
    if harness == "antigravity" and event_name == "PreToolUse":
        return dict(ALLOW_ANTIGRAVITY)
    return dict(ALLOW_EMPTY)


def _deny_response(harness: str, reason: str) -> dict[str, Any]:
    if harness == "claude-code":
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
    return {"decision": "deny", "reason": reason}


def _stop_block_response(harness: str, reason: str) -> dict[str, Any]:
    if harness == "claude-code":
        return {"decision": "block", "reason": reason}
    if harness == "gemini-cli":
        return {"decision": "deny", "reason": reason}
    return {"decision": "continue", "reason": reason}


def _context_inject_response(harness: str, msg: str) -> dict[str, Any]:
    if harness == "claude-code":
        return {
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": msg,
            }
        }
    if harness == "gemini-cli":
        return {
            "hookSpecificOutput": {
                "hookEventName": "BeforeAgent",
                "additionalContext": msg,
            }
        }
    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}


def _extract_tool_info(payload: dict[str, Any], harness: str) -> tuple[str, dict[str, Any], str]:
    if harness in ("claude-code", "gemini-cli") and (
        "tool_name" in payload or "tool_input" in payload or "toolCall" not in payload
    ):
        t_name = str(payload.get("tool_name") or "").strip()
        raw_inp = payload.get("tool_input")
        if isinstance(raw_inp, str):
            try:
                raw_inp = json.loads(raw_inp)
            except ValueError:
                raw_inp = {}
        args = raw_inp if isinstance(raw_inp, dict) else {}
        call_id = str(payload.get("tool_use_id") or payload.get("tool_call_id") or payload.get("call_id") or "")
        return t_name, args, call_id

    tc = payload.get("toolCall")
    if not isinstance(tc, dict):
        return "", {}, ""
    t_name = str(tc.get("name") or "").strip()
    raw_args = tc.get("args")
    if isinstance(raw_args, str):
        try:
            raw_args = json.loads(raw_args)
        except ValueError:
            raw_args = {}
    args = raw_args if isinstance(raw_args, dict) else {}
    call_id = str(tc.get("id") or "")
    return t_name, args, call_id


def _extract_target_path(args: dict[str, Any]) -> str:
    for key in ("Path", "TargetFile", "file_path", "path"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _extract_cmd_and_key(args: dict[str, Any], harness: str) -> tuple[str, str]:
    for key in ("CommandLine", "command", "cmd"):
        val = args.get(key)
        if isinstance(val, str):
            return val, key
    return "", ("command" if harness in ("claude-code", "gemini-cli") else "CommandLine")


def _extract_written_text(tool_name: str, args: dict[str, Any]) -> str:
    if tool_name in ("write_file", "write_to_file", "Write"):
        for k in ("Content", "CodeContent", "content"):
            if isinstance(args.get(k), str):
                return str(args[k])
        return ""
    if tool_name in ("edit_file", "Edit", "replace"):
        for k in ("Replacement", "new_string", "content"):
            if isinstance(args.get(k), str):
                return str(args[k])
        return ""
    if tool_name == "replace_file_content":
        for k in ("ReplacementContent", "new_string"):
            if isinstance(args.get(k), str):
                return str(args[k])
        return ""
    if tool_name in ("multi_replace_file_content", "MultiEdit"):
        chunks = args.get("ReplacementChunks") or args.get("edits") or []
        parts: list[str] = []
        if isinstance(chunks, list):
            for chunk in chunks:
                if isinstance(chunk, dict):
                    val = (
                        chunk.get("ReplacementContent")
                        if "ReplacementContent" in chunk
                        else chunk.get("new_string")
                    )
                    if isinstance(val, str):
                        parts.append(val)
        return "\n".join(parts)
    return ""


def explain_decision(
    payload: dict[str, Any],
    *,
    now: dt.datetime | float | None = None,
    lease_dir: Path | None = None,
    platform_override: str = "",
    procs: list[tuple[int, int, int, str]] | None = None,
    footprint_fn: Callable[[int], tuple[int, int] | None] | None = None,
) -> GovernorDecision:
    """Evaluate a lifecycle hook payload and return a full `GovernorDecision`."""
    harness = detect_harness(payload)
    raw_event = str(payload.get("hookEventName") or payload.get("hook_event_name") or "PreToolUse").strip()
    if raw_event in ("UserPromptSubmit", "BeforeAgent"):
        norm_event = "PreInvocation"
    elif raw_event == "BeforeTool":
        norm_event = "PreToolUse"
    elif raw_event == "AfterTool":
        norm_event = "PostToolUse"
    elif raw_event == "AfterAgent":
        norm_event = "Stop"
    else:
        norm_event = raw_event

    tool_name, args, call_id = _extract_tool_info(payload, harness)
    target_path = _extract_target_path(args) if tool_name in EDIT_TOOLS else ""
    cwd = str(payload.get("cwd") or "").strip()
    raw_wps = payload.get("workspacePaths")
    workspace_paths = [wp for wp in raw_wps if isinstance(wp, str)] if isinstance(raw_wps, list) else []

    cfg = discover_harness_config(
        target_path=target_path,
        cwd=cwd,
        workspace_paths=workspace_paths,
    )
    root = cfg.workspace_root if cfg is not None else None
    root_str = str(root) if root is not None else None
    warnings = cfg.config_warnings if cfg is not None else ()

    # Universal shell hang blockers operate even without `.agents/harness.json`.
    if norm_event == "PreToolUse" and tool_name in COMMAND_TOOLS:
        hang_enabled = True if cfg is None else cfg.enable_global_shell_hang_guard
        cmd, _ = _extract_cmd_and_key(args, harness)
        if hang_enabled and cmd.strip():
            hazard = check_shell_hang_hazards(cmd, platform_override=platform_override)
            if hazard is not None:
                rule_id, reason = hazard
                return GovernorDecision(
                    harness=harness,
                    event=norm_event,
                    action="deny",
                    rule_id=rule_id,
                    reason=reason,
                    wire_response=_deny_response(harness, reason),
                    workspace_root=root_str,
                    config_warnings=warnings,
                )

    if cfg is None or root is None:
        return GovernorDecision(
            harness=harness,
            event=norm_event,
            action="noop",
            rule_id="noop.no_config",
            wire_response=_noop_response(harness, norm_event),
        )

    now_dt = utc_now(now)
    last_user_input = str(payload.get("lastUserInput") or payload.get("last_user_input") or "")
    transcript_path = resolve_transcript_path(payload)

    if norm_event == "PreInvocation":
        banner = build_clock_banner(root, now_dt)
        if banner is None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="noop",
                rule_id="schedule.no_active_clock",
                wire_response=dict(ALLOW_EMPTY),
                workspace_root=root_str,
                config_warnings=warnings,
            )
        return GovernorDecision(
            harness=harness,
            event=norm_event,
            action="inject_context",
            rule_id="schedule.clock_injected",
            reason=banner,
            wire_response=_context_inject_response(harness, banner),
            workspace_root=root_str,
            config_warnings=warnings,
        )

    if norm_event == "Stop":
        if payload.get("continuationActive") or payload.get("stop_hook_active"):
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="noop",
                rule_id="stop.continuation_active",
                wire_response=dict(ALLOW_EMPTY),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        lease_reason = check_uncovered_heavy_processes(
            root,
            cfg,
            lease_dir=lease_dir,
            procs=procs,
            footprint_fn=footprint_fn,
        )
        if lease_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="block_stop",
                rule_id="lease.uncovered_heavy_process",
                reason=lease_reason,
                wire_response=_stop_block_response(harness, lease_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        slip_reason = check_unreported_slip(payload, root, now_dt, transcript_path=transcript_path)
        if slip_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="block_stop",
                rule_id="schedule.unreported_slip_denied",
                reason=slip_reason,
                wire_response=_stop_block_response(harness, slip_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        return GovernorDecision(
            harness=harness,
            event=norm_event,
            action="allow",
            rule_id="stop.passed",
            wire_response=dict(ALLOW_EMPTY),
            workspace_root=root_str,
            config_warnings=warnings,
        )

    if norm_event == "PostToolUse":
        if tool_name in EDIT_TOOLS:
            if target_path and is_spec_or_charter_path(target_path):
                text = _extract_written_text(tool_name, args)
                stamp_roadmap_clock(root, cfg, Path(target_path).stem, text, last_user_input, now_dt)
        elif tool_name in COMMAND_TOOLS:
            cmd, _ = _extract_cmd_and_key(args, harness)
            if cmd.strip():
                record_canary_receipt(
                    root,
                    cfg,
                    payload,
                    call_id,
                    cmd,
                    now_dt,
                    transcript_path=transcript_path,
                )
                if matches_heavy_command(cmd, cfg):
                    hint = script_key_from_cmd(cmd) or "heavy_campaign"
                    stamp_roadmap_clock(root, cfg, hint, "", last_user_input, now_dt)
        return GovernorDecision(
            harness=harness,
            event=norm_event,
            action="noop",
            rule_id="post_tool.recorded",
            wire_response=dict(ALLOW_EMPTY),
            workspace_root=root_str,
            config_warnings=warnings,
        )

    if norm_event != "PreToolUse":
        return GovernorDecision(
            harness=harness,
            event=norm_event,
            action="noop",
            rule_id="noop.unsupported_event",
            wire_response=_noop_response(harness, norm_event),
            workspace_root=root_str,
            config_warnings=warnings,
        )

    if tool_name in EDIT_TOOLS:
        written = _extract_written_text(tool_name, args)

        spec_reason = check_unmeasured_spec_table(target_path, written, last_user_input, root=root)
        if spec_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id="schedule.unmeasured_estimate_denied",
                reason=spec_reason,
                wire_response=_deny_response(harness, spec_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        rmtree_reason = check_protected_dir_delete_edit(target_path, written, root, cfg, last_user_input)
        if rmtree_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id="artifact.protected_dir_delete_denied",
                reason=rmtree_reason,
                wire_response=_deny_response(harness, rmtree_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        return GovernorDecision(
            harness=harness,
            event=norm_event,
            action="allow",
            rule_id="allow.edit_passed",
            wire_response=_noop_response(harness, norm_event),
            workspace_root=root_str,
            config_warnings=warnings,
        )

    if tool_name in COMMAND_TOOLS:
        cmd, cmd_key = _extract_cmd_and_key(args, harness)
        if not cmd.strip():
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="allow",
                rule_id="allow.empty_command",
                wire_response=_noop_response(harness, norm_event),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        force_reason = check_forbid_force_flags(cmd, cfg, last_user_input)
        if force_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id="artifact.force_flag_denied",
                reason=force_reason,
                wire_response=_deny_response(harness, force_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        rm_reason = check_protected_dir_delete_cmd(cmd, root, cfg, last_user_input)
        if rm_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id="artifact.protected_dir_delete_denied",
                reason=rm_reason,
                wire_response=_deny_response(harness, rm_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        sweep_reason = check_inline_outcome_sweep(cmd, cfg)
        if sweep_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id="budget.inline_outcome_sweep_denied",
                reason=sweep_reason,
                wire_response=_deny_response(harness, sweep_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        budget_reason = check_swarm_budget(cmd, root, cfg, now_dt)
        if budget_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id="budget.cutoff_exceeded",
                reason=budget_reason,
                wire_response=_deny_response(harness, budget_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        loop_reason = check_solo_loop_breaker(cmd, transcript_path, cfg, now_dt)
        if loop_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id="solo_loop.circuit_breaker",
                reason=loop_reason,
                wire_response=_deny_response(harness, loop_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        ratchet_reason = check_ratchet_stall(cmd, root, cfg, last_user_input)
        if ratchet_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id="ratchet.stall_human_review_required",
                reason=ratchet_reason,
                wire_response=_deny_response(harness, ratchet_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        lease_cmd_reason = check_unleased_heavy_command(cmd, cfg, last_user_input)
        if lease_cmd_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id="lease.unleased_heavy_command_denied",
                reason=lease_cmd_reason,
                wire_response=_deny_response(harness, lease_cmd_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        stdout_reason = check_unredirected_heavy_stdout(cmd, cfg)
        if stdout_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id="heavy_cmd.unredirected_stdout",
                reason=stdout_reason,
                wire_response=_deny_response(harness, stdout_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        preflight_reason = check_preflight_gate(cmd, root, cfg, now_dt)
        if preflight_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id="preflight.dirty_tree_denied",
                reason=preflight_reason,
                wire_response=_deny_response(harness, preflight_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        wall_reason = check_canary_wall_clock(cmd, root, cfg, last_user_input)
        if wall_reason is not None:
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id="schedule.wall_ceiling_denied",
                reason=wall_reason,
                wire_response=_deny_response(harness, wall_reason),
                workspace_root=root_str,
                config_warnings=warnings,
            )

        new_cmd = inject_required_env(cmd, cfg)
        record_inflight_cmd(root, call_id, new_cmd or cmd, now_dt.timestamp(), cfg.required_env_dict)

        if new_cmd is not None:
            if harness == "claude-code":
                updated = dict(args)
                updated["command"] = new_cmd
                wire: dict[str, Any] = {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "allow",
                        "updatedInput": updated,
                    }
                }
            elif harness == "gemini-cli":
                updated = dict(args)
                updated[cmd_key] = new_cmd
                wire = {
                    "decision": "allow",
                    "hookSpecificOutput": {
                        "hookEventName": "BeforeTool",
                        "tool_input": updated,
                    },
                }
            else:
                wire = {"decision": "allow", "overwrite": {cmd_key: new_cmd}}
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="overwrite",
                rule_id="env.required_injected",
                reason="Injected missing required_env or worktree isolation assignments onto command.",
                wire_response=wire,
                workspace_root=root_str,
                config_warnings=warnings,
            )

        return GovernorDecision(
            harness=harness,
            event=norm_event,
            action="allow",
            rule_id="allow.command_passed",
            wire_response=_noop_response(harness, norm_event),
            workspace_root=root_str,
            config_warnings=warnings,
        )

    return GovernorDecision(
        harness=harness,
        event=norm_event,
        action="allow",
        rule_id="allow.tool_passed",
        wire_response=_noop_response(harness, norm_event),
        workspace_root=root_str,
        config_warnings=warnings,
    )


def decide(
    payload: dict[str, Any],
    *,
    now: dt.datetime | float | None = None,
    lease_dir: Path | None = None,
    platform_override: str = "",
    procs: list[tuple[int, int, int, str]] | None = None,
    footprint_fn: Callable[[int], tuple[int, int] | None] | None = None,
) -> dict[str, Any]:
    """Evaluate a lifecycle hook payload and return the wire JSON decision dictionary."""
    return explain_decision(
        payload,
        now=now,
        lease_dir=lease_dir,
        platform_override=platform_override,
        procs=procs,
        footprint_fn=footprint_fn,
    ).wire_response
