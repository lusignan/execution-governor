"""Cross-harness lifecycle adapters (Google Antigravity, Claude Code & Gemini CLI) and decision engine."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
from collections.abc import Callable, Mapping, Sequence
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
    is_reserve_run_command,
    is_spec_or_charter_path,
    record_canary_receipt,
    record_inflight_cmd,
    record_post_tool_ratchet_run,
    script_key_from_cmd,
    stamp_roadmap_clock,
    utc_now,
)
from execution_governor.shell_safety import (
    check_forbid_force_flags,
    check_inline_outcome_sweep,
    check_protected_dir_delete_cmd,
    check_protected_dir_delete_edit,
    check_ratchet_self_override,
    check_shell_hang_hazards,
    check_solo_loop_breaker,
    check_unleased_heavy_command,
    check_unredirected_heavy_stdout,
    inject_required_env,
)

ALLOW_ANTIGRAVITY: dict[str, Any] = {"decision": "allow"}
ALLOW_EMPTY: dict[str, Any] = {}

_USER_INPUT_TAIL_BYTES = 512 * 1024

_SYSTEM_INJECTED_TAG_RE = re.compile(
    r"<(system-reminder|local-command-caveat|local-command-stdout)>.*?</\1>",
    re.DOTALL | re.IGNORECASE,
)

_NON_HUMAN_BLOCK_TYPES: frozenset[str] = frozenset(
    {
        "tool_result",
        "tool_use",
        "tool_call",
        "function_response",
        "functionresponse",
        "function_call",
        "functioncall",
        "thinking",
        "redacted_thinking",
    }
)

_NON_HUMAN_ROW_KEYS: tuple[str, ...] = (
    "toolUseResult",
    "tool_use_result",
    "toolResult",
    "tool_result",
    "toolCalls",
    "tool_calls",
    "functionResponse",
    "function_response",
    "functionCall",
    "function_call",
)

_NON_HUMAN_BLOCK_KEYS: tuple[str, ...] = (
    "tool_use_id",
    "toolUseId",
    "functionResponse",
    "function_response",
    "functionCall",
    "function_call",
    "toolResult",
    "tool_result",
)

_NON_HUMAN_SOURCES: frozenset[str] = frozenset(
    {"system", "tool", "assistant", "model", "agent", "hook"}
)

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


def _clean_human_text(text: str) -> str:
    if "<" in text:
        text = _SYSTEM_INJECTED_TAG_RE.sub("", text)
    return text.strip()


def _extract_human_text_from_blocks(blocks: Sequence[Any]) -> tuple[bool, str]:
    if not blocks:
        return False, ""

    for blk in blocks:
        if not isinstance(blk, Mapping):
            continue
        btype = str(blk.get("type") or "").strip().lower()
        if btype in _NON_HUMAN_BLOCK_TYPES:
            return False, ""
        if any(k in blk and blk.get(k) is not None for k in _NON_HUMAN_BLOCK_KEYS):
            return False, ""

    texts: list[str] = []
    saw_human_attachment = False
    for blk in blocks:
        if isinstance(blk, str):
            cleaned = _clean_human_text(blk)
            if cleaned:
                texts.append(cleaned)
            continue
        if not isinstance(blk, Mapping):
            continue
        if blk.get("isMeta") is True or blk.get("is_meta") is True or blk.get("thought") is True:
            continue
        btype = str(blk.get("type") or "").strip().lower()
        if btype:
            if btype in ("text", "input_text"):
                raw_txt = blk.get("text")
                if isinstance(raw_txt, str):
                    cleaned = _clean_human_text(raw_txt)
                    if cleaned:
                        texts.append(cleaned)
            elif btype in ("image", "input_image", "document", "audio", "file"):
                saw_human_attachment = True
        else:
            raw_txt = blk.get("text")
            if isinstance(raw_txt, str):
                cleaned = _clean_human_text(raw_txt)
                if cleaned:
                    texts.append(cleaned)
            elif any(k in blk for k in ("inlineData", "inline_data", "fileData", "file_data")):
                saw_human_attachment = True

    if texts:
        return True, "\n".join(texts)
    if saw_human_attachment:
        return True, ""
    return False, ""


def _extract_human_text_from_container(container: Mapping[str, Any]) -> tuple[bool, str]:
    content = container.get("content")
    if isinstance(content, list):
        return _extract_human_text_from_blocks(content)
    if isinstance(content, str) and content.strip():
        cleaned = _clean_human_text(content)
        return (True, cleaned) if cleaned else (False, "")

    parts = container.get("parts")
    if isinstance(parts, list):
        return _extract_human_text_from_blocks(parts)

    for key in ("text", "userInput", "user_input"):
        val = container.get(key)
        if isinstance(val, str) and val.strip():
            cleaned = _clean_human_text(val)
            return (True, cleaned) if cleaned else (False, "")
    return False, ""


def _extract_human_prompt_from_row(row: Mapping[str, Any]) -> tuple[bool, str]:
    if (
        row.get("isMeta") is True
        or row.get("is_meta") is True
        or row.get("isCompactSummary") is True
        or row.get("is_compact_summary") is True
        or row.get("isSystem") is True
        or row.get("is_system") is True
    ):
        return False, ""

    raw_source = row.get("source")
    if isinstance(raw_source, str) and raw_source.strip().lower() in _NON_HUMAN_SOURCES:
        return False, ""

    if any(bool(row.get(k)) for k in _NON_HUMAN_ROW_KEYS):
        return False, ""

    raw_type = row.get("type")
    rtype = raw_type.strip().lower() if isinstance(raw_type, str) else ""
    raw_role = row.get("role")
    role = raw_role.strip().lower() if isinstance(raw_role, str) else ""

    msg = row.get("message")
    msg_role = ""
    if isinstance(msg, Mapping):
        if msg.get("isMeta") is True or msg.get("is_meta") is True:
            return False, ""
        if any(bool(msg.get(k)) for k in _NON_HUMAN_ROW_KEYS):
            return False, ""
        raw_mr = msg.get("role")
        if isinstance(raw_mr, str):
            msg_role = raw_mr.strip().lower()

    if rtype:
        if rtype not in ("user", "user_input"):
            return False, ""
    elif role != "user" and msg_role != "user":
        return False, ""

    if (role and role != "user") or (msg_role and msg_role != "user"):
        return False, ""

    if isinstance(msg, Mapping):
        return _extract_human_text_from_container(msg)
    return _extract_human_text_from_container(row)


def _scan_rows_for_last_user_input(rows: Sequence[Any]) -> str:
    for row in reversed(rows):
        if not isinstance(row, Mapping):
            continue
        is_human, prompt_text = _extract_human_prompt_from_row(row)
        if is_human:
            return prompt_text
    return ""


def last_user_input_from_transcript(
    transcript_path: str,
    *,
    max_bytes: int = _USER_INPUT_TAIL_BYTES,
) -> str:
    """Infer the latest genuine human prompt text from the tail of a JSON or JSONL transcript."""
    if not transcript_path or max_bytes <= 0:
        return ""
    try:
        tpath = Path(transcript_path).expanduser()
        if not tpath.is_file():
            return ""
        size = tpath.stat().st_size
        if size <= 0:
            return ""
        truncated = size > max_bytes
        with tpath.open("rb") as fh:
            if truncated:
                head_first = fh.readline(128).lstrip(b"\xef\xbb\xbf").strip()
                if head_first in (b"{", b"["):
                    return ""
                fh.seek(size - max_bytes)
                raw = fh.read(max_bytes)
            else:
                raw = fh.read()
    except OSError:
        return ""

    if not truncated:
        text = raw.decode("utf-8", errors="ignore").lstrip("\ufeff")
        stripped = text.strip()
        if not stripped:
            return ""
        if stripped[0] in ("{", "["):
            try:
                parsed: Any = json.loads(stripped)
            except ValueError:
                parsed = None
            if isinstance(parsed, Mapping):
                messages = parsed.get("messages")
                if isinstance(messages, list):
                    return _scan_rows_for_last_user_input(messages)
                is_human, prompt_text = _extract_human_prompt_from_row(parsed)
                return prompt_text if is_human else ""
            if isinstance(parsed, list):
                return _scan_rows_for_last_user_input(parsed)
        lines = text.splitlines()
        first_nonempty = next((ln.strip() for ln in lines if ln.strip()), "")
        if first_nonempty in ("{", "["):
            return ""
    else:
        nl = raw.find(b"\n")
        if nl == -1:
            return ""
        lines = raw[nl + 1 :].decode("utf-8", errors="ignore").splitlines()

    for line in reversed(lines):
        if not line.startswith("{"):
            continue
        s = line.strip()
        if not s:
            continue
        try:
            row = json.loads(s)
        except ValueError:
            continue
        if not isinstance(row, Mapping):
            continue
        is_human, prompt_text = _extract_human_prompt_from_row(row)
        if is_human:
            return prompt_text
    return ""


def _extract_direct_user_input(payload: Mapping[str, Any]) -> str:
    for key in ("lastUserInput", "last_user_input"):
        raw = payload.get(key)
        if isinstance(raw, str) and raw.strip():
            return raw
    return ""


def _extract_user_input(payload: Mapping[str, Any], *, transcript_path: str = "") -> str:
    """Resolve current turn human input from direct payload fields or transcript tail fallback."""
    direct = _extract_direct_user_input(payload)
    if direct:
        return direct
    t_path = transcript_path or resolve_transcript_path(payload)
    if not t_path:
        return ""
    return last_user_input_from_transcript(t_path)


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

    direct_user_input = _extract_direct_user_input(payload)
    resolved_transcript_path: str | None = None
    resolved_user_input: str | None = direct_user_input if direct_user_input else None

    def _get_transcript_path() -> str:
        nonlocal resolved_transcript_path
        if resolved_transcript_path is None:
            resolved_transcript_path = resolve_transcript_path(payload)
        return resolved_transcript_path

    def _get_user_input() -> str:
        nonlocal resolved_user_input
        if resolved_user_input is None:
            resolved_user_input = _extract_user_input(payload, transcript_path=_get_transcript_path())
        return resolved_user_input

    # Universal shell hang and ratchet self-override blockers operate even without `.agents/harness.json`.
    if norm_event == "PreToolUse" and tool_name in COMMAND_TOOLS:
        hang_enabled = True if cfg is None else cfg.enable_global_shell_hang_guard
        cmd, _ = _extract_cmd_and_key(args, harness)
        if cmd.strip():
            if hang_enabled:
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

            ratchet_override_reason = check_ratchet_self_override(
                cmd,
                direct_user_input,
                platform_override=platform_override,
            )
            if ratchet_override_reason is not None and not direct_user_input:
                ratchet_override_reason = check_ratchet_self_override(
                    cmd,
                    _get_user_input(),
                    platform_override=platform_override,
                )
            if ratchet_override_reason is not None:
                return GovernorDecision(
                    harness=harness,
                    event=norm_event,
                    action="deny",
                    rule_id="ratchet.self_override_denied",
                    reason=ratchet_override_reason,
                    wire_response=_deny_response(harness, ratchet_override_reason),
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
    transcript_path = _get_transcript_path()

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
                stamp_roadmap_clock(root, cfg, Path(target_path).stem, text, _get_user_input(), now_dt)
        elif tool_name in COMMAND_TOOLS:
            cmd, _ = _extract_cmd_and_key(args, harness)
            if cmd.strip():
                canary_rec = record_canary_receipt(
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
                    stamp_roadmap_clock(root, cfg, hint, "", _get_user_input(), now_dt)
                raw_dur = canary_rec.get("duration_sec")
                raw_rc = canary_rec.get("exit_code")
                dur_val = float(raw_dur) if isinstance(raw_dur, (int, float)) else None
                rc_val = int(raw_rc) if isinstance(raw_rc, int) and not isinstance(raw_rc, bool) else None
                record_post_tool_ratchet_run(
                    root,
                    cfg,
                    cmd,
                    duration_seconds=dur_val,
                    exit_code=rc_val,
                    now_dt=now_dt,
                )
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
        last_user_input = _get_user_input()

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

        last_user_input = _get_user_input()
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
            ratchet_rule_id = (
                "ratchet.trial_budget_human_review_required"
                if "ratchet.trial_budget_human_review_required" in ratchet_reason
                else "ratchet.stall_human_review_required"
            )
            return GovernorDecision(
                harness=harness,
                event=norm_event,
                action="deny",
                rule_id=ratchet_rule_id,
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
        if (
            cfg.ratchet_enabled
            and "[allow-ratchet]" in last_user_input.lower()
            and is_reserve_run_command(cmd)
            and check_ratchet_stall(cmd, root, cfg, last_input="") is not None
        ):
            base_for_allow = new_cmd or cmd
            if "EXECUTION_GOVERNOR_ALLOW_RATCHET=" not in base_for_allow:
                stripped_allow = base_for_allow.lstrip()
                if stripped_allow.startswith("export "):
                    new_cmd = f"export EXECUTION_GOVERNOR_ALLOW_RATCHET=1 {stripped_allow[len('export ') :]}"
                elif stripped_allow.startswith("#"):
                    new_cmd = f"export EXECUTION_GOVERNOR_ALLOW_RATCHET=1\n{stripped_allow}"
                elif any(sep in stripped_allow for sep in ("&&", "||", ";", "\n", "|")):
                    new_cmd = f"export EXECUTION_GOVERNOR_ALLOW_RATCHET=1 && {stripped_allow}"
                else:
                    new_cmd = f"EXECUTION_GOVERNOR_ALLOW_RATCHET=1 {stripped_allow}"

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
