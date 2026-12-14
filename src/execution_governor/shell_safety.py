"""Shell hang/deadlock blockers, artifact protection, outcome-sweep & solo-loop guards, and env injection."""
from __future__ import annotations

import ast
import datetime as dt
import hashlib
import json
import os
import re
import shlex
import sys
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from execution_governor.config import HarnessConfig, parse_epoch_or_iso

_HEREDOC_OP_RE = re.compile(r"<<-?\s*(?:'([^']+)'|\"([^\"]+)\"|\\?([A-Za-z0-9_]+))")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_PYTHON_BIN_RE = re.compile(r"^(?:python|pypy)(?:\d+(?:\.\d+)*)?(?:\.exe)?$", re.IGNORECASE)
_NICE_NUMERIC_ADJ_RE = re.compile(r"-[+-]?\d+")
_REDIR_OP_RE = re.compile(r"^(?:\d+|&)?(?:>>?|<<?<?)$")
_REDIR_SELF_RE = re.compile(r"^(?:\d*&?>&\d+|\d*<&\d+)$")
_REDIR_ATTACHED_RE = re.compile(r"^(?:\d+|&)?(?:>>?|<<?<?).+$")
_FORK_CALL_RE = re.compile(r"\b(?:get_context|set_start_method)\s*\(\s*['\"]fork['\"]")
_POLARS_WORD_RE = re.compile(r"\bpolars\b")

_PY_REPL_FLAGS: frozenset[str] = frozenset(
    {"-i", "-q", "-u", "-b", "-B", "-d", "-E", "-s", "-S", "-O", "-OO", "-v", "-I"}
)
_PY_STARTUP_FLAGS: frozenset[str] = frozenset(
    {"-u", "-B", "-E", "-s", "-S", "-O", "-OO", "-q", "-I", "-v", "-b", "-d", "-i", "-P", "-x"}
)
_PY_SHORT_STARTUP_CHARS: frozenset[str] = frozenset("bBdEiIOqPsSuvx")
_UV_RUN_VAL_FLAGS: frozenset[str] = frozenset(
    {
        "--project",
        "--directory",
        "--python",
        "-p",
        "--with",
        "--with-editable",
        "--with-requirements",
        "--env-file",
        "--extra",
        "--group",
        "--only-group",
        "--no-group",
        "--package",
        "--index-url",
        "--default-index",
        "--extra-index-url",
        "--find-links",
        "--python-preference",
        "--python-fetch",
        "--cache-dir",
        "--config-file",
        "--index",
    }
)
_UV_RUN_VAL_PREFIXES: tuple[str, ...] = tuple(
    f"{flag}=" for flag in sorted(_UV_RUN_VAL_FLAGS) if flag.startswith("--")
)
_UV_RUN_BOOL_FLAGS: frozenset[str] = frozenset(
    {
        "--no-sync",
        "--quiet",
        "-q",
        "--verbose",
        "-v",
        "--frozen",
        "--isolated",
        "--offline",
        "--locked",
        "--no-project",
        "--active",
        "--exact",
        "--no-dev",
        "--all-extras",
        "--all-groups",
        "--no-cache",
        "--no-env-file",
        "--no-editable",
        "--refresh",
        "--reinstall",
        "--gui-script",
        "--show-resolution",
    }
)
_HOOK_NON_BLOCKING_ARGS: frozenset[str] = frozenset(
    {
        "-h",
        "--help",
        "--explain",
        "--version",
        "--self-test",
        "--refresh-quota",
        "reserve",
        "stamp-preflight",
        "clock",
        "digest",
        "explain",
        "record-ratchet",
        "reset-probe-loop",
    }
)
_PY_TERMINAL_OPT_TOKENS: frozenset[str] = frozenset(
    {"-c", "-m", "-", "-V", "--version", "-h", "--help"}
)
_COMPOUND_KEYWORDS: frozenset[str] = frozenset(
    {"do", "then", "else", "elif", "time", "command", "builtin", "!", "exec"}
)
_PLAIN_COMPOUND_KEYWORDS: frozenset[str] = frozenset({"do", "then", "else", "elif", "builtin", "!"})
_RATCHET_ENV_VAR = "EXECUTION_GOVERNOR_ALLOW_RATCHET"
_FALSY_RATCHET_ENV_VALUES: frozenset[str] = frozenset({"", "0", "false", "no", "off"})
_SHELL_DECLARATION_BUILTINS: frozenset[str] = frozenset(
    {"export", "declare", "typeset", "local", "readonly"}
)
_SUBSHELL_BINS: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})
_ENV_VAL_FLAGS: frozenset[str] = frozenset({"-u", "--unset", "-C", "--chdir", "-a", "--argv0"})
_TIMEOUT_VAL_FLAGS: frozenset[str] = frozenset({"-k", "--kill-after", "-s", "--signal"})
_UVX_VAL_FLAGS: frozenset[str] = frozenset(
    {
        "--from",
        "--python",
        "-p",
        "--with",
        "--with-editable",
        "--with-requirements",
        "--index-url",
        "--default-index",
        "--extra-index-url",
        "--find-links",
        "--python-preference",
        "--python-fetch",
        "--cache-dir",
        "--config-file",
        "--index",
    }
)
_UVX_VAL_PREFIXES: tuple[str, ...] = tuple(
    f"{flag}=" for flag in sorted(_UVX_VAL_FLAGS) if flag.startswith("--")
)

NON_HEAVY_ENTRYPOINT_BINARIES: frozenset[str] = frozenset(
    {
        "git",
        "gh",
        "ls",
        "stat",
        "wc",
        "rg",
        "grep",
        "egrep",
        "fgrep",
        "cat",
        "head",
        "tail",
        "pytest",
        "py.test",
        "unittest",
        "py_compile",
        "compileall",
        "mypy",
        "ruff",
        "ast-merge-gate",
        "ast_merge_gate",
    }
)
NON_HEAVY_PYTHON_MODULES: frozenset[str] = frozenset(
    {
        "pytest",
        "unittest",
        "py_compile",
        "compileall",
        "mypy",
        "ruff",
        "ast_merge_gate",
    }
)
PASSIVE_INSPECTION_BINARIES: frozenset[str] = frozenset(
    {
        "git",
        "gh",
        "ls",
        "stat",
        "wc",
        "rg",
        "grep",
        "egrep",
        "fgrep",
        "cat",
        "head",
        "tail",
        "echo",
        "printf",
    }
)
DRY_RUN_EXEMPT_FLAGS: frozenset[str] = frozenset(
    {
        "--dry-run",
        "--dry-check",
        "--list",
        "--help",
        "-h",
        "--version",
        "--check",
        "--explain",
    }
)
_DRY_RUN_EXEMPT_LONG_FLAGS: frozenset[str] = DRY_RUN_EXEMPT_FLAGS - {"-h"}
_DRY_RUN_VALUE_SHORT_OPTIONS: frozenset[str] = frozenset(
    {"-m", "-o", "-t", "-c", "-k", "-e", "-p", "-l", "-u", "-w", "-b"}
)
_DRY_RUN_VALUE_LONG_OPTIONS: frozenset[str] = frozenset(
    {
        "--note",
        "--notes",
        "--tag",
        "--tags",
        "--label",
        "--labels",
        "--name",
        "--title",
        "--message",
        "--msg",
        "--comment",
        "--comments",
        "--desc",
        "--description",
        "--reason",
        "--summary",
        "--text",
        "--prompt",
        "--expr",
        "--expression",
        "--query",
        "--filter",
        "--pattern",
        "--regex",
        "--match",
        "--glob",
        "--prefix",
        "--suffix",
        "--format",
        "--fmt",
        "--template",
        "--header",
        "--footer",
        "--delimiter",
        "--sep",
        "--separator",
        "--encoding",
        "--config",
        "--cfg",
        "--file",
        "--path",
        "--dir",
        "--directory",
        "--out",
        "--output",
        "--in",
        "--input",
        "--log",
        "--logfile",
        "--log-file",
        "--log-dir",
        "--out-dir",
        "--output-dir",
        "--data",
        "--data-dir",
        "--cache",
        "--cache-dir",
        "--checkpoint",
        "--ckpt",
        "--save",
        "--load",
        "--weights",
        "--artifact",
        "--artifacts",
        "--manifest",
        "--report",
        "--results",
        "--workdir",
        "--cwd",
        "--root",
        "--stage",
        "--stages",
        "--step",
        "--steps",
        "--phase",
        "--mode",
        "--task",
        "--job",
        "--run",
        "--run-id",
        "--run-name",
        "--exp",
        "--experiment",
        "--group",
        "--project",
        "--entity",
        "--model",
        "--arch",
        "--backbone",
        "--dataset",
        "--split",
        "--fold",
        "--subset",
        "--target",
        "--metric",
        "--loss",
        "--optimizer",
        "--scheduler",
        "--device",
        "--dtype",
        "--precision",
        "--seed",
        "--epochs",
        "--units",
        "--batch",
        "--batch-size",
        "--lr",
        "--learning-rate",
        "--workers",
        "--num-workers",
        "--threads",
        "--jobs",
        "--timeout",
        "--limit",
        "--max-steps",
        "--arg",
        "--args",
        "--key",
        "--val",
        "--value",
        "--param",
        "--params",
        "--opt",
        "--var",
        "--env",
        "--profile",
        "--preset",
        "--variant",
        "--id",
        "--uuid",
        "--url",
        "--uri",
        "--host",
        "--port",
        "--user",
        "--repo",
        "--branch",
        "--ref",
        "--commit",
    }
)
_DRY_RUN_VALUE_OPTION_SUFFIXES: tuple[str, ...] = (
    "-note",
    "-notes",
    "-tag",
    "-tags",
    "-label",
    "-labels",
    "-name",
    "-title",
    "-message",
    "-msg",
    "-comment",
    "-desc",
    "-description",
    "-reason",
    "-text",
    "-prompt",
    "-expr",
    "-query",
    "-filter",
    "-pattern",
    "-prefix",
    "-suffix",
    "-format",
    "-config",
    "-file",
    "-path",
    "-dir",
    "-output",
    "-out",
    "-log",
    "-id",
    "-key",
    "-value",
    "-stage",
    "-mode",
    "-model",
    "-dataset",
    "-split",
    "-seed",
    "-epochs",
    "-units",
    "-size",
    "-workers",
    "-threads",
    "-url",
    "-host",
    "-port",
    "-repo",
    "-branch",
)


@dataclass(frozen=True)
class SegmentEntrypoint:
    """Parsed execution entrypoint for a single shell pipeline stage."""

    stage_text: str
    head_binary: str
    head_tokens: tuple[str, ...]
    script_entrypoint: str | None = None
    module_entrypoint: str | None = None
    is_excluded: bool = False
    is_passive: bool = False
    is_governor_admin: bool = False
    used_reserve_run: bool = False
    used_uv_run: bool = False
    is_inline_python: bool = False
    is_dry_run_exempt: bool = False
    is_fast_fail_exempt: bool = False


@dataclass(frozen=True)
class TurnContext:
    """Active human turn window and immediately preceding assistant response from a transcript."""

    user_input: str = ""
    preceding_assistant: str = ""
    has_human_rows: bool = False
    latest_human_text: str = ""
    ends_with_assistant_stop: bool = False
    trailing_assistant_stop: str = ""


@dataclass(frozen=True)
class RatchetClearance:
    """Resolved human ratchet authorization and actor lineage for a turn."""

    authorized: bool = False
    is_worker: bool = False
    inherited_from_parent: bool = False


_FAST_FAIL_FLAG_RE = re.compile(
    r"^--[A-Za-z0-9_-]*fast-fail[A-Za-z0-9_-]*(?:=.*)?$",
    re.IGNORECASE,
)
_FALSY_FLAG_VALUES: frozenset[str] = frozenset({"0", "false", "no", "off"})

_USER_INPUT_TAIL_BYTES = 512 * 1024
_WORKER_HEAD_MAX_BYTES = 256 * 1024
_MAX_PARENT_CLEARANCE_HOPS = 2
_PARENT_CONV_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_SENDER_HEADER_TOKEN_RE = re.compile(r"(?:^|[\s<>\[])sender=([^\s\]<>\"']+)", re.IGNORECASE)
_SYSTEM_MESSAGE_PREAMBLE_RE = re.compile(
    r"The following is a\s+<SYSTEM_MESSAGE>\s+not actually sent by the user\.[^\n]*",
    re.IGNORECASE,
)
_SYSTEM_INJECTED_TAG_RE = re.compile(
    r"<(system-reminder|local-command-caveat|local-command-stdout|system_message)>.*?</\1>",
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
_ASSISTANT_TOOL_BLOCK_TYPES: frozenset[str] = frozenset(
    {"tool_use", "tool_call", "function_call", "functioncall"}
)
_ASSISTANT_TOOL_ROW_LIST_KEYS: tuple[str, ...] = (
    "tool_calls",
    "toolCalls",
    "function_calls",
    "functionCalls",
)
_ASSISTANT_TOOL_ROW_OBJ_KEYS: tuple[str, ...] = (
    "function_call",
    "functionCall",
    "tool_use",
    "toolUse",
    "tool_call",
    "toolCall",
)
_ASSISTANT_TOOL_BLOCK_KEYS: tuple[str, ...] = (
    "functionCall",
    "function_call",
    "toolUse",
    "tool_use",
    "toolCall",
    "tool_call",
)
_RATCHET_FENCED_CODE_RE = re.compile(r"(```|~~~).*?\1", re.DOTALL)
_RATCHET_LITERAL_TOKEN_RE = re.compile(r"\[allow-ratchet\]", re.IGNORECASE)
_RATCHET_DIRECT_PHRASE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"(?:allow|reset|clear)\s+(?:the\s+)?ratchet|"
    r"ratchet\s+reset"
    r")(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
_RATCHET_CONTEXTUAL_REPLY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:approved|proceed)(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
_RATCHET_NEGATION_RE = re.compile(
    r"\b(?:not|never|no|none|don['\u2019]?t|do\s+not|does\s+not|doesn['\u2019]?t|"
    r"did\s+not|didn['\u2019]?t|can['\u2019]?t|cannot|could\s+not|couldn['\u2019]?t|"
    r"won['\u2019]?t|will\s+not|would\s+not|wouldn['\u2019]?t|should\s+not|shouldn['\u2019]?t|"
    r"must\s+not|mustn['\u2019]?t|without|avoid|refuse|deny|denied|reject|rejected|forbid|forbidden)\b",
    re.IGNORECASE,
)
_RATCHET_ASSISTANT_RESET_CMD_RE = re.compile(
    r"(?:record-ratchet[^\n]{0,120}\breset\b|\breset\b[^\n]{0,120}record-ratchet)",
    re.IGNORECASE,
)
_RATCHET_ENV_DENY_REASON = (
    "Execution Governor [ratchet.self_override_denied]: Agent shell command attempts to set "
    "`EXECUTION_GOVERNOR_ALLOW_RATCHET` without explicit human `[allow-ratchet]` authorization "
    "in the current turn prompt. Pause for human review or request `[allow-ratchet]` in the user turn."
)
_RATCHET_FLAG_DENY_REASON = (
    "Execution Governor [ratchet.self_override_denied]: Agent shell command passes `--allow-ratchet` "
    "to `execution-governor reserve run` without explicit human `[allow-ratchet]` authorization "
    "in the current turn prompt. Pause for human review or request `[allow-ratchet]` in the user turn."
)
_SCRATCH_MARKERS: tuple[str, ...] = (".tmp", "_scratch", "_smoke", "_to_delete_", "preview")
_FINALLY_LINE_RE = re.compile(r"^([ \t]*)finally\s*:\s*(?:#.*)?$")
_RMTREE_CALL_RE = re.compile(r"\b(?:shutil\.)?rmtree\s*\(")
_RMTREE_ARG_RE = re.compile(r"\b(?:shutil\.)?rmtree\s*\(\s*(?:Path\s*\(\s*)?['\"]([^'\"]+)['\"]")

_INLINE_PY_RE = re.compile(r"\bpython[\d.]*\b", re.IGNORECASE)
_EVAL_CALL_RE = re.compile(r"\b_?eval\w*\s*\(")
_FOR_LOOP_RE = re.compile(r"\bfor\s+[A-Za-z0-9_,\s\(\)\[\]]+\bin\b")
_VERIFY_KEYWORDS: tuple[str, ...] = ("pytest", "unittest", "py_compile", "compileall", "mypy", "ruff")

_SWARM_MARKER_RE = re.compile(
    r"(?:\[swarm\]|recorded on the board|\bpost_message\b|\bread_board\b|\bSendMessage\b|"
    r"@(?:coordinator|all|[a-z][a-z0-9_-]*-[a-z0-9_-]+)\b)"
)
_MENTION_RE = re.compile(r"@[a-z][a-z0-9_-]*")
_SOLO_LOOP_EXEMPT_ROLES: frozenset[str] = frozenset(
    {
        "scout",
        "q-scout",
        "scout-low",
        "cross-audit",
        "triad-audit",
        "forensic",
        "grunt",
        "grunt-low",
    }
)
_WORKER_ROLE_TAG_RE = re.compile(
    r"\[(q-scout|scout-low|scout|cross-audit|triad-audit|forensic|grunt-low|grunt|"
    r"builder[a-z0-9_-]*|dyad(?:[-_][a-z0-9_-]+)?)\]",
    re.IGNORECASE,
)
_LEADING_HEADER_PREFIX_RE = re.compile(
    r"^\s*(?:(?:@[a-z][a-z0-9_-]*:?|\[[^\]]+\])\s*)+",
    re.IGNORECASE,
)
_SWARM_ASSIGNMENT_PREFIX_RE = re.compile(
    r"^\s*(?:\[Message\]\s+[^\n]*?\bcontent=)?(?:you\s+have\s+just\s+started\.?\s*)?"
    r"your\s+assignment\b[^:\n]*:\s*",
    re.IGNORECASE,
)
_SWARM_ENVELOPE_LINE_RE = re.compile(
    r"^\s*(?:"
    r"\[swarm\](?:\s+(?:@[a-z][a-z0-9_-]*:?|new\s+board\s+message\s+#\d+))?\s*|"
    r"@[a-z][a-z0-9_-]*:?\s*|"
    r"(?:\[Message\]\s+[^\n]*?\bcontent=)?(?:you\s+have\s+just\s+started\.?\s*)?your\s+assignment\b[^:\n]*:\s*|"
    r"<swarm_worker>\s*"
    r")$",
    re.IGNORECASE,
)
_FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
_EDIT_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "edit_file",
        "write_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "Edit",
        "Write",
        "MultiEdit",
        "apply_patch",
        "replace",
    }
)
_COMMAND_TOOL_NAMES: frozenset[str] = frozenset(
    {"run_command", "execute_command", "Bash", "run_shell_command"}
)
_TRANSCRIPT_TAIL_BYTES = 262_144


def _find_unquoted_heredoc_delims(line: str) -> list[tuple[str, bool]]:
    delims: list[tuple[str, bool]] = []
    in_s = False
    in_d = False
    esc = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if esc:
            esc = False
            i += 1
            continue
        if not in_s and ch == "\\":
            esc = True
            i += 1
            continue
        if not in_d and ch == "'":
            in_s = not in_s
            i += 1
            continue
        if not in_s and ch == '"':
            in_d = not in_d
            i += 1
            continue
        if not in_s and not in_d and line.startswith("<<", i) and not line.startswith("<<<", i):
            m = _HEREDOC_OP_RE.match(line, i)
            if m is not None:
                delim = m.group(1) or m.group(2) or m.group(3) or ""
                if delim:
                    delims.append((delim, line.startswith("<<-", i)))
                i = m.end()
                continue
        i += 1
    return delims


def strip_heredoc_bodies(cmd: str) -> tuple[str, list[str]]:
    """Split shell command into `(shell_source_without_heredoc_bodies, heredoc_body_lines)`."""
    shell_lines: list[str] = []
    heredoc_bodies: list[str] = []
    active_delims: list[tuple[str, bool]] = []
    for line in cmd.splitlines():
        if active_delims:
            delim, allow_tabs = active_delims[0]
            candidate = line.lstrip("\t") if allow_tabs else line
            if candidate.strip() == delim:
                active_delims.pop(0)
            else:
                heredoc_bodies.append(line)
            continue
        shell_lines.append(line)
        active_delims.extend(_find_unquoted_heredoc_delims(line))
    return "\n".join(shell_lines), heredoc_bodies


def _strip_heredoc_blocks(cmd: str) -> tuple[str, list[str]]:
    """Split shell command into `(shell_source_without_heredocs, list_of_heredoc_body_blocks)`."""
    shell_lines: list[str] = []
    heredoc_blocks: list[str] = []
    active_delims: list[tuple[str, bool]] = []
    cur_lines: list[str] = []
    for line in cmd.splitlines():
        if active_delims:
            delim, allow_tabs = active_delims[0]
            candidate = line.lstrip("\t") if allow_tabs else line
            if candidate.strip() == delim:
                active_delims.pop(0)
                heredoc_blocks.append("\n".join(cur_lines))
                cur_lines = []
            else:
                cur_lines.append(candidate)
            continue
        shell_lines.append(line)
        active_delims.extend(_find_unquoted_heredoc_delims(line))
    if active_delims and cur_lines:
        heredoc_blocks.append("\n".join(cur_lines))
    return "\n".join(shell_lines), heredoc_blocks


def _split_shell_segments(shell_src: str) -> list[str]:
    segments: list[str] = []
    buf: list[str] = []
    in_s = False
    in_d = False
    esc = False
    i = 0
    n = len(shell_src)
    while i < n:
        ch = shell_src[i]
        if esc:
            buf.append(ch)
            esc = False
            i += 1
            continue
        if not in_s and ch == "\\":
            buf.append(ch)
            esc = True
            i += 1
            continue
        if not in_d and ch == "'":
            buf.append(ch)
            in_s = not in_s
            i += 1
            continue
        if not in_s and ch == '"':
            buf.append(ch)
            in_d = not in_d
            i += 1
            continue
        if not in_s and not in_d:
            if shell_src.startswith(("&&", "||"), i):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 2
                continue
            if ch in (";", "\n"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _split_pipeline_stages(segment: str) -> list[str]:
    stages: list[str] = []
    buf: list[str] = []
    in_s = False
    in_d = False
    esc = False
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if esc:
            buf.append(ch)
            esc = False
            i += 1
            continue
        if not in_s and ch == "\\":
            buf.append(ch)
            esc = True
            i += 1
            continue
        if not in_d and ch == "'":
            buf.append(ch)
            in_s = not in_s
            i += 1
            continue
        if not in_s and ch == '"':
            buf.append(ch)
            in_d = not in_d
            i += 1
            continue
        if not in_s and not in_d and ch == "|":
            prev_pipe = i > 0 and segment[i - 1] == "|"
            next_pipe = i + 1 < n and segment[i + 1] == "|"
            if not prev_pipe and not next_pipe:
                st = "".join(buf).strip()
                if st:
                    stages.append(st)
                buf.clear()
                i += 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stages.append(tail)
    return stages


def _split_shell_clauses(shell_src: str) -> tuple[list[str], bool]:
    clauses: list[str] = []
    buf: list[str] = []
    in_s = False
    in_d = False
    esc = False
    is_compound = False
    i = 0
    n = len(shell_src)
    while i < n:
        ch = shell_src[i]
        if esc:
            buf.append(ch)
            esc = False
            i += 1
            continue
        if not in_s and ch == "\\":
            buf.append(ch)
            esc = True
            i += 1
            continue
        if not in_d and ch == "'":
            buf.append(ch)
            in_s = not in_s
            i += 1
            continue
        if not in_s and ch == '"':
            buf.append(ch)
            in_d = not in_d
            i += 1
            continue
        if not in_s and not in_d:
            if shell_src.startswith(("&&", "||"), i):
                is_compound = True
                cl = "".join(buf).strip()
                if cl:
                    clauses.append(cl)
                buf.clear()
                i += 2
                continue
            if ch in (";", "\n", "|"):
                is_compound = True
                cl = "".join(buf).strip()
                if cl:
                    clauses.append(cl)
                buf.clear()
                i += 1
                continue
            if ch == "&":
                prev_c = shell_src[i - 1] if i > 0 else ""
                next_c = shell_src[i + 1] if i + 1 < n else ""
                if prev_c not in ("&", ">", "<", "|") and next_c not in ("&", ">"):
                    is_compound = True
                    cl = "".join(buf).strip()
                    if cl:
                        clauses.append(cl)
                    buf.clear()
                    i += 1
                    continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        clauses.append(tail)
    return clauses, is_compound


def _split_shell_clauses_with_bg(shell_src: str) -> list[tuple[str, bool]]:
    clauses: list[tuple[str, bool]] = []
    buf: list[str] = []
    in_s = False
    in_d = False
    esc = False
    i = 0
    n = len(shell_src)
    while i < n:
        ch = shell_src[i]
        if esc:
            buf.append(ch)
            esc = False
            i += 1
            continue
        if not in_s and ch == "\\":
            buf.append(ch)
            esc = True
            i += 1
            continue
        if not in_d and ch == "'":
            buf.append(ch)
            in_s = not in_s
            i += 1
            continue
        if not in_s and ch == '"':
            buf.append(ch)
            in_d = not in_d
            i += 1
            continue
        if not in_s and not in_d:
            if shell_src.startswith(("&&", "||"), i):
                cl = "".join(buf).strip()
                if cl:
                    clauses.append((cl, False))
                buf.clear()
                i += 2
                continue
            if ch in (";", "\n", "(", ")", "{", "}"):
                cl = "".join(buf).strip()
                if cl:
                    clauses.append((cl, False))
                buf.clear()
                i += 1
                continue
            if ch == "|" and (i + 1 >= n or shell_src[i + 1] not in ("|", "&")):
                cl = "".join(buf).strip()
                if cl:
                    clauses.append((cl, False))
                buf.clear()
                i += 1
                continue
            if ch == "&":
                prev_c = shell_src[i - 1] if i > 0 else ""
                next_c = shell_src[i + 1] if i + 1 < n else ""
                if prev_c not in ("&", ">", "<", "|") and next_c not in ("&", ">"):
                    cl = "".join(buf).strip()
                    if cl:
                        clauses.append((cl, True))
                    buf.clear()
                    i += 1
                    continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        clauses.append((tail, False))
    return clauses


def _has_unquoted_stdin_redirect(stage: str) -> bool:
    in_s = False
    in_d = False
    esc = False
    i = 0
    n = len(stage)
    while i < n:
        ch = stage[i]
        if esc:
            esc = False
            i += 1
            continue
        if not in_s and ch == "\\":
            esc = True
            i += 1
            continue
        if not in_d and ch == "'":
            in_s = not in_s
            i += 1
            continue
        if not in_s and ch == '"':
            in_d = not in_d
            i += 1
            continue
        if not in_s and not in_d and ch == "<":
            nxt = stage[i + 1] if i + 1 < n else ""
            if nxt != "(":
                return True
        i += 1
    return False


def _has_unquoted_heredoc_op(stage: str) -> bool:
    in_s = False
    in_d = False
    esc = False
    i = 0
    n = len(stage)
    while i < n:
        ch = stage[i]
        if esc:
            esc = False
            i += 1
            continue
        if not in_s and ch == "\\":
            esc = True
            i += 1
            continue
        if not in_d and ch == "'":
            in_s = not in_s
            i += 1
            continue
        if not in_s and ch == '"':
            in_d = not in_d
            i += 1
            continue
        if not in_s and not in_d and stage.startswith("<<", i) and not stage.startswith("<<<", i):
            return True
        i += 1
    return False


def _strip_redirections(tokens: list[str]) -> list[str]:
    cleaned: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok in ("-c", "-m") and i + 1 < n:
            cleaned.append(tok)
            cleaned.append(tokens[i + 1])
            i += 2
            continue
        if _REDIR_SELF_RE.fullmatch(tok):
            i += 1
            continue
        if _REDIR_OP_RE.fullmatch(tok):
            i += 2
            continue
        if _REDIR_ATTACHED_RE.fullmatch(tok):
            i += 1
            continue
        cleaned.append(tok)
        i += 1
    return cleaned


def _strip_wrappers_and_keywords(tokens: list[str]) -> list[str]:
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i].strip("\"'")
        if tok in _COMPOUND_KEYWORDS or tok == "env" or _ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        if tok == "uv" and i + 1 < n and tokens[i + 1].strip("\"'") == "run":
            i += 2
            while i < n:
                utok = tokens[i].strip("\"'")
                if utok in _UV_RUN_BOOL_FLAGS:
                    i += 1
                    continue
                if utok in _UV_RUN_VAL_FLAGS:
                    i += 2
                    continue
                if utok.startswith(_UV_RUN_VAL_PREFIXES):
                    i += 1
                    continue
                break
            continue
        break
    return tokens[i:]


def _is_python_bin(token: str) -> bool:
    clean_tok = token.strip("\"'")
    base = Path(clean_tok.replace("\\", "/")).name
    return bool(_PYTHON_BIN_RE.fullmatch(base))


def _find_python_script(tokens: list[str]) -> tuple[str, list[str]] | None:
    if not tokens:
        return None
    first = tokens[0].strip("\"'")
    if not _is_python_bin(first):
        if first.lower().endswith(".py"):
            return first, tokens[1:]
        return None
    i = 1
    n = len(tokens)
    while i < n:
        tok = tokens[i].strip("\"'")
        if tok in ("-W", "-X"):
            i += 2
            continue
        if tok.startswith(("-W", "-X")) and len(tok) > 2:
            i += 1
            continue
        if tok in _PY_STARTUP_FLAGS:
            i += 1
            continue
        if tok in _PY_TERMINAL_OPT_TOKENS:
            return None
        if tok.lower().endswith(".py"):
            return tok, tokens[i + 1 :]
        return None
    return None


def _inline_python_code(tokens: list[str], stage_str: str, heredoc_bodies: list[str]) -> str:
    parts: list[str] = []
    i = 1
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok == "-c" and i + 1 < n:
            parts.append(tokens[i + 1].strip("\"'"))
            break
        if tok.startswith("-c") and len(tok) > 2:
            parts.append(tok[2:].strip("\"'"))
            break
        i += 1
    if heredoc_bodies and _has_unquoted_heredoc_op(stage_str):
        parts.extend(heredoc_bodies)
    return "\n".join(parts)


def _check_detached_background_without_wait(shell_src: str, use_posix: bool) -> str | None:
    has_wait = False
    has_detached = False
    for clause_str, ended_with_bg_amp in _split_shell_clauses_with_bg(shell_src):
        try:
            raw_tokens = shlex.split(clause_str, posix=use_posix)
        except ValueError:
            raw_tokens = clause_str.split()
        tokens = _strip_wrappers_and_keywords(_strip_redirections(raw_tokens))
        if not tokens:
            continue
        cmd_name = Path(tokens[0].strip("\"'").replace("\\", "/")).name
        if cmd_name == "wait":
            has_wait = True
        elif cmd_name == "disown" or (ended_with_bg_amp and cmd_name in ("nohup", "setsid")):
            has_detached = True
    if has_detached and not has_wait:
        return (
            "Execution Governor [shell.detached_background_denied]: Detached background command "
            "(nohup/setsid ... & or disown) without 'wait' escapes task tracking. "
            "Use tracked async command execution or append 'wait' in the same command."
        )
    return None


def check_shell_hang_hazards(
    cmd: str,
    *,
    platform_override: str = "",
) -> tuple[str, str] | None:
    """Return `(rule_id, reason)` if `cmd` triggers a universal shell hang/deadlock blocker."""
    if not cmd.strip():
        return None

    shell_src, heredoc_bodies = strip_heredoc_bodies(cmd)
    plat = (
        platform_override
        or os.environ.get("EXECUTION_GOVERNOR_PLATFORM")
        or sys.platform
    ).strip().lower()
    use_posix = not plat.startswith("win")

    for segment in _split_shell_segments(shell_src):
        for stage_idx, stage_str in enumerate(_split_pipeline_stages(segment)):
            has_stdin = (stage_idx > 0) or _has_unquoted_stdin_redirect(stage_str)
            try:
                raw_tokens = shlex.split(stage_str, posix=use_posix)
            except ValueError:
                raw_tokens = stage_str.split()
            tokens = _strip_wrappers_and_keywords(_strip_redirections(raw_tokens))
            if not tokens:
                continue

            is_py = _is_python_bin(tokens[0])
            if is_py and not has_stdin:
                py_args = [t.strip("\"'") for t in tokens[1:]]
                if len(py_args) == 0 or all(tok in _PY_REPL_FLAGS for tok in py_args):
                    return (
                        "shell.interactive_repl_denied",
                        "Execution Governor [shell.interactive_repl_denied]: Bare interactive "
                        "Python REPL without -c, -m, a script path, or stdin redirection hangs "
                        "indefinitely in non-interactive shells.",
                    )

            if not has_stdin:
                py_script = _find_python_script(tokens)
                if py_script is not None:
                    script_tok, rem_args = py_script
                    script_name = Path(script_tok.replace("\\", "/")).name.lower()
                    is_hook = (
                        script_name.endswith(("_guard.py", "_router.py", "_hook.py"))
                        and not script_name.startswith(("test_", "bench_"))
                    ) or script_name in (
                        "execution_governor.py",
                        "shell_hang_guard.py",
                        "eutectic_hook.py",
                        "model_stack_router.py",
                        "suite_dispatch.py",
                        "governor_hook.py",
                    )
                    clean_rem = [a.strip("\"'") for a in rem_args]
                    if is_hook and not any(arg in _HOOK_NON_BLOCKING_ARGS for arg in clean_rem):
                        return (
                            "shell.hook_stdin_hang_denied",
                            "Execution Governor [shell.hook_stdin_hang_denied]: Hook script "
                            f"'{script_name}' invoked with open stdin blocks on sys.stdin.read(). "
                            "Pass '--self-test', '--help', a subcommand, or redirect stdin ('< /dev/null').",
                        )

            if plat.startswith("darwin") and is_py:
                code_text = _inline_python_code(tokens, stage_str, heredoc_bodies)
                if code_text and _POLARS_WORD_RE.search(code_text) and _FORK_CALL_RE.search(code_text):
                    return (
                        "shell.macos_polars_fork_denied",
                        "Execution Governor [shell.macos_polars_fork_denied]: macOS fork + Polars "
                        "deadlock hazard: multiprocessing 'fork' context deadlocks Polars/Rayon "
                        "threadpools on darwin. Use get_context('spawn') or isolated subprocesses.",
                    )

    detach_reason = _check_detached_background_without_wait(shell_src, use_posix)
    if detach_reason is not None:
        return ("shell.detached_background_denied", detach_reason)

    return None


def _escape_windows_unquoted_backslashes(src: str) -> str:
    out: list[str] = []
    in_s = False
    in_d = False
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if in_s:
            out.append(ch)
            if ch == "'":
                in_s = False
            i += 1
            continue
        if in_d:
            if ch == "\\" and i + 1 < n and src[i + 1] in ('"', "\\", "$", "`"):
                out.append(ch)
                out.append(src[i + 1])
                i += 2
                continue
            out.append(ch)
            if ch == '"':
                in_d = False
            i += 1
            continue
        if ch == "'":
            in_s = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_d = True
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and (i + 1 == n or src[i + 1] not in ('"', "'")):
            out.append("\\\\")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def tokenize_shell_words(clause: str, *, platform_override: str = "") -> list[str]:
    """Split a shell clause into words while preserving unquoted Windows path backslashes."""
    plat = (
        platform_override
        or os.environ.get("EXECUTION_GOVERNOR_PLATFORM")
        or sys.platform
    ).strip().lower()
    prepared = _escape_windows_unquoted_backslashes(clause) if plat.startswith("win") else clause
    try:
        return shlex.split(prepared, posix=True)
    except ValueError:
        return clause.split()


def _tokenize_clause(clause: str) -> list[str]:
    return tokenize_shell_words(clause)


def _norm_bin_name(token: str) -> str:
    clean = token.strip("\"'")
    base = Path(clean.replace("\\", "/")).name.lower()
    return base[:-4] if base.endswith(".exe") else base


def _consume_python_startup_flags(tokens: Sequence[str], start: int) -> int:
    i = start
    n = len(tokens)
    while i < n:
        tok = tokens[i].strip("\"'")
        if tok in ("-W", "-X", "--check-hash-based-pycs"):
            i += 2
            continue
        if (tok.startswith(("-W", "-X")) and len(tok) > 2) or tok.startswith("--check-hash-based-pycs="):
            i += 1
            continue
        if tok in _PY_STARTUP_FLAGS:
            i += 1
            continue
        if (
            tok.startswith("-")
            and not tok.startswith("--")
            and len(tok) > 1
            and set(tok[1:]) <= _PY_SHORT_STARTUP_CHARS
        ):
            i += 1
            continue
        break
    return i


def _unquoted_pair_state(text: str, open_ch: str, close_ch: str) -> tuple[bool, bool, bool]:
    in_s = False
    in_d = False
    esc = False
    depth = 0
    min_depth = 0
    wraps_whole = bool(text) and text[0] == open_ch and text[-1] == close_ch
    for idx, ch in enumerate(text):
        if esc:
            esc = False
            continue
        if not in_s and ch == "\\":
            esc = True
            continue
        if not in_d and ch == "'":
            in_s = not in_s
            continue
        if not in_s and ch == '"':
            in_d = not in_d
            continue
        if in_s or in_d:
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth < min_depth:
                min_depth = depth
        if wraps_whole and idx < len(text) - 1 and depth <= 0:
            wraps_whole = False
    if wraps_whole and (depth != 0 or in_s or in_d):
        wraps_whole = False
    unmatched_open_start = bool(text) and text[0] == open_ch and depth > 0
    unmatched_close_end = (
        bool(text)
        and not in_s
        and not in_d
        and text[-1] == close_ch
        and (depth < 0 or min_depth < 0)
    )
    return wraps_whole, unmatched_open_start, unmatched_close_end


def _strip_outer_grouping(text: str) -> str:
    cur = text.strip()
    while cur:
        changed = False
        wraps_p, open_p, close_p = _unquoted_pair_state(cur, "(", ")")
        if wraps_p:
            cur = cur[1:-1].strip()
            changed = True
        elif open_p:
            cur = cur[1:].strip()
            changed = True
        elif close_p:
            cur = cur[:-1].strip()
            changed = True

        if cur:
            brace_open_ok = cur[0] == "{" and (len(cur) == 1 or cur[1].isspace())
            brace_close_ok = cur[-1] == "}" and (len(cur) == 1 or cur[-2].isspace() or cur[-2] == ";")
            wraps_b, open_b, close_b = _unquoted_pair_state(cur, "{", "}")
            if wraps_b and brace_open_ok and brace_close_ok:
                cur = cur[1:-1].strip()
                changed = True
            elif open_b and brace_open_ok:
                cur = cur[1:].strip()
                changed = True
            elif close_b and brace_close_ok:
                cur = cur[:-1].strip()
                changed = True
        if not changed:
            break
    return cur


def _parse_reserve_run_split(tokens: list[str]) -> tuple[list[str], list[str]] | None:
    if not tokens:
        return None
    clean = [t.strip("\"'") for t in tokens]
    if not clean:
        return None

    start_after_run: int | None = None
    base0_norm = _norm_bin_name(clean[0])
    if base0_norm in ("execution-governor", "execution_governor", "governor_hook.py"):
        if len(clean) >= 3 and clean[1] == "reserve" and clean[2] == "run":
            start_after_run = 3
    elif base0_norm.endswith("heavy_reservation.py"):
        if len(clean) >= 2 and clean[1] == "run":
            start_after_run = 2
    elif _is_python_bin(clean[0]):
        i = _consume_python_startup_flags(clean, 1)
        if i < len(clean):
            tok = clean[i]
            if tok == "-m" and i + 1 < len(clean):
                mod = clean[i + 1].lower()
                if (
                    mod in ("execution_governor", "execution_governor.cli")
                    and i + 3 < len(clean)
                    and clean[i + 2] == "reserve"
                    and clean[i + 3] == "run"
                ):
                    start_after_run = i + 4
            elif tok.startswith("-m") and len(tok) > 2:
                mod = tok[2:].lower()
                if (
                    mod in ("execution_governor", "execution_governor.cli")
                    and i + 2 < len(clean)
                    and clean[i + 1] == "reserve"
                    and clean[i + 2] == "run"
                ):
                    start_after_run = i + 3
            else:
                j = i + 1 if tok == "--" else i
                if j < len(clean):
                    script_name = Path(clean[j].replace("\\", "/")).name.lower()
                    if (
                        script_name == "governor_hook.py"
                        and j + 2 < len(clean)
                        and clean[j + 1] == "reserve"
                        and clean[j + 2] == "run"
                    ):
                        start_after_run = j + 3
                    elif (
                        script_name.endswith("heavy_reservation.py")
                        and j + 1 < len(clean)
                        and clean[j + 1] == "run"
                    ):
                        start_after_run = j + 2

    if start_after_run is None:
        return None

    try:
        sep_idx = clean.index("--", start_after_run)
    except ValueError:
        return clean[start_after_run:], []
    return clean[start_after_run:sep_idx], tokens[sep_idx + 1 :]


def _unwrap_reserve_run(tokens: list[str]) -> list[str] | None:
    parsed = _parse_reserve_run_split(tokens)
    if parsed is None or not parsed[1]:
        return None
    return parsed[1]


def _unwrap_uvx_tool_tokens(tokens: list[str], start: int) -> list[str]:
    j = start
    n = len(tokens)
    while j < n:
        utok = tokens[j].strip("\"'")
        if utok == "--":
            j += 1
            break
        if utok in _UVX_VAL_FLAGS:
            j += 2
            continue
        if utok.startswith(_UVX_VAL_PREFIXES) or utok.startswith("-"):
            j += 1
            continue
        break
    rem = list(tokens[j:])
    if rem:
        head = rem[0].strip("\"'")
        if "/" not in head and "\\" not in head and "@" in head:
            tool_name = head.split("@", 1)[0]
            if tool_name:
                rem[0] = tool_name
    return rem


def _unwrap_execution_wrappers(tokens: list[str]) -> tuple[list[str], bool, bool, bool]:
    """Iteratively unwrap transparent execution wrappers.

    Returns `(inner_tokens, used_reserve_run, used_uv_run, is_command_lookup)`.
    """
    cur = list(tokens)
    used_reserve_run = False
    used_uv_run = False
    steps = 0
    while cur and steps < 32:
        steps += 1
        prev = cur
        tok = cur[0].strip("\"'")
        if not tok:
            cur = cur[1:]
            continue
        if tok in _PLAIN_COMPOUND_KEYWORDS or _ENV_ASSIGN_RE.match(tok):
            cur = cur[1:]
            continue

        base_norm = _norm_bin_name(tok)
        if base_norm == "exec":
            j = 1
            while j < len(cur):
                etok = cur[j].strip("\"'")
                if etok == "--":
                    j += 1
                    break
                if etok == "-a":
                    j += 2
                    continue
                if etok.startswith("-"):
                    j += 1
                    continue
                break
            cur = cur[j:]
            continue

        if base_norm == "command":
            j = 1
            is_lookup = False
            while j < len(cur):
                ctok = cur[j].strip("\"'")
                if ctok == "--":
                    j += 1
                    break
                if ctok.startswith("-") and not ctok.startswith("--") and len(ctok) > 1:
                    if "v" in ctok[1:] or "V" in ctok[1:]:
                        is_lookup = True
                    j += 1
                    continue
                break
            if is_lookup:
                return cur, used_reserve_run, used_uv_run, True
            cur = cur[j:]
            continue

        if base_norm == "env":
            rest = list(cur[1:])
            j = 0
            split_steps = 0
            while j < len(rest):
                etok = rest[j].strip("\"'")
                if etok == "--":
                    j += 1
                    break
                if etok in _ENV_VAL_FLAGS:
                    j += 2
                    continue
                if etok.startswith(("--unset=", "--chdir=", "--argv0=")):
                    j += 1
                    continue
                if etok in ("-S", "--split-string") and j + 1 < len(rest) and split_steps < 4:
                    split_steps += 1
                    expanded = tokenize_shell_words(rest[j + 1])
                    rest = expanded + rest[j + 2 :]
                    j = 0
                    continue
                if etok.startswith("--split-string=") and split_steps < 4:
                    split_steps += 1
                    expanded = tokenize_shell_words(etok.split("=", 1)[1])
                    rest = expanded + rest[j + 1 :]
                    j = 0
                    continue
                if etok.startswith("-S") and len(etok) > 2 and split_steps < 4:
                    split_steps += 1
                    expanded = tokenize_shell_words(etok[2:])
                    rest = expanded + rest[j + 1 :]
                    j = 0
                    continue
                if etok.startswith("-"):
                    j += 1
                    continue
                if _ENV_ASSIGN_RE.match(etok):
                    j += 1
                    continue
                break
            cur = rest[j:]
            continue

        if base_norm == "time":
            j = 1
            while j < len(cur):
                ttok = cur[j].strip("\"'")
                if ttok == "--":
                    j += 1
                    break
                if ttok in ("-f", "--format", "-o", "--output"):
                    j += 2
                    continue
                if ttok.startswith("-"):
                    j += 1
                    continue
                break
            cur = cur[j:]
            continue

        if base_norm == "nice":
            j = 1
            while j < len(cur):
                ntok = cur[j].strip("\"'")
                if ntok == "--":
                    j += 1
                    break
                if ntok in ("-n", "--adjustment"):
                    j += 2
                    continue
                if ntok.startswith("--adjustment=") or (ntok.startswith("-n") and len(ntok) > 2):
                    j += 1
                    continue
                if _NICE_NUMERIC_ADJ_RE.fullmatch(ntok):
                    j += 1
                    continue
                break
            cur = cur[j:]
            continue

        if base_norm == "timeout":
            j = 1
            while j < len(cur):
                ttok = cur[j].strip("\"'")
                if ttok == "--":
                    j += 1
                    break
                if ttok in _TIMEOUT_VAL_FLAGS:
                    j += 2
                    continue
                if ttok.startswith(("--kill-after=", "--signal=", "-k", "-s")) and len(ttok) > 2:
                    j += 1
                    continue
                if ttok.startswith("-"):
                    j += 1
                    continue
                break
            if j < len(cur):
                j += 1
            cur = cur[j:]
            continue

        if base_norm == "nohup":
            j = 1
            if j < len(cur) and cur[j].strip("\"'") == "--":
                j += 1
            cur = cur[j:]
            continue

        if base_norm == "setsid":
            j = 1
            while j < len(cur):
                stok = cur[j].strip("\"'")
                if stok == "--":
                    j += 1
                    break
                if stok.startswith("-"):
                    j += 1
                    continue
                break
            cur = cur[j:]
            continue

        if base_norm == "stdbuf":
            j = 1
            while j < len(cur):
                stok = cur[j].strip("\"'")
                if stok == "--":
                    j += 1
                    break
                if stok in ("-i", "--input", "-o", "--output", "-e", "--error"):
                    j += 2
                    continue
                if stok.startswith(("-i", "-o", "-e", "--input=", "--output=", "--error=")):
                    j += 1
                    continue
                break
            cur = cur[j:]
            continue

        if base_norm == "caffeinate":
            j = 1
            while j < len(cur):
                ctok = cur[j].strip("\"'")
                if ctok == "--":
                    j += 1
                    break
                if ctok in ("-t", "-w"):
                    j += 2
                    continue
                if ctok.startswith("-"):
                    j += 1
                    continue
                break
            cur = cur[j:]
            continue

        if base_norm == "uv" and len(cur) >= 2 and cur[1].strip("\"'") == "run":
            used_uv_run = True
            j = 2
            uv_module_mode = False
            uv_script_mode = False
            uv_inline_target: tuple[str, str] | None = None
            while j < len(cur):
                utok = cur[j].strip("\"'")
                if utok == "--":
                    j += 1
                    break
                if utok in ("-m", "--module"):
                    uv_module_mode = True
                    j += 1
                    continue
                if utok.startswith("--module="):
                    uv_inline_target = ("module", utok.split("=", 1)[1])
                    j += 1
                    continue
                if utok in ("-s", "--script"):
                    uv_script_mode = True
                    j += 1
                    continue
                if utok.startswith("--script="):
                    uv_inline_target = ("script", utok.split("=", 1)[1])
                    j += 1
                    continue
                if utok in _UV_RUN_BOOL_FLAGS:
                    j += 1
                    continue
                if utok in _UV_RUN_VAL_FLAGS:
                    j += 2
                    continue
                if utok.startswith(_UV_RUN_VAL_PREFIXES) or (utok.startswith("--") and "=" in utok):
                    j += 1
                    continue
                break
            rem = cur[j:]
            if uv_inline_target is not None:
                kind, target = uv_inline_target
                cur = ["python", "-m", target, *rem] if kind == "module" else ["python", target, *rem]
            elif uv_module_mode and rem:
                cur = ["python", "-m", *rem]
            elif uv_script_mode and rem:
                cur = ["python", *rem]
            else:
                cur = rem
            continue

        if (
            base_norm == "uv"
            and len(cur) >= 3
            and cur[1].strip("\"'") == "tool"
            and cur[2].strip("\"'") == "run"
        ):
            cur = _unwrap_uvx_tool_tokens(cur, 3)
            continue

        if base_norm == "uvx":
            cur = _unwrap_uvx_tool_tokens(cur, 1)
            continue

        if base_norm in ("poetry", "pipenv") and len(cur) >= 2 and cur[1].strip("\"'") == "run":
            cur = cur[2:]
            continue

        unwrapped = _unwrap_reserve_run(cur)
        if unwrapped is not None:
            used_reserve_run = True
            cur = unwrapped
            continue

        if cur == prev:
            break

    return cur, used_reserve_run, used_uv_run, False


def unwrap_runner_tokens(tokens: list[str]) -> tuple[list[str], bool]:
    """Iteratively unwrap env/wrapper runners, `uv run [--flags]`, and `reserve run ... --` wrappers.

    Returns `(inner_tokens, saw_uv_run)`.
    """
    inner, _used_reserve, saw_uv_run, _is_lookup = _unwrap_execution_wrappers(tokens)
    return inner, saw_uv_run


def _classify_governor_admin(clean: Sequence[str]) -> tuple[str, tuple[str, ...]] | None:
    if not clean:
        return None
    base0_norm = _norm_bin_name(clean[0])
    if base0_norm in ("execution-governor", "execution_governor", "governor_hook.py") or base0_norm.endswith(
        "heavy_reservation.py"
    ):
        head = [clean[0]]
        if len(clean) >= 2 and not clean[1].startswith("-"):
            head.append(clean[1])
            if clean[1] == "reserve" and len(clean) >= 3 and not clean[2].startswith("-"):
                head.append(clean[2])
        return base0_norm, tuple(head)
    if _is_python_bin(clean[0]):
        i = _consume_python_startup_flags(clean, 1)
        if i < len(clean):
            tok = clean[i]
            mod = ""
            next_idx = i + 1
            if tok == "-m" and i + 1 < len(clean):
                mod = clean[i + 1].lower()
                next_idx = i + 2
            elif tok.startswith("-m") and len(tok) > 2:
                mod = tok[2:].lower()
                next_idx = i + 1
            if mod == "execution_governor" or mod.startswith("execution_governor."):
                head = [clean[0], "-m", mod]
                if next_idx < len(clean) and not clean[next_idx].startswith("-"):
                    head.append(clean[next_idx])
                    if (
                        clean[next_idx] == "reserve"
                        and next_idx + 1 < len(clean)
                        and not clean[next_idx + 1].startswith("-")
                    ):
                        head.append(clean[next_idx + 1])
                return mod, tuple(head)
            j = i + 1 if tok == "--" else i
            if j < len(clean):
                script_name = Path(clean[j].replace("\\", "/")).name.lower()
                if script_name == "governor_hook.py" or script_name.endswith("heavy_reservation.py"):
                    head = [clean[0], clean[j]]
                    if j + 1 < len(clean) and not clean[j + 1].startswith("-"):
                        head.append(clean[j + 1])
                        if (
                            clean[j + 1] == "reserve"
                            and j + 2 < len(clean)
                            and not clean[j + 2].startswith("-")
                        ):
                            head.append(clean[j + 2])
                    return script_name, tuple(head)
    return None


def _is_value_taking_option(tok: str, low: str) -> bool:
    if tok in _DRY_RUN_VALUE_SHORT_OPTIONS:
        return True
    if not low.startswith("--") or "=" in low:
        return False
    if low.startswith(("--no-", "--enable-", "--disable-", "--skip-")):
        return False
    return low in _DRY_RUN_VALUE_LONG_OPTIONS or low.endswith(_DRY_RUN_VALUE_OPTION_SUFFIXES)


def _has_fast_fail_exempt_flag(args: Sequence[str]) -> bool:
    """Return True if script arguments carry pre-confirmation fast-fail screening flags."""
    n = len(args)
    idx = 0
    while idx < n:
        tok = args[idx].strip("\"'")
        if tok == "--":
            break
        low = tok.lower()
        if low.startswith("--stage="):
            stage_val = low.split("=", 1)[1].strip("\"'")
            if "fast-fail" in stage_val:
                return True
            idx += 1
            continue
        if low == "--stage":
            if idx + 1 < n:
                nxt = args[idx + 1].strip("\"'")
                if nxt == "--":
                    break
                if "fast-fail" in nxt.lower():
                    return True
            idx += 2
            continue
        if _FAST_FAIL_FLAG_RE.fullmatch(low) is not None:
            if not low.startswith(("--no-", "--disable-")):
                if "=" in low:
                    rhs = low.split("=", 1)[1].strip("\"'")
                    if rhs not in _FALSY_FLAG_VALUES:
                        return True
                else:
                    return True
            idx += 1
            continue
        if _is_value_taking_option(tok, low):
            if idx + 1 < n and args[idx + 1].strip("\"'") == "--":
                break
            idx += 2
            continue
        idx += 1
    return False


def _has_dry_run_exempt_flag(args: Sequence[str]) -> bool:
    """Return True if script arguments carry lightweight non-compute/help/dry-run flags."""
    n = len(args)
    idx = 0
    while idx < n:
        tok = args[idx].strip("\"'")
        if tok == "--":
            break
        low = tok.lower()
        if tok == "-h" or low in _DRY_RUN_EXEMPT_LONG_FLAGS or low == "--stage=dry-run":
            return True
        if low == "--stage":
            if idx + 1 < n:
                nxt = args[idx + 1].strip("\"'")
                if nxt == "--":
                    break
                if nxt.lower() == "dry-run":
                    return True
            idx += 2
            continue
        if _is_value_taking_option(tok, low):
            if idx + 1 < n and args[idx + 1].strip("\"'") == "--":
                break
            idx += 2
            continue
        idx += 1
    return False


def _parse_subshell_invocation(tokens: Sequence[str]) -> tuple[str | None, str | None, int]:
    """Return `(inline_c_cmd, positional_script, script_idx)` for `sh|bash|zsh ...` invocations."""
    j = 1
    n = len(tokens)
    read_stdin = False
    while j < n:
        st = tokens[j].strip("\"'")
        if st in ("--", "-"):
            j += 1
            break
        if st in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file") and j + 1 < n:
            j += 2
            continue
        if st.startswith("-") and not st.startswith("--"):
            flags = st[1:]
            if "c" in flags:
                if j + 1 < n:
                    return tokens[j + 1], None, -1
                return None, None, -1
            if "s" in flags:
                read_stdin = True
            j += 1
            continue
        if st.startswith(("-", "+")):
            j += 1
            continue
        break
    if read_stdin:
        return None, None, -1
    if j < n:
        cand = tokens[j].strip("\"'")
        if cand and cand != "-":
            return None, cand, j
    return None, None, -1


def _strip_unquoted_shell_comments(shell_src: str) -> str:
    """Strip POSIX shell comments (`#...` at word start outside quotes) line by line."""
    if "#" not in shell_src:
        return shell_src
    out: list[str] = []
    in_s = False
    in_d = False
    esc = False
    i = 0
    n = len(shell_src)
    while i < n:
        ch = shell_src[i]
        if esc:
            out.append(ch)
            esc = False
            i += 1
            continue
        if not in_s and ch == "\\":
            out.append(ch)
            esc = True
            i += 1
            continue
        if not in_d and ch == "'":
            out.append(ch)
            in_s = not in_s
            i += 1
            continue
        if not in_s and ch == '"':
            out.append(ch)
            in_d = not in_d
            i += 1
            continue
        if not in_s and not in_d and ch == "#" and (i == 0 or shell_src[i - 1] in " \t\r\n;|&()"):
            while i < n and shell_src[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_piped_shell_payload(tokens: Sequence[str]) -> str | None:
    """Extract literal shell text emitted by `echo`/`printf` when piped into a stdin subshell."""
    if len(tokens) < 2:
        return None
    head = _norm_bin_name(tokens[0])
    if head == "echo":
        idx = 1
        interpret_escapes = False
        while idx < len(tokens):
            t = tokens[idx]
            if t.startswith("-") and len(t) > 1 and set(t[1:]) <= {"n", "e", "E"}:
                if "e" in t[1:]:
                    interpret_escapes = True
                elif "E" in t[1:]:
                    interpret_escapes = False
                idx += 1
                continue
            break
        if idx >= len(tokens):
            return None
        payload = " ".join(tokens[idx:])
        if interpret_escapes:
            payload = payload.replace("\\n", "\n").replace("\\t", "\t")
        return payload
    if head == "printf":
        idx = 1
        if idx < len(tokens) and tokens[idx] == "--":
            idx += 1
        if idx >= len(tokens):
            return None
        fmt = tokens[idx]
        args = tokens[idx + 1 :]
        payload = "\n".join(args) if args and "%s" in fmt else " ".join(tokens[idx:])
        return payload.replace("\\n", "\n").replace("\\t", "\t")
    return None


def _wrap_propagated_entrypoints(
    sub_eps: Sequence[SegmentEntrypoint],
    *,
    used_reserve_run: bool,
    used_uv_run: bool,
    force_non_exempt: bool = False,
) -> list[SegmentEntrypoint]:
    if not (used_reserve_run or used_uv_run or force_non_exempt):
        return list(sub_eps)
    return [
        SegmentEntrypoint(
            stage_text=sub_ep.stage_text,
            head_binary=sub_ep.head_binary,
            head_tokens=sub_ep.head_tokens,
            script_entrypoint=sub_ep.script_entrypoint,
            module_entrypoint=sub_ep.module_entrypoint,
            is_excluded=sub_ep.is_excluded,
            is_passive=sub_ep.is_passive,
            is_governor_admin=sub_ep.is_governor_admin,
            used_reserve_run=sub_ep.used_reserve_run or used_reserve_run,
            used_uv_run=sub_ep.used_uv_run or used_uv_run,
            is_inline_python=sub_ep.is_inline_python,
            is_dry_run_exempt=False if force_non_exempt else sub_ep.is_dry_run_exempt,
            is_fast_fail_exempt=False if force_non_exempt else sub_ep.is_fast_fail_exempt,
        )
        for sub_ep in sub_eps
    ]


def _extract_subshell_c_and_script(tokens: Sequence[str]) -> tuple[str | None, str | None]:
    """Return `(inline_c_cmd, positional_script)` for `sh|bash|zsh ...` invocations."""
    inline_c, script, _ = _parse_subshell_invocation(tokens)
    return inline_c, script


def _classify_stage_entrypoint(
    stage_text: str,
    inner: list[str],
    *,
    used_reserve_run: bool,
    used_uv_run: bool,
    is_command_lookup: bool,
) -> SegmentEntrypoint | None:
    if not inner:
        return None
    clean = [t.strip("\"'") for t in inner]
    if not clean or not clean[0] or clean[0].startswith("#"):
        return None

    if is_command_lookup:
        lookup_head = tuple(clean[:2]) if len(clean) >= 2 else (clean[0],)
        return SegmentEntrypoint(
            stage_text=stage_text,
            head_binary="command",
            head_tokens=lookup_head,
            is_excluded=True,
            is_passive=True,
            used_reserve_run=used_reserve_run,
            used_uv_run=used_uv_run,
        )

    admin_match = _classify_governor_admin(clean)
    if admin_match is not None:
        admin_bin, admin_head = admin_match
        return SegmentEntrypoint(
            stage_text=stage_text,
            head_binary=admin_bin,
            head_tokens=admin_head,
            is_excluded=True,
            is_passive=False,
            is_governor_admin=True,
            used_reserve_run=used_reserve_run,
            used_uv_run=used_uv_run,
        )

    head_norm = _norm_bin_name(clean[0])
    is_passive = head_norm in PASSIVE_INSPECTION_BINARIES
    if head_norm in NON_HEAVY_ENTRYPOINT_BINARIES or is_passive:
        return SegmentEntrypoint(
            stage_text=stage_text,
            head_binary=head_norm,
            head_tokens=(clean[0],),
            is_excluded=True,
            is_passive=is_passive,
            used_reserve_run=used_reserve_run,
            used_uv_run=used_uv_run,
            is_dry_run_exempt=_has_dry_run_exempt_flag(clean[1:]),
            is_fast_fail_exempt=_has_fast_fail_exempt_flag(clean[1:]),
        )

    if _is_python_bin(clean[0]):
        i = _consume_python_startup_flags(clean, 1)
        if i >= len(clean):
            return SegmentEntrypoint(
                stage_text=stage_text,
                head_binary=head_norm,
                head_tokens=(clean[0],),
                used_reserve_run=used_reserve_run,
                used_uv_run=used_uv_run,
            )
        tok = clean[i]
        is_short_c = (
            tok == "-c"
            or (tok.startswith("-c") and len(tok) > 2)
            or (
                tok.startswith("-")
                and not tok.startswith("--")
                and tok.endswith("c")
                and set(tok[1:-1]) <= _PY_SHORT_STARTUP_CHARS
            )
        )
        if is_short_c:
            return SegmentEntrypoint(
                stage_text=stage_text,
                head_binary=head_norm,
                head_tokens=(clean[0], "-c"),
                used_reserve_run=used_reserve_run,
                used_uv_run=used_uv_run,
                is_inline_python=True,
            )

        mod: str | None = None
        mod_arg_start = i + 2
        if tok == "-m" and i + 1 < len(clean):
            mod = clean[i + 1]
            mod_arg_start = i + 2
        elif tok.startswith("-m") and len(tok) > 2:
            mod = tok[2:]
            mod_arg_start = i + 1
        elif (
            tok.startswith("-")
            and not tok.startswith("--")
            and tok.endswith("m")
            and set(tok[1:-1]) <= _PY_SHORT_STARTUP_CHARS
            and i + 1 < len(clean)
        ):
            mod = clean[i + 1]
            mod_arg_start = i + 2
        if mod is not None:
            mod_low = mod.lower()
            mod_top = mod_low.split(".", 1)[0]
            mod_dry_run = _has_dry_run_exempt_flag(clean[mod_arg_start:])
            mod_fast_fail = _has_fast_fail_exempt_flag(clean[mod_arg_start:])
            if mod_low in NON_HEAVY_PYTHON_MODULES or mod_top in NON_HEAVY_PYTHON_MODULES:
                return SegmentEntrypoint(
                    stage_text=stage_text,
                    head_binary=head_norm,
                    head_tokens=(clean[0], "-m", mod),
                    is_excluded=True,
                    used_reserve_run=used_reserve_run,
                    used_uv_run=used_uv_run,
                    is_dry_run_exempt=mod_dry_run,
                    is_fast_fail_exempt=mod_fast_fail,
                )
            return SegmentEntrypoint(
                stage_text=stage_text,
                head_binary=head_norm,
                head_tokens=(clean[0], "-m", mod),
                module_entrypoint=mod,
                used_reserve_run=used_reserve_run,
                used_uv_run=used_uv_run,
                is_dry_run_exempt=mod_dry_run,
                is_fast_fail_exempt=mod_fast_fail,
            )

        if tok in ("-V", "--version", "-h", "--help", "-"):
            return SegmentEntrypoint(
                stage_text=stage_text,
                head_binary=head_norm,
                head_tokens=(clean[0], tok),
                used_reserve_run=used_reserve_run,
                used_uv_run=used_uv_run,
                is_dry_run_exempt=tok in ("-V", "--version", "-h", "--help"),
            )

        script_idx = i + 1 if tok == "--" else i
        if script_idx < len(clean) and clean[script_idx] != "-":
            script_tok = clean[script_idx]
            script_base = _norm_bin_name(script_tok)
            script_dry_run = _has_dry_run_exempt_flag(clean[script_idx + 1 :])
            script_fast_fail = _has_fast_fail_exempt_flag(clean[script_idx + 1 :])
            if script_base in NON_HEAVY_ENTRYPOINT_BINARIES:
                return SegmentEntrypoint(
                    stage_text=stage_text,
                    head_binary=script_base,
                    head_tokens=(clean[0], script_tok),
                    is_excluded=True,
                    is_passive=script_base in PASSIVE_INSPECTION_BINARIES,
                    used_reserve_run=used_reserve_run,
                    used_uv_run=used_uv_run,
                    is_dry_run_exempt=script_dry_run,
                    is_fast_fail_exempt=script_fast_fail,
                )
            return SegmentEntrypoint(
                stage_text=stage_text,
                head_binary=head_norm,
                head_tokens=(clean[0], script_tok),
                script_entrypoint=script_tok,
                used_reserve_run=used_reserve_run,
                used_uv_run=used_uv_run,
                is_dry_run_exempt=script_dry_run,
                is_fast_fail_exempt=script_fast_fail,
            )
        return SegmentEntrypoint(
            stage_text=stage_text,
            head_binary=head_norm,
            head_tokens=(clean[0],),
            used_reserve_run=used_reserve_run,
            used_uv_run=used_uv_run,
        )

    if head_norm in _SUBSHELL_BINS:
        _, sub_script, sub_idx = _parse_subshell_invocation(inner)
        if sub_script is not None:
            sub_dry_run = _has_dry_run_exempt_flag(clean[sub_idx + 1 :]) if sub_idx >= 0 else False
            sub_fast_fail = _has_fast_fail_exempt_flag(clean[sub_idx + 1 :]) if sub_idx >= 0 else False
            return SegmentEntrypoint(
                stage_text=stage_text,
                head_binary=head_norm,
                head_tokens=(clean[0], sub_script),
                script_entrypoint=sub_script,
                used_reserve_run=used_reserve_run,
                used_uv_run=used_uv_run,
                is_dry_run_exempt=sub_dry_run,
                is_fast_fail_exempt=sub_fast_fail,
            )
        return SegmentEntrypoint(
            stage_text=stage_text,
            head_binary=head_norm,
            head_tokens=(clean[0],),
            used_reserve_run=used_reserve_run,
            used_uv_run=used_uv_run,
        )

    if head_norm == "eval":
        return SegmentEntrypoint(
            stage_text=stage_text,
            head_binary=head_norm,
            head_tokens=(clean[0],),
            script_entrypoint=clean[0],
            used_reserve_run=used_reserve_run,
            used_uv_run=used_uv_run,
            is_dry_run_exempt=False,
        )

    return SegmentEntrypoint(
        stage_text=stage_text,
        head_binary=head_norm,
        head_tokens=(clean[0],),
        script_entrypoint=clean[0],
        used_reserve_run=used_reserve_run,
        used_uv_run=used_uv_run,
        is_dry_run_exempt=_has_dry_run_exempt_flag(clean[1:]),
        is_fast_fail_exempt=_has_fast_fail_exempt_flag(clean[1:]),
    )


def _extract_entrypoints_from_src(shell_src: str, *, _depth: int = 0) -> list[SegmentEntrypoint]:
    results: list[SegmentEntrypoint] = []
    clean_src = _strip_unquoted_shell_comments(shell_src)
    for segment in _split_shell_segments(clean_src):
        prev_piped_payload: str | None = None
        for raw_stage in _split_pipeline_stages(segment):
            stage = _strip_outer_grouping(raw_stage)
            if not stage or stage.lstrip().startswith("#"):
                prev_piped_payload = None
                continue
            raw_tokens = tokenize_shell_words(stage)
            toks = _strip_redirections(raw_tokens)
            inner, used_reserve_run, used_uv_run, is_command_lookup = _unwrap_execution_wrappers(toks)
            if not inner:
                prev_piped_payload = None
                continue
            head_norm = _norm_bin_name(inner[0])
            if not is_command_lookup and head_norm == "eval" and _depth < 3:
                eval_args = inner[2:] if len(inner) > 1 and inner[1].strip("\"'") == "--" else inner[1:]
                if eval_args:
                    eval_src, _ = strip_heredoc_bodies(" ".join(eval_args))
                    eval_eps = _extract_entrypoints_from_src(eval_src, _depth=_depth + 1)
                    if eval_eps:
                        results.extend(
                            _wrap_propagated_entrypoints(
                                eval_eps,
                                used_reserve_run=used_reserve_run,
                                used_uv_run=used_uv_run,
                            )
                        )
                        prev_piped_payload = None
                        continue
            if not is_command_lookup and head_norm in _SUBSHELL_BINS and _depth < 3:
                sub_cmd, sub_script = _extract_subshell_c_and_script(inner)
                if sub_cmd is not None:
                    sub_src, _ = strip_heredoc_bodies(sub_cmd)
                    sub_eps = _extract_entrypoints_from_src(sub_src, _depth=_depth + 1)
                    results.extend(
                        _wrap_propagated_entrypoints(
                            sub_eps,
                            used_reserve_run=used_reserve_run,
                            used_uv_run=used_uv_run,
                        )
                    )
                    prev_piped_payload = None
                    continue
                if sub_script is None and prev_piped_payload is not None:
                    piped_src, _ = strip_heredoc_bodies(prev_piped_payload)
                    piped_eps = _extract_entrypoints_from_src(piped_src, _depth=_depth + 1)
                    if piped_eps:
                        results.extend(
                            _wrap_propagated_entrypoints(
                                piped_eps,
                                used_reserve_run=used_reserve_run,
                                used_uv_run=used_uv_run,
                                force_non_exempt=True,
                            )
                        )
                        prev_piped_payload = None
                        continue
            ep = _classify_stage_entrypoint(
                stage,
                inner,
                used_reserve_run=used_reserve_run,
                used_uv_run=used_uv_run,
                is_command_lookup=is_command_lookup,
            )
            if ep is not None:
                results.append(ep)
            prev_piped_payload = None if is_command_lookup else _extract_piped_shell_payload(inner)
    return results


def extract_executed_entrypoints(cmd: str) -> list[SegmentEntrypoint]:
    """Strip heredocs, split segments/stages, unwrap execution wrappers, and classify entrypoints."""
    shell_src, _ = strip_heredoc_bodies(cmd)
    if not shell_src.strip():
        return []
    return _extract_entrypoints_from_src(shell_src, _depth=0)


def is_excluded_non_heavy_command(cmd: str) -> bool:
    """Return True when every executed stage in `cmd` is a non-heavy, passive, or governor admin command."""
    entrypoints = extract_executed_entrypoints(cmd)
    if not entrypoints:
        return False
    return all(ep.is_excluded or ep.is_passive or ep.is_governor_admin for ep in entrypoints)


def is_dry_run_exempt_command(cmd: str) -> bool:
    """Return True when every non-excluded executed stage carries a dry-run, help, or check flag."""
    entrypoints = extract_executed_entrypoints(cmd)
    if not entrypoints:
        return False
    non_excluded = [
        ep
        for ep in entrypoints
        if not (ep.is_excluded or ep.is_passive or ep.is_governor_admin)
    ]
    if not non_excluded:
        return False
    return all(ep.is_dry_run_exempt for ep in non_excluded)


def is_fast_fail_exempt_command(cmd: str) -> bool:
    """Return True when every non-excluded stage is dry-run or fast-fail exempt, with at least one fast-fail stage."""
    entrypoints = extract_executed_entrypoints(cmd)
    if not entrypoints:
        return False
    non_excluded = [
        ep
        for ep in entrypoints
        if not (ep.is_excluded or ep.is_passive or ep.is_governor_admin)
    ]
    if not non_excluded:
        return False
    return any(ep.is_fast_fail_exempt for ep in non_excluded) and all(
        ep.is_dry_run_exempt or ep.is_fast_fail_exempt for ep in non_excluded
    )


def is_python_command(shell_src: str) -> bool:
    """Return True if any shell clause invokes Python, pytest, or `uv run` (including inside `reserve run`)."""
    clauses, _ = _split_shell_clauses(shell_src)
    for cl in clauses:
        cleaned_cl = _strip_outer_grouping(cl)
        if not cleaned_cl:
            continue
        toks, saw_uv_run = unwrap_runner_tokens(_tokenize_clause(cleaned_cl))
        if saw_uv_run:
            return True
        if not toks:
            continue
        base = Path(toks[0].strip("\"'").replace("\\", "/")).name.lower()
        if _PYTHON_BIN_RE.fullmatch(base) or base == "pytest" or base.endswith(".py"):
            return True
    return False


def _has_unquoted_stdout_redirect(segment: str) -> bool:
    in_s = False
    in_d = False
    esc = False
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if esc:
            esc = False
            i += 1
            continue
        if not in_s and ch == "\\":
            esc = True
            i += 1
            continue
        if not in_d and ch == "'":
            in_s = not in_s
            i += 1
            continue
        if not in_s and ch == '"':
            in_d = not in_d
            i += 1
            continue
        if not in_s and not in_d and ch == ">":
            is_amp_redir = i > 0 and segment[i - 1] == "&" and (i == 1 or segment[i - 2] not in (">", "<"))
            fd_str = ""
            if not is_amp_redir and i > 0 and segment[i - 1].isdigit():
                j = i - 1
                while j > 0 and segment[j - 1].isdigit():
                    j -= 1
                if j == 0 or segment[j - 1] in (" ", "\t", "\n", ";", "|", "&", "(", "{"):
                    fd_str = segment[j:i]

            if fd_str and fd_str != "1":
                i += 2 if (i + 1 < n and segment[i + 1] == ">") else 1
                continue

            nxt = segment[i + 1] if i + 1 < n else ""
            if nxt == "(":
                i += 1
                continue
            if nxt == ">":
                return True
            if nxt == "&":
                k = i + 2
                while k < n and segment[k] in (" ", "\t"):
                    k += 1
                if k < n and (segment[k].isdigit() or segment[k] == "-"):
                    i += 2
                    continue
                if not fd_str and not is_amp_redir and k < n:
                    return True
                i += 2
                continue
            return True
        i += 1
    return False


def _segment_has_stdout_redirect_or_quiet(segment: str) -> bool:
    if _has_unquoted_stdout_redirect(segment):
        return True
    stages = _split_pipeline_stages(segment)
    for stage_idx, stage in enumerate(stages):
        raw_tokens = tokenize_shell_words(stage)
        toks = _strip_redirections(raw_tokens)
        inner, _ = unwrap_runner_tokens(toks)
        if not inner:
            continue
        if stage_idx > 0:
            cmd_name = Path(inner[0].strip("\"'").replace("\\", "/")).name.lower()
            if cmd_name == "tee":
                return True
        for tok in inner:
            clean = tok.strip("\"'")
            if clean in ("-q", "--quiet"):
                return True
    return False


def _segment_uses_lease_wrapper(segment: str) -> bool:
    """Return True when a command segment runs under an execution-governor reserve run lease."""
    return any(ep.used_reserve_run for ep in extract_executed_entrypoints(segment))


def _is_truthy_ratchet_env_value(raw_val: str) -> bool:
    cleaned = raw_val.strip().strip("\"'").strip().lower()
    return cleaned not in _FALSY_RATCHET_ENV_VALUES


def _is_ratchet_env_assignment(tok: str) -> bool:
    if "=" not in tok:
        return False
    key, val = tok.split("=", 1)
    if key.rstrip("+") != _RATCHET_ENV_VAR:
        return False
    return _is_truthy_ratchet_env_value(val)


def _extract_reserve_run_args(tokens: list[str]) -> tuple[list[str], list[str]] | None:
    return _parse_reserve_run_split(tokens)


def _extract_record_ratchet_args(tokens: list[str]) -> list[str] | None:
    if not tokens:
        return None
    clean = [t.strip("\"'") for t in tokens]
    sep_idx = clean.index("--") if "--" in clean else len(clean)
    head = clean[:sep_idx]
    if not head:
        return None

    base0 = Path(head[0].replace("\\", "/")).name.lower()
    base0_norm = base0[:-4] if base0.endswith(".exe") else base0
    if base0_norm in ("execution-governor", "execution_governor", "governor_hook.py"):
        if len(head) >= 2 and head[1] == "record-ratchet":
            return head[2:]
        return None
    if _is_python_bin(head[0]):
        i = 1
        while i < len(head):
            tok = head[i]
            if tok in ("-W", "-X"):
                i += 2
                continue
            if tok.startswith(("-W", "-X")) and len(tok) > 2:
                i += 1
                continue
            if tok in _PY_STARTUP_FLAGS:
                i += 1
                continue
            if tok == "-m" and i + 1 < len(head):
                mod = head[i + 1].lower()
                rem = head[i + 2 :]
                if mod in ("execution_governor", "execution_governor.cli") and len(rem) >= 1 and rem[0] == "record-ratchet":
                    return rem[1:]
                return None
            script_name = Path(tok.replace("\\", "/")).name.lower()
            rem = head[i + 1 :]
            if script_name == "governor_hook.py" and len(rem) >= 1 and rem[0] == "record-ratchet":
                return rem[1:]
            return None
    return None


_RATCHET_RESET_DENY_REASON: str = (
    "Execution Governor [ratchet.self_override_denied]: Agent shell commands may not invoke "
    "`record-ratchet --status reset` without an explicit human [allow-ratchet] token in the "
    "user turn. Pause for human review or have the user run `record-ratchet --status reset` directly."
)
_RATCHET_WORKER_RESET_DENY_REASON: str = (
    "Execution Governor [ratchet.self_override_denied]: Dispatched worker sessions may not invoke "
    "`record-ratchet --status reset` even with inherited parent clearance. Have the root "
    "coordinator reset the ratchet on disk."
)


def _clean_human_text(text: str) -> str:
    if "<" in text:
        text = _SYSTEM_MESSAGE_PREAMBLE_RE.sub("", text)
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
        or row.get("isSidechain") is True
        or row.get("is_sidechain") is True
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
        if (
            msg.get("isMeta") is True
            or msg.get("is_meta") is True
            or msg.get("isSidechain") is True
            or msg.get("is_sidechain") is True
        ):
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


def _blocks_have_assistant_tool_calls(blocks: Sequence[Any]) -> bool:
    for blk in blocks:
        if not isinstance(blk, Mapping):
            continue
        btype = str(blk.get("type") or "").strip().lower()
        if btype in _ASSISTANT_TOOL_BLOCK_TYPES:
            return True
        if any(bool(blk.get(k)) for k in _ASSISTANT_TOOL_BLOCK_KEYS):
            return True
    return False


def _container_has_assistant_tool_calls(container: Mapping[str, Any]) -> bool:
    for key in _ASSISTANT_TOOL_ROW_LIST_KEYS:
        val = container.get(key)
        if isinstance(val, list) and len(val) > 0:
            return True
        if isinstance(val, Mapping) and len(val) > 0:
            return True
    for key in _ASSISTANT_TOOL_ROW_OBJ_KEYS:
        if bool(container.get(key)):
            return True
    for key in ("stop_reason", "stopReason", "finish_reason", "finishReason"):
        raw_sr = container.get(key)
        if isinstance(raw_sr, str) and raw_sr.strip().lower() in (
            "tool_use",
            "tool_calls",
            "function_call",
        ):
            return True
    for key in ("content", "parts"):
        blocks = container.get(key)
        if isinstance(blocks, list) and _blocks_have_assistant_tool_calls(blocks):
            return True
    return False


def _extract_assistant_text_from_blocks(blocks: Sequence[Any]) -> str:
    texts: list[str] = []
    for blk in blocks:
        if isinstance(blk, str):
            if blk.strip():
                texts.append(blk.strip())
            continue
        if not isinstance(blk, Mapping):
            continue
        if blk.get("isMeta") is True or blk.get("is_meta") is True or blk.get("thought") is True:
            continue
        btype = str(blk.get("type") or "").strip().lower()
        if btype in ("thinking", "redacted_thinking") or btype in _ASSISTANT_TOOL_BLOCK_TYPES:
            continue
        if btype and btype not in ("text", "output_text"):
            continue
        raw_txt = blk.get("text")
        if isinstance(raw_txt, str) and raw_txt.strip():
            texts.append(raw_txt.strip())
    return "\n".join(texts)


def _extract_assistant_text_from_container(container: Mapping[str, Any]) -> str:
    resp = container.get("response")
    if isinstance(resp, str) and resp.strip():
        return resp.strip()
    content = container.get("content")
    if isinstance(content, str) and content.strip():
        return content.strip()
    if isinstance(content, list):
        joined = _extract_assistant_text_from_blocks(content)
        if joined:
            return joined
    parts = container.get("parts")
    if isinstance(parts, list):
        joined = _extract_assistant_text_from_blocks(parts)
        if joined:
            return joined
    txt = container.get("text")
    if isinstance(txt, str) and txt.strip():
        return txt.strip()
    return ""


def _classify_assistant_row(row: Mapping[str, Any]) -> tuple[bool, bool, str]:
    """Return `(is_assistant, has_tool_calls, assistant_text)` for a transcript row."""
    if (
        row.get("isMeta") is True
        or row.get("is_meta") is True
        or row.get("isCompactSummary") is True
        or row.get("is_compact_summary") is True
        or row.get("isSystem") is True
        or row.get("is_system") is True
    ):
        return False, False, ""

    raw_type = row.get("type")
    rtype = raw_type.strip().lower() if isinstance(raw_type, str) else ""
    raw_role = row.get("role")
    role = raw_role.strip().lower() if isinstance(raw_role, str) else ""
    msg = row.get("message")
    msg_role = ""
    if isinstance(msg, Mapping):
        if msg.get("isMeta") is True or msg.get("is_meta") is True:
            return False, False, ""
        raw_mr = msg.get("role")
        if isinstance(raw_mr, str):
            msg_role = raw_mr.strip().lower()

    if rtype in ("user", "user_input", "system", "system_message", "generic"):
        return False, False, ""
    if role == "user" or msg_role == "user":
        return False, False, ""

    is_asst = rtype in ("planner_response", "assistant", "gemini", "model") or (
        not rtype
        and (
            role in ("assistant", "model", "gemini")
            or msg_role in ("assistant", "model", "gemini")
        )
    )
    if not is_asst:
        return False, False, ""

    has_tc = _container_has_assistant_tool_calls(row) or (
        isinstance(msg, Mapping) and _container_has_assistant_tool_calls(msg)
    )
    asst_text = ""
    if isinstance(row.get("response"), str) and str(row.get("response")).strip():
        asst_text = str(row.get("response")).strip()
    elif isinstance(msg, Mapping):
        asst_text = _extract_assistant_text_from_container(msg)
    if not asst_text:
        asst_text = _extract_assistant_text_from_container(row)
    return True, has_tc, asst_text


def _scan_reversed_rows_for_turn_context(rows_reversed: Iterator[Any]) -> TurnContext:
    saw_human = False
    latest_human_text = ""
    human_texts_rev: list[str] = []
    preceding_assistant = ""
    assistant_burst_has_tool_call = False
    ends_with_assistant_stop = False
    trailing_assistant_stop = ""
    trailing_burst_has_tool_call = False

    for row in rows_reversed:
        if not isinstance(row, Mapping):
            continue
        is_human, prompt_text = _extract_human_prompt_from_row(row)
        if is_human:
            if not saw_human:
                saw_human = True
                latest_human_text = prompt_text
            assistant_burst_has_tool_call = False
            if prompt_text:
                human_texts_rev.append(prompt_text)
            continue

        is_asst, has_tc, asst_text = _classify_assistant_row(row)
        if not is_asst:
            continue

        if not saw_human:
            if has_tc:
                trailing_burst_has_tool_call = True
            elif asst_text and not trailing_burst_has_tool_call and not trailing_assistant_stop:
                ends_with_assistant_stop = True
                trailing_assistant_stop = asst_text
            continue

        if has_tc:
            assistant_burst_has_tool_call = True
            continue
        if assistant_burst_has_tool_call:
            continue
        if not asst_text:
            continue
        preceding_assistant = asst_text
        break

    user_input = "\n".join(reversed(human_texts_rev)) if human_texts_rev else ""
    return TurnContext(
        user_input=user_input,
        preceding_assistant=preceding_assistant,
        has_human_rows=saw_human,
        latest_human_text=latest_human_text,
        ends_with_assistant_stop=ends_with_assistant_stop,
        trailing_assistant_stop=trailing_assistant_stop,
    )


def _iter_jsonl_rows_reversed(lines: Sequence[str]) -> Iterator[Any]:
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
        if isinstance(row, Mapping):
            yield row


def turn_context_from_transcript(
    transcript_path: str,
    *,
    max_bytes: int = _USER_INPUT_TAIL_BYTES,
) -> TurnContext:
    """Extract active multi-message human turn window and preceding assistant response."""
    if not transcript_path or max_bytes <= 0:
        return TurnContext()
    try:
        tpath = Path(transcript_path).expanduser()
        if not tpath.is_file():
            return TurnContext()
        size = tpath.stat().st_size
        if size <= 0:
            return TurnContext()
        truncated = size > max_bytes
        with tpath.open("rb") as fh:
            if truncated:
                head_first = fh.readline(128).lstrip(b"\xef\xbb\xbf").strip()
                if head_first in (b"{", b"["):
                    return TurnContext()
                fh.seek(size - max_bytes)
                raw = fh.read(max_bytes)
            else:
                raw = fh.read()
    except OSError:
        return TurnContext()

    if not truncated:
        text = raw.decode("utf-8", errors="ignore").lstrip("\ufeff")
        stripped = text.strip()
        if not stripped:
            return TurnContext()
        if stripped[0] in ("{", "["):
            try:
                parsed: Any = json.loads(stripped)
            except ValueError:
                parsed = None
            if isinstance(parsed, Mapping):
                messages = parsed.get("messages")
                if isinstance(messages, list):
                    return _scan_reversed_rows_for_turn_context(reversed(messages))
                return _scan_reversed_rows_for_turn_context(iter((parsed,)))
            if isinstance(parsed, list):
                return _scan_reversed_rows_for_turn_context(reversed(parsed))
        lines = text.splitlines()
        first_nonempty = next((ln.strip() for ln in lines if ln.strip()), "")
        if first_nonempty in ("{", "["):
            return TurnContext()
    else:
        nl = raw.find(b"\n")
        if nl == -1:
            return TurnContext()
        lines = raw[nl + 1 :].decode("utf-8", errors="ignore").splitlines()

    return _scan_reversed_rows_for_turn_context(_iter_jsonl_rows_reversed(lines))


def _strip_ratchet_code_spans(text: str) -> str:
    if "`" not in text and "~" not in text:
        return text
    no_fenced = _RATCHET_FENCED_CODE_RE.sub(" ", text)
    return _INLINE_CODE_RE.sub(" ", no_fenced)


def _is_negated_ratchet_clearance(cleaned_text: str, match_start: int) -> bool:
    window = cleaned_text[max(0, match_start - 48) : match_start]
    for sep in (".", "!", "?", ";", "\n", ",", ":", "(", "["):
        idx = window.rfind(sep)
        if idx != -1:
            window = window[idx + 1 :]
    return _RATCHET_NEGATION_RE.search(window) is not None


def assistant_cited_ratchet_block(assistant_text: str) -> bool:
    """Return True when `assistant_text` cites a ratchet stall, trial budget, or reset command."""
    if not assistant_text or not assistant_text.strip():
        return False
    low = assistant_text.lower()
    if (
        "ratchet.stall_human_review_required" in low
        or "ratchet.trial_budget_human_review_required" in low
    ):
        return True
    return _RATCHET_ASSISTANT_RESET_CMD_RE.search(low) is not None


def has_human_ratchet_clearance(
    user_input: str,
    *,
    preceding_assistant: str = "",
) -> bool:
    """Return True when genuine human text grants ratchet clearance outside code spans and negation."""
    if not user_input or not user_input.strip():
        return False
    cleaned_human = _clean_human_text(user_input)
    if not cleaned_human:
        return False
    cleaned = _strip_ratchet_code_spans(cleaned_human)
    if not cleaned.strip():
        return False

    for match in _RATCHET_LITERAL_TOKEN_RE.finditer(cleaned):
        if not _is_negated_ratchet_clearance(cleaned, match.start()):
            return True

    for match in _RATCHET_DIRECT_PHRASE_RE.finditer(cleaned):
        if not _is_negated_ratchet_clearance(cleaned, match.start()):
            return True

    if assistant_cited_ratchet_block(preceding_assistant):
        for match in _RATCHET_CONTEXTUAL_REPLY_RE.finditer(cleaned):
            if not _is_negated_ratchet_clearance(cleaned, match.start()):
                return True

    return False


def _extract_parent_id_from_system_row(row: Mapping[str, Any]) -> str | None:
    raw_sender = row.get("sender")
    if isinstance(raw_sender, str) and raw_sender.strip():
        cand = raw_sender.strip()
        if cand.lower() != "system":
            return cand if _PARENT_CONV_ID_RE.fullmatch(cand) is not None else None

    text = _extract_row_text(dict(row))
    if not text:
        return None
    for raw_line in text.splitlines():
        s = raw_line.strip()
        if not s:
            continue
        low_s = s.lower()
        idx_content = s.find("content=")
        if idx_content != -1:
            header_part = s[:idx_content]
            for match in _SENDER_HEADER_TOKEN_RE.finditer(header_part):
                cand = match.group(1).strip()
                if cand.lower() == "system":
                    continue
                return cand if _PARENT_CONV_ID_RE.fullmatch(cand) is not None else None
            break
        is_envelope_line = low_s.startswith(
            (
                "<system_message>",
                "</system_message>",
                "[message]",
                "sender=",
                "the following is a <system_message>",
            )
        )
        if not is_envelope_line:
            break
        for match in _SENDER_HEADER_TOKEN_RE.finditer(s):
            cand = match.group(1).strip()
            if cand.lower() == "system":
                continue
            return cand if _PARENT_CONV_ID_RE.fullmatch(cand) is not None else None
    return None


def _inspect_transcript_worker_lineage(tpath: Path) -> tuple[bool, str | None]:
    """Return `(is_worker, parent_conversation_id)` by scanning initial transcript rows."""
    try:
        if not tpath.is_file():
            return False, None
        rows: list[Mapping[str, Any]] = []
        read_bytes = 0
        with tpath.open("rb") as fh:
            while len(rows) < 12 and read_bytes < _WORKER_HEAD_MAX_BYTES:
                raw_line = fh.readline(_WORKER_HEAD_MAX_BYTES - read_bytes)
                if not raw_line:
                    break
                read_bytes += len(raw_line)
                line = raw_line.decode("utf-8", errors="ignore").lstrip("\ufeff").strip()
                if not line:
                    continue
                if not rows and line in ("{", "["):
                    return False, None
                try:
                    parsed = json.loads(line)
                except ValueError:
                    if not rows:
                        return False, None
                    continue
                if isinstance(parsed, Mapping):
                    rows.append(parsed)
    except OSError:
        return False, None

    if not rows:
        return False, None

    first_row = rows[0]
    rtype0 = str(first_row.get("type") or "").strip()
    source0 = str(first_row.get("source") or "").strip()
    is_sidechain0 = first_row.get("isSidechain") is True or first_row.get("is_sidechain") is True
    text0 = _extract_row_text(dict(first_row))

    if rtype0 == "USER_INPUT" or source0 == "USER_EXPLICIT":
        return False, None
    if rtype0.lower() == "user" and not is_sidechain0 and "<swarm_worker>" not in text0:
        return False, None

    is_worker = (
        rtype0 == "SYSTEM_MESSAGE"
        or source0 == "SYSTEM"
        or is_sidechain0
        or "<swarm_worker>" in text0
    )
    if not is_worker:
        return False, None

    for row in rows:
        rtype = str(row.get("type") or "").strip()
        source = str(row.get("source") or "").strip()
        rtype_low = rtype.lower()
        if rtype_low in ("planner_response", "assistant", "gemini", "model", "user_input"):
            break
        if rtype == "SYSTEM_MESSAGE" or source == "SYSTEM":
            parent_id = _extract_parent_id_from_system_row(row)
            if parent_id is not None:
                return True, parent_id
    return True, None


def _resolve_parent_transcript_path(transcript_path: Path, parent_id: str) -> Path | None:
    if _PARENT_CONV_ID_RE.fullmatch(parent_id) is None:
        return None
    try:
        resolved = transcript_path.expanduser().resolve()
    except OSError:
        return None

    candidate_roots: list[Path] = []
    if (
        len(resolved.parents) >= 4
        and resolved.parent.name == "logs"
        and resolved.parents[1].name == ".system_generated"
    ):
        candidate_roots.append(resolved.parents[3])
    if len(resolved.parents) >= 3:
        cand_p2 = resolved.parents[2]
        if cand_p2 not in candidate_roots:
            candidate_roots.append(cand_p2)

    brain_env = (
        os.environ.get("GOVERNOR_BRAIN_DIR")
        or os.environ.get("EUTECTIC_BRAIN_DIR")
        or os.environ.get("MODEL_ROUTER_BRAIN_DIR")
        or ""
    ).strip()
    if brain_env:
        env_root = Path(brain_env).expanduser()
        if env_root not in candidate_roots:
            candidate_roots.append(env_root)

    home_brain = Path.home() / ".gemini" / "antigravity" / "brain"
    if home_brain not in candidate_roots:
        candidate_roots.append(home_brain)

    for root_dir in candidate_roots:
        logs_dir = root_dir / parent_id / ".system_generated" / "logs"
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            cand = logs_dir / fname
            try:
                if cand.is_file():
                    return cand
            except OSError:
                continue
    return None


def _parent_chain_has_ratchet_clearance(
    start_transcript: Path,
    initial_parent_id: str,
    *,
    max_hops: int = _MAX_PARENT_CLEARANCE_HOPS,
) -> bool:
    try:
        visited: set[Path] = {start_transcript.expanduser().resolve()}
    except OSError:
        visited = set()

    current_path = start_transcript
    next_parent_id: str | None = initial_parent_id
    for _hop in range(max_hops):
        if not next_parent_id:
            return False
        parent_path = _resolve_parent_transcript_path(current_path, next_parent_id)
        if parent_path is None:
            return False
        try:
            parent_resolved = parent_path.resolve()
        except OSError:
            return False
        if parent_resolved in visited:
            return False
        visited.add(parent_resolved)

        parent_ctx = turn_context_from_transcript(str(parent_path))
        if parent_ctx.has_human_rows:
            return has_human_ratchet_clearance(
                parent_ctx.user_input,
                preceding_assistant=parent_ctx.preceding_assistant,
            )

        parent_is_worker, grandparent_id = _inspect_transcript_worker_lineage(parent_path)
        if not parent_is_worker or not grandparent_id:
            return False
        current_path = parent_path
        next_parent_id = grandparent_id

    return False


def combine_turn_window(
    direct_user_input: str,
    ctx: TurnContext,
    *,
    clean_direct: bool = False,
) -> tuple[str, str]:
    """Combine live direct user input with transcript turn context without bleeding across Stop boundaries."""
    eff_direct = _clean_human_text(direct_user_input) if (clean_direct and direct_user_input) else direct_user_input.strip()
    if eff_direct:
        if ctx.ends_with_assistant_stop:
            return eff_direct, ctx.trailing_assistant_stop
        if ctx.has_human_rows:
            if eff_direct == ctx.latest_human_text.strip():
                return ctx.user_input, ctx.preceding_assistant
            combined = f"{ctx.user_input}\n{eff_direct}" if ctx.user_input else eff_direct
            return combined, ctx.preceding_assistant
        return eff_direct, ctx.trailing_assistant_stop or ctx.preceding_assistant
    return ctx.user_input, ctx.preceding_assistant


def resolve_ratchet_clearance(
    *,
    direct_user_input: str = "",
    transcript_path: str = "",
    preceding_assistant: str = "",
    turn_context: TurnContext | None = None,
) -> RatchetClearance:
    """Resolve whether the active turn carries verified human ratchet clearance (including worker inheritance)."""
    tpath: Path | None = None
    if transcript_path:
        cand = Path(transcript_path).expanduser()
        try:
            if cand.is_file():
                tpath = cand
        except OSError:
            tpath = None

    if tpath is not None:
        is_worker, parent_id = _inspect_transcript_worker_lineage(tpath)
        ctx = turn_context if turn_context is not None else turn_context_from_transcript(str(tpath))
        if is_worker:
            if ctx.has_human_rows and has_human_ratchet_clearance(
                ctx.user_input,
                preceding_assistant=ctx.preceding_assistant,
            ):
                return RatchetClearance(
                    authorized=True,
                    is_worker=True,
                    inherited_from_parent=False,
                )
            if parent_id is not None and _parent_chain_has_ratchet_clearance(tpath, parent_id):
                return RatchetClearance(
                    authorized=True,
                    is_worker=True,
                    inherited_from_parent=True,
                )
            return RatchetClearance(
                authorized=False,
                is_worker=True,
                inherited_from_parent=False,
            )

        eff_input, eff_asst = combine_turn_window(direct_user_input, ctx, clean_direct=True)
        if not eff_asst and preceding_assistant:
            eff_asst = preceding_assistant
        ok = has_human_ratchet_clearance(eff_input, preceding_assistant=eff_asst)
        return RatchetClearance(
            authorized=ok,
            is_worker=False,
            inherited_from_parent=False,
        )

    ok = has_human_ratchet_clearance(
        direct_user_input,
        preceding_assistant=preceding_assistant,
    )
    return RatchetClearance(
        authorized=ok,
        is_worker=False,
        inherited_from_parent=False,
    )


_PROBE_BYPASS_TOKEN_RE = re.compile(
    r"\[(?:allow-probes|reset-probe-loop|reset-probes|allow-ratchet|bypass-governor)\]",
    re.IGNORECASE,
)
_PROBE_CLEARANCE_PHRASE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"continue|proceed|allow\s+probes?|reset\s+probes?(?:\s+loop)?|keep\s+probing|resume\s+probing"
    r")(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)


def has_turn_probe_bypass_token(user_input: str) -> bool:
    """Return True when genuine human text grants explicit bracketed probe/governor bypass clearance."""
    if not user_input or not user_input.strip():
        return False
    cleaned_human = _clean_human_text(user_input)
    if not cleaned_human:
        return False
    cleaned = _strip_ratchet_code_spans(cleaned_human)
    if not cleaned.strip():
        return False
    for match in _PROBE_BYPASS_TOKEN_RE.finditer(cleaned):
        if not _is_negated_ratchet_clearance(cleaned, match.start()):
            return True
    return False


def has_human_probe_clearance(user_input: str) -> bool:
    """Return True when genuine human text grants probe-loop clearance (tokens or plain English)."""
    if not user_input or not user_input.strip():
        return False
    if has_turn_probe_bypass_token(user_input) or has_human_ratchet_clearance(user_input):
        return True
    cleaned_human = _clean_human_text(user_input)
    if not cleaned_human:
        return False
    cleaned = _strip_ratchet_code_spans(cleaned_human)
    if not cleaned.strip():
        return False
    for match in _PROBE_CLEARANCE_PHRASE_RE.finditer(cleaned):
        if not _is_negated_ratchet_clearance(cleaned, match.start()):
            return True
    return False


def resolve_effective_human_turn_input(
    *,
    direct_user_input: str = "",
    transcript_path: str = "",
    turn_context: TurnContext | None = None,
    max_hops: int = _MAX_PARENT_CLEARANCE_HOPS,
) -> str:
    """Resolve active human turn input, walking parent transcripts (`sender=<uuid>`) for swarm workers."""
    tpath: Path | None = None
    if transcript_path:
        cand = Path(transcript_path).expanduser()
        try:
            if cand.is_file():
                tpath = cand
        except OSError:
            tpath = None

    if tpath is not None:
        is_worker, parent_id = _inspect_transcript_worker_lineage(tpath)
        ctx = turn_context if turn_context is not None else turn_context_from_transcript(str(tpath))
        if is_worker:
            if ctx.has_human_rows and ctx.user_input.strip():
                return ctx.user_input.strip()
            if parent_id is None:
                return ""
            try:
                visited: set[Path] = {tpath.expanduser().resolve()}
            except OSError:
                visited = set()
            current_path = tpath
            next_parent_id: str | None = parent_id
            for _hop in range(max_hops):
                if not next_parent_id:
                    return ""
                parent_path = _resolve_parent_transcript_path(current_path, next_parent_id)
                if parent_path is None:
                    return ""
                try:
                    parent_resolved = parent_path.resolve()
                except OSError:
                    return ""
                if parent_resolved in visited:
                    return ""
                visited.add(parent_resolved)
                parent_ctx = turn_context_from_transcript(str(parent_path))
                if parent_ctx.has_human_rows and parent_ctx.user_input.strip():
                    return parent_ctx.user_input.strip()
                parent_is_worker, grandparent_id = _inspect_transcript_worker_lineage(parent_path)
                if not parent_is_worker or not grandparent_id:
                    return ""
                current_path = parent_path
                next_parent_id = grandparent_id
            return ""

        eff_input, _ = combine_turn_window(direct_user_input, ctx, clean_direct=True)
        return eff_input.strip()

    return _clean_human_text(direct_user_input) if direct_user_input else ""


def _inspect_ratchet_override_tokens(
    tokens: list[str],
    *,
    platform_override: str,
    depth: int,
    allow_run_override: bool = False,
) -> str | None:
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i].strip("\"'")
        if not tok or tok.startswith("#"):
            return None
        if _is_ratchet_env_assignment(tok):
            if not allow_run_override:
                return _RATCHET_ENV_DENY_REASON
            i += 1
            continue
        low_tok = tok.lower()
        if low_tok.startswith("$env:execution_governor_allow_ratchet="):
            if not allow_run_override and _is_truthy_ratchet_env_value(tok.split("=", 1)[1]):
                return _RATCHET_ENV_DENY_REASON
            i += 1
            continue
        if (
            low_tok == "$env:execution_governor_allow_ratchet"
            and i + 2 < n
            and tokens[i + 1].strip("\"'") == "="
        ):
            if not allow_run_override and _is_truthy_ratchet_env_value(tokens[i + 2]):
                return _RATCHET_ENV_DENY_REASON
            i += 3
            continue
        if tok in _COMPOUND_KEYWORDS or _ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        if tok in _SHELL_DECLARATION_BUILTINS:
            if not allow_run_override:
                for decl_tok in tokens[i + 1 :]:
                    clean_decl = decl_tok.strip("\"'")
                    if clean_decl.startswith("#"):
                        break
                    if clean_decl.startswith(("-", "+")):
                        continue
                    if _is_ratchet_env_assignment(clean_decl):
                        return _RATCHET_ENV_DENY_REASON
            return None
        if tok == "setenv":
            if (
                not allow_run_override
                and i + 2 < n
                and tokens[i + 1].strip("\"'") == _RATCHET_ENV_VAR
                and _is_truthy_ratchet_env_value(tokens[i + 2])
            ):
                return _RATCHET_ENV_DENY_REASON
            return None

        base = Path(tok.replace("\\", "/")).name.lower()
        base_norm = base[:-4] if base.endswith(".exe") else base
        if base_norm == "env":
            i += 1
            while i < n:
                etok = tokens[i].strip("\"'")
                if etok.startswith("#"):
                    return None
                if etok == "--":
                    i += 1
                    break
                if etok in _ENV_VAL_FLAGS:
                    i += 2
                    continue
                if etok in ("-S", "--split-string"):
                    if i + 1 < n and depth < 4:
                        sub_reason = _find_ratchet_self_override_reason(
                            tokens[i + 1],
                            platform_override=platform_override,
                            depth=depth + 1,
                            allow_run_override=allow_run_override,
                        )
                        if sub_reason is not None:
                            return sub_reason
                    i += 2
                    continue
                if etok.startswith("--split-string="):
                    if depth < 4:
                        sub_reason = _find_ratchet_self_override_reason(
                            etok.split("=", 1)[1],
                            platform_override=platform_override,
                            depth=depth + 1,
                            allow_run_override=allow_run_override,
                        )
                        if sub_reason is not None:
                            return sub_reason
                    i += 1
                    continue
                if etok.startswith("-S") and len(etok) > 2:
                    if depth < 4:
                        sub_reason = _find_ratchet_self_override_reason(
                            etok[2:],
                            platform_override=platform_override,
                            depth=depth + 1,
                            allow_run_override=allow_run_override,
                        )
                        if sub_reason is not None:
                            return sub_reason
                    i += 1
                    continue
                if etok.startswith("-"):
                    i += 1
                    continue
                if _is_ratchet_env_assignment(etok):
                    if not allow_run_override:
                        return _RATCHET_ENV_DENY_REASON
                    i += 1
                    continue
                if _ENV_ASSIGN_RE.match(etok):
                    i += 1
                    continue
                break
            continue
        if base_norm == "nohup":
            i += 1
            continue
        if base_norm == "nice":
            i += 1
            if i < n and tokens[i].strip("\"'") == "-n":
                i += 2
            elif i < n and tokens[i].strip("\"'").startswith("-"):
                i += 1
            continue
        if base_norm == "timeout":
            i += 1
            while i < n:
                ttok = tokens[i].strip("\"'")
                if ttok == "--":
                    i += 1
                    break
                if ttok in _TIMEOUT_VAL_FLAGS:
                    i += 2
                    continue
                if ttok.startswith("-"):
                    i += 1
                    continue
                # Skip the timeout duration positional argument.
                i += 1
                break
            continue
        if base_norm == "uv" and i + 1 < n and tokens[i + 1].strip("\"'") == "run":
            i += 2
            while i < n:
                utok = tokens[i].strip("\"'")
                if utok == "--":
                    i += 1
                    break
                if utok in _UV_RUN_BOOL_FLAGS:
                    i += 1
                    continue
                if utok in _UV_RUN_VAL_FLAGS:
                    i += 2
                    continue
                if utok.startswith(_UV_RUN_VAL_PREFIXES):
                    i += 1
                    continue
                break
            continue
        if base_norm == "uvx":
            i += 1
            while i < n:
                utok = tokens[i].strip("\"'")
                if utok == "--":
                    i += 1
                    break
                if utok in _UVX_VAL_FLAGS:
                    i += 2
                    continue
                if utok.startswith(_UVX_VAL_PREFIXES) or utok.startswith("-"):
                    i += 1
                    continue
                break
            continue
        if base_norm in ("poetry", "pipenv") and i + 1 < n and tokens[i + 1].strip("\"'") == "run":
            i += 2
            continue
        break

    cmd_toks = tokens[i:]
    if not cmd_toks:
        return None

    cmd_base = Path(cmd_toks[0].strip("\"'").replace("\\", "/")).name.lower()
    cmd_base_norm = cmd_base[:-4] if cmd_base.endswith(".exe") else cmd_base
    if cmd_base_norm == "eval" and len(cmd_toks) > 1 and depth < 4:
        return _find_ratchet_self_override_reason(
            " ".join(cmd_toks[1:]),
            platform_override=platform_override,
            depth=depth + 1,
            allow_run_override=allow_run_override,
        )
    if cmd_base_norm in _SUBSHELL_BINS and depth < 4:
        j = 1
        while j < len(cmd_toks):
            st = cmd_toks[j].strip("\"'")
            if st == "--":
                break
            if st == "-o" and j + 1 < len(cmd_toks):
                j += 2
                continue
            if st.startswith("-") and not st.startswith("--") and "c" in st[1:]:
                if j + 1 < len(cmd_toks):
                    sub_reason = _find_ratchet_self_override_reason(
                        cmd_toks[j + 1],
                        platform_override=platform_override,
                        depth=depth + 1,
                        allow_run_override=allow_run_override,
                    )
                    if sub_reason is not None:
                        return sub_reason
                break
            if not st.startswith("-"):
                break
            j += 1

    extracted = _extract_reserve_run_args(cmd_toks)
    if extracted is not None:
        reserve_opts, child_toks = extracted
        if not allow_run_override:
            for opt in reserve_opts:
                clean_opt = opt.strip("\"'")
                if clean_opt == "--allow-ratchet" or clean_opt.startswith("--allow-ratchet="):
                    return _RATCHET_FLAG_DENY_REASON
        if child_toks and depth < 4:
            return _inspect_ratchet_override_tokens(
                child_toks,
                platform_override=platform_override,
                depth=depth + 1,
                allow_run_override=allow_run_override,
            )

    ratchet_opts = _extract_record_ratchet_args(cmd_toks)
    if ratchet_opts is not None:
        reset_reason = _RATCHET_WORKER_RESET_DENY_REASON if allow_run_override else _RATCHET_RESET_DENY_REASON
        k = 0
        while k < len(ratchet_opts):
            opt = ratchet_opts[k].strip("\"'")
            if opt == "--status" and k + 1 < len(ratchet_opts):
                if ratchet_opts[k + 1].strip("\"'").lower() == "reset":
                    return reset_reason
                k += 2
                continue
            if opt.startswith("--status=") and opt.split("=", 1)[1].strip("\"'").lower() == "reset":
                return reset_reason
            k += 1

    return None


def _find_ratchet_self_override_reason(
    shell_src: str,
    *,
    platform_override: str = "",
    depth: int = 0,
    allow_run_override: bool = False,
) -> str | None:
    if not shell_src.strip():
        return None
    for clause_str, _ended_bg in _split_shell_clauses_with_bg(shell_src):
        if clause_str.lstrip().startswith("#"):
            continue
        raw_tokens = tokenize_shell_words(clause_str, platform_override=platform_override)
        tokens = _strip_redirections(raw_tokens)
        if not tokens:
            continue
        reason = _inspect_ratchet_override_tokens(
            tokens,
            platform_override=platform_override,
            depth=depth,
            allow_run_override=allow_run_override,
        )
        if reason is not None:
            return reason
    return None


def check_ratchet_self_override(
    cmd: str,
    last_user_input: str = "",
    *,
    platform_override: str = "",
    preceding_assistant: str = "",
    transcript_path: str = "",
    ratchet_authorized: bool | None = None,
    is_worker: bool | None = None,
) -> str | None:
    """Deny agent shell commands that self-supply ratchet overrides without verified human clearance."""
    if not cmd.strip():
        return None
    low_cmd = cmd.lower()
    if "ratchet" not in low_cmd and "[allow-" not in low_cmd and "--allow-" not in low_cmd:
        return None
    shell_src, _ = strip_heredoc_bodies(cmd)
    if not shell_src.strip():
        return None

    if ratchet_authorized is None:
        clearance = resolve_ratchet_clearance(
            direct_user_input=last_user_input,
            transcript_path=transcript_path,
            preceding_assistant=preceding_assistant,
        )
        authorized = clearance.authorized
        eff_is_worker = clearance.is_worker if is_worker is None else is_worker
    else:
        authorized = ratchet_authorized
        eff_is_worker = bool(is_worker)

    if authorized and not eff_is_worker:
        return None
    return _find_ratchet_self_override_reason(
        shell_src,
        platform_override=platform_override,
        allow_run_override=authorized and eff_is_worker,
    )


def check_unleased_heavy_command(
    cmd: str,
    cfg: HarnessConfig,
    last_user_input: str = "",
) -> str | None:
    """Deny unleased heavy commands when `require_lease_for_heavy_commands` is enabled."""
    if not cfg.require_lease_for_heavy_commands:
        return None
    low_in = last_user_input.lower()
    if "[allow-unleased]" in low_in or "[bypass-governor]" in low_in:
        return None
    from execution_governor.preflight import matches_heavy_command

    if not matches_heavy_command(cmd, cfg):
        return None

    shell_src, _ = strip_heredoc_bodies(cmd)
    segments = _split_shell_segments(shell_src)
    heavy_segments = [seg for seg in segments if matches_heavy_command(seg, cfg)]
    target_segments = heavy_segments if heavy_segments else ([shell_src] if shell_src.strip() else [])
    deny_reason = (
        "Execution Governor [lease.unleased_heavy_command_denied]: Heavy command is not "
        "wrapped in a host CPU/RAM compute lease. Prefix the command with "
        "`execution-governor reserve run <NAME> -- <CMD>` (or pass [allow-unleased])."
    )
    for seg in target_segments:
        eps = extract_executed_entrypoints(seg)
        heavy_eps = [ep for ep in eps if matches_heavy_command(ep.stage_text, cfg)]
        if heavy_eps:
            if any(not ep.used_reserve_run and not ep.is_dry_run_exempt for ep in heavy_eps):
                return deny_reason
        elif not _segment_uses_lease_wrapper(seg):
            return deny_reason
    return None


def check_unredirected_heavy_stdout(cmd: str, cfg: HarnessConfig) -> str | None:
    """Deny heavy commands lacking stdout file redirection (`>`, `>>`, `tee`) or quiet flags."""
    if not cfg.require_heavy_log_redirect:
        return None
    from execution_governor.preflight import matches_heavy_command

    if not matches_heavy_command(cmd, cfg):
        return None

    shell_src, _ = strip_heredoc_bodies(cmd)
    segments = _split_shell_segments(shell_src)
    heavy_segments = [seg for seg in segments if matches_heavy_command(seg, cfg)]
    target_segments = heavy_segments if heavy_segments else ([shell_src] if shell_src.strip() else [])
    for seg in target_segments:
        eps = extract_executed_entrypoints(seg)
        heavy_eps = [ep for ep in eps if matches_heavy_command(ep.stage_text, cfg)]
        if heavy_eps and all(ep.is_dry_run_exempt for ep in heavy_eps):
            continue
        if not _segment_has_stdout_redirect_or_quiet(seg):
            return (
                "Execution Governor [heavy_cmd.unredirected_stdout]: Heavy command lacks "
                "stdout file redirection ('>', '>>', '| tee <log>') or a quiet flag ('-q', '--quiet'). "
                "Redirect output to a log file (e.g., '> .agents/logs/run.log 2>&1') so multi-MB "
                "output does not enter LLM context."
            )
    return None


def check_forbid_force_flags(
    cmd: str,
    cfg: HarnessConfig,
    last_user_input: str,
) -> str | None:
    """Block configured blind rebuild flags on heavy commands unless `[allow-force-rebuild]` is present."""
    if "[allow-force-rebuild]" in last_user_input.lower():
        return None
    if not cfg.forbid_force_flags:
        return None
    from execution_governor.preflight import matches_heavy_command

    if not matches_heavy_command(cmd, cfg):
        return None
    forbid_set = {f.strip() for f in cfg.forbid_force_flags if f.strip()}
    shell_src, _ = strip_heredoc_bodies(cmd)
    toks = _tokenize_clause(shell_src)
    hits = [t for t in toks if t in forbid_set or any(t.startswith(f + "=") for f in forbid_set)]
    if hits:
        return (
            f"Execution Governor [artifact.force_flag_denied]: Forbidden rebuild flag(s) {hits} on "
            "heavy command. Rerun only affected targets or pass [allow-force-rebuild] in the user turn."
        )
    return None


def _strip_dot_slash_prefix(path_str: str) -> str:
    s = path_str.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _matches_protected_dir(raw_target: str, root: Path, norm_protected: Sequence[str]) -> str | None:
    tg = raw_target.strip()
    if not tg:
        return None
    try:
        root_res = root.resolve()
        raw_p = Path(tg.replace("\\", "/")).expanduser()
        tg_res = raw_p.resolve() if raw_p.is_absolute() else (root_res / raw_p).resolve()
    except OSError:
        return None

    rel_inside_root: str | None
    try:
        rel_inside_root = tg_res.relative_to(root_res).as_posix()
    except ValueError:
        rel_inside_root = None

    if rel_inside_root is not None and rel_inside_root != ".":
        low_rel = rel_inside_root.lower()
        if low_rel == "tests" or low_rel.startswith("tests/") or "/tests/" in low_rel:
            return None
        if any(marker in low_rel for marker in _SCRATCH_MARKERS):
            return None

    for pdir in norm_protected:
        pdir_res = (root_res / pdir).resolve()
        if tg_res == pdir_res or pdir_res in tg_res.parents or tg_res in pdir_res.parents:
            return pdir
    return None


def _extract_rmtree_targets(code: str) -> list[str]:
    targets: list[str] = []
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return [m.group(1) for m in _RMTREE_ARG_RE.finditer(code)]

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        is_rmtree = (isinstance(fn, ast.Attribute) and fn.attr == "rmtree") or (
            isinstance(fn, ast.Name) and fn.id == "rmtree"
        )
        if not is_rmtree or not node.args:
            continue
        arg0 = node.args[0]
        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
            targets.append(arg0.value)
        elif (
            isinstance(arg0, ast.Call)
            and arg0.args
            and isinstance(arg0.args[0], ast.Constant)
            and isinstance(arg0.args[0].value, str)
        ):
            targets.append(arg0.args[0].value)
        elif isinstance(arg0, ast.BinOp) and isinstance(arg0.op, ast.Div):
            # Reconstruct Path("artifacts") / "run1" style chains
            parts: list[str] = []
            cur: ast.AST = arg0
            while isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Div):
                if isinstance(cur.right, ast.Constant) and isinstance(cur.right.value, str):
                    parts.append(cur.right.value)
                cur = cur.left
            if isinstance(cur, ast.Constant) and isinstance(cur.value, str):
                parts.append(cur.value)
            elif (
                isinstance(cur, ast.Call)
                and cur.args
                and isinstance(cur.args[0], ast.Constant)
                and isinstance(cur.args[0].value, str)
            ):
                parts.append(cur.args[0].value)
            if parts:
                targets.append("/".join(reversed(parts)))
    return targets


def check_protected_dir_delete_cmd(
    cmd: str,
    root: Path,
    cfg: HarnessConfig,
    last_user_input: str,
) -> str | None:
    """Block `rm -r`/`rm -rf` and inline `shutil.rmtree` targeting `cfg.protected_output_dirs`."""
    if "[allow-force-rebuild]" in last_user_input.lower():
        return None
    norm_protected = [d.replace("\\", "/").strip("/") for d in cfg.protected_output_dirs if d.strip()]
    if not norm_protected:
        return None

    shell_src, heredoc_bodies = strip_heredoc_bodies(cmd)
    clauses, _ = _split_shell_clauses(shell_src)

    for cl in clauses:
        toks = _strip_wrappers_and_keywords(_tokenize_clause(cl))
        if not toks:
            continue
        base = Path(toks[0].replace("\\", "/")).name
        if base == "rm":
            is_recursive = False
            targets: list[str] = []
            after_dd = False
            for tok in toks[1:]:
                if not after_dd and tok == "--":
                    after_dd = True
                    continue
                if not after_dd and tok.startswith("-"):
                    if tok == "--recursive" or (not tok.startswith("--") and ("r" in tok[1:] or "R" in tok[1:])):
                        is_recursive = True
                    continue
                targets.append(tok)
            if is_recursive:
                for tg in targets:
                    hit = _matches_protected_dir(tg, root, norm_protected)
                    if hit is not None:
                        return (
                            f"Execution Governor [artifact.protected_dir_delete_denied]: Recursive `rm` "
                            f"targeting protected output directory '{tg}' (matches '{hit}') is denied. "
                            "Quarantine to `_to_delete_<date>` or pass [allow-force-rebuild]."
                        )

        if _is_python_bin(toks[0]):
            code_text = _inline_python_code(toks, cl, heredoc_bodies)
            if code_text and "rmtree" in code_text:
                for tg in _extract_rmtree_targets(code_text):
                    hit = _matches_protected_dir(tg, root, norm_protected)
                    if hit is not None:
                        return (
                            f"Execution Governor [artifact.protected_dir_delete_denied]: Inline "
                            f"`shutil.rmtree` targeting protected directory '{tg}' (matches '{hit}') "
                            "is denied. Quarantine failed runs or pass [allow-force-rebuild]."
                        )
    return None


def _has_rmtree_in_finally(code: str) -> bool:
    try:
        tree = ast.parse(code)
    except SyntaxError:
        finally_indent: int | None = None
        for raw_line in code.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" \t"))
            m_fin = _FINALLY_LINE_RE.match(raw_line)
            if m_fin:
                finally_indent = len(m_fin.group(1))
                continue
            if finally_indent is not None:
                if indent <= finally_indent:
                    finally_indent = None
                elif _RMTREE_CALL_RE.search(stripped):
                    return True
        return False

    try_types: tuple[type[ast.AST], ...] = (ast.Try,)
    try_star: Any = getattr(ast, "TryStar", None)
    if try_star is not None:
        try_types = (ast.Try, try_star)

    for node in ast.walk(tree):
        if isinstance(node, try_types) and getattr(node, "finalbody", None):
            for stmt in node.finalbody:  # type: ignore[attr-defined]
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Call):
                        fn = sub.func
                        if isinstance(fn, ast.Attribute) and fn.attr == "rmtree":
                            return True
                        if isinstance(fn, ast.Name) and fn.id == "rmtree":
                            return True
    return False


def check_protected_dir_delete_edit(
    target_path: str,
    written_text: str,
    root: Path,
    cfg: HarnessConfig,
    last_user_input: str,
) -> str | None:
    """Block `shutil.rmtree` inside `finally:` or targeting protected dirs in non-`tests/` `.py` edits."""
    if not target_path or not written_text:
        return None
    norm = target_path.replace("\\", "/")
    try:
        root_res = root.resolve()
        p = Path(norm).expanduser()
        resolved_p = p.resolve() if p.is_absolute() else (root_res / p).resolve()
        norm_check = resolved_p.relative_to(root_res).as_posix()
    except (OSError, ValueError):
        norm_check = _strip_dot_slash_prefix(norm)

    if not norm_check.endswith(".py"):
        return None
    if norm_check == "tests" or norm_check.startswith("tests/") or "/tests/" in norm_check:
        return None

    if _has_rmtree_in_finally(written_text):
        return (
            f"Execution Governor [artifact.protected_dir_delete_denied]: `shutil.rmtree` inside a "
            f"`finally:` block in '{norm_check}' is denied. Write to a sibling `.tmp` path and "
            "atomically rename on success instead of deleting outputs in `finally:`."
        )

    if "[allow-force-rebuild]" not in last_user_input.lower() and "rmtree" in written_text:
        norm_protected = [d.replace("\\", "/").strip("/") for d in cfg.protected_output_dirs if d.strip()]
        for tg in _extract_rmtree_targets(written_text):
            hit = _matches_protected_dir(tg, root, norm_protected)
            if hit is not None:
                return (
                    f"Execution Governor [artifact.protected_dir_delete_denied]: `shutil.rmtree` "
                    f"targeting protected output directory '{tg}' (matches '{hit}') in '{norm_check}' "
                    "is denied."
                )
    return None


_READONLY_FORBIDDEN_ROOT_MODULES: frozenset[str] = frozenset(
    {
        "subprocess",
        "shutil",
        "socket",
        "http",
        "urllib",
        "requests",
        "httpx",
        "aiohttp",
        "multiprocessing",
        "concurrent",
        "threading",
        "ctypes",
        "pty",
        "pexpect",
        "webbrowser",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "sqlite3",
        "psycopg",
        "psycopg2",
        "pymongo",
        "redis",
        "sqlalchemy",
        "tempfile",
        "pickle",
        "marshal",
        "shelve",
        "torch",
        "tensorflow",
        "jax",
        "sklearn",
        "lightgbm",
        "xgboost",
        "catboost",
        "statsmodels",
        "optuna",
        "ray",
        "dask",
        "joblib",
        "mlflow",
        "wandb",
        "boto3",
        "paramiko",
        "fabric",
        "pika",
        "kafka",
        "celery",
        "pytest",
        "unittest",
    }
)
_READONLY_FORBIDDEN_MODULE_PREFIXES: tuple[str, ...] = (
    "scipy.optimize",
    "scipy.stats",
)
_READONLY_POSITIVE_BUILTINS: frozenset[str] = frozenset({"dir", "getattr", "vars", "hasattr"})
_READONLY_SAFE_BUILTINS: frozenset[str] = frozenset(
    {
        "print",
        "len",
        "sorted",
        "list",
        "dict",
        "set",
        "tuple",
        "frozenset",
        "str",
        "int",
        "float",
        "bool",
        "bytes",
        "repr",
        "type",
        "isinstance",
        "issubclass",
        "enumerate",
        "zip",
        "range",
        "min",
        "max",
        "sum",
        "any",
        "all",
        "abs",
        "round",
        "chr",
        "ord",
        "hex",
        "oct",
        "bin",
        "id",
        "hash",
        "iter",
        "next",
        "reversed",
        "slice",
        "format",
        "callable",
        "object",
    }
)
_READONLY_INSPECT_CALLS: frozenset[str] = frozenset(
    {
        "getsource",
        "getsourcelines",
        "getfile",
        "getsourcefile",
        "getabsfile",
        "getmodule",
        "signature",
        "getmembers",
        "getmembers_static",
        "getdoc",
        "getcomments",
        "getargvalues",
        "getfullargspec",
        "getclosurevars",
        "getclasstree",
        "getmro",
        "ismodule",
        "isclass",
        "ismethod",
        "isfunction",
        "isbuiltin",
        "isroutine",
        "isabstract",
        "isdatadescriptor",
        "isgetsetdescriptor",
        "ismemberdescriptor",
        "iscoroutinefunction",
        "isasyncgenfunction",
        "isgeneratorfunction",
        "unwrap",
        "cleandoc",
        "currentframe",
    }
)
_READONLY_AST_CALLS: frozenset[str] = frozenset(
    {
        "parse",
        "walk",
        "dump",
        "literal_eval",
        "get_docstring",
        "get_source_segment",
        "iter_child_nodes",
        "iter_fields",
        "unparse",
    }
)
_READONLY_POSITIVE_METHODS: frozenset[str] = frozenset(
    {
        "read_text",
        "read_bytes",
        "glob",
        "rglob",
        "stat",
        "lstat",
        "resolve",
        "iterdir",
        "exists",
        "is_file",
        "is_dir",
        "is_symlink",
        "collect_schema",
    }
)
_READONLY_SUPPORTING_METHODS: frozenset[str] = frozenset(
    {
        "items",
        "keys",
        "values",
        "get",
        "copy",
        "count",
        "index",
        "split",
        "rsplit",
        "splitlines",
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "title",
        "capitalize",
        "casefold",
        "startswith",
        "endswith",
        "find",
        "rfind",
        "join",
        "format",
        "encode",
        "decode",
        "isdigit",
        "isalpha",
        "isalnum",
        "isspace",
        "isupper",
        "islower",
        "partition",
        "rpartition",
        "removeprefix",
        "removesuffix",
        "append",
        "extend",
        "sort",
        "add",
        "group",
        "groups",
        "groupdict",
        "span",
        "relative_to",
        "with_suffix",
        "with_name",
        "as_posix",
        "match",
        "search",
        "findall",
        "finditer",
        "fullmatch",
        "most_common",
    }
)
_READONLY_REJECTED_METHODS: frozenset[str] = frozenset(
    {
        "replace",
        "rename",
        "unlink",
        "rmdir",
        "mkdir",
        "touch",
        "chmod",
        "lchmod",
        "symlink_to",
        "hardlink_to",
        "write",
        "writelines",
        "write_text",
        "write_bytes",
        "dump",
        "save",
        "collect",
        "fetch",
        "read_table",
        "read_pandas",
        "read_parquet",
        "read_csv",
        "read_row_group",
        "read_row_groups",
        "iter_batches",
        "run",
        "call",
        "check_call",
        "check_output",
        "Popen",
        "system",
        "popen",
        "execute",
        "executemany",
        "executescript",
        "commit",
    }
)
_READONLY_REJECTED_METHOD_PREFIXES: tuple[str, ...] = (
    "write_",
    "to_",
    "sink_",
    "save_",
    "eval",
    "_eval",
    "fit",
    "train",
    "predict",
    "backtest",
    "simulate",
    "optimize",
)
_READONLY_ALLOWED_SHELL_HELPERS: frozenset[str] = frozenset(
    {
        "cd",
        "pwd",
        "export",
        "unset",
        "true",
        "head",
        "tail",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "wc",
        "nl",
        "cat",
        "ls",
        "stat",
        "echo",
        "printf",
    }
)
_READONLY_OPEN_MODES: frozenset[str] = frozenset({"r", "rt", "tr", "rb", "br", "rU", "Ur"})
_OUTCOME_SWEEP_REFLECTION_BUILTINS: frozenset[str] = frozenset(
    {
        "dir",
        "getattr",
        "hasattr",
        "vars",
        "type",
        "repr",
        "str",
        "print",
        "isinstance",
        "issubclass",
        "id",
        "len",
        "sorted",
        "list",
        "tuple",
        "set",
        "dict",
    }
)
_OUTCOME_SWEEP_PASSIVE_METHODS: frozenset[str] = frozenset(
    {
        "read_text",
        "read_bytes",
        "read_parquet_schema",
        "read_schema",
        "read_metadata",
        "collect_schema",
        "glob",
        "rglob",
        "stat",
        "lstat",
        "resolve",
        "exists",
        "is_file",
        "is_dir",
        "open",
        "items",
        "keys",
        "values",
        "get",
        "startswith",
        "endswith",
        "split",
        "join",
        "format",
        "strip",
        "lower",
        "upper",
        "append",
        "extend",
    }
)
_COMPUTE_CALL_NAME_RE = re.compile(
    r"(?:^|_)(?:eval\w*|fit\w*|train\w*|predict\w*|backtest\w*|simulat\w*|optimiz\w*|"
    r"score|scoring|benchmark\w*|sweep\w*|calibrat\w*|forecast\w*|infer\w*|compute\w*|run_\w+)(?:$|_)",
    re.IGNORECASE,
)


def _has_unquoted_file_write_redirect(shell_src: str) -> bool:
    in_s = False
    in_d = False
    esc = False
    i = 0
    n = len(shell_src)
    while i < n:
        ch = shell_src[i]
        if esc:
            esc = False
            i += 1
            continue
        if not in_s and ch == "\\":
            esc = True
            i += 1
            continue
        if not in_d and ch == "'":
            in_s = not in_s
            i += 1
            continue
        if not in_s and ch == '"':
            in_d = not in_d
            i += 1
            continue
        if not in_s and not in_d:
            if ch == "#" and (i == 0 or shell_src[i - 1].isspace() or shell_src[i - 1] in ";|&("):
                nl = shell_src.find("\n", i)
                if nl == -1:
                    break
                i = nl + 1
                continue
            is_amp_gt = ch == "&" and i + 1 < n and shell_src[i + 1] == ">"
            if ch == ">" or is_amp_gt:
                j = i + 2 if is_amp_gt else i + 1
                if j < n and shell_src[j] in (">", "|"):
                    j += 1
                if not is_amp_gt and j < n and shell_src[j] == "&":
                    k = j + 1
                    if k < n and (shell_src[k].isdigit() or shell_src[k] == "-"):
                        i = k + 1
                        continue
                while j < n and shell_src[j] in (" ", "\t"):
                    j += 1
                target_chars: list[str] = []
                tq_s = False
                tq_d = False
                while j < n:
                    tc = shell_src[j]
                    if not tq_s and not tq_d and (tc.isspace() or tc in ";|&()<>"):
                        break
                    if not tq_d and tc == "'":
                        tq_s = not tq_s
                        j += 1
                        continue
                    if not tq_s and tc == '"':
                        tq_d = not tq_d
                        j += 1
                        continue
                    target_chars.append(tc)
                    j += 1
                target = "".join(target_chars).strip()
                if target not in ("/dev/null", "NUL", "nul"):
                    return True
                i = j
                continue
        i += 1
    return False


def _extract_python_stage_inline_source(
    inner: Sequence[str],
    stage_blocks: Sequence[str],
    piped_blocks: Sequence[str],
) -> tuple[list[str], bool]:
    """Return `(sources, is_inline_stage)` for an unwrapped Python command stage."""
    if not inner or not _is_python_bin(inner[0]):
        return [], False
    i = _consume_python_startup_flags(inner, 1)
    if i >= len(inner):
        if stage_blocks:
            return list(stage_blocks), True
        if piped_blocks:
            return list(piped_blocks), True
        return [], False

    tok = inner[i]
    tok_clean = tok.strip("\"'")
    if tok_clean == "-c" and i + 1 < len(inner):
        return [inner[i + 1]], True
    if tok_clean.startswith("-c") and len(tok_clean) > 2:
        return [tok_clean[2:]], True
    if (
        tok_clean.startswith("-")
        and not tok_clean.startswith("--")
        and tok_clean.endswith("c")
        and set(tok_clean[1:-1]) <= _PY_SHORT_STARTUP_CHARS
        and i + 1 < len(inner)
    ):
        return [inner[i + 1]], True
    if tok_clean == "-":
        if stage_blocks:
            return list(stage_blocks), True
        if piped_blocks:
            return list(piped_blocks), True
        return [], False
    return [], False


def _extract_inline_python_sources_and_stages(
    cmd: str,
    *,
    _depth: int = 0,
) -> tuple[list[str], bool, bool]:
    """Extract inline Python source blocks and report `(sources, all_stages_readonly_compatible, saw_reserve_run)`."""
    shell_src, heredoc_blocks = _strip_heredoc_blocks(cmd)
    if not shell_src.strip():
        return [], False, False

    sources: list[str] = []
    all_readonly_compat = True
    saw_reserve_run = False
    heredoc_idx = 0

    for segment in _split_shell_segments(shell_src):
        prev_cat_blocks: list[str] = []
        prev_piped_payload: str | None = None
        for stage in _split_pipeline_stages(segment):
            n_delims = len(_find_unquoted_heredoc_delims(stage))
            stage_blocks = heredoc_blocks[heredoc_idx : heredoc_idx + n_delims]
            heredoc_idx += n_delims

            raw_tokens = tokenize_shell_words(stage)
            toks = _strip_redirections(raw_tokens)
            inner, used_reserve_run, _used_uv_run, is_cmd_lookup = _unwrap_execution_wrappers(toks)
            if used_reserve_run:
                saw_reserve_run = True
            if not inner or inner[0].startswith("#"):
                prev_cat_blocks = []
                prev_piped_payload = None
                continue
            if is_cmd_lookup:
                prev_cat_blocks = []
                prev_piped_payload = None
                continue

            head_norm = _norm_bin_name(inner[0])
            if head_norm in _SUBSHELL_BINS and _depth < 3:
                sub_cmd, _sub_script = _extract_subshell_c_and_script(inner)
                if sub_cmd is not None:
                    sub_sources, sub_ro, sub_res = _extract_inline_python_sources_and_stages(
                        sub_cmd, _depth=_depth + 1
                    )
                    sources.extend(sub_sources)
                    if not sub_ro:
                        all_readonly_compat = False
                    if sub_res:
                        saw_reserve_run = True
                    prev_cat_blocks = []
                    prev_piped_payload = None
                    continue
                all_readonly_compat = False
                prev_cat_blocks = []
                prev_piped_payload = None
                continue

            if _is_python_bin(inner[0]):
                piped_list = list(prev_cat_blocks)
                if not piped_list and prev_piped_payload is not None:
                    piped_list = [prev_piped_payload]
                stage_srcs, is_inline = _extract_python_stage_inline_source(
                    inner, stage_blocks, piped_list
                )
                if is_inline:
                    sources.extend(stage_srcs)
                else:
                    all_readonly_compat = False
                prev_cat_blocks = []
                prev_piped_payload = None
                continue

            if head_norm == "cat" and len(inner) == 1 and stage_blocks:
                prev_cat_blocks = list(stage_blocks)
                prev_piped_payload = None
                continue

            if head_norm not in _READONLY_ALLOWED_SHELL_HELPERS:
                all_readonly_compat = False
            prev_cat_blocks = []
            prev_piped_payload = _extract_piped_shell_payload(inner)

    return sources, all_readonly_compat, saw_reserve_run


def _extract_inline_python_sources(cmd: str) -> list[str]:
    """Extract inline Python source blocks (`-c`, heredoc, or piped `cat <<EOF`) executed by `cmd`."""
    sources, _, _ = _extract_inline_python_sources_and_stages(cmd)
    return sources


def _parse_python_source_ast(src: str) -> ast.Module | None:
    if not src.strip():
        return None
    try:
        return ast.parse(src)
    except SyntaxError:
        stripped = src.strip()
        if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
            try:
                return ast.parse(stripped[1:-1])
            except SyntaxError:
                return None
        return None


def _is_readonly_open_call(node: ast.Call) -> bool:
    """Return True iff an `open(...)` or `Path.open(...)` call uses a strictly read-only literal mode."""
    mode_node: ast.expr | None = None
    if len(node.args) >= 2:
        mode_node = node.args[1]
    for kw in node.keywords:
        if kw.arg is None:
            return False
        if kw.arg == "mode":
            if mode_node is not None:
                return False
            mode_node = kw.value
    if mode_node is None:
        return True
    if not isinstance(mode_node, ast.Constant) or not isinstance(mode_node.value, str):
        return False
    mode_val = mode_node.value
    if any(ch in mode_val for ch in ("w", "a", "x", "+")):
        return False
    return mode_val in _READONLY_OPEN_MODES


def _resolve_dotted_module_attr(
    node: ast.Attribute,
    module_aliases: Mapping[str, str],
    symbol_aliases: Mapping[str, tuple[str, str]],
) -> tuple[str, str] | None:
    """Resolve `mod.sub.attr` against imported module/symbol aliases into `(module_path, attr)`."""
    parts: list[str] = [node.attr]
    cur: ast.expr = node.value
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name):
        return None
    root_name = cur.id
    parts.reverse()
    if root_name in module_aliases:
        base_mod = module_aliases[root_name]
        if len(parts) == 1:
            return base_mod, parts[0]
        return f"{base_mod}.{'.'.join(parts[:-1])}", parts[-1]
    if root_name in symbol_aliases:
        sym_mod, sym_name = symbol_aliases[root_name]
        full_mod = f"{sym_mod}.{sym_name}" if sym_mod else sym_name
        if len(parts) == 1:
            return full_mod, parts[0]
        return f"{full_mod}.{'.'.join(parts[:-1])}", parts[-1]
    return None


def _is_allowlisted_readonly_module_call(mod: str, attr: str) -> tuple[bool, bool, bool]:
    """Return `(allowed, is_positive_introspection, is_polars_scan)` for `mod.attr(...)`."""
    if mod == "inspect":
        return (attr in _READONLY_INSPECT_CALLS, attr in _READONLY_INSPECT_CALLS, False)
    if mod == "ast":
        return (attr in _READONLY_AST_CALLS, attr in _READONLY_AST_CALLS, False)
    if mod == "polars":
        if attr == "read_parquet_schema":
            return (True, True, False)
        if attr in ("scan_parquet", "scan_ipc", "scan_ndjson", "scan_csv"):
            return (True, False, True)
        return (False, False, False)
    if mod == "pyarrow.parquet":
        ok = attr in ("read_schema", "read_metadata", "ParquetFile")
        return (ok, ok, False)
    if mod == "json":
        if attr in ("load", "loads"):
            return (True, True, False)
        if attr == "dumps":
            return (True, False, False)
        return (False, False, False)
    if mod in ("tomllib", "tomli"):
        ok = attr in ("load", "loads")
        return (ok, ok, False)
    if mod == "yaml":
        ok = attr in ("safe_load", "safe_load_all")
        return (ok, ok, False)
    if mod == "pathlib":
        ok = attr in ("Path", "PurePath", "PurePosixPath", "PureWindowsPath")
        return (ok, False, False)
    if mod == "os":
        if attr in ("listdir", "scandir", "stat", "lstat", "walk", "getcwd"):
            return (True, True, False)
        if attr == "getenv":
            return (True, False, False)
        return (False, False, False)
    if mod == "os.path":
        if attr in ("exists", "isfile", "isdir", "islink", "getsize", "getmtime", "realpath"):
            return (True, True, False)
        if attr in ("abspath", "normpath", "join", "dirname", "basename", "splitext", "relpath", "expanduser"):
            return (True, False, False)
        return (False, False, False)
    if mod == "glob":
        ok = attr in ("glob", "iglob")
        return (ok, ok, False)
    if mod == "importlib.util":
        ok = attr == "find_spec"
        return (ok, ok, False)
    if mod == "importlib.metadata":
        ok = attr in ("version", "distribution", "metadata", "files")
        return (ok, ok, False)
    if mod == "dataclasses":
        ok = attr in ("fields", "is_dataclass")
        return (ok, ok, False)
    if mod == "typing":
        ok = attr in ("get_type_hints", "get_origin", "get_args")
        return (ok, ok, False)
    if mod == "sys.path":
        return (attr in ("insert", "append"), False, False)
    if mod == "pprint":
        return (attr in ("pprint", "pformat"), False, False)
    if mod == "re":
        return (attr in ("compile", "search", "match", "fullmatch", "findall", "finditer", "split"), False, False)
    if mod == "collections":
        return (attr in ("Counter", "defaultdict", "OrderedDict"), False, False)
    if mod == "textwrap":
        return (attr in ("dedent", "indent", "shorten"), False, False)
    if mod == "itertools":
        return (attr in ("islice", "chain"), False, False)
    return (False, False, False)


def _expr_is_direct_readonly_open(expr: ast.expr) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    if isinstance(expr.func, ast.Name) and expr.func.id == "open":
        return _is_readonly_open_call(expr)
    if isinstance(expr.func, ast.Attribute) and expr.func.attr == "open":
        return _is_readonly_open_call(expr)
    return False


def _expr_is_parquet_file_ctor(
    expr: ast.expr,
    module_aliases: Mapping[str, str],
    symbol_aliases: Mapping[str, tuple[str, str]],
) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    if isinstance(expr.func, ast.Name) and expr.func.id in symbol_aliases:
        mod, sym = symbol_aliases[expr.func.id]
        return mod == "pyarrow.parquet" and sym == "ParquetFile"
    if isinstance(expr.func, ast.Attribute):
        resolved = _resolve_dotted_module_attr(expr.func, module_aliases, symbol_aliases)
        return resolved == ("pyarrow.parquet", "ParquetFile")
    return False


def _expr_is_polars_scan_call(
    expr: ast.expr,
    module_aliases: Mapping[str, str],
    symbol_aliases: Mapping[str, tuple[str, str]],
) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    scan_names = ("scan_parquet", "scan_ipc", "scan_ndjson", "scan_csv")
    if isinstance(expr.func, ast.Name) and expr.func.id in symbol_aliases:
        mod, sym = symbol_aliases[expr.func.id]
        return mod == "polars" and sym in scan_names
    if isinstance(expr.func, ast.Attribute):
        resolved = _resolve_dotted_module_attr(expr.func, module_aliases, symbol_aliases)
        return resolved is not None and resolved[0] == "polars" and resolved[1] in scan_names
    return False


def _expr_rooted_in_vars(expr: ast.expr, names: set[str]) -> bool:
    cur: ast.expr = expr
    while isinstance(cur, (ast.Attribute, ast.Subscript)):
        cur = cur.value
    return isinstance(cur, ast.Name) and cur.id in names


def _ast_is_readonly_introspection(tree: ast.Module) -> bool:
    """Return True iff `tree` is strictly read-only introspection with at least one positive introspection call."""
    module_aliases: dict[str, str] = {}
    symbol_aliases: dict[str, tuple[str, str]] = {}

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return False
        if isinstance(node, ast.Delete) and any(not isinstance(t, ast.Name) for t in node.targets):
            return False
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod_name = alias.name
                root_mod = mod_name.split(".", 1)[0]
                if root_mod in _READONLY_FORBIDDEN_ROOT_MODULES or mod_name.startswith(
                    _READONLY_FORBIDDEN_MODULE_PREFIXES
                ):
                    return False
                if alias.asname:
                    module_aliases[alias.asname] = mod_name
                else:
                    module_aliases[root_mod] = root_mod
        elif isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            root_mod = mod_name.split(".", 1)[0]
            if root_mod in _READONLY_FORBIDDEN_ROOT_MODULES or mod_name.startswith(
                _READONLY_FORBIDDEN_MODULE_PREFIXES
            ):
                return False
            for alias in node.names:
                if alias.name == "*":
                    return False
                local_name = alias.asname or alias.name
                symbol_aliases[local_name] = (mod_name, alias.name)

    open_handle_vars: set[str] = set()
    parquet_file_vars: set[str] = set()
    scan_vars: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Attribute):
                    return False
                if isinstance(tgt, ast.Subscript) and _expr_rooted_in_vars(tgt, set(module_aliases)):
                    return False
                if isinstance(tgt, ast.Name):
                    if _expr_is_direct_readonly_open(node.value):
                        open_handle_vars.add(tgt.id)
                    elif _expr_is_parquet_file_ctor(node.value, module_aliases, symbol_aliases):
                        parquet_file_vars.add(tgt.id)
                    elif _expr_is_polars_scan_call(node.value, module_aliases, symbol_aliases):
                        scan_vars.add(tgt.id)
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
            tgt_opt = node.target
            if isinstance(tgt_opt, ast.Attribute):
                return False
            if isinstance(tgt_opt, ast.Subscript) and _expr_rooted_in_vars(tgt_opt, set(module_aliases)):
                return False
            if isinstance(node, ast.AnnAssign) and isinstance(tgt_opt, ast.Name) and node.value is not None:
                if _expr_is_direct_readonly_open(node.value):
                    open_handle_vars.add(tgt_opt.id)
                elif _expr_is_parquet_file_ctor(node.value, module_aliases, symbol_aliases):
                    parquet_file_vars.add(tgt_opt.id)
                elif _expr_is_polars_scan_call(node.value, module_aliases, symbol_aliases):
                    scan_vars.add(tgt_opt.id)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.optional_vars, ast.Name):
                    if _expr_is_direct_readonly_open(item.context_expr):
                        open_handle_vars.add(item.optional_vars.id)
                    elif _expr_is_parquet_file_ctor(item.context_expr, module_aliases, symbol_aliases):
                        parquet_file_vars.add(item.optional_vars.id)
                    elif _expr_is_polars_scan_call(item.context_expr, module_aliases, symbol_aliases):
                        scan_vars.add(item.optional_vars.id)

    has_positive = False
    saw_polars_scan = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            fname = node.func.id
            if fname in symbol_aliases:
                mod, sym = symbol_aliases[fname]
                allowed, is_pos, is_scan = _is_allowlisted_readonly_module_call(mod, sym)
                if not allowed:
                    return False
                if is_pos:
                    has_positive = True
                if is_scan:
                    saw_polars_scan = True
            elif fname == "open":
                if not _is_readonly_open_call(node):
                    return False
                has_positive = True
            elif fname in _READONLY_POSITIVE_BUILTINS:
                has_positive = True
            elif fname in _READONLY_SAFE_BUILTINS:
                pass
            else:
                return False
        elif isinstance(node.func, ast.Attribute):
            resolved = _resolve_dotted_module_attr(node.func, module_aliases, symbol_aliases)
            if resolved is not None:
                mod, attr = resolved
                allowed, is_pos, is_scan = _is_allowlisted_readonly_module_call(mod, attr)
                if not allowed:
                    return False
                if is_pos:
                    has_positive = True
                if is_scan:
                    saw_polars_scan = True
                continue

            method = node.func.attr
            if method in _READONLY_REJECTED_METHODS or method.startswith(_READONLY_REJECTED_METHOD_PREFIXES):
                return False
            if method == "open":
                if not _is_readonly_open_call(node):
                    return False
                has_positive = True
            elif method in ("read", "readline", "readlines"):
                recv = node.func.value
                is_open_recv = (
                    (isinstance(recv, ast.Name) and recv.id in open_handle_vars)
                    or _expr_is_direct_readonly_open(recv)
                )
                if not is_open_recv:
                    return False
                has_positive = True
            elif method in _READONLY_POSITIVE_METHODS:
                has_positive = True
            elif method in ("row_group", "column"):
                if not (
                    _expr_rooted_in_vars(node.func.value, parquet_file_vars)
                    or _expr_is_parquet_file_ctor(node.func.value, module_aliases, symbol_aliases)
                ):
                    return False
                has_positive = True
            elif method in _READONLY_SUPPORTING_METHODS:
                pass
            else:
                return False
        else:
            return False

    if saw_polars_scan and not has_positive:
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and node.attr in ("schema", "columns", "dtypes", "names")
                and (
                    _expr_rooted_in_vars(node.value, scan_vars)
                    or _expr_is_polars_scan_call(node.value, module_aliases, symbol_aliases)
                )
            ):
                has_positive = True
                break

    return has_positive


def _is_readonly_python_introspection(cmd: str, cfg: HarnessConfig | None = None) -> bool:
    """Return True iff `cmd` is strictly inline read-only Python introspection (allowlisted AST)."""
    if not cmd.strip():
        return False
    shell_src, _ = _strip_heredoc_blocks(cmd)
    if not shell_src.strip():
        return False
    if _has_unquoted_file_write_redirect(shell_src):
        return False
    if cfg is not None and _has_non_exempt_heavy_stage(cmd, cfg):
        return False

    sources, all_readonly_compat, saw_reserve_run = _extract_inline_python_sources_and_stages(cmd)
    if not sources or not all_readonly_compat or saw_reserve_run:
        return False

    for src in sources:
        tree = _parse_python_source_ast(src)
        if tree is None or not _ast_is_readonly_introspection(tree):
            return False
    return True


def _extract_tmp_python_sources(cmd: str) -> list[str]:
    """Read inline heredocs redirected to temp `.py` files or existing temp `.py` scripts executed by `cmd`."""
    sources: list[str] = []
    tmp_prefix = tempfile.gettempdir().replace("\\", "/").rstrip("/")
    shell_src, heredoc_blocks = _strip_heredoc_blocks(cmd)

    heredoc_idx = 0
    for segment in _split_shell_segments(shell_src):
        for stage in _split_pipeline_stages(segment):
            n_delims = len(_find_unquoted_heredoc_delims(stage))
            stage_blocks = heredoc_blocks[heredoc_idx : heredoc_idx + n_delims]
            heredoc_idx += n_delims
            if stage_blocks and ".py" in stage:
                norm_st = stage.replace("\\", "/")
                if "/tmp/" in norm_st or (bool(tmp_prefix) and tmp_prefix in norm_st):
                    sources.extend(stage_blocks)

    for ep in extract_executed_entrypoints(cmd):
        if ep.script_entrypoint and ep.script_entrypoint.lower().endswith(".py"):
            norm_sp = ep.script_entrypoint.replace("\\", "/")
            if "/tmp/" in norm_sp or (bool(tmp_prefix) and norm_sp.startswith(tmp_prefix + "/")):
                p = Path(ep.script_entrypoint).expanduser()
                try:
                    if p.is_file() and p.stat().st_size <= 262_144:
                        sources.append(p.read_text(encoding="utf-8", errors="ignore"))
                except OSError:
                    pass
    return sources


def _collect_docstring_node_ids(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
            and isinstance(node.body[0].value.value, str)
        ):
            ids.add(id(node.body[0]))
    return ids


def _metrics_in_expr_non_call(
    expr: ast.AST,
    metric_re: re.Pattern[str],
    metric_aliases: Mapping[str, set[str]],
) -> set[str]:
    """Find frozen metric tokens referenced directly in `expr` without descending into nested `ast.Call`."""
    found: set[str] = set()
    stack: list[ast.AST] = [expr]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Call):
            continue
        if isinstance(cur, ast.Name):
            if cur.id in metric_aliases:
                found.update(metric_aliases[cur.id])
            for m in metric_re.finditer(cur.id):
                found.add(m.group(0))
        elif isinstance(cur, ast.Attribute):
            for m in metric_re.finditer(cur.attr):
                found.add(m.group(0))
            stack.append(cur.value)
        elif isinstance(cur, ast.Constant) and isinstance(cur.value, str):
            for m in metric_re.finditer(cur.value):
                found.add(m.group(0))
        else:
            stack.extend(ast.iter_child_nodes(cur))
    return found


def _analyze_ast_outcome_sweep(
    tree: ast.Module,
    metrics: Sequence[str],
) -> tuple[set[str], int]:
    """Return `(matched_metrics, non_loop_metric_eval_calls)` for a parsed Python AST."""
    metric_re = re.compile(r"\b(?:" + "|".join(re.escape(m) for m in metrics) + r")\b")
    metric_aliases: dict[str, set[str]] = {}
    inspect_aliases: set[str] = set()
    inspect_symbol_aliases: set[str] = set()
    docstring_ids = _collect_docstring_node_ids(tree)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                if alias.name == "inspect":
                    inspect_aliases.add(local)
                hits = {m.group(0) for m in metric_re.finditer(alias.name)}
                if hits:
                    metric_aliases.setdefault(local, set()).update(hits)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            mod_hits = {m.group(0) for m in metric_re.finditer(mod)}
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                if mod == "inspect":
                    inspect_symbol_aliases.add(local)
                sym_hits = mod_hits | {m.group(0) for m in metric_re.finditer(alias.name)}
                if sym_hits:
                    metric_aliases.setdefault(local, set()).update(sym_hits)

    def _is_reflection_or_passive_call(call_node: ast.Call) -> bool:
        fn = call_node.func
        if isinstance(fn, ast.Name):
            return (
                fn.id in _OUTCOME_SWEEP_REFLECTION_BUILTINS
                or fn.id in inspect_symbol_aliases
                or fn.id in ("Path", "PurePath", "open")
            )
        if isinstance(fn, ast.Attribute):
            if fn.attr in _OUTCOME_SWEEP_PASSIVE_METHODS:
                return True
            cur: ast.expr = fn.value
            while isinstance(cur, ast.Attribute):
                cur = cur.value
            if isinstance(cur, ast.Name) and cur.id in inspect_aliases:
                return True
        return False

    def _call_callee_name(call_node: ast.Call) -> str:
        if isinstance(call_node.func, ast.Name):
            return call_node.func.id
        if isinstance(call_node.func, ast.Attribute):
            return call_node.func.attr
        return ""

    matched_in_loop: set[str] = set()
    matched_calls: set[str] = set()
    metric_call_count = 0

    def _walk(node: ast.AST, in_loop: bool) -> None:
        nonlocal metric_call_count
        if id(node) in docstring_ids or isinstance(node, (ast.Import, ast.ImportFrom)):
            return

        if isinstance(
            node,
            (ast.For, ast.AsyncFor, ast.While, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp),
        ):
            loop_has_compute = False
            loop_metric_refs: set[str] = set()
            for child in ast.walk(node):
                if isinstance(child, (ast.Import, ast.ImportFrom)) or id(child) in docstring_ids:
                    continue
                if isinstance(child, ast.Call) and not _is_reflection_or_passive_call(child):
                    cname = _call_callee_name(child)
                    if _COMPUTE_CALL_NAME_RE.search(cname) or _EVAL_CALL_RE.search(f"{cname}("):
                        loop_has_compute = True
                if isinstance(child, ast.Subscript):
                    loop_metric_refs.update(_metrics_in_expr_non_call(child.slice, metric_re, metric_aliases))
                elif isinstance(child, ast.Attribute):
                    for m in metric_re.finditer(child.attr):
                        loop_metric_refs.add(m.group(0))
            if loop_has_compute and loop_metric_refs:
                matched_in_loop.update(loop_metric_refs)
            for child in ast.iter_child_nodes(node):
                _walk(child, True)
            return

        if isinstance(node, ast.Call):
            cname = _call_callee_name(node)
            if cname in ("map", "starmap") and node.args:
                mapped_hits = _metrics_in_expr_non_call(node.args[0], metric_re, metric_aliases)
                if mapped_hits:
                    matched_in_loop.update(mapped_hits)
            elif not _is_reflection_or_passive_call(node):
                call_hits = _metrics_in_expr_non_call(node.func, metric_re, metric_aliases)
                for arg in node.args:
                    call_hits.update(_metrics_in_expr_non_call(arg, metric_re, metric_aliases))
                for kw in node.keywords:
                    call_hits.update(_metrics_in_expr_non_call(kw.value, metric_re, metric_aliases))
                if call_hits:
                    if in_loop:
                        matched_in_loop.update(call_hits)
                    else:
                        metric_call_count += 1
                        matched_calls.update(call_hits)

            for child in ast.iter_child_nodes(node):
                _walk(child, in_loop)
            return

        for child in ast.iter_child_nodes(node):
            _walk(child, in_loop)

    _walk(tree, False)
    if matched_in_loop:
        return matched_in_loop | matched_calls, max(metric_call_count, 3)
    return matched_calls, metric_call_count


def check_inline_outcome_sweep(cmd: str, cfg: HarnessConfig) -> str | None:
    """Block inline/temp Python sweeps over `cfg.frozen_eval_metrics` without `# outcome-freeze-benchmark:`."""
    metrics = [m.strip() for m in cfg.frozen_eval_metrics if m.strip()]
    if not metrics or "# outcome-freeze-benchmark:" in cmd:
        return None
    if not _INLINE_PY_RE.search(cmd):
        return None

    tmp_prefix = tempfile.gettempdir().replace("\\", "/")
    norm_cmd = cmd.replace("\\", "/")
    is_inline_or_tmp = (
        re.search(r"(?:\s-c\b|<<|/tmp/)", norm_cmd) is not None
        or (bool(tmp_prefix) and tmp_prefix in norm_cmd)
    )
    if not is_inline_or_tmp:
        return None

    if _is_readonly_python_introspection(cmd, cfg):
        return None

    sources = _extract_inline_python_sources(cmd)
    tmp_sources = _extract_tmp_python_sources(cmd)
    all_sources = sources + [s for s in tmp_sources if s not in sources]

    matched_metrics: set[str] = set()
    total_metric_calls = 0
    parsed_any = False
    unparsed_sources: list[str] = []

    for src in all_sources:
        tree = _parse_python_source_ast(src)
        if tree is None:
            unparsed_sources.append(src)
            continue
        parsed_any = True
        src_hits, src_calls = _analyze_ast_outcome_sweep(tree, metrics)
        if src_hits:
            matched_metrics.update(src_hits)
            total_metric_calls += src_calls

    if parsed_any and matched_metrics and total_metric_calls >= 3:
        ordered = [m for m in metrics if m in matched_metrics]
        return (
            f"Execution Governor [budget.inline_outcome_sweep_denied]: Inline or temporary Python "
            f"sweep over frozen evaluation metric(s) {ordered} is denied. Move evaluation into a "
            "registered module, or tag a single frozen check with `# outcome-freeze-benchmark:` "
            "(read-only schema/source introspection is exempt)."
        )

    if unparsed_sources or not all_sources:
        metric_re = re.compile(r"\b(?:" + "|".join(re.escape(m) for m in metrics) + r")\b")
        fallback_texts = unparsed_sources if unparsed_sources else [cmd]
        for text in fallback_texts:
            active_lines = [
                ln
                for ln in text.splitlines()
                if ln.strip()
                and not ln.lstrip().startswith(("#", "import ", "from "))
            ]
            active_body = "\n".join(active_lines)
            hits = {m.group(0) for m in metric_re.finditer(active_body)}
            if not hits:
                continue
            has_loop = bool(_FOR_LOOP_RE.search(active_body))
            eval_calls = len(_EVAL_CALL_RE.findall(active_body))
            if has_loop or eval_calls >= 3:
                ordered = [m for m in metrics if m in hits]
                return (
                    f"Execution Governor [budget.inline_outcome_sweep_denied]: Inline or temporary Python "
                    f"sweep over frozen evaluation metric(s) {ordered} is denied. Move evaluation into a "
                    "registered module, or tag a single frozen check with `# outcome-freeze-benchmark:` "
                    "(read-only schema/source introspection is exempt)."
                )
    return None


def _extract_row_text(row: dict[str, Any]) -> str:
    content = row.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            str(b.get("text") or "") for b in content if isinstance(b, dict) and b.get("type") == "text"
        )
    msg = row.get("message")
    if isinstance(msg, dict):
        mc = msg.get("content")
        if isinstance(mc, str):
            return mc
        if isinstance(mc, list):
            return "\n".join(
                str(b.get("text") or "") for b in mc if isinstance(b, dict) and b.get("type") == "text"
            )
    return ""


def _extract_tool_calls(row: dict[str, Any]) -> list[tuple[str, Any]]:
    calls: list[tuple[str, Any]] = []
    for key in ("tool_calls", "toolCalls"):
        tc_list = row.get(key)
        if isinstance(tc_list, list):
            for tc in tc_list:
                if isinstance(tc, dict) and isinstance(tc.get("name"), str):
                    calls.append((tc["name"], tc.get("args") if "args" in tc else tc.get("input")))
    msg = row.get("message")
    if isinstance(msg, dict) and isinstance(msg.get("content"), list):
        for blk in msg["content"]:
            if isinstance(blk, dict) and blk.get("type") == "tool_use" and isinstance(blk.get("name"), str):
                calls.append((blk["name"], blk.get("input")))
    return calls


def _extract_cmd_str(args: Any) -> str:
    if isinstance(args, dict):
        return str(args.get("CommandLine") or args.get("command") or args.get("cmd") or "")
    if isinstance(args, str):
        return args
    return ""


def _is_verification_cmd(cmd: str) -> bool:
    return any(kw in cmd for kw in _VERIFY_KEYWORDS)


def _read_head_and_tail(path: Path, max_bytes: int = _TRANSCRIPT_TAIL_BYTES) -> tuple[str, str, bool]:
    size = path.stat().st_size
    is_truncated = size > max_bytes
    with path.open("rb") as fh:
        head_raw = fh.read(min(size, 16_384))
        if is_truncated:
            fh.seek(size - max_bytes)
            tail_raw = fh.read(max_bytes)
            nl = tail_raw.find(b"\n")
            if nl != -1:
                tail_raw = tail_raw[nl + 1 :]
        else:
            fh.seek(0)
            tail_raw = fh.read()
    return (
        head_raw.decode("utf-8", errors="replace"),
        tail_raw.decode("utf-8", errors="replace"),
        is_truncated,
    )


def _scan_board_ts_from_lines(lines: Sequence[str]) -> float | None:
    board_ts: float | None = None
    for line in lines:
        s = line.strip()
        if not s:
            continue
        try:
            row = json.loads(s)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        rtype = str(row.get("type") or "")
        role = str(row.get("role") or "")
        row_ts = parse_epoch_or_iso(row.get("created_at") or row.get("timestamp"))
        if row_ts is None:
            continue
        if rtype in ("USER_INPUT", "SYSTEM_MESSAGE", "user") or role == "user":
            txt = _extract_row_text(row)
            is_bg = ("Task id " in txt and "finished with result" in txt) or ("background task" in txt.lower())
            if _MENTION_RE.search(txt) and not is_bg:
                board_ts = row_ts
        elif rtype in ("PLANNER_RESPONSE", "assistant") or role == "assistant":
            for tc_name, _tc_args in _extract_tool_calls(row):
                if tc_name in ("post_message", "SendMessage"):
                    board_ts = row_ts
    return board_ts


def _extract_leading_role_from_line(line: str) -> str | None:
    m = _LEADING_HEADER_PREFIX_RE.match(line)
    if m is None:
        return None
    tags = [m_tag.group(1).lower() for m_tag in _WORKER_ROLE_TAG_RE.finditer(m.group(0))]
    if not tags:
        return None
    for tag in tags:
        if tag not in _SOLO_LOOP_EXEMPT_ROLES:
            return tag
    return tags[0]


def _extract_worker_role_tag(text: str, *, leading_only: bool = True) -> str | None:
    """Parse a worker role tag strictly from leading header lines (never arbitrary prose)."""
    del leading_only
    if not text:
        return None
    cleaned = _INLINE_CODE_RE.sub("<code/>", _FENCED_CODE_RE.sub("<code/>", text))
    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        role = _extract_leading_role_from_line(line)
        if role is not None:
            return role
        assign_match = _SWARM_ASSIGNMENT_PREFIX_RE.match(line)
        if assign_match is not None:
            rest = line[assign_match.end() :].strip()
            if not rest:
                continue
            return _extract_leading_role_from_line(rest)
        if _SWARM_ENVELOPE_LINE_RE.match(line) is not None:
            continue
        break
    return None


def _is_envelope_only_text(text: str) -> bool:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if _SWARM_ENVELOPE_LINE_RE.match(line) is None:
            return False
    return True


def _scan_role_from_lines(lines: Sequence[str], *, first_only: bool = True) -> tuple[str | None, bool]:
    """Return `(resolved_role, saw_birth_assignment)` from JSONL transcript lines."""
    found: str | None = None
    saw_birth_assignment = False
    for line in lines:
        s = line.strip()
        if not s:
            continue
        try:
            row = json.loads(s)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        rtype = str(row.get("type") or "")
        role = str(row.get("role") or "")
        if rtype in ("PLANNER_RESPONSE", "assistant") or role == "assistant":
            if first_only:
                break
            continue
        if not (rtype in ("USER_INPUT", "SYSTEM_MESSAGE", "user") or role == "user"):
            continue
        txt = _extract_row_text(row)
        is_bg = ("Task id " in txt and "finished with result" in txt) or ("background task" in txt.lower())
        if is_bg:
            continue
        if txt.strip() and not _is_envelope_only_text(txt):
            saw_birth_assignment = True
        tag = _extract_worker_role_tag(txt)
        if tag is not None:
            if tag not in _SOLO_LOOP_EXEMPT_ROLES:
                if first_only:
                    return tag, True
                found = tag
            elif found is None or (not first_only and found in _SOLO_LOOP_EXEMPT_ROLES):
                found = tag
    return found, saw_birth_assignment


def _extract_role_from_lines(lines: Sequence[str], *, first_only: bool = True) -> str | None:
    role, _ = _scan_role_from_lines(lines, first_only=first_only)
    return role


def _detect_worker_role(head_text: str, tail_text: str, last_user_input: str) -> str | None:
    head_role, saw_birth_assignment = _scan_role_from_lines(head_text.splitlines(), first_only=True)
    if head_role is not None:
        return head_role
    if saw_birth_assignment:
        return None
    input_role = _extract_worker_role_tag(last_user_input)
    if input_role is not None:
        return input_role
    return _extract_role_from_lines(tail_text.splitlines(), first_only=True)


def _has_non_exempt_heavy_stage(cmd: str, cfg: HarnessConfig) -> bool:
    from execution_governor.preflight import matches_heavy_command

    if not matches_heavy_command(cmd, cfg):
        return False
    eps = extract_executed_entrypoints(cmd)
    if not eps:
        return True
    heavy_eps = [ep for ep in eps if matches_heavy_command(ep.stage_text, cfg)]
    if not heavy_eps:
        return True
    return any(not ep.is_dry_run_exempt for ep in heavy_eps)


def _is_inline_python_eval_loop(cmd: str, cfg: HarnessConfig | None = None) -> bool:
    shell_src, heredoc_lines = strip_heredoc_bodies(cmd)
    if not is_python_command(shell_src):
        return False
    eps = extract_executed_entrypoints(cmd)
    is_inline = any(ep.is_inline_python for ep in eps) or any(line.strip() for line in heredoc_lines)
    if not is_inline:
        is_inline = re.search(r"(?:\s-c\b|<<)", shell_src) is not None
    if not is_inline:
        return False
    if _is_readonly_python_introspection(cmd, cfg):
        return False
    return bool(_EVAL_CALL_RE.search(cmd) or _FOR_LOOP_RE.search(cmd))


def _is_builder_counted_probe(cmd: str, cfg: HarnessConfig) -> bool:
    if _is_verification_cmd(cmd):
        return False
    if _is_readonly_python_introspection(cmd, cfg):
        return False
    if _has_non_exempt_heavy_stage(cmd, cfg):
        return True
    return _is_inline_python_eval_loop(cmd, cfg)


def _compact_cmd_preview(cmd: str, limit: int = 80) -> str:
    collapsed = " ".join(cmd.strip().split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 3] + "..."


def check_solo_loop_breaker(
    cmd: str,
    transcript_path: str,
    cfg: HarnessConfig,
    now_dt: dt.datetime,
    last_user_input: str = "",
) -> str | None:
    """Break runaway worker probe loops with no file edits or board syncs across Antigravity/Claude Code."""
    if not transcript_path:
        return None
    if _is_verification_cmd(cmd):
        return None
    if _is_readonly_python_introspection(cmd, cfg):
        return None
    shell_src, _ = strip_heredoc_bodies(cmd)
    cmd_is_python = is_python_command(shell_src)
    if not cmd_is_python and not _has_non_exempt_heavy_stage(cmd, cfg):
        return None

    tpath = Path(transcript_path).expanduser()
    if not tpath.is_file():
        return None

    try:
        head_text, tail_text, is_truncated = _read_head_and_tail(tpath)
    except OSError:
        return None

    first_row: dict[str, Any] | None = None
    for line in head_text.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            parsed = json.loads(s)
        except ValueError:
            break
        if isinstance(parsed, dict):
            first_row = parsed
        break

    is_known_worker = False
    if first_row is not None:
        rtype0 = str(first_row.get("type") or "")
        source0 = str(first_row.get("source") or "")
        is_sidechain0 = first_row.get("isSidechain") is True
        step_idx0 = first_row.get("step_index")
        text0 = _extract_row_text(first_row)

        if rtype0 == "USER_INPUT" or source0 == "USER_EXPLICIT":
            return None
        if rtype0 == "user" and not is_sidechain0 and "<swarm_worker>" not in text0:
            return None

        if (
            (
                isinstance(step_idx0, int)
                and not isinstance(step_idx0, bool)
                and step_idx0 == 0
                and rtype0 == "SYSTEM_MESSAGE"
            )
            or is_sidechain0
            or "<swarm_worker>" in text0
        ):
            is_known_worker = True

    if not (is_known_worker or _SWARM_MARKER_RE.search(head_text) or _SWARM_MARKER_RE.search(tail_text)):
        return None

    worker_role = _detect_worker_role(head_text, tail_text, last_user_input)
    if worker_role in _SOLO_LOOP_EXEMPT_ROLES:
        return None

    builder_workload_mode = worker_role is not None and (
        worker_role.startswith(("builder", "dyad-", "dyad_")) or worker_role == "dyad"
    )
    if builder_workload_mode:
        if not _is_builder_counted_probe(cmd, cfg):
            return None
    elif not cmd_is_python:
        return None

    board_ts: float | None = _scan_board_ts_from_lines(head_text.splitlines()) if is_truncated else None
    probes_since_board = 0
    unedited_probes = 0
    counted_previews: list[str] = []
    counted_all_python = cmd_is_python

    for line in tail_text.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            row = json.loads(s)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue

        rtype = str(row.get("type") or "")
        role = str(row.get("role") or "")
        row_ts = parse_epoch_or_iso(row.get("created_at") or row.get("timestamp"))

        if rtype in ("USER_INPUT", "SYSTEM_MESSAGE", "user") or role == "user":
            txt = _extract_row_text(row)
            is_bg = ("Task id " in txt and "finished with result" in txt) or ("background task" in txt.lower())
            if _MENTION_RE.search(txt) and not is_bg:
                if row_ts is not None:
                    board_ts = row_ts
                probes_since_board = 0
                unedited_probes = 0
                counted_previews.clear()
                counted_all_python = cmd_is_python
            continue

        if rtype in ("PLANNER_RESPONSE", "assistant") or role == "assistant":
            for tc_name, tc_args in _extract_tool_calls(row):
                if tc_name in ("post_message", "SendMessage"):
                    if row_ts is not None:
                        board_ts = row_ts
                    probes_since_board = 0
                    unedited_probes = 0
                    counted_previews.clear()
                    counted_all_python = cmd_is_python
                elif tc_name in _EDIT_TOOL_NAMES:
                    unedited_probes = 0
                    counted_previews.clear()
                    counted_all_python = cmd_is_python
                elif tc_name in _COMMAND_TOOL_NAMES:
                    tc_cmd = _extract_cmd_str(tc_args)
                    tc_shell, _ = strip_heredoc_bodies(tc_cmd)
                    tc_is_python = is_python_command(tc_shell)
                    if builder_workload_mode:
                        counted = _is_builder_counted_probe(tc_cmd, cfg)
                    else:
                        counted = (
                            tc_is_python
                            and not _is_verification_cmd(tc_cmd)
                            and not _is_readonly_python_introspection(tc_cmd, cfg)
                        )
                    if counted:
                        probes_since_board += 1
                        unedited_probes += 1
                        counted_previews.append(_compact_cmd_preview(tc_cmd))
                        if not tc_is_python:
                            counted_all_python = False

    if unedited_probes >= cfg.max_worker_unedited_probes:
        probe_kind = "Python probe calls" if counted_all_python else "probe/heavy commands"
        recent = "; ".join(f"`{p}`" for p in counted_previews[-3:])
        recent_suffix = f"; recent: {recent}" if recent else ""
        return (
            f"Execution Governor [solo_loop.circuit_breaker]: {unedited_probes} consecutive unedited "
            f"{probe_kind} ran without a file edit or board sync (cap: "
            f"{cfg.max_worker_unedited_probes}{recent_suffix}). "
            "Stop probing and report findings on the board."
        )

    now_epoch = now_dt.timestamp()
    if board_ts is not None and (now_epoch - board_ts) > float(cfg.max_worker_solo_seconds):
        elapsed_min = (now_epoch - board_ts) / 60.0
        cap_min = cfg.max_worker_solo_seconds / 60.0
        return (
            f"Execution Governor [solo_loop.circuit_breaker]: {elapsed_min:.1f} min elapsed "
            f"(> {cap_min:.0f} min) since the last board sync ({probes_since_board} probes in tail). "
            "Post a status/finding update before running further probes."
        )

    return None


def _worktree_isolation_env(cfg: HarnessConfig) -> list[tuple[str, str]]:
    if not cfg.isolate_worktree_ports or cfg.workspace_root is None:
        return []
    try:
        root_res = cfg.workspace_root.resolve()
        if not (root_res / ".git").is_file():
            return []
    except OSError:
        return []
    digest = hashlib.sha256(str(root_res).encode("utf-8")).hexdigest()
    compose_project = f"wt_{digest[:8]}"
    port_offset = 1000 + (int(digest[:8], 16) % 8000)
    return [
        ("COMPOSE_PROJECT_NAME", compose_project),
        ("GOVERNOR_WORKTREE_PORT_OFFSET", str(port_offset)),
    ]


def inject_required_env(cmd: str, cfg: HarnessConfig) -> str | None:
    """Inject missing `cfg.required_env` and optional linked-worktree isolation assignments."""
    shell_src, _ = strip_heredoc_bodies(cmd)
    if not shell_src.strip():
        return None

    desired: list[tuple[str, str]] = []
    seen_keys: set[str] = set()
    if cfg.required_env and is_python_command(shell_src):
        for k, v in cfg.required_env:
            key = k.strip()
            if key and key not in seen_keys:
                seen_keys.add(key)
                desired.append((key, v))

    for k, v in _worktree_isolation_env(cfg):
        if k not in seen_keys:
            seen_keys.add(k)
            desired.append((k, v))

    if not desired:
        return None

    missing: list[tuple[str, str]] = []
    for key, v in desired:
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(key)}=", shell_src) is None:
            missing.append((key, v))
    if not missing:
        return None

    assign_str = " ".join(f"{k}={shlex.quote(v)}" for k, v in missing)
    _, is_compound = _split_shell_clauses(shell_src)
    stripped_cmd = cmd.lstrip()
    if stripped_cmd.startswith("#"):
        return f"export {assign_str}\n{stripped_cmd}"
    if is_compound:
        return f"export {assign_str} && {stripped_cmd}"
    return f"{assign_str} {stripped_cmd}"
