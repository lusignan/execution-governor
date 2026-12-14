"""Immutable Dual-ETA roadmap clock, canary receipts, wall-clock ceiling, and swarm budgets."""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from execution_governor.config import HarnessConfig, load_swarm_budget
from execution_governor.preflight import compute_tree_digest, matches_heavy_command
from execution_governor.shell_safety import (
    _has_unquoted_file_write_redirect,
    _is_readonly_python_introspection,
    _norm_bin_name,
    _split_pipeline_stages,
    _split_shell_segments,
    _strip_redirections,
    _unwrap_execution_wrappers,
    extract_executed_entrypoints,
    has_human_probe_clearance,
    has_turn_probe_bypass_token,
    is_dry_run_exempt_command,
    is_excluded_non_heavy_command,
    is_fast_fail_exempt_command,
    is_python_command,
    resolve_effective_human_turn_input,
    resolve_ratchet_clearance,
    strip_heredoc_bodies,
    tokenize_shell_words,
    unwrap_runner_tokens,
)

_TIMING_KEYWORD_RE = re.compile(
    r"\b(?:timing|wall[- ]?clock|runtime|duration|rss|memory|eta|budget|canary|schedule|resource|compute|mib|gib|min|sec)\b",
    re.IGNORECASE,
)
_UNMEASURED_TOKEN_RE = re.compile(r"\b(?:ESTIMATE|MISSING|TBD)\b", re.IGNORECASE)
_TABLE_SEP_RE = re.compile(r"^[\s|:-]+$")
_INLINE_CODE_RE = re.compile(r"`[^`]*`")

_ON_TRACK_CLAIM_RE = re.compile(r"\bon\s+(?:schedule|track)\b", re.IGNORECASE)
_ETA_WORD_RE = re.compile(r"\beta\b", re.IGNORECASE)
_NEGATION_RE = re.compile(
    r"\b(?:not|never|no\s+longer|isn't|aren't|wasn't|weren't|neither|off|behind)\b",
    re.IGNORECASE,
)
_ORIGINAL_WORD_RE = re.compile(r"\boriginal\b", re.IGNORECASE)
_SLIP_WORD_RE = re.compile(r"\bslip\b", re.IGNORECASE)

_SPEC_ISO_TARGET_RE = re.compile(
    r"(?:original\s+target|target\s+eta|original_eta_utc|original_eta_iso)\s*[:=]\s*`?"
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))`?",
    re.IGNORECASE,
)
_SPEC_BUDGET_RE = re.compile(
    r"(?:original_budget_minutes|campaign\s+budget|wall[- ]?clock\s+budget)\s*[:=]\s*"
    r"(\d+)\s*(m|min|mins|minutes|h|hr|hrs|hours)?\b",
    re.IGNORECASE,
)
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?(?:\.exe)?$", re.IGNORECASE)
_VERIFY_KEYWORDS: tuple[str, ...] = (
    "pytest",
    "unittest",
    "py_compile",
    "compileall",
    "mypy",
    "ruff",
)


def utc_now(now: dt.datetime | float | None = None) -> dt.datetime:
    """Normalize `now` into a timezone-aware UTC `datetime`."""
    if now is None:
        return dt.datetime.now(dt.timezone.utc)
    if isinstance(now, (int, float)):
        return dt.datetime.fromtimestamp(float(now), tz=dt.timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=dt.timezone.utc)
    return now.astimezone(dt.timezone.utc)


def fmt_iso_utc(ts: dt.datetime) -> str:
    """Format a `datetime` as canonical `YYYY-MM-DDTHH:MM:SSZ`."""
    return utc_now(ts).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(raw: str) -> dt.datetime | None:
    """Parse an ISO-8601 string into UTC `datetime`."""
    s = (raw or "").strip()
    if not s:
        return None
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def fmt_slip(minutes: int) -> str:
    """Format cumulative slip minutes as `+Xh YYm`."""
    if minutes <= 0:
        return "+0h 00m"
    return f"+{minutes // 60}h {minutes % 60:02d}m"


def _atomic_write_json(path: Path, data: Any) -> None:
    tmp_name = ""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.stem}_", suffix=".tmp", dir=str(path.parent))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp_name, path)
    except OSError:
        if tmp_name:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)


@contextlib.contextmanager
def _exclusive_state_lock(lock_path: Path) -> Iterator[None]:
    """Serialize read-modify-write updates to persisted ratchet state files."""
    fd = -1
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o644)
    except OSError:
        yield
        return

    try:
        if sys.platform == "win32":
            import msvcrt

            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\0")
            while True:
                os.lseek(fd, 0, os.SEEK_SET)
                try:
                    msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                    break
                except OSError:
                    time.sleep(0.01)
            try:
                yield
            finally:
                os.lseek(fd, 0, os.SEEK_SET)
                with contextlib.suppress(OSError):
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _read_json(path: Path) -> Any:
    try:
        if not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _tokenize_shell(src: str) -> list[str]:
    return tokenize_shell_words(src)


def _split_clauses_simple(shell_src: str) -> list[str]:
    clauses: list[str] = []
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
                    clauses.append(cl)
                buf.clear()
                i += 2
                continue
            if ch in (";", "\n", "|"):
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
    return clauses


def script_key_from_cmd(cmd: str) -> str:
    """Extract canonical script or module key from a shell command (unwrapping `reserve run` & `uv run`)."""
    shell_src, _ = strip_heredoc_bodies(cmd)
    for cl in _split_clauses_simple(shell_src):
        toks, _ = unwrap_runner_tokens(_strip_redirections(_tokenize_shell(cl)))
        if not toks:
            continue
        base = Path(toks[0].strip("\"'").replace("\\", "/")).name.lower()
        if _PYTHON_BIN_RE.fullmatch(base):
            i = 1
            while i < len(toks):
                t = toks[i].strip("\"'")
                if t == "-m" and i + 1 < len(toks):
                    mod = toks[i + 1].strip("\"'").split(">", 1)[0].split("<", 1)[0]
                    raw_sub = (
                        toks[i + 2].strip("\"'")
                        if i + 2 < len(toks) and not toks[i + 2].startswith("-")
                        else ""
                    )
                    sub = raw_sub if raw_sub and not raw_sub.startswith((">", "<", "|", "&")) else ""
                    if not mod:
                        break
                    return f"{mod}:{sub}" if sub else mod
                if t.startswith("-"):
                    i += 2 if t in ("-W", "-X", "-c") else 1
                    continue
                if t.endswith(".py"):
                    return Path(t.replace("\\", "/")).name
                break
        elif toks[0].strip("\"'").endswith(".py"):
            return Path(toks[0].strip("\"'").replace("\\", "/")).name
    return ""


def _parse_origin_count(val: str) -> int:
    s = val.strip()
    if not s:
        return 0
    if "," in s:
        return len([p for p in s.split(",") if p.strip()])
    m_range = re.fullmatch(r"(\d{4})\s*[-:]\s*(\d{4})", s)
    if m_range:
        lo, hi = int(m_range.group(1)), int(m_range.group(2))
        return max(1, hi - lo + 1)
    if s.isdigit():
        num = int(s)
        return 1 if num >= 1900 else max(1, num)
    return 1


def extract_units_from_cmd(cmd: str) -> int:
    """Infer multi-unit sweep cardinality from CLI flags (`--units`, `--trials`, `--origins`)."""
    shell_src, _ = strip_heredoc_bodies(cmd)
    toks = _tokenize_shell(shell_src)
    origins_n = 0
    trials_n = 0
    units_n = 0
    i = 0
    n = len(toks)
    while i < n:
        t = toks[i]
        if t in ("--units", "--n-units") and i + 1 < n and toks[i + 1].isdigit():
            units_n = max(units_n, int(toks[i + 1]))
            i += 2
            continue
        if t.startswith(("--units=", "--n-units=")):
            val = t.split("=", 1)[1]
            if val.isdigit():
                units_n = max(units_n, int(val))
            i += 1
            continue
        if t in ("--trials", "--n-trials") and i + 1 < n and toks[i + 1].isdigit():
            trials_n = max(trials_n, int(toks[i + 1]))
            i += 2
            continue
        if t.startswith(("--trials=", "--n-trials=")):
            val = t.split("=", 1)[1]
            if val.isdigit():
                trials_n = max(trials_n, int(val))
            i += 1
            continue
        if t == "--origins" and i + 1 < n:
            j = i + 1
            collected: list[str] = []
            while j < n and not toks[j].startswith("-") and toks[j] not in ("&&", "||", ";", "|"):
                if re.fullmatch(r"[\d,:-]+", toks[j]):
                    collected.append(toks[j])
                    j += 1
                else:
                    break
            if len(collected) > 1:
                origins_n = max(origins_n, len(collected))
            elif len(collected) == 1:
                origins_n = max(origins_n, _parse_origin_count(collected[0]))
            i = max(i + 2, j)
            continue
        if t.startswith("--origins="):
            origins_n = max(origins_n, _parse_origin_count(t.split("=", 1)[1]))
            i += 1
            continue
        i += 1

    if units_n > 0:
        return units_n
    if origins_n > 1 and trials_n > 1:
        return origins_n * trials_n
    return max(origins_n, trials_n, 1)


def is_spec_or_charter_path(path_str: str) -> bool:
    name = Path(path_str.replace("\\", "/")).name.lower()
    return name.endswith((".md", ".mdx")) and ("spec" in name or "charter" in name)


def is_markdown_path(path_str: str) -> bool:
    name = Path(path_str.replace("\\", "/")).name.lower()
    return name.endswith((".md", ".mdx"))


def roadmap_clock_path(root: Path) -> Path:
    return root / ".agents" / "state" / "roadmap_clock.json"


def read_roadmap_clock(root: Path) -> dict[str, Any] | None:
    loaded = _read_json(roadmap_clock_path(root))
    return loaded if isinstance(loaded, dict) else None


def reset_roadmap_clock(
    root: Path,
    *,
    original_eta_utc: str,
    now_dt: dt.datetime | None = None,
    budget_minutes: int | None = None,
    campaign_id: str = "campaign",
) -> dict[str, Any]:
    """Explicitly write or reset `<root>/.agents/state/roadmap_clock.json`."""
    cur_dt = utc_now(now_dt)
    eta_dt = parse_iso_utc(original_eta_utc)
    if eta_dt is None:
        raise ValueError(f"Invalid ISO-8601 UTC timestamp: {original_eta_utc!r}")
    started_str = fmt_iso_utc(cur_dt)
    eta_str = fmt_iso_utc(eta_dt)
    if budget_minutes is None:
        budget_minutes = max(1, round((eta_dt - cur_dt).total_seconds() / 60.0))
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", campaign_id).strip("_")[:64] or "campaign"
    record: dict[str, Any] = {
        "campaign_id": slug,
        "started_at_utc": started_str,
        "started_at_iso": started_str,
        "original_eta_utc": eta_str,
        "original_eta_iso": eta_str,
        "original_budget_minutes": int(budget_minutes),
        "active": True,
    }
    _atomic_write_json(roadmap_clock_path(root), record)
    return record


def stamp_roadmap_clock(
    root: Path,
    cfg: HarnessConfig,
    campaign_hint: str,
    spec_text: str,
    last_user_input: str,
    now_dt: dt.datetime,
) -> dict[str, Any] | None:
    """Lock `roadmap_clock.json` once unless `[reset-roadmap-clock]` is explicitly present."""
    clock_path = roadmap_clock_path(root)
    allow_reset = "[reset-roadmap-clock]" in last_user_input.lower()
    if clock_path.is_file() and not allow_reset:
        existing = read_roadmap_clock(root)
        return existing

    budget_min = max(60, cfg.max_stage_wall_minutes * 4)
    orig_eta_dt = now_dt + dt.timedelta(minutes=budget_min)

    if spec_text:
        m_budget = _SPEC_BUDGET_RE.search(spec_text)
        if m_budget:
            num = int(m_budget.group(1))
            unit = (m_budget.group(2) or "m").lower()
            budget_min = num * 60 if unit.startswith("h") else num
            orig_eta_dt = now_dt + dt.timedelta(minutes=budget_min)
        m_iso = _SPEC_ISO_TARGET_RE.search(spec_text)
        if m_iso:
            parsed_eta = parse_iso_utc(m_iso.group(1))
            if parsed_eta is not None:
                orig_eta_dt = parsed_eta
                diff_min = round((orig_eta_dt - now_dt).total_seconds() / 60.0)
                if diff_min > 0:
                    budget_min = diff_min

    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", campaign_hint).strip("_")[:64] or f"campaign_{now_dt:%Y%m%d_%H%M%S}"
    started_str = fmt_iso_utc(now_dt)
    eta_str = fmt_iso_utc(orig_eta_dt)
    record: dict[str, Any] = {
        "campaign_id": slug,
        "started_at_utc": started_str,
        "started_at_iso": started_str,
        "original_eta_utc": eta_str,
        "original_eta_iso": eta_str,
        "original_budget_minutes": int(budget_min),
        "active": True,
    }
    _atomic_write_json(clock_path, record)
    return record


def build_clock_banner(root: Path, now_dt: dt.datetime) -> str | None:
    """Build `[HARNESS CLOCK]` banner for `PreInvocation` / `UserPromptSubmit` context injection."""
    clock = read_roadmap_clock(root)
    if not isinstance(clock, dict) or not clock.get("active"):
        return None
    started = str(clock.get("started_at_utc") or clock.get("started_at_iso") or "")
    orig_str = str(clock.get("original_eta_utc") or clock.get("original_eta_iso") or "")
    orig_dt = parse_iso_utc(orig_str)
    if orig_dt is None:
        return None
    slip_min = max(0, int((now_dt - orig_dt).total_seconds() // 60))
    return (
        f"[HARNESS CLOCK] Started: {started} | Original Target: {orig_str} | "
        f"Now: {fmt_iso_utc(now_dt)} | Cumulative Slip: {fmt_slip(slip_min)} | "
        "Rule: Any status/ETA reply MUST cite both Original Target and Live Measured Finish."
    )


def last_assistant_text_from_transcript(transcript_path: str) -> str:
    """Extract the most recent assistant response from Antigravity or Claude Code JSONL transcripts."""
    if not transcript_path:
        return ""
    p = Path(transcript_path).expanduser()
    if not p.is_file():
        return ""
    try:
        size = p.stat().st_size
        if size <= 0:
            return ""
        read_bytes = min(size, 65_536)
        with p.open("rb") as fh:
            if size > read_bytes:
                fh.seek(size - read_bytes)
            raw = fh.read(read_bytes)
        if size > read_bytes:
            nl = raw.find(b"\n")
            if nl != -1:
                raw = raw[nl + 1 :]
        lines = raw.decode("utf-8", errors="ignore").splitlines()
    except OSError:
        return ""

    for line in reversed(lines):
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
        if rtype == "assistant" or role == "assistant":
            msg = row.get("message")
            if isinstance(msg, dict):
                content = msg.get("content")
                if isinstance(content, str) and content.strip():
                    return content
                if isinstance(content, list):
                    texts = [
                        str(b.get("text") or "")
                        for b in content
                        if isinstance(b, dict) and b.get("type") == "text"
                    ]
                    joined = "\n".join(t for t in texts if t.strip())
                    if joined.strip():
                        return joined
            direct = row.get("content") or row.get("text")
            if isinstance(direct, str) and direct.strip():
                return direct
        elif rtype == "PLANNER_RESPONSE":
            for key in ("response", "text", "content"):
                val = row.get(key)
                if isinstance(val, str) and val.strip():
                    return val
            msg = row.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("content"), str) and msg["content"].strip():
                return str(msg["content"])
    return ""


def _is_negated_on_track(text: str, match_start: int) -> bool:
    window = text[max(0, match_start - 30) : match_start]
    # Limit negation check to the current clause after sentence separators.
    for sep in (".", "!", "?", ";", "\n"):
        idx = window.rfind(sep)
        if idx != -1:
            window = window[idx + 1 :]
    return bool(_NEGATION_RE.search(window))


def check_unreported_slip(
    payload: dict[str, Any],
    root: Path,
    now_dt: dt.datetime,
    *,
    transcript_path: str = "",
) -> str | None:
    """Block Stop replies that spin schedule/ETA after `original_eta_utc` without citing original + slip."""
    if payload.get("continuationActive") or payload.get("stop_hook_active"):
        return None
    clock = read_roadmap_clock(root)
    if not isinstance(clock, dict) or not clock.get("active"):
        return None
    orig_str = str(clock.get("original_eta_utc") or clock.get("original_eta_iso") or "")
    orig_dt = parse_iso_utc(orig_str)
    if orig_dt is None or now_dt <= orig_dt:
        return None

    last_msg = str(payload.get("last_assistant_message") or payload.get("lastAssistantMessage") or "").strip()
    if not last_msg:
        t_path = transcript_path or str(
            payload.get("agentTranscriptPath")
            or payload.get("transcriptPath")
            or payload.get("transcript_path")
            or payload.get("agent_transcript_path")
            or ""
        )
        last_msg = last_assistant_text_from_transcript(t_path)
    if not last_msg:
        return None

    has_unnegated_on_track = any(
        not _is_negated_on_track(last_msg, m.start()) for m in _ON_TRACK_CLAIM_RE.finditer(last_msg)
    )
    has_eta_claim = bool(_ETA_WORD_RE.search(last_msg))
    if not (has_unnegated_on_track or has_eta_claim):
        return None

    has_original = bool(_ORIGINAL_WORD_RE.search(last_msg))
    has_slip = bool(_SLIP_WORD_RE.search(last_msg))
    if has_original and has_slip:
        return None

    slip_min = max(1, int((now_dt - orig_dt).total_seconds() // 60))
    return (
        f"Execution Governor [schedule.unreported_slip_denied]: Campaign is past Original Target "
        f"({orig_str}) with Cumulative Slip {fmt_slip(slip_min)}. "
        "Your reply references schedule/ETA without explicitly citing both 'original' target and 'slip'. "
        "Restate honestly with both Original Target and Live Measured Finish plus Cumulative Slip."
    )


def check_unmeasured_spec_table(
    target_path: str,
    written_text: str,
    last_user_input: str,
    root: Path | None = None,
) -> str | None:
    """Block Markdown timing/memory/ETA tables containing bare ESTIMATE, TBD, or MISSING tokens."""
    if not target_path or not written_text or not is_markdown_path(target_path):
        return None
    if "[allow-unmeasured-spec]" in last_user_input.lower():
        return None

    norm = target_path.replace("\\", "/")
    norm_clean = norm
    while norm_clean.startswith("./"):
        norm_clean = norm_clean[2:]
    if root is not None:
        try:
            root_res = root.resolve()
            p = Path(norm).expanduser()
            resolved_p = p.resolve() if p.is_absolute() else (root_res / p).resolve()
            norm_clean = resolved_p.relative_to(root_res).as_posix()
        except (OSError, ValueError):
            pass
    if norm_clean == "tests" or norm_clean.startswith("tests/") or "/tests/" in norm_clean:
        return None

    found: list[str] = []
    in_timing_section = False
    in_timing_table = False
    in_fence = False

    for raw_line in written_text.splitlines():
        line = raw_line.strip()
        if line.startswith(("```", "~~~")):
            in_fence = not in_fence
            in_timing_table = False
            continue
        if in_fence:
            continue
        if not line:
            in_timing_table = False
            continue
        if line.startswith("#"):
            in_timing_section = bool(_TIMING_KEYWORD_RE.search(line))
            in_timing_table = False
            continue
        if "|" in line and line.count("|") >= 2:
            if _TABLE_SEP_RE.fullmatch(line):
                continue
            cleaned_line = _INLINE_CODE_RE.sub("", line)
            if not in_timing_table and _TIMING_KEYWORD_RE.search(cleaned_line):
                in_timing_table = True
                found.extend(m.group(0).upper() for m in _UNMEASURED_TOKEN_RE.finditer(cleaned_line))
                continue
            if in_timing_table or in_timing_section:
                found.extend(m.group(0).upper() for m in _UNMEASURED_TOKEN_RE.finditer(cleaned_line))
        else:
            in_timing_table = False

    bad_tokens = sorted(set(found))
    if not bad_tokens:
        return None
    return (
        f"Execution Governor [schedule.unmeasured_estimate_denied]: Markdown file "
        f"'{Path(target_path).name}' contains unmeasured placeholder(s) {bad_tokens} in a timing/memory/ETA "
        "table. Run a 1-unit canary first and record measured numbers (or pass [allow-unmeasured-spec])."
    )


def _cmd_hash(cmd: str) -> str:
    return hashlib.sha1(cmd.strip().encode("utf-8", "ignore")).hexdigest()[:16]


def _strip_exported_prefix(cmd: str, required_env: dict[str, str]) -> str:
    s = cmd.strip()
    keys = set(required_env.keys()) | {
        "COMPOSE_PROJECT_NAME",
        "GOVERNOR_WORKTREE_PORT_OFFSET",
        "EXECUTION_GOVERNOR_ALLOW_RATCHET",
    }
    if s.startswith("export "):
        for sep in (" && ", "\n"):
            if sep in s:
                head, rest = s.split(sep, 1)
                head_toks = head[len("export ") :].split()
                if head_toks and all(t.split("=", 1)[0] in keys for t in head_toks if "=" in t):
                    return rest.strip()
    toks = s.split()
    idx = 0
    while idx < len(toks) and "=" in toks[idx] and toks[idx].split("=", 1)[0] in keys:
        idx += 1
    if 0 < idx < len(toks):
        return " ".join(toks[idx:])
    return s


_MAX_RECEIPT_CMD_CHARS: int = 300
_MAX_CANARY_RECEIPTS: int = 200
_MAX_CANARY_BY_SCRIPT: int = 64
_TRIVIAL_READONLY_SHELL_BINS: frozenset[str] = frozenset(
    {
        "ls",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "nl",
        "cat",
        "head",
        "tail",
        "wc",
        "stat",
        "pwd",
        "cd",
        "echo",
        "printf",
        "which",
        "type",
        "file",
        "readlink",
        "realpath",
        "basename",
        "dirname",
        "true",
        "false",
    }
)
_GIT_READONLY_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "status",
        "diff",
        "log",
        "show",
        "rev-parse",
        "ls-files",
        "describe",
        "shortlog",
        "blame",
        "grep",
    }
)
_GIT_GLOBAL_VAL_FLAGS: frozenset[str] = frozenset(
    {
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--config-env",
        "--exec-path",
    }
)
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()


def _inflight_lock_path(root: Path) -> Path:
    return root / ".agents" / "state" / ".inflight_cmds.lock"


def _canary_receipts_lock_path(root: Path) -> Path:
    return root / ".agents" / "state" / ".canary_receipts.lock"


def _is_sed_readonly_args(args: list[str]) -> bool:
    skip_next = False
    for raw in args:
        arg = raw.strip("\"'")
        if skip_next:
            skip_next = False
            continue
        if arg == "--":
            break
        if arg in ("-e", "-f", "--expression", "--file"):
            skip_next = True
            continue
        if arg == "--in-place" or arg.startswith("--in-place="):
            return False
        if arg == "-i" or arg.startswith("-i"):
            return False
        if arg.startswith("-") and not arg.startswith("--") and "i" in arg[1:]:
            return False
    return True


def _extract_git_subcommand(args: list[str]) -> str:
    i = 0
    n = len(args)
    while i < n:
        tok = args[i].strip("\"'")
        if not tok:
            i += 1
            continue
        if tok == "--":
            return ""
        if tok in _GIT_GLOBAL_VAL_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok.lower()
    return ""


def _is_trivial_readonly_shell_inspection(cmd: str, cfg: HarnessConfig) -> bool:
    """Return True when `cmd` consists exclusively of trivial read-only shell inspection with zero heavy/canary match."""
    if not cmd.strip():
        return False
    if script_key_from_cmd(cmd):
        return False
    if matches_heavy_command(cmd, cfg) or is_reserve_run_command(cmd):
        return False
    shell_src, _ = strip_heredoc_bodies(cmd)
    if not shell_src.strip() or _has_unquoted_file_write_redirect(shell_src):
        return False

    saw_stage = False
    for segment in _split_shell_segments(shell_src):
        for stage in _split_pipeline_stages(segment):
            raw_tokens = _tokenize_shell(stage)
            toks = _strip_redirections(raw_tokens)
            inner, used_res, used_uv, is_cmd_lookup = _unwrap_execution_wrappers(toks)
            if used_res or used_uv:
                return False
            if not inner or inner[0].startswith("#"):
                continue
            saw_stage = True
            if is_cmd_lookup:
                continue
            head = _norm_bin_name(inner[0])
            if head in _TRIVIAL_READONLY_SHELL_BINS:
                continue
            if head == "sed":
                if not _is_sed_readonly_args(inner[1:]):
                    return False
                continue
            if head == "git":
                sub = _extract_git_subcommand(inner[1:])
                if sub not in _GIT_READONLY_SUBCOMMANDS:
                    return False
                continue
            return False
    return saw_stage


def _receipt_lru_sort_key(item: tuple[str, Any]) -> tuple[float, str, str]:
    key, val = item
    if isinstance(val, dict):
        raw_epoch = val.get("ts_epoch")
        if isinstance(raw_epoch, (int, float)) and not isinstance(raw_epoch, bool):
            return (float(raw_epoch), str(val.get("ts") or ""), key)
        ts_str = str(val.get("ts") or "")
        parsed = parse_iso_utc(ts_str)
        return (parsed.timestamp() if parsed is not None else 0.0, ts_str, key)
    return (0.0, "", key)


def record_inflight_cmd(
    root: Path,
    call_id: str,
    cmd: str,
    now_epoch: float,
    required_env: dict[str, str],
) -> None:
    """Persist command start timestamp for PostToolUse duration measurement."""
    base_cmd = _strip_exported_prefix(cmd, required_env)
    if not script_key_from_cmd(base_cmd):
        return
    path = root / ".agents" / "state" / "inflight_cmds.json"
    with _exclusive_state_lock(_inflight_lock_path(root)):
        data = _read_json(path)
        state: dict[str, Any] = data if isinstance(data, dict) else {}
        pruned = {
            k: v
            for k, v in state.items()
            if isinstance(v, dict)
            and isinstance(v.get("ts_epoch"), (int, float))
            and (now_epoch - float(v["ts_epoch"])) <= 86_400
        }
        entry = {
            "cmd": cmd[:_MAX_RECEIPT_CMD_CHARS],
            "cmd_sha256": _sha256_text(cmd),
            "ts_epoch": now_epoch,
        }
        if call_id:
            pruned[f"id:{call_id}"] = entry
        pruned[f"hash:{_cmd_hash(base_cmd)}"] = entry
        if isinstance(data, dict) and pruned == data:
            return
        _atomic_write_json(path, pruned)


def record_canary_receipt(
    root: Path,
    cfg: HarnessConfig,
    payload: dict[str, Any],
    call_id: str,
    cmd: str,
    now_dt: dt.datetime,
    *,
    transcript_path: str = "",
) -> dict[str, Any]:
    """Record a PostToolUse command execution receipt into `.agents/state/canary_receipts.json`."""
    now_epoch = now_dt.timestamp()
    req_env = cfg.required_env_dict

    duration_sec: float | None = None
    for k in ("durationSec", "duration_sec"):
        val = payload.get(k)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            duration_sec = max(0.0, float(val))
            break
    if duration_sec is None:
        for k in ("durationMs", "duration_ms"):
            val = payload.get(k)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                duration_sec = max(0.0, float(val) / 1000.0)
                break

    inflight_path = root / ".agents" / "state" / "inflight_cmds.json"
    if inflight_path.is_file():
        with _exclusive_state_lock(_inflight_lock_path(root)):
            inflight = _read_json(inflight_path)
            if isinstance(inflight, dict):
                changed = False
                id_key = f"id:{call_id}" if call_id else ""
                h_key = f"hash:{_cmd_hash(_strip_exported_prefix(cmd, req_env))}"
                hit = inflight.pop(id_key, None) if id_key else None
                if hit is not None:
                    changed = True
                    inflight.pop(h_key, None)
                else:
                    hit = inflight.pop(h_key, None)
                    if hit is not None:
                        changed = True
                if duration_sec is None and isinstance(hit, dict) and isinstance(hit.get("ts_epoch"), (int, float)):
                    duration_sec = max(0.0, now_epoch - float(hit["ts_epoch"]))
                if changed:
                    _atomic_write_json(inflight_path, inflight)

    if duration_sec is None:
        duration_sec = 0.0

    exit_code = 0
    for k in ("exitCode", "exit_code"):
        val = payload.get(k)
        if isinstance(val, int) and not isinstance(val, bool):
            exit_code = int(val)
            break
    else:
        for container_key in ("tool_response", "toolResult", "result"):
            cont = payload.get(container_key)
            if isinstance(cont, dict):
                for ek in ("exitCode", "exit_code", "returnCode", "returncode"):
                    eval_v = cont.get(ek)
                    if isinstance(eval_v, int) and not isinstance(eval_v, bool):
                        exit_code = int(eval_v)
                        break
        if exit_code == 0 and payload.get("error"):
            exit_code = 1

    script_key = script_key_from_cmd(cmd)
    units = extract_units_from_cmd(cmd)
    sec_per_unit = round(duration_sec / max(1, units), 4)
    cmd_sha256 = _sha256_text(cmd)
    truncated_cmd = cmd[:_MAX_RECEIPT_CMD_CHARS]

    if _is_trivial_readonly_shell_inspection(cmd, cfg):
        receipt_skip: dict[str, Any] = {
            "cmd": truncated_cmd,
            "cmd_sha256": cmd_sha256,
            "script_key": script_key,
            "duration_sec": round(duration_sec, 4),
            "units": units,
            "measured_sec_per_unit": sec_per_unit,
            "exit_code": exit_code,
            "tree_digest": "",
            "ts": fmt_iso_utc(now_dt),
            "ts_epoch": round(now_epoch, 6),
        }
        if transcript_path:
            receipt_skip["transcript_path"] = transcript_path
        return receipt_skip

    globs = cfg.watched_source_globs
    tree_digest = compute_tree_digest(root, globs) if globs else ""

    receipt: dict[str, Any] = {
        "cmd": truncated_cmd,
        "cmd_sha256": cmd_sha256,
        "script_key": script_key,
        "duration_sec": round(duration_sec, 4),
        "units": units,
        "measured_sec_per_unit": sec_per_unit,
        "exit_code": exit_code,
        "tree_digest": tree_digest,
        "ts": fmt_iso_utc(now_dt),
        "ts_epoch": round(now_epoch, 6),
    }
    if transcript_path:
        receipt["transcript_path"] = transcript_path

    receipts_path = root / ".agents" / "state" / "canary_receipts.json"
    with _exclusive_state_lock(_canary_receipts_lock_path(root)):
        existing = _read_json(receipts_path)
        if isinstance(existing, dict):
            receipts_list: list[dict[str, Any]] = (
                existing["receipts"] if isinstance(existing.get("receipts"), list) else []
            )
            by_script: dict[str, Any] = (
                dict(existing["by_script"]) if isinstance(existing.get("by_script"), dict) else {}
            )
        elif isinstance(existing, list):
            receipts_list = existing
            by_script = {}
        else:
            receipts_list = []
            by_script = {}

        receipts_list.append(receipt)
        if len(receipts_list) > _MAX_CANARY_RECEIPTS:
            receipts_list = receipts_list[-_MAX_CANARY_RECEIPTS:]
        if script_key and exit_code == 0:
            by_script[script_key] = receipt
            if len(by_script) > _MAX_CANARY_BY_SCRIPT:
                ordered_items = sorted(by_script.items(), key=_receipt_lru_sort_key)
                by_script = dict(ordered_items[-_MAX_CANARY_BY_SCRIPT:])
        _atomic_write_json(receipts_path, {"receipts": receipts_list, "by_script": by_script})
    return receipt


def _lookup_canary_sec_per_unit(root: Path, script_key: str) -> float | None:
    if not script_key:
        return None
    raw_receipts = _read_json(root / ".agents" / "state" / "canary_receipts.json")
    if raw_receipts is None:
        return None

    matched: dict[str, Any] | None = None
    if isinstance(raw_receipts, dict):
        by_script = raw_receipts.get("by_script")
        if isinstance(by_script, dict):
            cand = by_script.get(script_key)
            if isinstance(cand, dict) and int(cand.get("exit_code", 0)) == 0:
                matched = cand
        if matched is None and isinstance(raw_receipts.get("receipts"), list):
            for rec in reversed(raw_receipts["receipts"]):
                if not isinstance(rec, dict) or int(rec.get("exit_code", 0)) != 0:
                    continue
                if rec.get("script_key") == script_key or script_key in str(rec.get("cmd") or ""):
                    matched = rec
                    break
    elif isinstance(raw_receipts, list):
        for rec in reversed(raw_receipts):
            if not isinstance(rec, dict) or int(rec.get("exit_code", 0)) != 0:
                continue
            if rec.get("script_key") == script_key or script_key in str(rec.get("cmd") or ""):
                matched = rec
                break

    if matched is None:
        return None
    sec_raw = matched.get("measured_sec_per_unit")
    if not isinstance(sec_raw, (int, float)) or isinstance(sec_raw, bool):
        sec_raw = matched.get("duration_sec")
    if not isinstance(sec_raw, (int, float)) or isinstance(sec_raw, bool) or float(sec_raw) <= 0.0:
        return None
    return float(sec_raw)


def projected_stage_seconds(cmd: str, root: Path, cfg: HarnessConfig) -> float | None:
    """Project wall-clock seconds for `cmd` using canary receipts and `cfg.authorized_cores`."""
    script_key = script_key_from_cmd(cmd)
    sec_per_unit = _lookup_canary_sec_per_unit(root, script_key)
    if sec_per_unit is None:
        return None
    units = extract_units_from_cmd(cmd)
    cores = max(1, cfg.authorized_cores)
    return sec_per_unit * units / cores


def check_canary_wall_clock(
    cmd: str,
    root: Path,
    cfg: HarnessConfig,
    last_user_input: str,
) -> str | None:
    """Deny multi-unit stages whose projected wall clock exceeds `cfg.max_stage_wall_minutes`."""
    if "[allow-long-stage]" in last_user_input.lower():
        return None
    units = extract_units_from_cmd(cmd)
    if units <= 1:
        return None
    script_key = script_key_from_cmd(cmd)
    sec_per_unit = _lookup_canary_sec_per_unit(root, script_key)
    if sec_per_unit is None:
        return None
    cores = max(1, cfg.authorized_cores)
    projected_minutes = (sec_per_unit * units / cores) / 60.0
    if projected_minutes > float(cfg.max_stage_wall_minutes):
        return (
            f"Execution Governor [schedule.wall_ceiling_denied]: Canary receipt for '{script_key}' "
            f"measured {sec_per_unit:.2f}s/unit; {units} units across {cores} authorized cores projects "
            f"{projected_minutes:.1f} min > {cfg.max_stage_wall_minutes} min ceiling. "
            "Shard/optimize the stage or pass [allow-long-stage] in the user turn."
        )
    return None


def _is_verification_cmd(cmd: str) -> bool:
    return any(kw in cmd for kw in _VERIFY_KEYWORDS)


def _is_python_invoked(cmd: str) -> bool:
    shell_src, _ = strip_heredoc_bodies(cmd)
    return is_python_command(shell_src)


def check_swarm_budget(
    cmd: str,
    root: Path,
    cfg: HarnessConfig,
    now_dt: dt.datetime,
) -> str | None:
    """Enforce `.agents/swarm_budget.json` `compute_cutoff_epoch` and `hard_deadline_epoch`."""
    budget = load_swarm_budget(root)
    if budget is None:
        return None
    now_epoch = now_dt.timestamp()
    entrypoints = extract_executed_entrypoints(cmd)
    has_non_excluded_reserve = any(
        ep.used_reserve_run and not (ep.is_excluded or ep.is_passive or ep.is_governor_admin)
        for ep in entrypoints
    )
    is_heavy = matches_heavy_command(cmd, cfg) or has_non_excluded_reserve

    if budget.compute_cutoff_epoch is not None and is_heavy:
        if now_epoch > budget.compute_cutoff_epoch:
            return (
                "Execution Governor [budget.cutoff_exceeded]: `compute_cutoff_epoch` exceeded in "
                "`.agents/swarm_budget.json`. Launching new heavy or reserved compute is denied; "
                "synthesize results and verify."
            )
        proj_sec = projected_stage_seconds(cmd, root, cfg)
        if proj_sec is not None and (now_epoch + proj_sec) > budget.compute_cutoff_epoch:
            rem_min = max(0.0, (budget.compute_cutoff_epoch - now_epoch) / 60.0)
            return (
                f"Execution Governor [budget.cutoff_exceeded]: Projected stage duration "
                f"({proj_sec / 60.0:.1f} min) exceeds remaining compute window ({rem_min:.1f} min) "
                "before `compute_cutoff_epoch` in `.agents/swarm_budget.json`."
            )

    if (
        budget.hard_deadline_epoch is not None
        and now_epoch > budget.hard_deadline_epoch
        and _is_python_invoked(cmd)
        and not _is_verification_cmd(cmd)
    ):
        return (
            "Execution Governor [budget.cutoff_exceeded]: `hard_deadline_epoch` exceeded in "
            "`.agents/swarm_budget.json`. Only verification commands (`pytest`, `unittest`, "
            "`compileall`, `mypy`, `ruff`) and final delivery steps are permitted."
        )

    return None


def ratchet_state_path(root: Path) -> Path:
    """Return `<root>/.agents/state/ratchet_state.json`."""
    return root / ".agents" / "state" / "ratchet_state.json"


def _ratchet_lock_path(root: Path) -> Path:
    return root / ".agents" / "state" / ".ratchet_state.lock"


def _safe_nonneg_int(mapping: Mapping[str, Any], key: str) -> int:
    raw = mapping.get(key, 0)
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
        return raw
    return 0


def is_reserve_run_command(cmd: str) -> bool:
    """Return True if shell command invokes `execution-governor reserve run` (or legacy wrapper)."""
    return any(ep.used_reserve_run for ep in extract_executed_entrypoints(cmd))


def _clause_is_record_ratchet(clause: str) -> bool:
    toks = _tokenize_shell(clause)
    if not toks:
        return False
    head = toks[: toks.index("--")] if "--" in toks else toks
    return "record-ratchet" in head


def _clause_is_ratchet_exempt(clause: str, cfg: HarnessConfig) -> bool:
    stripped = clause.strip()
    preflight_cmd = cfg.preflight_command.strip()
    if preflight_cmd and stripped == preflight_cmd:
        return True
    toks = _tokenize_shell(stripped)
    if not toks:
        return True
    head = toks[: toks.index("--")] if "--" in toks else toks
    if "record-ratchet" in head or "stamp-preflight" in head:
        return True
    inner, _ = unwrap_runner_tokens(toks)
    check_toks = inner if inner else toks
    if preflight_cmd and " ".join(check_toks) == preflight_cmd:
        return True
    eps = extract_executed_entrypoints(stripped)
    if eps:
        non_excluded = [
            ep
            for ep in eps
            if not (ep.is_excluded or ep.is_passive or ep.is_governor_admin)
        ]
        target_eps = non_excluded if non_excluded else eps
        return all(ep.is_dry_run_exempt for ep in target_eps)
    return False


def read_ratchet_state(root: Path) -> dict[str, Any] | None:
    """Read persisted ratchet state if present and valid JSON."""
    loaded = _read_json(ratchet_state_path(root))
    return loaded if isinstance(loaded, dict) else None


def _extract_ratchet_state_fields(existing: dict[str, Any] | None) -> dict[str, Any]:
    consecutive_discards = 0
    unrecorded_heavy_runs = 0
    trials_since_reset = 0
    consecutive_infra = 0
    total_keeps = 0
    total_discards = 0
    total_infra = 0
    last_kept_metric: float | None = None
    last_heavy_duration_seconds: float | None = None
    last_heavy_rc: int | None = None
    last_heavy_stopped = False
    history: list[dict[str, Any]] = []

    if isinstance(existing, dict):
        consecutive_discards = _safe_nonneg_int(existing, "consecutive_discards")
        unrecorded_heavy_runs = _safe_nonneg_int(existing, "unrecorded_heavy_runs")
        trials_since_reset = _safe_nonneg_int(existing, "trials_since_reset")
        consecutive_infra = _safe_nonneg_int(existing, "consecutive_infra")
        total_keeps = _safe_nonneg_int(existing, "total_keeps")
        total_discards = _safe_nonneg_int(existing, "total_discards")
        total_infra = _safe_nonneg_int(existing, "total_infra")
        raw_lkm = existing.get("last_kept_metric")
        if isinstance(raw_lkm, (int, float)) and not isinstance(raw_lkm, bool):
            last_kept_metric = float(raw_lkm)
        raw_dur = existing.get("last_heavy_duration_seconds")
        if isinstance(raw_dur, (int, float)) and not isinstance(raw_dur, bool) and float(raw_dur) >= 0.0:
            last_heavy_duration_seconds = float(raw_dur)
        raw_rc = existing.get("last_heavy_rc")
        if isinstance(raw_rc, int) and not isinstance(raw_rc, bool):
            last_heavy_rc = int(raw_rc)
        last_heavy_stopped = bool(existing.get("last_heavy_stopped", False))
        raw_hist = existing.get("history")
        if isinstance(raw_hist, list):
            history = [entry for entry in raw_hist if isinstance(entry, dict)]

    return {
        "consecutive_discards": consecutive_discards,
        "unrecorded_heavy_runs": unrecorded_heavy_runs,
        "trials_since_reset": trials_since_reset,
        "consecutive_infra": consecutive_infra,
        "total_keeps": total_keeps,
        "total_discards": total_discards,
        "total_infra": total_infra,
        "last_kept_metric": last_kept_metric,
        "last_heavy_duration_seconds": last_heavy_duration_seconds,
        "last_heavy_rc": last_heavy_rc,
        "last_heavy_stopped": last_heavy_stopped,
        "history": history,
    }


def record_ratchet_heavy_run(
    root: Path,
    cmd: str = "",
    *,
    name: str = "",
    increment: int = 1,
    duration_seconds: float | None = None,
    exit_code: int | None = None,
    now_dt: dt.datetime | None = None,
) -> dict[str, Any]:
    """Atomically increment `unrecorded_heavy_runs` in `.agents/state/ratchet_state.json`."""
    delta = max(1, int(increment))
    cur_dt = utc_now(now_dt)
    ts_str = fmt_iso_utc(cur_dt)

    with _exclusive_state_lock(_ratchet_lock_path(root)):
        existing = read_ratchet_state(root)
        f = _extract_ratchet_state_fields(existing)
        unrecorded_heavy_runs = int(f["unrecorded_heavy_runs"]) + delta
        dur_val = round(max(0.0, float(duration_seconds)), 4) if duration_seconds is not None else None
        rc_val = int(exit_code) if exit_code is not None else None

        state: dict[str, Any] = {
            "consecutive_discards": f["consecutive_discards"],
            "unrecorded_heavy_runs": unrecorded_heavy_runs,
            "trials_since_reset": f["trials_since_reset"],
            "consecutive_infra": f["consecutive_infra"],
            "total_keeps": f["total_keeps"],
            "total_discards": f["total_discards"],
            "total_infra": f["total_infra"],
            "last_status": existing.get("last_status") if isinstance(existing, dict) else None,
            "last_metric": existing.get("last_metric") if isinstance(existing, dict) else None,
            "last_kept_metric": f["last_kept_metric"],
            "last_note": str(existing.get("last_note") or "") if isinstance(existing, dict) else "",
            "last_heavy_run_at_utc": ts_str,
            "last_heavy_cmd": cmd.strip()[:240],
            "last_heavy_duration_seconds": dur_val,
            "last_heavy_rc": rc_val,
            "last_heavy_stopped": False,
            "updated_at_utc": ts_str,
            "history": f["history"],
        }
        if name:
            state["last_heavy_name"] = name
        _atomic_write_json(ratchet_state_path(root), state)
        return state


def finalize_ratchet_heavy_run(
    root: Path,
    *,
    elapsed_seconds: float,
    exit_code: int,
    stopped: bool = False,
    min_duration_seconds: float = 5.0,
    cmd: str = "",
    name: str = "",
    now_dt: dt.datetime | None = None,
) -> dict[str, Any]:
    """Record completed `reserve run` duration/rc and auto-refund sub-threshold CLI/syntax failures."""
    cur_dt = utc_now(now_dt)
    ts_str = fmt_iso_utc(cur_dt)
    dur_val = round(max(0.0, float(elapsed_seconds)), 4)
    rc_val = int(exit_code)
    refunded = (
        rc_val != 0
        and not stopped
        and float(min_duration_seconds) > 0.0
        and dur_val < float(min_duration_seconds)
    )

    with _exclusive_state_lock(_ratchet_lock_path(root)):
        existing = read_ratchet_state(root)
        f = _extract_ratchet_state_fields(existing)
        unrecorded_heavy_runs = int(f["unrecorded_heavy_runs"])
        total_infra = int(f["total_infra"])
        history: list[dict[str, Any]] = list(f["history"])
        last_status = existing.get("last_status") if isinstance(existing, dict) else None

        if refunded:
            unrecorded_heavy_runs = max(0, unrecorded_heavy_runs - 1)
            total_infra += 1
            last_status = "infra_auto"
            history.append(
                {
                    "status": "infra_auto",
                    "metric": None,
                    "duration_seconds": dur_val,
                    "exit_code": rc_val,
                    "note": f"auto-refunded fast failure ({dur_val:.2f}s < {min_duration_seconds:.1f}s, rc={rc_val})",
                    "ts": ts_str,
                }
            )
            if len(history) > 100:
                history = history[-100:]

        state: dict[str, Any] = {
            "consecutive_discards": f["consecutive_discards"],
            "unrecorded_heavy_runs": unrecorded_heavy_runs,
            "trials_since_reset": f["trials_since_reset"],
            "consecutive_infra": f["consecutive_infra"],
            "total_keeps": f["total_keeps"],
            "total_discards": f["total_discards"],
            "total_infra": total_infra,
            "last_status": last_status,
            "last_metric": existing.get("last_metric") if isinstance(existing, dict) else None,
            "last_kept_metric": f["last_kept_metric"],
            "last_note": str(existing.get("last_note") or "") if isinstance(existing, dict) else "",
            "last_heavy_run_at_utc": (
                existing.get("last_heavy_run_at_utc") if isinstance(existing, dict) else ts_str
            ),
            "last_heavy_cmd": (
                cmd.strip()[:240]
                if cmd.strip()
                else (str(existing.get("last_heavy_cmd") or "") if isinstance(existing, dict) else "")
            ),
            "last_heavy_duration_seconds": dur_val,
            "last_heavy_rc": rc_val,
            "last_heavy_stopped": bool(stopped),
            "refunded": refunded,
            "updated_at_utc": ts_str,
            "history": history,
        }
        if name:
            state["last_heavy_name"] = name
        elif isinstance(existing, dict) and existing.get("last_heavy_name"):
            state["last_heavy_name"] = existing["last_heavy_name"]
        _atomic_write_json(ratchet_state_path(root), state)
        return state


def record_post_tool_ratchet_run(
    root: Path,
    cfg: HarnessConfig,
    cmd: str,
    *,
    duration_seconds: float | None = None,
    exit_code: int | None = None,
    now_dt: dt.datetime | None = None,
) -> dict[str, Any] | None:
    """Track unleased heavy command completions in PostToolUse without double-counting `reserve run`."""
    if not cfg.ratchet_enabled:
        return None
    if (
        exit_code is not None
        and int(exit_code) != 0
        and duration_seconds is not None
        and cfg.min_ratchet_heavy_duration_seconds > 0.0
        and float(duration_seconds) < cfg.min_ratchet_heavy_duration_seconds
    ):
        return None
    shell_src, _ = strip_heredoc_bodies(cmd)
    if not shell_src.strip():
        return None

    pending_unrecorded = 0
    for segment in _split_shell_segments(shell_src):
        if _clause_is_record_ratchet(segment):
            pending_unrecorded = max(0, pending_unrecorded - 1)
            continue
        entrypoints = extract_executed_entrypoints(segment)
        non_excluded = [
            ep
            for ep in entrypoints
            if not (ep.is_excluded or ep.is_passive or ep.is_governor_admin)
        ]
        if not non_excluded:
            continue
        if any(ep.used_reserve_run for ep in non_excluded):
            # `reserve run` already incremented `unrecorded_heavy_runs` at launch.
            continue
        heavy_eps = [
            ep
            for ep in non_excluded
            if not ep.is_dry_run_exempt
            and not ep.is_fast_fail_exempt
            and matches_heavy_command(ep.stage_text, cfg)
        ]
        if heavy_eps and not all(_clause_is_ratchet_exempt(ep.stage_text, cfg) for ep in heavy_eps):
            pending_unrecorded += 1

    if pending_unrecorded <= 0:
        return None
    return record_ratchet_heavy_run(
        root,
        cmd,
        increment=pending_unrecorded,
        duration_seconds=duration_seconds,
        exit_code=exit_code,
        now_dt=now_dt,
    )


def record_ratchet_outcome(
    root: Path,
    status: str,
    metric: float | None = None,
    note: str = "",
    *,
    cfg: HarnessConfig | None = None,
    force_infra: bool = False,
    now_dt: dt.datetime | None = None,
) -> dict[str, Any]:
    """Record a ratchet outcome (`keep`, `discard`, `reset`, or `infra`/`typo`) into `ratchet_state.json`."""
    raw_status = status.strip().lower()
    norm_status = "infra" if raw_status == "typo" else raw_status
    if norm_status not in ("keep", "discard", "reset", "infra"):
        raise ValueError(
            f"Invalid ratchet status {status!r}; expected one of 'keep', 'discard', 'reset', 'infra', 'typo'"
        )

    cur_dt = utc_now(now_dt)
    ts_str = fmt_iso_utc(cur_dt)
    metric_val = float(metric) if metric is not None else None
    min_dur = cfg.min_ratchet_heavy_duration_seconds if cfg is not None else 5.0
    max_consec_infra = cfg.max_consecutive_ratchet_infra if cfg is not None else 3

    with _exclusive_state_lock(_ratchet_lock_path(root)):
        existing = read_ratchet_state(root)
        f = _extract_ratchet_state_fields(existing)
        consecutive_discards = int(f["consecutive_discards"])
        unrecorded_heavy_runs = int(f["unrecorded_heavy_runs"])
        trials_since_reset = int(f["trials_since_reset"])
        consecutive_infra = int(f["consecutive_infra"])
        total_keeps = int(f["total_keeps"])
        total_discards = int(f["total_discards"])
        total_infra = int(f["total_infra"])
        last_kept_metric: float | None = f["last_kept_metric"]
        last_heavy_dur: float | None = f["last_heavy_duration_seconds"]
        last_heavy_rc: int | None = f["last_heavy_rc"]
        last_heavy_stopped: bool = bool(f["last_heavy_stopped"])
        history: list[dict[str, Any]] = list(f["history"])

        if norm_status == "discard":
            consecutive_discards += 1
            trials_since_reset += 1
            total_discards += 1
            consecutive_infra = 0
            unrecorded_heavy_runs = max(0, unrecorded_heavy_runs - 1)
        elif norm_status == "keep":
            consumed = max(1, unrecorded_heavy_runs)
            consecutive_discards = 0
            unrecorded_heavy_runs = 0
            trials_since_reset += consumed
            total_keeps += 1
            consecutive_infra = 0
            if metric_val is not None:
                last_kept_metric = metric_val
        elif norm_status == "infra":
            if not force_infra:
                if last_heavy_rc == 0:
                    raise ValueError(
                        "Cannot record status 'infra' after a zero-exit run (rc=0); "
                        "record 'keep' or 'discard' instead."
                    )
                if last_heavy_stopped:
                    raise ValueError(
                        "Cannot record status 'infra' after an RSS/memory watchdog stop; "
                        "record 'discard' instead."
                    )
                if last_heavy_dur is not None and min_dur > 0.0 and last_heavy_dur >= min_dur:
                    raise ValueError(
                        f"Cannot record status 'infra' for a run lasting {last_heavy_dur:.2f}s "
                        f"(>= {min_dur:.1f}s threshold); record 'keep' or 'discard' instead."
                    )
                if max_consec_infra > 0 and consecutive_infra >= max_consec_infra:
                    raise ValueError(
                        f"Consecutive infra/typo records reached ceiling ({consecutive_infra}/{max_consec_infra}); "
                        "fix the invocation error or record a real outcome / human reset."
                    )
            unrecorded_heavy_runs = max(0, unrecorded_heavy_runs - 1)
            total_infra += 1
            consecutive_infra += 1
        else:
            consecutive_discards = 0
            unrecorded_heavy_runs = 0
            trials_since_reset = 0
            consecutive_infra = 0

        history.append(
            {
                "status": norm_status,
                "metric": metric_val,
                "note": note,
                "ts": ts_str,
            }
        )
        if len(history) > 100:
            history = history[-100:]

        state: dict[str, Any] = {
            "consecutive_discards": consecutive_discards,
            "unrecorded_heavy_runs": unrecorded_heavy_runs,
            "trials_since_reset": trials_since_reset,
            "consecutive_infra": consecutive_infra,
            "total_keeps": total_keeps,
            "total_discards": total_discards,
            "total_infra": total_infra,
            "last_status": norm_status,
            "last_metric": metric_val,
            "last_kept_metric": last_kept_metric,
            "last_note": note,
            "last_heavy_duration_seconds": last_heavy_dur,
            "last_heavy_rc": last_heavy_rc,
            "last_heavy_stopped": last_heavy_stopped,
            "updated_at_utc": ts_str,
            "history": history,
        }
        _atomic_write_json(ratchet_state_path(root), state)
        return state


def check_ratchet_stall(
    cmd: str,
    root: Path,
    cfg: HarnessConfig,
    last_input: str = "",
    *,
    force_heavy: bool = False,
    preceding_assistant: str = "",
    transcript_path: str = "",
    ratchet_authorized: bool | None = None,
) -> str | None:
    """Deny heavy commands when consecutive-discard or per-reset trial ratchet ceilings are reached."""
    if not cfg.ratchet_enabled:
        return None
    if ratchet_authorized is None:
        authorized = resolve_ratchet_clearance(
            direct_user_input=last_input,
            transcript_path=transcript_path,
            preceding_assistant=preceding_assistant,
        ).authorized
    else:
        authorized = ratchet_authorized
    if authorized:
        return None

    if not force_heavy:
        shell_src, _ = strip_heredoc_bodies(cmd)
        heavy_stages: list[str] = []
        for segment in _split_shell_segments(shell_src):
            for ep in extract_executed_entrypoints(segment):
                if ep.is_excluded or ep.is_passive or ep.is_governor_admin or ep.is_dry_run_exempt:
                    continue
                if ep.used_reserve_run or matches_heavy_command(ep.stage_text, cfg):
                    heavy_stages.append(ep.stage_text)
        if not heavy_stages:
            return None
        if all(_clause_is_ratchet_exempt(st, cfg) for st in heavy_stages):
            return None

    state = read_ratchet_state(root)
    if not isinstance(state, dict):
        return None
    consecutive_discards = _safe_nonneg_int(state, "consecutive_discards")
    unrecorded_heavy_runs = _safe_nonneg_int(state, "unrecorded_heavy_runs")
    trials_since_reset = _safe_nonneg_int(state, "trials_since_reset")

    effective_discards = consecutive_discards + unrecorded_heavy_runs
    if cfg.max_ratchet_discards > 0 and effective_discards >= cfg.max_ratchet_discards:
        return (
            f"Execution Governor [ratchet.stall_human_review_required]: Ratchet stall ceiling reached "
            f"({effective_discards}/{cfg.max_ratchet_discards}: "
            f"consecutive_discards={consecutive_discards}, "
            f"unrecorded_heavy_runs={unrecorded_heavy_runs}, "
            f"trials_since_reset={trials_since_reset}). "
            "If the latest run improved, record it via "
            "`execution-governor record-ratchet --status keep`; otherwise pause for human review "
            "and resume via `execution-governor record-ratchet --status reset` or [allow-ratchet]."
        )

    max_trials = cfg.effective_max_ratchet_trials_per_reset
    effective_trials = trials_since_reset + unrecorded_heavy_runs
    if max_trials > 0 and effective_trials >= max_trials:
        return (
            f"Execution Governor [ratchet.trial_budget_human_review_required]: Ratchet per-reset trial "
            f"budget reached ({effective_trials}/{max_trials}: "
            f"trials_since_reset={trials_since_reset}, "
            f"unrecorded_heavy_runs={unrecorded_heavy_runs}). "
            "Partial keeps do not reset the trial budget. Pause for human review and resume via "
            "human-authorized `execution-governor record-ratchet --status reset` or [allow-ratchet]."
        )
    return None


def probe_loop_state_path(root: Path) -> Path:
    """Return `<root>/.agents/state/probe_loop_state.json`."""
    return root / ".agents" / "state" / "probe_loop_state.json"


def _probe_loop_lock_path(root: Path) -> Path:
    return root / ".agents" / "state" / ".probe_loop_state.lock"


def read_probe_loop_state(root: Path) -> dict[str, Any] | None:
    """Read persisted repo-level campaign probe loop state if present and valid JSON."""
    loaded = _read_json(probe_loop_state_path(root))
    return loaded if isinstance(loaded, dict) else None


def _read_git_head_fast(root: Path) -> str:
    """Resolve current git HEAD commit SHA via `.git/HEAD` files with `git rev-parse HEAD` fallback."""
    git_entry = root / ".git"
    git_dir: Path | None = None
    common_dir: Path | None = None

    try:
        if git_entry.is_dir():
            git_dir = git_entry
            common_dir = git_entry
        elif git_entry.is_file():
            first_line = ""
            with git_entry.open("r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    s = line.strip()
                    if s:
                        first_line = s
                        break
            if first_line.lower().startswith("gitdir:"):
                raw_gd = first_line.split(":", 1)[1].strip()
                if raw_gd:
                    cand = Path(raw_gd)
                    git_dir = cand.resolve() if cand.is_absolute() else (root / cand).resolve()
                    commondir_file = git_dir / "commondir"
                    if commondir_file.is_file():
                        raw_cd = commondir_file.read_text(encoding="utf-8", errors="ignore").strip()
                        if raw_cd:
                            cd_path = Path(raw_cd)
                            common_dir = cd_path.resolve() if cd_path.is_absolute() else (git_dir / cd_path).resolve()
                    if common_dir is None:
                        common_dir = git_dir

        if git_dir is not None:
            head_file = git_dir / "HEAD"
            if not head_file.is_file():
                return ""
            head_text = head_file.read_text(encoding="utf-8", errors="ignore").strip()
            if not head_text:
                return ""
            if head_text.startswith("ref:"):
                ref_name = head_text.split(":", 1)[1].strip()
                if not ref_name:
                    return ""
                for base_dir in (git_dir, common_dir):
                    if base_dir is None:
                        continue
                    ref_file = base_dir / ref_name
                    if ref_file.is_file():
                        val = ref_file.read_text(encoding="utf-8", errors="ignore").strip()
                        if _HEX_SHA_RE.fullmatch(val):
                            return val
                if common_dir is not None:
                    packed = common_dir / "packed-refs"
                    if packed.is_file():
                        for line in packed.read_text(encoding="utf-8", errors="ignore").splitlines():
                            s = line.strip()
                            if not s or s.startswith(("#", "^")):
                                continue
                            parts = s.split(None, 1)
                            if len(parts) == 2 and parts[1].strip() == ref_name and _HEX_SHA_RE.fullmatch(parts[0]):
                                return parts[0]
            elif _HEX_SHA_RE.fullmatch(head_text):
                return head_text
    except OSError:
        pass

    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2.0,
        )
        out = proc.stdout.strip()
        if proc.returncode == 0 and _HEX_SHA_RE.fullmatch(out):
            return out
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _probe_dedup_key(cmd: str, required_env: dict[str, str] | None = None) -> str:
    base_cmd = _strip_exported_prefix(cmd, required_env or {})
    shell_src, _ = strip_heredoc_bodies(base_cmd)
    norm_clauses: list[str] = []
    for cl in _split_clauses_simple(shell_src):
        toks = _strip_redirections(_tokenize_shell(cl))
        inner, _ = unwrap_runner_tokens(toks)
        if inner:
            norm_clauses.append(" ".join(t.strip("\"'") for t in inner))
    canonical = " && ".join(norm_clauses) if norm_clauses else base_cmd.strip()
    return _sha256_text(canonical)[:24]


def _is_campaign_counted_probe_cmd(
    cmd: str,
    cfg: HarnessConfig,
    *,
    force_heavy: bool = False,
) -> bool:
    if not cmd.strip():
        return False
    if _is_verification_cmd(cmd):
        return False
    if _is_readonly_python_introspection(cmd, cfg):
        return False
    if is_excluded_non_heavy_command(cmd) or is_dry_run_exempt_command(cmd) or is_fast_fail_exempt_command(cmd):
        return False
    if force_heavy:
        return True
    shell_src, _ = strip_heredoc_bodies(cmd)
    if not shell_src.strip():
        return False
    for segment in _split_shell_segments(shell_src):
        if _clause_is_record_ratchet(segment):
            continue
        entrypoints = extract_executed_entrypoints(segment)
        non_excluded = [
            ep
            for ep in entrypoints
            if not (
                ep.is_excluded
                or ep.is_passive
                or ep.is_governor_admin
                or ep.is_dry_run_exempt
                or ep.is_fast_fail_exempt
            )
        ]
        for ep in non_excluded:
            if _clause_is_ratchet_exempt(ep.stage_text, cfg):
                continue
            if ep.used_reserve_run or matches_heavy_command(ep.stage_text, cfg):
                return True
    return False


def _is_state_only_path(root: Path, target_path: str) -> tuple[bool, str]:
    if not target_path or not target_path.strip():
        return True, ""
    norm = target_path.strip().replace("\\", "/")
    try:
        root_res = root.resolve()
        p = Path(norm).expanduser()
        resolved_p = p.resolve() if p.is_absolute() else (root_res / p).resolve()
        rel = resolved_p.relative_to(root_res).as_posix()
    except (OSError, ValueError):
        rel = norm.lstrip("./")
    rel_low = rel.lower()
    is_state = (
        rel_low == ".agents/state"
        or rel_low.startswith(".agents/state/")
        or "/.agents/state/" in rel_low
    )
    return is_state, rel


def reset_probe_loop_state(
    root: Path,
    cfg: HarnessConfig | None = None,
    *,
    reason: str = "manual_reset",
    user_input: str = "",
    now_dt: dt.datetime | None = None,
) -> dict[str, Any]:
    """Reset persisted repo-level campaign probe counter to `0` under an exclusive state lock."""
    cur_dt = utc_now(now_dt)
    ts_str = fmt_iso_utc(cur_dt)
    globs = cfg.watched_source_globs if cfg is not None else ()
    tree_digest = compute_tree_digest(root, globs) if globs else ""
    git_head = _read_git_head_fast(root)
    cleaned_user = user_input.strip()
    user_sha = _sha256_text(cleaned_user) if cleaned_user else ""
    cleared_sha = user_sha if (user_sha and has_human_probe_clearance(cleaned_user)) else ""

    with _exclusive_state_lock(_probe_loop_lock_path(root)):
        state: dict[str, Any] = {
            "consecutive_unedited_heavy_probes": 0,
            "tree_digest": tree_digest,
            "git_head": git_head,
            "user_input_sha256": user_sha,
            "cleared_user_input_sha256": cleared_sha,
            "last_reset_reason": reason,
            "last_reset_at_utc": ts_str,
            "updated_at_utc": ts_str,
            "recent_probes": [],
            "pending_reserve_dedup": [],
        }
        _atomic_write_json(probe_loop_state_path(root), state)
        return state


def record_campaign_probe_run(
    root: Path,
    cfg: HarnessConfig,
    cmd: str,
    *,
    source: str = "post_tool",
    dedup_key: str = "",
    transcript_path: str = "",
    direct_user_input: str = "",
    now_dt: dt.datetime | None = None,
) -> dict[str, Any] | None:
    """Atomically record a counted heavy probe in `.agents/state/probe_loop_state.json` with auto-reset & dedup."""
    if cfg.effective_max_campaign_unedited_probes <= 0:
        return None
    cur_dt = utc_now(now_dt)
    now_epoch = cur_dt.timestamp()
    ts_str = fmt_iso_utc(cur_dt)
    globs = cfg.watched_source_globs
    tree_digest = compute_tree_digest(root, globs) if globs else ""
    git_head = _read_git_head_fast(root)
    eff_human = resolve_effective_human_turn_input(
        direct_user_input=direct_user_input,
        transcript_path=transcript_path,
    )
    cur_user_sha = _sha256_text(eff_human) if eff_human else ""
    eff_dedup = dedup_key or _probe_dedup_key(cmd, cfg.required_env_dict)

    with _exclusive_state_lock(_probe_loop_lock_path(root)):
        existing = read_probe_loop_state(root)
        count = _safe_nonneg_int(existing, "consecutive_unedited_heavy_probes") if isinstance(existing, dict) else 0
        prev_digest = str(existing.get("tree_digest") or "") if isinstance(existing, dict) else ""
        prev_head = str(existing.get("git_head") or "") if isinstance(existing, dict) else ""
        prev_user_sha = str(existing.get("user_input_sha256") or "") if isinstance(existing, dict) else ""
        cleared_user_sha = str(existing.get("cleared_user_input_sha256") or "") if isinstance(existing, dict) else ""
        last_reset_reason = str(existing.get("last_reset_reason") or "") if isinstance(existing, dict) else ""
        last_reset_at = str(existing.get("last_reset_at_utc") or "") if isinstance(existing, dict) else ""

        raw_recent = existing.get("recent_probes") if isinstance(existing, dict) else None
        recent_probes: list[dict[str, Any]] = (
            [entry for entry in raw_recent if isinstance(entry, dict)] if isinstance(raw_recent, list) else []
        )
        raw_pending = existing.get("pending_reserve_dedup") if isinstance(existing, dict) else None
        pending_dedup: list[dict[str, Any]] = []
        if isinstance(raw_pending, list):
            for entry in raw_pending:
                if (
                    isinstance(entry, dict)
                    and isinstance(entry.get("key"), str)
                    and isinstance(entry.get("ts_epoch"), (int, float))
                    and (now_epoch - float(entry["ts_epoch"])) <= 3600.0
                ):
                    pending_dedup.append(entry)

        if source == "post_tool" and eff_dedup:
            match_idx = next(
                (idx for idx, entry in enumerate(pending_dedup) if entry.get("key") == eff_dedup),
                -1,
            )
            if match_idx != -1:
                pending_dedup.pop(match_idx)
                eff_user_sha = prev_user_sha or cur_user_sha
                eff_cleared_sha = cleared_user_sha
                if not prev_user_sha and cur_user_sha and has_human_probe_clearance(eff_human):
                    eff_cleared_sha = cur_user_sha
                dedup_state: dict[str, Any] = {
                    "consecutive_unedited_heavy_probes": count,
                    "tree_digest": prev_digest or tree_digest,
                    "git_head": prev_head or git_head,
                    "user_input_sha256": eff_user_sha,
                    "cleared_user_input_sha256": eff_cleared_sha,
                    "last_reset_reason": last_reset_reason,
                    "last_reset_at_utc": last_reset_at,
                    "updated_at_utc": ts_str,
                    "recent_probes": recent_probes[-10:],
                    "pending_reserve_dedup": pending_dedup[-32:],
                }
                _atomic_write_json(probe_loop_state_path(root), dedup_state)
                return dedup_state

        reset_reason = ""
        if isinstance(existing, dict) and count > 0:
            if tree_digest and prev_digest and tree_digest != prev_digest:
                reset_reason = "tree_digest_changed"
            elif git_head and git_head != prev_head:
                reset_reason = "git_head_changed"
            elif cur_user_sha and prev_user_sha and cur_user_sha != prev_user_sha:
                reset_reason = "user_input_changed"
            elif cur_user_sha and cur_user_sha != cleared_user_sha and has_human_probe_clearance(eff_human):
                reset_reason = "human_probe_clearance"

        if reset_reason:
            count = 0
            recent_probes = []
            last_reset_reason = reset_reason
            last_reset_at = ts_str

        count += 1
        eff_user_sha = cur_user_sha or prev_user_sha
        if cur_user_sha and has_human_probe_clearance(eff_human):
            cleared_user_sha = cur_user_sha
        elif reset_reason == "user_input_changed":
            cleared_user_sha = ""

        recent_probes.append(
            {
                "cmd": " ".join(cmd.strip().split())[:240],
                "cmd_sha256": _sha256_text(cmd),
                "source": source,
                "ts": ts_str,
            }
        )
        if len(recent_probes) > 10:
            recent_probes = recent_probes[-10:]

        if source == "reserve_run" and eff_dedup:
            pending_dedup.append({"key": eff_dedup, "ts_epoch": round(now_epoch, 6)})
            if len(pending_dedup) > 32:
                pending_dedup = pending_dedup[-32:]

        state: dict[str, Any] = {
            "consecutive_unedited_heavy_probes": count,
            "tree_digest": tree_digest,
            "git_head": git_head,
            "user_input_sha256": eff_user_sha,
            "cleared_user_input_sha256": cleared_user_sha,
            "last_reset_reason": last_reset_reason,
            "last_reset_at_utc": last_reset_at,
            "updated_at_utc": ts_str,
            "recent_probes": recent_probes,
            "pending_reserve_dedup": pending_dedup,
        }
        _atomic_write_json(probe_loop_state_path(root), state)
        return state


def record_post_tool_probe_run(
    root: Path,
    cfg: HarnessConfig,
    cmd: str,
    *,
    duration_seconds: float | None = None,
    exit_code: int | None = None,
    transcript_path: str = "",
    direct_user_input: str = "",
    now_dt: dt.datetime | None = None,
) -> dict[str, Any] | None:
    """Record counted heavy probes in PostToolUse (deduplicating against `reserve_run` launches)."""
    if cfg.effective_max_campaign_unedited_probes <= 0:
        return None
    if (
        exit_code is not None
        and int(exit_code) != 0
        and duration_seconds is not None
        and cfg.min_ratchet_heavy_duration_seconds > 0.0
        and float(duration_seconds) < cfg.min_ratchet_heavy_duration_seconds
    ):
        return None
    if not _is_campaign_counted_probe_cmd(cmd, cfg):
        return None
    return record_campaign_probe_run(
        root,
        cfg,
        cmd,
        source="post_tool",
        dedup_key=_probe_dedup_key(cmd, cfg.required_env_dict),
        transcript_path=transcript_path,
        direct_user_input=direct_user_input,
        now_dt=now_dt,
    )


def record_post_tool_source_edit_reset(
    root: Path,
    cfg: HarnessConfig,
    target_path: str,
    *,
    now_dt: dt.datetime | None = None,
) -> dict[str, Any] | None:
    """Auto-reset `.agents/state/probe_loop_state.json` when a non-state source file edit completes."""
    if not probe_loop_state_path(root).is_file():
        return None
    is_state, rel = _is_state_only_path(root, target_path)
    if is_state:
        return None
    return reset_probe_loop_state(
        root,
        cfg,
        reason=f"source_edit:{rel}",
        now_dt=now_dt,
    )


def check_campaign_probe_loop_breaker(
    cmd: str,
    root: Path,
    cfg: HarnessConfig,
    *,
    transcript_path: str = "",
    direct_user_input: str = "",
    now_dt: dt.datetime | None = None,
) -> str | None:
    """Enforce persistent repo-level cross-worker unedited heavy-probe ceiling with fast-path bypass."""
    cap = cfg.effective_max_campaign_unedited_probes
    if cap <= 0:
        return None
    if not probe_loop_state_path(root).is_file():
        return None

    state = read_probe_loop_state(root)
    if not isinstance(state, dict):
        return None
    count = _safe_nonneg_int(state, "consecutive_unedited_heavy_probes")
    if count < cap:
        return None

    if not _is_campaign_counted_probe_cmd(cmd, cfg):
        return None

    globs = cfg.watched_source_globs
    cur_digest = compute_tree_digest(root, globs) if globs else ""
    prev_digest = str(state.get("tree_digest") or "")
    if cur_digest and prev_digest and cur_digest != prev_digest:
        reset_probe_loop_state(root, cfg, reason="tree_digest_changed", now_dt=now_dt)
        return None

    cur_head = _read_git_head_fast(root)
    prev_head = str(state.get("git_head") or "")
    if cur_head and cur_head != prev_head:
        reset_probe_loop_state(root, cfg, reason="git_head_changed", now_dt=now_dt)
        return None

    eff_human = resolve_effective_human_turn_input(
        direct_user_input=direct_user_input,
        transcript_path=transcript_path,
    )
    cur_user_sha = _sha256_text(eff_human) if eff_human else ""
    prev_user_sha = str(state.get("user_input_sha256") or "")
    cleared_user_sha = str(state.get("cleared_user_input_sha256") or "")

    if has_turn_probe_bypass_token(eff_human):
        reset_probe_loop_state(root, cfg, reason="human_bypass_token", user_input=eff_human, now_dt=now_dt)
        return None
    if cur_user_sha and cur_user_sha != cleared_user_sha and has_human_probe_clearance(eff_human):
        reset_probe_loop_state(root, cfg, reason="human_probe_clearance", user_input=eff_human, now_dt=now_dt)
        return None
    if cur_user_sha and prev_user_sha and cur_user_sha != prev_user_sha:
        reset_probe_loop_state(root, cfg, reason="user_input_changed", user_input=eff_human, now_dt=now_dt)
        return None

    raw_recent = state.get("recent_probes")
    recent_list = [e for e in raw_recent if isinstance(e, dict) and e.get("cmd")] if isinstance(raw_recent, list) else []
    recent_str = "; ".join(f"`{str(e['cmd'])[:80]}`" for e in recent_list[-3:])
    recent_note = f" Recent probes: {recent_str}." if recent_str else ""
    return (
        f"Execution Governor [solo_loop.campaign_circuit_breaker]: {count} consecutive unedited "
        f"heavy probes ran across workers or sessions without a source edit, git HEAD change, or "
        f"new human instruction (cap: {cap}).{recent_note} Edit source code, report findings for "
        "human clearance (`continue`, `proceed`, `[allow-probes]`), or run "
        "`execution-governor reset-probe-loop`."
    )
