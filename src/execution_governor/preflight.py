"""SHA-256 source-tree digest and dirty-tree preflight receipt gate."""
from __future__ import annotations

import contextlib
import datetime as dt
import fnmatch
import hashlib
import json
import os
import posixpath
import re
import shlex
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from execution_governor.config import HarnessConfig, parse_epoch_or_iso

_HEREDOC_OP_RE = re.compile(r"<<-?\s*(?:'([^']+)'|\"([^\"]+)\"|\\?([A-Za-z0-9_]+))")


def _strip_heredoc_bodies_fast(cmd: str) -> str:
    shell_lines: list[str] = []
    active: list[tuple[str, bool]] = []
    for line in cmd.splitlines():
        if active:
            delim, allow_tabs = active[0]
            cand = line.lstrip("\t") if allow_tabs else line
            if cand.strip() == delim:
                active.pop(0)
            continue
        shell_lines.append(line)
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
                        active.append((delim, line.startswith("<<-", i)))
                    i = m.end()
                    continue
            i += 1
    return "\n".join(shell_lines)


def _glob_matches_posix(path_str: str, pattern: str) -> bool:
    """Match a normalized POSIX path against a glob supporting `**` segments."""
    norm_path = posixpath.normpath(path_str.replace("\\", "/")).lstrip("./")
    norm_pat = pattern.replace("\\", "/").strip().lstrip("./")
    if not norm_path or not norm_pat:
        return False
    if fnmatch.fnmatchcase(norm_path, norm_pat):
        return True
    if "/**/" in norm_pat:
        collapsed = norm_pat.replace("/**/", "/")
        if fnmatch.fnmatchcase(norm_path, collapsed):
            return True
    return norm_pat.startswith("**/") and fnmatch.fnmatchcase(norm_path, norm_pat[3:])


def matches_heavy_command(cmd: str, cfg: HarnessConfig) -> bool:
    """Return True if `cmd` matches any regex in `heavy_command_patterns` or glob in `heavy_script_globs`."""
    for pat in cfg.heavy_command_patterns:
        if not pat.strip():
            continue
        try:
            if re.search(pat, cmd):
                return True
        except re.error:
            continue
    if cfg.heavy_script_globs:
        try:
            tokens = shlex.split(cmd, posix=True)
        except ValueError:
            tokens = cmd.split()
        for raw_tok in tokens:
            tok = raw_tok.strip("\"'`")
            if not tok or tok.startswith("-"):
                continue
            norm_tok = tok.replace("\\", "/")
            if cfg.workspace_root is not None:
                ws_prefix = cfg.workspace_root.as_posix().rstrip("/") + "/"
                if norm_tok.startswith(ws_prefix):
                    norm_tok = norm_tok[len(ws_prefix) :]
            for gpat in cfg.heavy_script_globs:
                if gpat.strip() and _glob_matches_posix(norm_tok, gpat):
                    return True
    return False


def compute_tree_digest(root: Path, globs: Sequence[str]) -> str:
    """Compute a deterministic SHA-256 digest over matched source files relative to `root`."""
    matched: dict[str, Path] = {}
    for pattern in globs:
        for p in root.glob(pattern):
            if p.is_file() and "__pycache__" not in p.parts:
                rel = p.relative_to(root).as_posix()
                matched[rel] = p
    h = hashlib.sha256()
    for rel in sorted(matched):
        file_sha = hashlib.sha256(matched[rel].read_bytes()).hexdigest()
        h.update(f"{rel}\0{file_sha}\n".encode())
    return h.hexdigest()


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.stem}_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp_name, path)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def _resolve_receipt_path(root: Path, receipt_rel: str) -> Path:
    p = Path(receipt_rel)
    return p if p.is_absolute() else (root / p)


def _receipt_timestamp_epoch(receipt: dict[str, Any], receipt_path: Path) -> float:
    for key in ("timestamp_epoch", "timestamp", "ts"):
        parsed = parse_epoch_or_iso(receipt.get(key))
        if parsed is not None:
            return parsed
    try:
        return receipt_path.stat().st_mtime
    except OSError:
        return 0.0


def _split_shell_clauses_fast(shell_src: str) -> list[str]:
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
            if ch == "&":
                prev_c = shell_src[i - 1] if i > 0 else ""
                next_c = shell_src[i + 1] if i + 1 < n else ""
                if prev_c not in ("&", ">", "<", "|") and next_c not in ("&", ">"):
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


def _clause_is_preflight_exempt(clause: str, preflight_cmd: str) -> bool:
    stripped = clause.strip()
    if preflight_cmd and stripped == preflight_cmd:
        return True
    try:
        toks = shlex.split(stripped, posix=True)
    except ValueError:
        toks = stripped.split()
    if not toks:
        return True
    # Strip leading env assignments before checking exact preflight_cmd or stamp-preflight invocation.
    idx = 0
    while idx < len(toks) and (
        toks[idx] == "env" or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=.*$", toks[idx])
    ):
        idx += 1
    core_toks = toks[idx:]
    if not core_toks:
        return True
    if preflight_cmd and " ".join(core_toks) == preflight_cmd:
        return True
    head_before_sep = core_toks[: core_toks.index("--")] if "--" in core_toks else core_toks
    if "stamp-preflight" in head_before_sep:
        return True
    return any(t in ("--help", "-h", "--dry-check") for t in core_toks)


def check_preflight_gate(
    cmd: str,
    root: Path,
    cfg: HarnessConfig,
    now_dt: dt.datetime,
) -> str | None:
    """Verify a fresh green preflight receipt matching the current source-tree digest."""
    if not (cfg.preflight_command.strip() or cfg.preflight_receipt.strip()):
        return None
    if not matches_heavy_command(cmd, cfg):
        return None

    shell_src = _strip_heredoc_bodies_fast(cmd)
    preflight_cmd = cfg.preflight_command.strip()
    if preflight_cmd and shell_src.strip() == preflight_cmd:
        return None

    clauses = _split_shell_clauses_fast(shell_src)
    heavy_clauses = [cl for cl in clauses if matches_heavy_command(cl, cfg)]
    if heavy_clauses:
        if all(_clause_is_preflight_exempt(cl, preflight_cmd) for cl in heavy_clauses):
            return None
    elif len(clauses) == 1 and _clause_is_preflight_exempt(clauses[0], preflight_cmd):
        return None

    receipt_rel = cfg.preflight_receipt.strip() or ".agents/state/preflight_receipt.json"
    receipt_path = _resolve_receipt_path(root, receipt_rel)
    remedy = preflight_cmd or "execution-governor stamp-preflight -- <preflight_command>"

    if not receipt_path.is_file():
        return (
            f"Execution Governor [preflight.dirty_tree_denied]: Missing preflight receipt at "
            f"'{receipt_rel}'. Run `{remedy}` before launching heavy compute."
        )

    try:
        loaded = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return (
            f"Execution Governor [preflight.dirty_tree_denied]: Unreadable preflight receipt at "
            f"'{receipt_rel}'. Run `{remedy}` before launching heavy compute."
        )

    if not isinstance(loaded, dict):
        return (
            f"Execution Governor [preflight.dirty_tree_denied]: Invalid preflight receipt JSON at "
            f"'{receipt_rel}'. Run `{remedy}` before launching heavy compute."
        )

    passed = loaded.get("status") == "PASS" or loaded.get("passed") is True
    if not passed:
        return (
            f"Execution Governor [preflight.dirty_tree_denied]: Last preflight receipt at "
            f"'{receipt_rel}' did not pass (status={loaded.get('status')!r}). "
            f"Fix failures and run `{remedy}` before launching heavy compute."
        )

    receipt_epoch = _receipt_timestamp_epoch(loaded, receipt_path)
    age_sec = now_dt.timestamp() - receipt_epoch
    if cfg.preflight_max_age_seconds > 0 and age_sec > cfg.preflight_max_age_seconds:
        return (
            f"Execution Governor [preflight.dirty_tree_denied]: Preflight receipt at '{receipt_rel}' "
            f"is stale ({int(age_sec)}s > {cfg.preflight_max_age_seconds}s max age). "
            f"Run `{remedy}` before launching heavy compute."
        )

    globs = cfg.watched_source_globs or ("src/**/*.py", "configs/**/*.toml")
    current_digest = compute_tree_digest(root, globs)
    recorded_digest = str(loaded.get("tree_digest") or "")
    if recorded_digest != current_digest:
        return (
            f"Execution Governor [preflight.dirty_tree_denied]: Source tree changed since last green "
            f"preflight receipt (recorded={recorded_digest[:12] or 'none'}, current={current_digest[:12]}). "
            f"Run `{remedy}` before launching heavy compute."
        )

    return None


def _children_peak_rss_mib() -> float:
    if sys.platform == "win32":
        return 0.0
    import resource

    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    raw = float(usage.ru_maxrss)
    if sys.platform == "darwin":
        return round(raw / (1024.0 * 1024.0), 3)
    return round(raw / 1024.0, 3)


def stamp_preflight(
    cmd: Sequence[str],
    root: Path,
    cfg: HarnessConfig | None = None,
    *,
    now_dt: dt.datetime | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run a preflight command, record duration/peak RSS and tree digest, and atomically write receipt."""
    eff_cfg = cfg or HarnessConfig(workspace_root=root)
    t0 = time.monotonic()
    proc = subprocess.run(list(cmd), cwd=str(root), check=False)
    duration_sec = round(max(0.0, time.monotonic() - t0), 4)
    peak_rss_mib = _children_peak_rss_mib()

    stamp_dt = (
        dt.datetime.now(dt.timezone.utc)
        if now_dt is None
        else (now_dt.replace(tzinfo=dt.timezone.utc) if now_dt.tzinfo is None else now_dt.astimezone(dt.timezone.utc))
    )
    globs = eff_cfg.watched_source_globs or ("src/**/*.py", "configs/**/*.toml")
    digest = compute_tree_digest(root, globs)
    passed = proc.returncode == 0
    receipt: dict[str, Any] = {
        "status": "PASS" if passed else "FAIL",
        "passed": passed,
        "tree_digest": digest,
        "duration_sec": duration_sec,
        "peak_rss_mib": peak_rss_mib,
        "exit_code": int(proc.returncode),
        "timestamp": stamp_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "timestamp_epoch": round(stamp_dt.timestamp(), 3),
        "command": list(cmd),
        "watched_source_globs": list(globs),
    }
    receipt_rel = eff_cfg.preflight_receipt.strip() or ".agents/state/preflight_receipt.json"
    receipt_path = _resolve_receipt_path(root, receipt_rel)
    _atomic_write_json(receipt_path, receipt)
    return int(proc.returncode), receipt
