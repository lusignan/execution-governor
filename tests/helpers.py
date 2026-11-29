"""Shared fixtures and payload builders for execution-governor tests."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def make_governed_repo(root: Path, harness_overrides: dict[str, Any] | None = None) -> Path:
    """Create a minimal git repository with `.agents/harness.json`."""
    (root / ".git").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "state").mkdir(parents=True, exist_ok=True)
    cfg: dict[str, Any] = {
        "authorized_cores": 4,
        "host_max_cores": 8,
        "host_max_ram_gib": 16.0,
        "min_free_ram_gb": 6.0,
        "stop_floor_free_ram_gb": 4.0,
        "max_worker_rss_mib": 1024.0,
        "max_group_rss_gib": 4.0,
        "max_stage_wall_minutes": 30,
        "preflight_command": "execution-governor stamp-preflight -- python3 -m unittest -q",
        "preflight_receipt": ".agents/state/preflight_receipt.json",
        "preflight_max_age_seconds": 3600,
        "watched_source_globs": ["src/**/*.py", "configs/**/*.toml"],
        "heavy_command_patterns": [r"\btrain_stage\.py\b", r"\brun_benchmark\.py\b"],
        "forbid_force_flags": ["--force", "--rebuild-all"],
        "protected_output_dirs": ["artifacts", "data/predictions"],
        "frozen_eval_metrics": ["val_loss", "brier_score"],
        "max_worker_unedited_probes": 5,
        "max_worker_solo_seconds": 2700,
        "enable_global_shell_hang_guard": True,
        "required_env": {
            "OMP_NUM_THREADS": "1",
            "OPENBLAS_NUM_THREADS": "1",
            "POLARS_MAX_THREADS": "1",
            "PYTHONHASHSEED": "0",
        },
    }
    if harness_overrides:
        cfg.update(harness_overrides)
    (root / ".agents" / "harness.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return root


def make_linked_worktree(
    main_repo: Path,
    worktree_dir: Path,
    worktree_overrides: dict[str, Any] | None = None,
) -> Path:
    """Create a linked git worktree pointing to `main_repo/.git/worktrees/<name>`."""
    wt_gitdir = main_repo / ".git" / "worktrees" / worktree_dir.name
    wt_gitdir.mkdir(parents=True, exist_ok=True)
    (wt_gitdir / "commondir").write_text("../..\n", encoding="utf-8")
    worktree_dir.mkdir(parents=True, exist_ok=True)
    (worktree_dir / ".git").write_text(f"gitdir: {wt_gitdir}\n", encoding="utf-8")
    if worktree_overrides is not None:
        (worktree_dir / ".agents").mkdir(parents=True, exist_ok=True)
        (worktree_dir / ".agents" / "harness.json").write_text(
            json.dumps(worktree_overrides, indent=2),
            encoding="utf-8",
        )
    return worktree_dir


def agy_cmd_payload(
    cmd: str,
    cwd: Path,
    *,
    event: str = "PreToolUse",
    last_user_input: str = "",
    call_id: str = "call-1",
    transcript_path: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "hookEventName": event,
        "cwd": str(cwd),
        "lastUserInput": last_user_input,
        "toolCall": {
            "id": call_id,
            "name": "run_command",
            "args": {"CommandLine": cmd},
        },
    }
    if transcript_path:
        payload["transcriptPath"] = transcript_path
    if extra:
        payload.update(extra)
    return payload


def cc_cmd_payload(
    cmd: str,
    cwd: Path,
    *,
    event: str = "PreToolUse",
    last_user_input: str = "",
    call_id: str = "tu-1",
    transcript_path: str = "",
    extra_input: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    tool_input: dict[str, Any] = {"command": cmd}
    if extra_input:
        tool_input.update(extra_input)
    payload: dict[str, Any] = {
        "hook_event_name": event,
        "cwd": str(cwd),
        "last_user_input": last_user_input,
        "tool_use_id": call_id,
        "tool_name": "Bash",
        "tool_input": tool_input,
    }
    if transcript_path:
        payload["transcript_path"] = transcript_path
    if extra:
        payload.update(extra)
    return payload


def agy_edit_payload(
    target: Path | str,
    content: str,
    cwd: Path,
    *,
    tool_name: str = "write_file",
    event: str = "PreToolUse",
    last_user_input: str = "",
) -> dict[str, Any]:
    args: dict[str, Any]
    if tool_name == "edit_file":
        args = {"Path": str(target), "Replacement": content}
    else:
        args = {"Path": str(target), "Content": content}
    return {
        "hookEventName": event,
        "cwd": str(cwd),
        "lastUserInput": last_user_input,
        "toolCall": {"name": tool_name, "args": args},
    }


def cc_edit_payload(
    target: Path | str,
    content: str,
    cwd: Path,
    *,
    tool_name: str = "Write",
    event: str = "PreToolUse",
    last_user_input: str = "",
) -> dict[str, Any]:
    tool_input: dict[str, Any]
    if tool_name == "Edit":
        tool_input = {"file_path": str(target), "new_string": content}
    else:
        tool_input = {"file_path": str(target), "content": content}
    return {
        "hook_event_name": event,
        "cwd": str(cwd),
        "last_user_input": last_user_input,
        "tool_name": tool_name,
        "tool_input": tool_input,
    }
