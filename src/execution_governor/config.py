"""Configuration schema, fast discovery, worktree inheritance, and hardware budgets."""
from __future__ import annotations

import ctypes
import datetime as dt
import functools
import json
import os
import stat
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_WATCHED_SOURCE_GLOBS: tuple[str, ...] = ("src/**/*.py", "configs/**/*.toml")
DEFAULT_FORBID_FORCE_FLAGS: tuple[str, ...] = ("--force", "--rebuild-all", "--overwrite-all")
DEFAULT_PROTECTED_OUTPUT_DIRS: tuple[str, ...] = ("artifacts", "data/predictions")
DEFAULT_REQUIRED_ENV: tuple[tuple[str, str], ...] = (
    ("OMP_NUM_THREADS", "1"),
    ("OPENBLAS_NUM_THREADS", "1"),
    ("MKL_NUM_THREADS", "1"),
    ("NUMEXPR_NUM_THREADS", "1"),
    ("BLIS_NUM_THREADS", "1"),
    ("VECLIB_MAXIMUM_THREADS", "1"),
    ("RAYON_NUM_THREADS", "1"),
    ("POLARS_MAX_THREADS", "1"),
    ("PYTHONHASHSEED", "0"),
)

DEFAULT_MAX_RATCHET_TRIALS_PER_RESET: int = 6
DEFAULT_MIN_RATCHET_HEAVY_DURATION_SECONDS: float = 5.0
DEFAULT_MAX_CONSECUTIVE_RATCHET_INFRA: int = 3

CANONICAL_KEYS: frozenset[str] = frozenset(
    {
        "authorized_cores",
        "prefer_performance_cores",
        "host_max_cores",
        "host_max_ram_gib",
        "min_free_ram_gb",
        "stop_floor_free_ram_gb",
        "max_worker_rss_mib",
        "max_group_rss_gib",
        "max_stage_wall_minutes",
        "preflight_command",
        "preflight_receipt",
        "preflight_max_age_seconds",
        "watched_source_globs",
        "heavy_command_patterns",
        "heavy_script_globs",
        "forbid_force_flags",
        "protected_output_dirs",
        "frozen_eval_metrics",
        "max_worker_unedited_probes",
        "max_worker_solo_seconds",
        "max_campaign_unedited_probes",
        "enable_global_shell_hang_guard",
        "required_env",
        "require_heavy_log_redirect",
        "require_lease_for_heavy_commands",
        "isolate_worktree_ports",
        "max_ratchet_discards",
        "max_ratchet_trials_per_reset",
        "min_ratchet_heavy_duration_seconds",
        "max_consecutive_ratchet_infra",
    }
)


@dataclass(frozen=True)
class HarnessConfig:
    """Validated `.agents/harness.json` policy settings."""

    authorized_cores: int = 4
    prefer_performance_cores: bool = True
    host_max_cores: int = 0
    host_max_ram_gib: float = 0.0
    min_free_ram_gb: float = 6.0
    stop_floor_free_ram_gb: float = 4.0
    max_worker_rss_mib: float = 2048.0
    max_group_rss_gib: float = 8.0
    max_stage_wall_minutes: int = 60
    preflight_command: str = ""
    preflight_receipt: str = ".agents/state/preflight_receipt.json"
    preflight_max_age_seconds: int = 86400
    watched_source_globs: tuple[str, ...] = DEFAULT_WATCHED_SOURCE_GLOBS
    heavy_command_patterns: tuple[str, ...] = ()
    heavy_script_globs: tuple[str, ...] = ()
    forbid_force_flags: tuple[str, ...] = DEFAULT_FORBID_FORCE_FLAGS
    protected_output_dirs: tuple[str, ...] = DEFAULT_PROTECTED_OUTPUT_DIRS
    frozen_eval_metrics: tuple[str, ...] = ()
    max_worker_unedited_probes: int = 5
    max_worker_solo_seconds: int = 2700
    max_campaign_unedited_probes: int | None = None
    enable_global_shell_hang_guard: bool = True
    required_env: tuple[tuple[str, str], ...] = DEFAULT_REQUIRED_ENV
    require_heavy_log_redirect: bool = False
    require_lease_for_heavy_commands: bool = False
    isolate_worktree_ports: bool = False
    max_ratchet_discards: int = 0
    max_ratchet_trials_per_reset: int | None = None
    min_ratchet_heavy_duration_seconds: float = DEFAULT_MIN_RATCHET_HEAVY_DURATION_SECONDS
    max_consecutive_ratchet_infra: int = DEFAULT_MAX_CONSECUTIVE_RATCHET_INFRA
    workspace_root: Path | None = None
    sources: tuple[str, ...] = ()
    config_warnings: tuple[str, ...] = ()

    @property
    def effective_max_campaign_unedited_probes(self) -> int:
        """Return effective repo-level cross-worker heavy-probe cap (auto-derived when None; 0 disables)."""
        if self.max_campaign_unedited_probes is not None:
            return max(0, int(self.max_campaign_unedited_probes))
        return max(12, 3 * self.max_worker_unedited_probes) if self.max_worker_unedited_probes > 0 else 0

    @property
    def effective_max_ratchet_trials_per_reset(self) -> int:
        """Return effective per-reset ratchet trial budget (auto-default 6 when discards enabled)."""
        if self.max_ratchet_trials_per_reset is not None:
            return max(0, int(self.max_ratchet_trials_per_reset))
        return DEFAULT_MAX_RATCHET_TRIALS_PER_RESET if self.max_ratchet_discards > 0 else 0

    @property
    def ratchet_enabled(self) -> bool:
        """Return True if either consecutive-discard or per-reset trial ratchet limits are enabled."""
        return self.max_ratchet_discards > 0 or self.effective_max_ratchet_trials_per_reset > 0

    @property
    def required_env_dict(self) -> dict[str, str]:
        """Return `required_env` as a mutable mapping."""
        return dict(self.required_env)

    def to_dict(self) -> dict[str, Any]:
        """Serialize configuration and metadata to JSON-compatible primitives."""
        return {
            "authorized_cores": self.authorized_cores,
            "prefer_performance_cores": self.prefer_performance_cores,
            "host_max_cores": self.host_max_cores,
            "host_max_ram_gib": self.host_max_ram_gib,
            "min_free_ram_gb": self.min_free_ram_gb,
            "stop_floor_free_ram_gb": self.stop_floor_free_ram_gb,
            "max_worker_rss_mib": self.max_worker_rss_mib,
            "max_group_rss_gib": self.max_group_rss_gib,
            "max_stage_wall_minutes": self.max_stage_wall_minutes,
            "preflight_command": self.preflight_command,
            "preflight_receipt": self.preflight_receipt,
            "preflight_max_age_seconds": self.preflight_max_age_seconds,
            "watched_source_globs": list(self.watched_source_globs),
            "heavy_command_patterns": list(self.heavy_command_patterns),
            "heavy_script_globs": list(self.heavy_script_globs),
            "forbid_force_flags": list(self.forbid_force_flags),
            "protected_output_dirs": list(self.protected_output_dirs),
            "frozen_eval_metrics": list(self.frozen_eval_metrics),
            "max_worker_unedited_probes": self.max_worker_unedited_probes,
            "max_worker_solo_seconds": self.max_worker_solo_seconds,
            "max_campaign_unedited_probes": self.effective_max_campaign_unedited_probes,
            "enable_global_shell_hang_guard": self.enable_global_shell_hang_guard,
            "required_env": dict(self.required_env),
            "require_heavy_log_redirect": self.require_heavy_log_redirect,
            "require_lease_for_heavy_commands": self.require_lease_for_heavy_commands,
            "isolate_worktree_ports": self.isolate_worktree_ports,
            "max_ratchet_discards": self.max_ratchet_discards,
            "max_ratchet_trials_per_reset": self.effective_max_ratchet_trials_per_reset,
            "min_ratchet_heavy_duration_seconds": self.min_ratchet_heavy_duration_seconds,
            "max_consecutive_ratchet_infra": self.max_consecutive_ratchet_infra,
            "workspace_root": str(self.workspace_root) if self.workspace_root is not None else None,
            "sources": list(self.sources),
            "config_warnings": list(self.config_warnings),
        }


@dataclass(frozen=True)
class SwarmBudget:
    """Hard wall-clock compute cutoffs from `.agents/swarm_budget.json`."""

    compute_cutoff_epoch: float | None = None
    hard_deadline_epoch: float | None = None
    source: str = ""


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _is_str_list(val: Any) -> bool:
    return isinstance(val, list) and all(isinstance(item, str) for item in val)


def _apply_layer(
    values: dict[str, Any],
    raw: Mapping[str, Any],
    source: str,
    warnings: list[str],
    *,
    merge_env: bool = False,
) -> None:
    for key, val in raw.items():
        if key not in CANONICAL_KEYS:
            warnings.append(f"{source}: unknown key '{key}'")
            continue

        if key in ("authorized_cores", "max_stage_wall_minutes", "max_worker_unedited_probes", "max_worker_solo_seconds"):
            if _is_int(val) and int(val) >= 1:
                values[key] = int(val)
            else:
                warnings.append(f"{source}: invalid value for '{key}'")
        elif key in (
            "host_max_cores",
            "preflight_max_age_seconds",
            "max_ratchet_discards",
            "max_consecutive_ratchet_infra",
        ):
            if _is_int(val) and int(val) >= 0:
                values[key] = int(val)
            else:
                warnings.append(f"{source}: invalid value for '{key}'")
        elif key in ("max_ratchet_trials_per_reset", "max_campaign_unedited_probes"):
            if val is None:
                values[key] = None
            elif _is_int(val) and int(val) >= 0:
                values[key] = int(val)
            else:
                warnings.append(f"{source}: invalid value for '{key}'")
        elif key in (
            "host_max_ram_gib",
            "min_free_ram_gb",
            "stop_floor_free_ram_gb",
            "max_worker_rss_mib",
            "max_group_rss_gib",
            "min_ratchet_heavy_duration_seconds",
        ):
            if _is_number(val) and float(val) >= 0.0:
                values[key] = float(val)
            else:
                warnings.append(f"{source}: invalid value for '{key}'")
        elif key in (
            "prefer_performance_cores",
            "enable_global_shell_hang_guard",
            "require_heavy_log_redirect",
            "require_lease_for_heavy_commands",
            "isolate_worktree_ports",
        ):
            if isinstance(val, bool):
                values[key] = val
            else:
                warnings.append(f"{source}: invalid value for '{key}'")
        elif key in ("preflight_command", "preflight_receipt"):
            if isinstance(val, str):
                values[key] = val
            else:
                warnings.append(f"{source}: invalid value for '{key}'")
        elif key in (
            "watched_source_globs",
            "heavy_command_patterns",
            "heavy_script_globs",
            "forbid_force_flags",
            "protected_output_dirs",
            "frozen_eval_metrics",
        ):
            if _is_str_list(val):
                values[key] = tuple(val)
            else:
                warnings.append(f"{source}: invalid value for '{key}'")
        elif key == "required_env":
            if (
                isinstance(val, dict)
                and all(isinstance(k, str) and bool(k.strip()) and isinstance(v, str) for k, v in val.items())
            ):
                if len(val) == 0:
                    values[key] = ()
                elif merge_env:
                    merged_env = dict(values[key])
                    for ek, ev in val.items():
                        merged_env[ek.strip()] = ev
                    values[key] = tuple(merged_env.items())
                else:
                    values[key] = tuple((ek.strip(), ev) for ek, ev in val.items())
            else:
                warnings.append(f"{source}: invalid value for '{key}'")


def _default_values() -> dict[str, Any]:
    return {
        "authorized_cores": 4,
        "prefer_performance_cores": True,
        "host_max_cores": 0,
        "host_max_ram_gib": 0.0,
        "min_free_ram_gb": 6.0,
        "stop_floor_free_ram_gb": 4.0,
        "max_worker_rss_mib": 2048.0,
        "max_group_rss_gib": 8.0,
        "max_stage_wall_minutes": 60,
        "preflight_command": "",
        "preflight_receipt": ".agents/state/preflight_receipt.json",
        "preflight_max_age_seconds": 86400,
        "watched_source_globs": DEFAULT_WATCHED_SOURCE_GLOBS,
        "heavy_command_patterns": (),
        "heavy_script_globs": (),
        "forbid_force_flags": DEFAULT_FORBID_FORCE_FLAGS,
        "protected_output_dirs": DEFAULT_PROTECTED_OUTPUT_DIRS,
        "frozen_eval_metrics": (),
        "max_worker_unedited_probes": 5,
        "max_worker_solo_seconds": 2700,
        "max_campaign_unedited_probes": None,
        "enable_global_shell_hang_guard": True,
        "required_env": DEFAULT_REQUIRED_ENV,
        "require_heavy_log_redirect": False,
        "require_lease_for_heavy_commands": False,
        "isolate_worktree_ports": False,
        "max_ratchet_discards": 0,
        "max_ratchet_trials_per_reset": None,
        "min_ratchet_heavy_duration_seconds": DEFAULT_MIN_RATCHET_HEAVY_DURATION_SECONDS,
        "max_consecutive_ratchet_infra": DEFAULT_MAX_CONSECUTIVE_RATCHET_INFRA,
    }


def _read_json_file(path: str) -> tuple[dict[str, Any] | None, str | None]:
    try:
        with open(path, encoding="utf-8") as fh:
            loaded = json.load(fh)
    except (OSError, ValueError) as exc:
        return None, f"{path}: failed to load JSON ({exc})"
    if not isinstance(loaded, dict):
        return None, f"{path}: expected top-level JSON object"
    return loaded, None


def load_harness_config_files(
    layer_paths: Sequence[str | Path],
    *,
    workspace_root: Path | None = None,
) -> HarnessConfig:
    """Load and merge one or more `.agents/harness.json` files in ascending precedence."""
    values = _default_values()
    sources: list[str] = []
    warnings: list[str] = []

    for idx, raw_path in enumerate(layer_paths):
        src = str(raw_path)
        sources.append(src)
        parsed, err = _read_json_file(src)
        if err is not None:
            warnings.append(err)
            continue
        if parsed is not None:
            _apply_layer(values, parsed, src, warnings, merge_env=idx > 0)

    return HarnessConfig(
        authorized_cores=values["authorized_cores"],
        prefer_performance_cores=values["prefer_performance_cores"],
        host_max_cores=values["host_max_cores"],
        host_max_ram_gib=values["host_max_ram_gib"],
        min_free_ram_gb=values["min_free_ram_gb"],
        stop_floor_free_ram_gb=values["stop_floor_free_ram_gb"],
        max_worker_rss_mib=values["max_worker_rss_mib"],
        max_group_rss_gib=values["max_group_rss_gib"],
        max_stage_wall_minutes=values["max_stage_wall_minutes"],
        preflight_command=values["preflight_command"],
        preflight_receipt=values["preflight_receipt"],
        preflight_max_age_seconds=values["preflight_max_age_seconds"],
        watched_source_globs=values["watched_source_globs"],
        heavy_command_patterns=values["heavy_command_patterns"],
        heavy_script_globs=values["heavy_script_globs"],
        forbid_force_flags=values["forbid_force_flags"],
        protected_output_dirs=values["protected_output_dirs"],
        frozen_eval_metrics=values["frozen_eval_metrics"],
        max_worker_unedited_probes=values["max_worker_unedited_probes"],
        max_worker_solo_seconds=values["max_worker_solo_seconds"],
        max_campaign_unedited_probes=values["max_campaign_unedited_probes"],
        enable_global_shell_hang_guard=values["enable_global_shell_hang_guard"],
        required_env=values["required_env"],
        require_heavy_log_redirect=values["require_heavy_log_redirect"],
        require_lease_for_heavy_commands=values["require_lease_for_heavy_commands"],
        isolate_worktree_ports=values["isolate_worktree_ports"],
        max_ratchet_discards=values["max_ratchet_discards"],
        max_ratchet_trials_per_reset=values["max_ratchet_trials_per_reset"],
        min_ratchet_heavy_duration_seconds=values["min_ratchet_heavy_duration_seconds"],
        max_consecutive_ratchet_infra=values["max_consecutive_ratchet_infra"],
        workspace_root=workspace_root,
        sources=tuple(sources),
        config_warnings=tuple(warnings),
    )


def resolve_worktree_main_repo(git_file: str | Path) -> Path | None:
    """Resolve the main repository root for a linked git worktree `.git` pointer file."""
    git_path = Path(git_file)
    try:
        if not git_path.is_file():
            return None
        first_line = ""
        with git_path.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    first_line = stripped
                    break
        if not first_line.lower().startswith("gitdir:"):
            return None
        raw_gitdir = first_line.split(":", 1)[1].strip()
        if not raw_gitdir:
            return None
        cand = Path(raw_gitdir)
        gitdir = cand.resolve() if cand.is_absolute() else (git_path.parent / cand).resolve()

        common_dir: Path | None = None
        commondir_file = gitdir / "commondir"
        if commondir_file.is_file():
            raw_common = commondir_file.read_text(encoding="utf-8", errors="ignore").strip()
            if raw_common:
                c_path = Path(raw_common)
                common_dir = c_path.resolve() if c_path.is_absolute() else (gitdir / c_path).resolve()
        elif gitdir.parent.name == "worktrees":
            common_dir = gitdir.parent.parent.resolve()

        if common_dir is None or common_dir.name != ".git" or not common_dir.is_dir():
            return None
        main_repo = common_dir.parent.resolve()
        if main_repo == git_path.parent.resolve() or not main_repo.is_dir():
            return None
        return main_repo
    except OSError:
        return None


def _normalize_start_dir(raw_path: str) -> str:
    expanded = os.path.expanduser(raw_path)
    expanded = os.path.abspath(expanded) if not os.path.isabs(expanded) else os.path.normpath(expanded)
    try:
        st = os.stat(expanded)
        if stat.S_ISREG(st.st_mode):
            return os.path.dirname(expanded)
    except OSError:
        pass
    return expanded


def discover_harness_config(
    *,
    target_path: str = "",
    cwd: str = "",
    workspace_paths: Sequence[str] = (),
) -> HarnessConfig | None:
    """Walk upward with minimal syscalls to discover `.agents/harness.json` with worktree inheritance."""
    candidates: list[str] = []
    cwd_clean = cwd.strip()

    if target_path.strip():
        tp = os.path.expanduser(target_path.strip())
        if not os.path.isabs(tp) and cwd_clean:
            tp = os.path.join(os.path.expanduser(cwd_clean), tp)
        candidates.append(os.path.dirname(os.path.normpath(tp)))
    if cwd_clean:
        candidates.append(cwd_clean)
    for wp in workspace_paths:
        if isinstance(wp, str) and wp.strip():
            candidates.append(wp.strip())

    visited_starts: set[str] = set()
    for raw_start in candidates:
        if not raw_start or raw_start in visited_starts:
            continue
        visited_starts.add(raw_start)
        cur = _normalize_start_dir(raw_start)
        seen_dirs: set[str] = set()

        while cur and cur not in seen_dirs:
            seen_dirs.add(cur)
            local_cfg = os.path.join(cur, ".agents", "harness.json")
            has_local = os.path.isfile(local_cfg)

            git_entry = os.path.join(cur, ".git")
            has_git = False
            is_git_file = False
            try:
                gst = os.stat(git_entry)
                has_git = True
                is_git_file = stat.S_ISREG(gst.st_mode)
            except OSError:
                pass

            main_cfg = ""
            if is_git_file:
                main_repo = resolve_worktree_main_repo(git_entry)
                if main_repo is not None:
                    cand_main = os.path.join(str(main_repo), ".agents", "harness.json")
                    if os.path.isfile(cand_main):
                        main_cfg = cand_main

            if has_local or main_cfg:
                layers: list[str] = []
                if main_cfg:
                    layers.append(main_cfg)
                if has_local:
                    layers.append(local_cfg)
                return load_harness_config_files(layers, workspace_root=Path(cur).resolve())

            if has_git:
                break

            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent

    return None


@functools.lru_cache(maxsize=1)
def detect_performance_cores() -> int:
    """Detect performance CPU core count (Apple Silicon perflevel0 on macOS, else os.cpu_count)."""
    if sys.platform == "darwin":
        try:
            proc = subprocess.run(
                ["sysctl", "-n", "hw.perflevel0.logicalcpu"],
                capture_output=True,
                text=True,
                check=False,
                timeout=2.0,
            )
            val = proc.stdout.strip()
            if proc.returncode == 0 and val.isdigit() and int(val) > 0:
                return int(val)
        except (OSError, subprocess.SubprocessError):
            pass
    return max(1, os.cpu_count() or 4)


@functools.lru_cache(maxsize=1)
def detect_physical_ram_gib() -> float:
    """Detect host physical RAM in GiB across macOS, Linux, and Windows."""
    gib = float(1024**3)
    if sys.platform == "darwin":
        try:
            proc = subprocess.run(
                ["sysctl", "-n", "hw.memsize"],
                capture_output=True,
                text=True,
                check=False,
                timeout=2.0,
            )
            val = proc.stdout.strip()
            if proc.returncode == 0 and val.isdigit() and int(val) > 0:
                return int(val) / gib
        except (OSError, subprocess.SubprocessError):
            pass
        return 16.0

    if sys.platform.startswith("linux"):
        try:
            with open("/proc/meminfo", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("MemTotal:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            return (int(parts[1]) * 1024.0) / gib
        except OSError:
            pass
        return 16.0

    if sys.platform == "win32":
        try:

            class _MemoryStatusEx(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_uint32),
                    ("dwMemoryLoad", ctypes.c_uint32),
                    ("ullTotalPhys", ctypes.c_uint64),
                    ("ullAvailPhys", ctypes.c_uint64),
                    ("ullTotalPageFile", ctypes.c_uint64),
                    ("ullAvailPageFile", ctypes.c_uint64),
                    ("ullTotalVirtual", ctypes.c_uint64),
                    ("ullAvailVirtual", ctypes.c_uint64),
                    ("ullAvailExtendedVirtual", ctypes.c_uint64),
                ]

            stat_ex = _MemoryStatusEx()
            stat_ex.dwLength = ctypes.sizeof(_MemoryStatusEx)
            windll: Any = getattr(ctypes, "windll", None)
            if (
                windll is not None
                and windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat_ex))
                and stat_ex.ullTotalPhys > 0
            ):
                return float(stat_ex.ullTotalPhys) / gib
        except (OSError, AttributeError):
            pass
        return 16.0

    return 16.0


def effective_host_max_cores(cfg: HarnessConfig) -> int:
    """Return configured host core cap or auto-detected performance/logical core budget."""
    if cfg.host_max_cores > 0:
        return cfg.host_max_cores
    if sys.platform == "darwin" and cfg.prefer_performance_cores:
        return detect_performance_cores()
    return max(1, os.cpu_count() or 4)


def effective_host_max_ram_gib(cfg: HarnessConfig) -> float:
    """Return configured host RAM cap in GiB or 75% of physical RAM."""
    if cfg.host_max_ram_gib > 0.0:
        return float(cfg.host_max_ram_gib)
    return round(0.75 * detect_physical_ram_gib(), 4)


def parse_epoch_or_iso(raw: Any) -> float | None:
    """Parse float/int epoch seconds or an ISO-8601 UTC timestamp string into UTC epoch seconds."""
    if _is_number(raw):
        return float(raw)
    if not isinstance(raw, str):
        return None
    s = raw.strip()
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
    return parsed.astimezone(dt.timezone.utc).timestamp()


def load_swarm_budget(root: Path) -> SwarmBudget | None:
    """Load `.agents/swarm_budget.json` from `root` or inherited worktree main repository."""
    candidates: list[Path] = [root / ".agents" / "swarm_budget.json"]
    git_file = root / ".git"
    if git_file.is_file():
        main_repo = resolve_worktree_main_repo(git_file)
        if main_repo is not None:
            candidates.append(main_repo / ".agents" / "swarm_budget.json")

    for cand in candidates:
        if not cand.is_file():
            continue
        parsed, err = _read_json_file(str(cand))
        if err is not None or parsed is None:
            return None
        return SwarmBudget(
            compute_cutoff_epoch=parse_epoch_or_iso(parsed.get("compute_cutoff_epoch")),
            hard_deadline_epoch=parse_epoch_or_iso(parsed.get("hard_deadline_epoch")),
            source=str(cand),
        )
    return None
