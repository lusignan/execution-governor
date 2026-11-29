"""Host-singleton CPU/RAM lease broker, process-group RSS watchdog, and Stop guard."""
from __future__ import annotations

import contextlib
import ctypes
import datetime as dt
import errno
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from execution_governor.config import (
    HarnessConfig,
    effective_host_max_cores,
    effective_host_max_ram_gib,
)
from execution_governor.preflight import matches_heavy_command

GIB = 1024**3
MIB = 1024**2

_PAGE_SIZE_RE = re.compile(r"page size of (\d+) bytes", re.IGNORECASE)
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?(?:\.exe)?$", re.IGNORECASE)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_SELF_CMD_MARKERS: tuple[str, ...] = (
    "execution-governor",
    "execution_governor",
    "governor_hook.py",
)
_EXCLUDED_HOST_BINARIES: frozenset[str] = frozenset(
    {
        "agy",
        "electron",
        "claude",
        "pyrefly",
        "pyright",
        "pyright-langserver",
        "ruff",
        "mypy",
        "dmypy",
        "git",
        "rg",
    }
)
_EXCLUDED_HOST_MODULES: frozenset[str] = frozenset({"pyrefly", "pyright", "ruff", "mypy", "dmypy"})
_EXCLUDED_HOST_SUBSTRINGS: tuple[str, ...] = (
    "antigravity ide",
    "antigravity helper",
    "code helper",
    "language_server",
    "pyright-langserver",
    "/electron",
)

_LIBPROC: Any = None


@dataclass
class LeaseRecord:
    """Active host-level compute lease stored in `host_leases.json`."""

    lease_id: str
    name: str
    repo_root: str
    holder_pid: int
    cores: int
    limit_gib: float
    member_limit_mib: float
    covered_pgids: list[int]
    started_at_utc: str
    started_epoch: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "name": self.name,
            "repo_root": self.repo_root,
            "holder_pid": self.holder_pid,
            "cores": self.cores,
            "limit_gib": self.limit_gib,
            "member_limit_mib": self.member_limit_mib,
            "covered_pgids": list(self.covered_pgids),
            "started_at_utc": self.started_at_utc,
            "started_epoch": self.started_epoch,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LeaseRecord | None:
        try:
            raw_pgids = data.get("covered_pgids", [])
            pgids = [int(g) for g in raw_pgids] if isinstance(raw_pgids, list) else []
            return cls(
                lease_id=str(data["lease_id"]),
                name=str(data.get("name") or "unnamed"),
                repo_root=str(data.get("repo_root") or ""),
                holder_pid=int(data["holder_pid"]),
                cores=max(0, int(data.get("cores", 1))),
                limit_gib=max(0.0, float(data.get("limit_gib", 0.0))),
                member_limit_mib=max(0.0, float(data.get("member_limit_mib", 0.0))),
                covered_pgids=pgids,
                started_at_utc=str(data.get("started_at_utc") or ""),
                started_epoch=float(data.get("started_epoch", 0.0)),
            )
        except (KeyError, TypeError, ValueError):
            return None


def resolve_lease_dir() -> Path:
    """Resolve the host-singleton lease directory in documented precedence order."""
    env_dir = os.environ.get("EXECUTION_GOVERNOR_LEASE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()

    plugin_data = os.environ.get("PLUGIN_DATA", "").strip()
    if plugin_data:
        return Path(plugin_data).expanduser()

    try:
        gemini_cache = Path.home() / ".gemini" / "antigravity" / "cache" / "execution_governor"
        gemini_cache.mkdir(parents=True, exist_ok=True)
        return gemini_cache
    except OSError:
        pass

    if sys.platform == "win32":
        ident = os.environ.get("USERNAME", "user").strip() or "user"
    else:
        ident = str(os.getuid())
    return Path(tempfile.gettempdir()) / f"execution_governor_{ident}"


@contextlib.contextmanager
def exclusive_file_lock(lock_path: Path) -> Iterator[None]:
    """Cross-platform exclusive file lock (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o644)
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
        os.close(fd)


def pid_is_alive(pid: int) -> bool:
    """Return True if `pid` corresponds to a live process on the local host."""
    if pid <= 0:
        return False
    if sys.platform == "win32":
        windll: Any = getattr(ctypes, "windll", None)
        if windll is None:
            return False
        process_query_limited = 0x1000
        still_active = 259
        handle = windll.kernel32.OpenProcess(process_query_limited, False, int(pid))
        if not handle:
            return False
        try:
            exit_code = ctypes.c_uint32(0)
            ok = windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            return bool(ok) and exit_code.value == still_active
        finally:
            windll.kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except ProcessLookupError:
        return False
    except OSError as exc:
        return exc.errno != errno.ESRCH


def live_free_ram_gb() -> float:
    """Read live available host memory in 1e9-byte GB across macOS, Linux, and Windows."""
    override = os.environ.get("EXECUTION_GOVERNOR_FREE_RAM_GB", "").strip()
    if override:
        try:
            return float(override)
        except ValueError:
            pass

    if sys.platform == "darwin":
        try:
            proc = subprocess.run(
                ["vm_stat"],
                capture_output=True,
                text=True,
                check=False,
                timeout=3.0,
            )
            page_size = 16384
            pages = 0
            for ln in proc.stdout.splitlines():
                m_ps = _PAGE_SIZE_RE.search(ln)
                if m_ps:
                    page_size = int(m_ps.group(1))
                    continue
                if ln.startswith(("Pages free", "Pages inactive", "Pages speculative")):
                    val_str = ln.split(":", 1)[1].strip().rstrip(".")
                    if val_str.isdigit():
                        pages += int(val_str)
            if pages > 0:
                return (pages * page_size) / 1e9
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
        return 16.0

    if sys.platform.startswith("linux"):
        try:
            mem_avail_kb: int | None = None
            mem_free_kb = 0
            buffers_kb = 0
            cached_kb = 0
            with open("/proc/meminfo", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("MemAvailable:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            mem_avail_kb = int(parts[1])
                            break
                    elif line.startswith("MemFree:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            mem_free_kb = int(parts[1])
                    elif line.startswith("Buffers:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            buffers_kb = int(parts[1])
                    elif line.startswith("Cached:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            cached_kb = int(parts[1])
            kb = mem_avail_kb if mem_avail_kb is not None else (mem_free_kb + buffers_kb + cached_kb)
            if kb > 0:
                return (kb * 1024.0) / 1e9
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
            if windll is not None and windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat_ex)):
                return float(stat_ex.ullAvailPhys) / 1e9
        except (OSError, AttributeError):
            pass
        return 16.0

    return 16.0


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.stem}_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp_name, path)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def _read_leases_unlocked(
    store_path: Path,
    *,
    is_alive_fn: Callable[[int], bool] = pid_is_alive,
) -> tuple[list[LeaseRecord], bool]:
    if not store_path.is_file():
        return [], False
    try:
        raw = json.loads(store_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [], False
    raw_list = raw.get("leases", []) if isinstance(raw, dict) else []
    if not isinstance(raw_list, list):
        return [], False

    alive: list[LeaseRecord] = []
    reaped = False
    for item in raw_list:
        if not isinstance(item, dict):
            reaped = True
            continue
        rec = LeaseRecord.from_dict(item)
        if rec is None or not is_alive_fn(rec.holder_pid):
            reaped = True
            continue
        alive.append(rec)
    return alive, reaped


def _write_leases_unlocked(store_path: Path, leases: Sequence[LeaseRecord]) -> None:
    _atomic_write_json(
        store_path,
        {
            "version": 1,
            "leases": [rec.to_dict() for rec in leases],
        },
    )


def _write_compat_lock_file(repo_root: Path, rec: LeaseRecord) -> None:
    lock_file = repo_root / ".heavy_reservation.lock"
    pg_line = f"covers pgid {' '.join(str(g) for g in sorted(set(rec.covered_pgids)))}\n"
    head = (
        f"{rec.name} pid {rec.holder_pid} cores {rec.cores} "
        f"limit_gib {rec.limit_gib:g} since {rec.started_at_utc}\n"
    )
    with contextlib.suppress(OSError):
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        lock_file.write_text(head + pg_line, encoding="utf-8")


def _clear_compat_lock_file(repo_root: Path, holder_pid: int) -> None:
    lock_file = repo_root / ".heavy_reservation.lock"
    if not lock_file.is_file():
        return
    try:
        head = lock_file.read_text(encoding="utf-8", errors="ignore").splitlines()[0]
        words = head.split()
        if "pid" in words:
            idx = words.index("pid") + 1
            if idx < len(words) and words[idx] == str(holder_pid):
                lock_file.unlink(missing_ok=True)
    except (OSError, IndexError):
        pass


def load_active_leases(
    lease_dir: Path | None = None,
    *,
    reap: bool = True,
    is_alive_fn: Callable[[int], bool] = pid_is_alive,
) -> list[LeaseRecord]:
    """Read live leases from `host_leases.json`, optionally reaping dead-PID entries."""
    eff_dir = resolve_lease_dir() if lease_dir is None else lease_dir
    store_path = eff_dir / "host_leases.json"
    lock_path = eff_dir / "host_leases.lock"
    if not store_path.is_file():
        return []
    with exclusive_file_lock(lock_path):
        leases, reaped = _read_leases_unlocked(store_path, is_alive_fn=is_alive_fn)
        if reap and reaped:
            _write_leases_unlocked(store_path, leases)
        return leases


def update_lease_covered_pgids(
    lease_id: str,
    pgids: Sequence[int],
    *,
    lease_dir: Path | None = None,
    repo_root: Path | None = None,
) -> None:
    """Attach process group IDs to an active lease record and compatibility lock file."""
    eff_dir = resolve_lease_dir() if lease_dir is None else lease_dir
    store_path = eff_dir / "host_leases.json"
    lock_path = eff_dir / "host_leases.lock"
    added = {int(g) for g in pgids if int(g) > 0}
    with exclusive_file_lock(lock_path):
        leases, _ = _read_leases_unlocked(store_path)
        target: LeaseRecord | None = None
        for rec in leases:
            if rec.lease_id == lease_id:
                rec.covered_pgids = sorted(set(rec.covered_pgids) | added)
                target = rec
                break
        if target is not None:
            _write_leases_unlocked(store_path, leases)
            if repo_root is not None:
                _write_compat_lock_file(repo_root, target)


def _wait_free_ram_gate(
    min_free_ram_gb: float,
    reads: int,
    poll_seconds: float | None,
    read_free_fn: Callable[[], float],
    max_wait_s: float | None,
    t_start: float,
    log: Callable[[str], None] | None,
) -> float:
    if reads <= 0:
        return read_free_fn()
    ok = 0
    wait_poll = 0.5 if poll_seconds is None else max(0.001, poll_seconds)
    pass_poll = 0.05 if poll_seconds is None else min(max(0.001, poll_seconds), 0.05)

    while True:
        free_gb = read_free_fn()
        ok = ok + 1 if free_gb >= min_free_ram_gb else 0
        if ok >= reads:
            return free_gb
        elapsed = time.monotonic() - t_start
        if max_wait_s is not None and elapsed >= max_wait_s:
            raise TimeoutError(
                f"Host lease start gate timed out after {elapsed:.2f}s "
                f"(free={free_gb:.2f} GB < min_free_ram_gb={min_free_ram_gb:g} GB)"
            )
        if ok == 0 and log is not None:
            log(f"execution-governor: waiting for free RAM ({free_gb:.2f} GB < {min_free_ram_gb:g} GB)")
        sleep_s = pass_poll if ok > 0 else wait_poll
        if max_wait_s is not None:
            rem = max_wait_s - (time.monotonic() - t_start)
            if rem <= 0.0:
                raise TimeoutError(
                    f"Host lease start gate timed out after {time.monotonic() - t_start:.2f}s "
                    f"(free={free_gb:.2f} GB < min_free_ram_gb={min_free_ram_gb:g} GB)"
                )
            sleep_s = min(sleep_s, rem)
        time.sleep(sleep_s)


@contextlib.contextmanager
def acquire_host_lease(
    name: str,
    *,
    repo_root: Path,
    cores: int,
    limit_gib: float,
    member_limit_mib: float,
    host_core_budget: int,
    host_ram_budget: float,
    min_free_ram_gb: float = 6.0,
    reads: int = 4,
    poll_seconds: float | None = None,
    max_wait_s: float | None = None,
    covered_pgids: Sequence[int] = (),
    lease_dir: Path | None = None,
    read_free_fn: Callable[[], float] = live_free_ram_gb,
    is_alive_fn: Callable[[int], bool] = pid_is_alive,
    log: Callable[[str], None] | None = None,
) -> Iterator[LeaseRecord]:
    """Acquire a host-singleton CPU/RAM lease, releasing `host_leases.lock` before any sleep."""
    eff_dir = resolve_lease_dir() if lease_dir is None else lease_dir
    eff_dir.mkdir(parents=True, exist_ok=True)
    store_path = eff_dir / "host_leases.json"
    lock_path = eff_dir / "host_leases.lock"
    wait_poll = 0.5 if poll_seconds is None else max(0.001, poll_seconds)
    t_start = time.monotonic()

    _wait_free_ram_gate(min_free_ram_gb, reads, poll_seconds, read_free_fn, max_wait_s, t_start, log)

    acquired: LeaseRecord | None = None
    while acquired is None:
        block_reason = ""
        with exclusive_file_lock(lock_path):
            leases, reaped = _read_leases_unlocked(store_path, is_alive_fn=is_alive_fn)
            used_cores = sum(item.cores for item in leases)
            used_ram = sum(item.limit_gib for item in leases)
            cur_free = read_free_fn() if reads > 0 else float("inf")

            if reads > 0 and cur_free < min_free_ram_gb:
                block_reason = f"free RAM {cur_free:.2f} GB < {min_free_ram_gb:g} GB"
                if reaped:
                    _write_leases_unlocked(store_path, leases)
            elif used_cores + cores > host_core_budget:
                block_reason = (
                    f"cores {used_cores} + {cores} > host budget {host_core_budget}"
                )
                if reaped:
                    _write_leases_unlocked(store_path, leases)
            elif used_ram + limit_gib > host_ram_budget + 1e-9:
                block_reason = (
                    f"RAM {used_ram:.2f} + {limit_gib:.2f} GiB > host budget {host_ram_budget:.2f} GiB"
                )
                if reaped:
                    _write_leases_unlocked(store_path, leases)
            else:
                now_dt = dt.datetime.now(dt.timezone.utc)
                rec = LeaseRecord(
                    lease_id=f"{os.getpid()}-{uuid.uuid4().hex[:10]}",
                    name=name,
                    repo_root=str(repo_root.resolve()),
                    holder_pid=os.getpid(),
                    cores=int(cores),
                    limit_gib=float(limit_gib),
                    member_limit_mib=float(member_limit_mib),
                    covered_pgids=sorted({int(g) for g in covered_pgids if int(g) > 0}),
                    started_at_utc=now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    started_epoch=round(now_dt.timestamp(), 3),
                )
                leases.append(rec)
                _write_leases_unlocked(store_path, leases)
                _write_compat_lock_file(repo_root, rec)
                acquired = rec

        if acquired is not None:
            break

        elapsed = time.monotonic() - t_start
        if max_wait_s is not None and elapsed >= max_wait_s:
            raise TimeoutError(
                f"Host lease admission timed out after {elapsed:.2f}s ({block_reason})"
            )
        if log is not None:
            log(f"execution-governor: lease '{name}' waiting ({block_reason})")
        sleep_s = wait_poll
        if max_wait_s is not None:
            rem = max_wait_s - (time.monotonic() - t_start)
            if rem <= 0.0:
                raise TimeoutError(
                    f"Host lease admission timed out after {time.monotonic() - t_start:.2f}s ({block_reason})"
                )
            sleep_s = min(sleep_s, rem)
        time.sleep(sleep_s)

    try:
        yield acquired
    finally:
        with exclusive_file_lock(lock_path):
            leases, _ = _read_leases_unlocked(store_path, is_alive_fn=is_alive_fn)
            remaining = [item for item in leases if item.lease_id != acquired.lease_id]
            _write_leases_unlocked(store_path, remaining)
            _clear_compat_lock_file(repo_root, os.getpid())


def process_footprint_bytes(pid: int) -> tuple[int, int] | None:
    """Return `(current_rss_bytes, peak_rss_bytes)` for `pid` across macOS, Linux, and Windows."""
    if pid <= 0:
        return None

    if sys.platform == "darwin":
        global _LIBPROC
        try:
            if _LIBPROC is None:
                lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
                lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
                lib.proc_pid_rusage.restype = ctypes.c_int
                _LIBPROC = lib
            info = (ctypes.c_uint64 * 37)()
            if _LIBPROC.proc_pid_rusage(int(pid), 4, ctypes.byref(info)) == 0:
                cur_b = int(info[9])
                peak_b = max(cur_b, int(info[30]))
                return cur_b, peak_b
        except (OSError, AttributeError):
            pass

        try:
            proc = subprocess.run(
                ["ps", "-o", "rss=", "-p", str(int(pid))],
                capture_output=True,
                text=True,
                check=False,
                timeout=2.0,
            )
            val = proc.stdout.strip()
            if proc.returncode == 0 and val.isdigit():
                rss_b = int(val) * 1024
                return rss_b, rss_b
        except (OSError, subprocess.SubprocessError):
            pass
        return None

    if sys.platform.startswith("linux"):
        try:
            statm = Path(f"/proc/{int(pid)}/statm").read_text(encoding="utf-8").split()
            if len(statm) < 2 or not statm[1].isdigit():
                return None
            page_size = os.sysconf("SC_PAGE_SIZE")
            cur_b = int(statm[1]) * int(page_size)
            peak_b = cur_b
            status_path = Path(f"/proc/{int(pid)}/status")
            if status_path.is_file():
                for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("VmHWM:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            peak_b = max(cur_b, int(parts[1]) * 1024)
                        break
            return cur_b, peak_b
        except (OSError, ValueError):
            return None

    if sys.platform == "win32":
        try:

            class _ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_uint32),
                    ("PageFaultCount", ctypes.c_uint32),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            windll: Any = getattr(ctypes, "windll", None)
            if windll is None:
                return None
            handle = windll.kernel32.OpenProcess(0x0400 | 0x0010, False, int(pid))
            if not handle:
                return None
            try:
                pmc = _ProcessMemoryCounters()
                pmc.cb = ctypes.sizeof(_ProcessMemoryCounters)
                ok = windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb)
                if not ok:
                    return None
                cur_b = int(pmc.WorkingSetSize)
                peak_b = max(cur_b, int(pmc.PeakWorkingSetSize))
                return cur_b, peak_b
            finally:
                windll.kernel32.CloseHandle(handle)
        except (OSError, AttributeError):
            return None

    return None


def list_processes() -> list[tuple[int, int, int, str]]:
    """Return `(pid, ppid, pgid, command)` for every non-zombie live process."""
    if sys.platform == "win32":
        return []
    try:
        proc = subprocess.run(
            ["ps", "-axww", "-o", "pid=,ppid=,pgid=,stat=,command="],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    rows: list[tuple[int, int, int, str]] = []
    for ln in proc.stdout.splitlines():
        parts = ln.split(None, 4)
        if (
            len(parts) >= 4
            and parts[0].isdigit()
            and parts[1].isdigit()
            and parts[2].isdigit()
            and not parts[3].startswith("Z")
        ):
            rows.append((int(parts[0]), int(parts[1]), int(parts[2]), parts[4] if len(parts) > 4 else ""))
    return rows


def descendant_pids(
    pgids: Sequence[int] | set[int],
    procs: Sequence[tuple[int, int, int, str]] | None = None,
) -> list[int]:
    """Return all live PIDs belonging to `pgids` plus all transitive child PIDs via `ppid` links."""
    pg_set = {int(g) for g in pgids}
    proc_list = list_processes() if procs is None else list(procs)
    children: dict[int, list[int]] = {}
    found: set[int] = set()
    for pid, ppid, pg, _ in proc_list:
        children.setdefault(ppid, []).append(pid)
        if pg in pg_set:
            found.add(pid)
    queue = list(found)
    while queue:
        cur = queue.pop()
        for child in children.get(cur, ()):
            if child not in found:
                found.add(child)
                queue.append(child)
    return sorted(found)


def _terminate_groups(
    pgids: set[int],
    procs_fn: Callable[[], list[tuple[int, int, int, str]]],
    grace_seconds: float,
    child_proc: subprocess.Popen[Any] | None = None,
) -> None:
    if sys.platform == "win32":
        if child_proc is not None and child_proc.poll() is None:
            with contextlib.suppress(OSError):
                child_proc.terminate()
            t0 = time.monotonic()
            while child_proc.poll() is None and (time.monotonic() - t0) < grace_seconds:
                time.sleep(0.05)
            if child_proc.poll() is None:
                with contextlib.suppress(OSError):
                    child_proc.kill()
        return

    for sig in (signal.SIGTERM, signal.SIGKILL):
        for g in pgids:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(g, sig)
        for p in descendant_pids(pgids, procs_fn()):
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.kill(p, sig)
        if sig == signal.SIGTERM:
            t0 = time.monotonic()
            while descendant_pids(pgids, procs_fn()) and (time.monotonic() - t0) < grace_seconds:
                time.sleep(0.05)


def guard_process_groups(
    pgids: Sequence[int] | set[int],
    *,
    max_group_rss_gib: float = 8.0,
    max_worker_rss_mib: float = 2048.0,
    stop_floor_free_ram_gb: float = 4.0,
    watchdog_poll_seconds: float = 0.2,
    grace_seconds: float = 5.0,
    procs_fn: Callable[[], list[tuple[int, int, int, str]]] = list_processes,
    footprint_fn: Callable[[int], tuple[int, int] | None] = process_footprint_bytes,
    read_free_fn: Callable[[], float] = live_free_ram_gb,
    log: Callable[[str], None] | None = None,
    child_proc: subprocess.Popen[Any] | None = None,
) -> dict[str, Any]:
    """Monitor process groups and terminate on member RSS, group RSS, or host free-RAM breach."""
    pg_set = {int(g) for g in pgids}
    group_limit_bytes = int(max_group_rss_gib * GIB) if max_group_rss_gib > 0 else 0
    worker_limit_bytes = int(max_worker_rss_mib * MIB) if max_worker_rss_mib > 0 else 0

    top_group_bytes = 0
    peaks: dict[int, int] = {}
    stopped = False
    reasons: list[str] = []
    kind = ""

    while True:
        if sys.platform == "win32" and child_proc is not None:
            members = [child_proc.pid] if child_proc.poll() is None else []
        else:
            members = descendant_pids(pg_set, procs_fn())
            if not members and child_proc is not None and child_proc.poll() is None:
                members = [child_proc.pid]

        if not members:
            max_member = max(peaks.values(), default=0)
            return {
                "top_gib": round(top_group_bytes / GIB, 4),
                "max_member_mib": round(max_member / MIB, 2),
                "peaks_mib": {p: round(v / MIB, 2) for p, v in peaks.items()},
                "stopped": stopped,
                "failed": bool(reasons),
                "reasons": reasons,
                "kind": kind,
            }

        cur_sum = 0
        over_worker: list[tuple[int, int]] = []
        for pid in members:
            fp = footprint_fn(pid)
            if fp is None:
                continue
            cur_b, peak_b = int(fp[0]), int(fp[1])
            cur_sum += cur_b
            best = max(cur_b, peak_b)
            peaks[pid] = max(peaks.get(pid, 0), best)
            if worker_limit_bytes > 0 and best > worker_limit_bytes:
                over_worker.append((pid, best))

        top_group_bytes = max(top_group_bytes, cur_sum)
        cur_free_gb = read_free_fn() if stop_floor_free_ram_gb > 0 else float("inf")

        breach_kind = ""
        breach_reason = ""
        if over_worker:
            worst_pid, worst_b = max(over_worker, key=lambda item: item[1])
            breach_kind = "worker_rss_overrun"
            breach_reason = (
                f"member pid {worst_pid} reached {worst_b / MIB:.1f} MiB > "
                f"{max_worker_rss_mib:g} MiB per-worker limit"
            )
        elif group_limit_bytes > 0 and cur_sum > group_limit_bytes:
            breach_kind = "group_rss_overrun"
            breach_reason = (
                f"group footprint {cur_sum / GIB:.3f} GiB > {max_group_rss_gib:g} GiB group limit"
            )
        elif stop_floor_free_ram_gb > 0 and cur_free_gb < stop_floor_free_ram_gb:
            breach_kind = "free_ram_floor"
            breach_reason = (
                f"host free memory {cur_free_gb:.2f} GB < {stop_floor_free_ram_gb:g} GB stop floor"
            )

        if breach_reason and not stopped:
            stopped = True
            kind = breach_kind
            reasons.append(breach_reason)
            if log is not None:
                log(f"execution-governor watchdog: terminating pgids {sorted(pg_set)} ({breach_reason})")
            _terminate_groups(pg_set, procs_fn, grace_seconds, child_proc=child_proc)
            if child_proc is not None and child_proc.poll() is not None:
                continue
            time.sleep(min(0.05, max(0.01, watchdog_poll_seconds)))
            continue

        time.sleep(max(0.01, watchdog_poll_seconds))


def reserve_run(
    name: str,
    cmd: Sequence[str],
    *,
    root: Path,
    cfg: HarnessConfig | None = None,
    cores: int | None = None,
    limit_gib: float | None = None,
    member_limit_mib: float | None = None,
    max_wait_s: float | None = None,
    poll_seconds: float | None = None,
    watchdog_poll_seconds: float = 0.2,
    reads: int = 4,
    lease_dir: Path | None = None,
    read_free_fn: Callable[[], float] = live_free_ram_gb,
    footprint_fn: Callable[[int], tuple[int, int] | None] = process_footprint_bytes,
    procs_fn: Callable[[], list[tuple[int, int, int, str]]] = list_processes,
    log: Callable[[str], None] | None = None,
) -> int:
    """Acquire a host lease, run `cmd` in its own process group under the RSS watchdog, and return exit code."""
    eff_cfg = cfg or HarnessConfig(workspace_root=root)
    req_cores = eff_cfg.authorized_cores if cores is None else int(cores)
    req_limit_gib = eff_cfg.max_group_rss_gib if limit_gib is None else float(limit_gib)
    req_member_mib = eff_cfg.max_worker_rss_mib if member_limit_mib is None else float(member_limit_mib)
    host_cores = effective_host_max_cores(eff_cfg)
    host_ram = effective_host_max_ram_gib(eff_cfg)

    try:
        with acquire_host_lease(
            name,
            repo_root=root,
            cores=req_cores,
            limit_gib=req_limit_gib,
            member_limit_mib=req_member_mib,
            host_core_budget=host_cores,
            host_ram_budget=host_ram,
            min_free_ram_gb=eff_cfg.min_free_ram_gb,
            reads=reads,
            poll_seconds=poll_seconds,
            max_wait_s=max_wait_s,
            lease_dir=lease_dir,
            read_free_fn=read_free_fn,
            log=log,
        ) as lease:
            popen_kwargs: dict[str, Any] = {"cwd": str(root)}
            if sys.platform == "win32":
                popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            else:
                popen_kwargs["start_new_session"] = True
            proc = subprocess.Popen(list(cmd), **popen_kwargs)
            update_lease_covered_pgids(
                lease.lease_id,
                [proc.pid],
                lease_dir=lease_dir,
                repo_root=root,
            )
            report = guard_process_groups(
                [proc.pid],
                max_group_rss_gib=req_limit_gib,
                max_worker_rss_mib=req_member_mib,
                stop_floor_free_ram_gb=eff_cfg.stop_floor_free_ram_gb,
                watchdog_poll_seconds=watchdog_poll_seconds,
                procs_fn=procs_fn,
                footprint_fn=footprint_fn,
                read_free_fn=read_free_fn,
                log=log,
                child_proc=proc,
            )
            rc = proc.wait()
            if report["stopped"] or report["failed"]:
                return 3
            return int(rc)
    except TimeoutError as exc:
        if log is not None:
            log(str(exc))
        return 4


def reserve_adopt(
    name: str,
    pgids: Sequence[int],
    *,
    root: Path,
    cfg: HarnessConfig | None = None,
    cores: int | None = None,
    limit_gib: float | None = None,
    member_limit_mib: float | None = None,
    watchdog_poll_seconds: float = 0.2,
    lease_dir: Path | None = None,
    read_free_fn: Callable[[], float] = live_free_ram_gb,
    footprint_fn: Callable[[int], tuple[int, int] | None] = process_footprint_bytes,
    procs_fn: Callable[[], list[tuple[int, int, int, str]]] = list_processes,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Adopt already-running process groups into a host lease and RSS watchdog (`reads=0`)."""
    eff_cfg = cfg or HarnessConfig(workspace_root=root)
    req_cores = eff_cfg.authorized_cores if cores is None else int(cores)
    req_limit_gib = eff_cfg.max_group_rss_gib if limit_gib is None else float(limit_gib)
    req_member_mib = eff_cfg.max_worker_rss_mib if member_limit_mib is None else float(member_limit_mib)
    host_cores = effective_host_max_cores(eff_cfg)
    host_ram = effective_host_max_ram_gib(eff_cfg)

    with acquire_host_lease(
        name,
        repo_root=root,
        cores=req_cores,
        limit_gib=req_limit_gib,
        member_limit_mib=req_member_mib,
        host_core_budget=host_cores,
        host_ram_budget=host_ram,
        min_free_ram_gb=eff_cfg.min_free_ram_gb,
        reads=0,
        covered_pgids=pgids,
        lease_dir=lease_dir,
        read_free_fn=read_free_fn,
        log=log,
    ):
        return guard_process_groups(
            pgids,
            max_group_rss_gib=req_limit_gib,
            max_worker_rss_mib=req_member_mib,
            stop_floor_free_ram_gb=eff_cfg.stop_floor_free_ram_gb,
            watchdog_poll_seconds=watchdog_poll_seconds,
            procs_fn=procs_fn,
            footprint_fn=footprint_fn,
            read_free_fn=read_free_fn,
            log=log,
        )


def _read_compat_lock_coverage(root: Path, is_alive_fn: Callable[[int], bool]) -> tuple[int | None, set[int]]:
    lock_file = root / ".heavy_reservation.lock"
    if not lock_file.is_file():
        return None, set()
    try:
        lines = lock_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return None, set()
    if not lines:
        return None, set()
    words = lines[0].split()
    holder_pid: int | None = None
    if "pid" in words:
        idx = words.index("pid") + 1
        if idx < len(words) and words[idx].isdigit():
            cand = int(words[idx])
            if is_alive_fn(cand):
                holder_pid = cand
    if holder_pid is None:
        return None, set()
    pgids = {
        int(tok)
        for ln in lines[1:]
        if ln.startswith("covers pgid")
        for tok in ln.split()[2:]
        if tok.isdigit()
    }
    return holder_pid, pgids


def _tokenize_proc_cmd(cmd: str) -> list[str]:
    try:
        toks = shlex.split(cmd, posix=sys.platform != "win32")
    except ValueError:
        toks = cmd.split()
    i = 0
    while i < len(toks):
        t = toks[i].strip("\"'")
        if t == "env" or _ENV_ASSIGN_RE.match(t):
            i += 1
            continue
        break
    return toks[i:]


def _is_excluded_host_process(cmd: str) -> bool:
    low = cmd.lower()
    if any(marker in low for marker in _SELF_CMD_MARKERS):
        return True
    if any(marker in low for marker in _EXCLUDED_HOST_SUBSTRINGS):
        return True
    toks = _tokenize_proc_cmd(cmd)
    if not toks:
        return True
    exe = Path(toks[0].strip("\"'").replace("\\", "/")).name.lower()
    if exe in _EXCLUDED_HOST_BINARIES:
        return True
    if _PYTHON_BIN_RE.fullmatch(exe):
        for idx, tok in enumerate(toks[1:], start=1):
            if tok == "-m" and idx + 1 < len(toks):
                mod_root = toks[idx + 1].split(".", 1)[0].lower()
                if mod_root in _EXCLUDED_HOST_MODULES:
                    return True
                break
            if not tok.startswith("-"):
                script_name = Path(tok.strip("\"'").replace("\\", "/")).name.lower()
                if script_name in _EXCLUDED_HOST_BINARIES:
                    return True
                break
    return False


def _is_python_or_compute_cmd(cmd: str) -> bool:
    toks = _tokenize_proc_cmd(cmd)
    if not toks:
        return False
    exe = Path(toks[0].strip("\"'").replace("\\", "/")).name.lower()
    if _PYTHON_BIN_RE.fullmatch(exe) or exe == "pytest":
        return True
    if exe == "uv" and len(toks) >= 2 and toks[1] == "run":
        return True
    return any(t.strip("\"'").lower().endswith(".py") for t in toks[:3])


def _is_associated_compute_process(cmd: str, root: Path, cfg: HarnessConfig) -> bool:
    if not cmd.strip() or _is_excluded_host_process(cmd):
        return False
    if matches_heavy_command(cmd, cfg):
        return True
    norm_cmd = cmd.replace("\\", "/")
    root_strs = {str(root).replace("\\", "/")}
    with contextlib.suppress(OSError):
        root_strs.add(str(root.resolve()).replace("\\", "/"))
    return any(rs and rs in norm_cmd for rs in root_strs) and _is_python_or_compute_cmd(cmd)


def check_uncovered_heavy_processes(
    root: Path,
    cfg: HarnessConfig,
    *,
    lease_dir: Path | None = None,
    procs: Sequence[tuple[int, int, int, str]] | None = None,
    footprint_fn: Callable[[int], tuple[int, int] | None] | None = None,
    is_alive_fn: Callable[[int], bool] = pid_is_alive,
) -> str | None:
    """Identify uncovered compute process groups exceeding group or per-worker RSS ceilings."""
    proc_list = list_processes() if procs is None else list(procs)
    if not proc_list:
        return None
    fp_fn = process_footprint_bytes if footprint_fn is None else footprint_fn

    active_leases = load_active_leases(lease_dir=lease_dir, reap=True, is_alive_fn=is_alive_fn)
    covered_pgids: set[int] = set()
    holder_pids: set[int] = set()
    for rec in active_leases:
        holder_pids.add(rec.holder_pid)
        covered_pgids.update(rec.covered_pgids)

    compat_pid, compat_pgids = _read_compat_lock_coverage(root, is_alive_fn)
    if compat_pid is not None:
        holder_pids.add(compat_pid)
        covered_pgids.update(compat_pgids)

    parent_map = {pid: ppid for pid, ppid, _, _ in proc_list}
    self_and_ancestors: set[int] = set()
    cur_self = os.getpid()
    while cur_self and cur_self not in self_and_ancestors:
        self_and_ancestors.add(cur_self)
        cur_self = parent_map.get(cur_self, 0)

    by_group: dict[int, list[tuple[int, str]]] = {}
    for pid, _, pg, cmd in proc_list:
        by_group.setdefault(pg, []).append((pid, cmd))

    def _from_holder(pid: int) -> bool:
        seen: set[int] = set()
        cur = pid
        while cur and cur not in seen:
            if cur in holder_pids:
                return True
            seen.add(cur)
            cur = parent_map.get(cur, 0)
        return False

    group_limit_bytes = int(cfg.max_group_rss_gib * GIB) if cfg.max_group_rss_gib > 0 else 0
    worker_limit_bytes = int(cfg.max_worker_rss_mib * MIB) if cfg.max_worker_rss_mib > 0 else 0
    offenders: list[str] = []

    for pg, members in sorted(by_group.items()):
        associated = [
            (pid, cmd)
            for pid, cmd in members
            if pid not in self_and_ancestors and _is_associated_compute_process(cmd, root, cfg)
        ]
        if not associated:
            continue
        if pg in covered_pgids or (holder_pids and any(_from_holder(pid) for pid, _ in associated)):
            continue

        counted_members = [
            (pid, cmd)
            for pid, cmd in members
            if pid not in self_and_ancestors
            and not _is_excluded_host_process(cmd)
            and (_is_associated_compute_process(cmd, root, cfg) or _is_python_or_compute_cmd(cmd))
        ]
        total_bytes = 0
        over_workers: list[str] = []
        for pid, _cmd in counted_members:
            fp = fp_fn(pid)
            if fp is None:
                continue
            cur_b, peak_b = int(fp[0]), int(fp[1])
            total_bytes += cur_b
            best_b = max(cur_b, peak_b)
            if worker_limit_bytes > 0 and best_b > worker_limit_bytes:
                over_workers.append(f"pid {pid}={best_b / MIB:.1f} MiB")

        group_over = group_limit_bytes > 0 and total_bytes > group_limit_bytes
        if group_over or over_workers:
            parts = [f"pgid {pg}: group {total_bytes / GIB:.2f} GiB"]
            if over_workers:
                parts.append(
                    f"worker > {cfg.max_worker_rss_mib:g} MiB ({', '.join(over_workers[:4])})"
                )
            sample_cmds = " | ".join(cmd[:80] for _, cmd in counted_members[:2])
            offenders.append(f"  {'; '.join(parts)}; {sample_cmds}")

    if not offenders:
        return None

    return (
        "Execution Governor [lease.uncovered_heavy_process]: Uncovered compute process group(s) "
        "exceeding RSS budget outside host lease broker:\n"
        + "\n".join(offenders)
        + "\nWrap heavy jobs with `execution-governor reserve run <NAME> -- <CMD...>` or adopt with "
        "`execution-governor reserve adopt <NAME> <PGID...>`."
    )
