"""Tests for host-singleton CPU/RAM lease broker, RSS watchdog, and Stop enforcement."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from tests.helpers import make_governed_repo

# isort: split
from execution_governor.adapters import decide, explain_decision
from execution_governor.broker import (
    DEFAULT_GUARD_MODE,
    GIB,
    GUARD_MODES,
    MIB,
    LeaseRecord,
    _parse_cgroup_v2_relpath,
    _parse_linux_proc_start_epoch,
    _parse_macos_lstart,
    acquire_host_lease,
    create_cgroup_memory_cap,
    descendant_pids,
    guard_process_groups,
    last_lease_summary_path,
    lease_is_alive,
    load_active_leases,
    pid_is_alive,
    process_footprint_bytes,
    process_start_epoch,
    read_last_lease_summary,
    reserve_adopt,
    reserve_run,
    resolve_lease_dir,
    resolve_writable_cgroup_v2_dir,
)
from execution_governor.cli import main
from execution_governor.config import HarnessConfig


class TestBrokerAndRssLeases(unittest.TestCase):
    def test_resolve_lease_dir_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dir_a = Path(tmp) / "explicit"
            dir_b = Path(tmp) / "plugin_data"
            old_env = dict(os.environ)
            try:
                os.environ["EXECUTION_GOVERNOR_LEASE_DIR"] = str(dir_a)
                os.environ["PLUGIN_DATA"] = str(dir_b)
                self.assertEqual(resolve_lease_dir(), dir_a)

                os.environ.pop("EXECUTION_GOVERNOR_LEASE_DIR", None)
                self.assertEqual(resolve_lease_dir(), dir_b)
            finally:
                os.environ.clear()
                os.environ.update(old_env)

    def test_cross_repo_lease_admission_budget_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo_a = tmp_dir / "repo_a"
            repo_b = tmp_dir / "repo_b"
            repo_a.mkdir()
            repo_b.mkdir()
            lease_dir = tmp_dir / "leases"

            with acquire_host_lease(
                "job-a",
                repo_root=repo_a,
                cores=4,
                limit_gib=4.0,
                member_limit_mib=1024.0,
                host_core_budget=6,
                host_ram_budget=8.0,
                reads=1,
                lease_dir=lease_dir,
                read_free_fn=lambda: 12.0,
            ) as lease_a:
                self.assertTrue((repo_a / ".heavy_reservation.lock").is_file())
                with acquire_host_lease(
                    "job-b",
                    repo_root=repo_b,
                    cores=2,
                    limit_gib=3.0,
                    member_limit_mib=1024.0,
                    host_core_budget=6,
                    host_ram_budget=8.0,
                    reads=1,
                    lease_dir=lease_dir,
                    read_free_fn=lambda: 12.0,
                ):
                    active = load_active_leases(lease_dir=lease_dir)
                    self.assertEqual(len(active), 2)
                    self.assertEqual(sum(x.cores for x in active), 6)

                    # Exceeding core budget times out promptly without deadlocking lock file.
                    with self.assertRaises(TimeoutError), acquire_host_lease(
                        "job-c",
                        repo_root=repo_b,
                        cores=1,
                        limit_gib=0.5,
                        member_limit_mib=512.0,
                        host_core_budget=6,
                        host_ram_budget=8.0,
                        reads=1,
                        poll_seconds=0.01,
                        max_wait_s=0.05,
                        lease_dir=lease_dir,
                        read_free_fn=lambda: 12.0,
                    ):
                        pass

                # Exceeding RAM budget also times out cleanly.
                with self.assertRaises(TimeoutError), acquire_host_lease(
                    "job-ram-over",
                    repo_root=repo_b,
                    cores=1,
                    limit_gib=5.0,
                    member_limit_mib=1024.0,
                    host_core_budget=6,
                    host_ram_budget=8.0,
                    reads=1,
                    poll_seconds=0.01,
                    max_wait_s=0.05,
                    lease_dir=lease_dir,
                    read_free_fn=lambda: 12.0,
                ):
                    pass

                self.assertEqual(lease_a.cores, 4)

            self.assertEqual(load_active_leases(lease_dir=lease_dir), [])
            self.assertFalse((repo_a / ".heavy_reservation.lock").exists())

    def test_dead_pid_reaping_and_start_gate_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = tmp_dir / "repo"
            repo.mkdir()
            lease_dir = tmp_dir / "leases"
            lease_dir.mkdir()

            # Seed stale lease owned by a guaranteed-dead PID.
            stale_store = {
                "version": 1,
                "leases": [
                    {
                        "lease_id": "dead-1",
                        "name": "stale-job",
                        "repo_root": str(repo),
                        "holder_pid": 999999,
                        "cores": 8,
                        "limit_gib": 16.0,
                        "member_limit_mib": 2048.0,
                        "covered_pgids": [999999],
                        "started_at_utc": "2026-11-28T00:00:00Z",
                        "started_epoch": 1700000000.0,
                    }
                ],
            }
            (lease_dir / "host_leases.json").write_text(json.dumps(stale_store), encoding="utf-8")

            # Dead PID is reaped automatically when new lease acquires.
            with acquire_host_lease(
                "fresh-job",
                repo_root=repo,
                cores=4,
                limit_gib=4.0,
                member_limit_mib=1024.0,
                host_core_budget=4,
                host_ram_budget=8.0,
                reads=2,
                poll_seconds=0.01,
                lease_dir=lease_dir,
                read_free_fn=lambda: 10.0,
                is_alive_fn=lambda pid: pid == os.getpid(),
            ):
                active = load_active_leases(lease_dir=lease_dir, is_alive_fn=lambda pid: pid == os.getpid())
                self.assertEqual(len(active), 1)
                self.assertEqual(active[0].name, "fresh-job")

            # Start gate blocks when free RAM stays below min_free_ram_gb.
            with self.assertRaises(TimeoutError), acquire_host_lease(
                "low-ram-job",
                repo_root=repo,
                cores=1,
                limit_gib=1.0,
                member_limit_mib=512.0,
                host_core_budget=4,
                host_ram_budget=8.0,
                min_free_ram_gb=6.0,
                reads=2,
                poll_seconds=0.01,
                max_wait_s=0.05,
                lease_dir=lease_dir,
                read_free_fn=lambda: 2.0,
            ):
                pass

    def test_reserve_run_clean_failure_timeout_and_watchdog_kill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = make_governed_repo(tmp_dir / "repo")
            lease_dir = tmp_dir / "leases"
            cfg = HarnessConfig(
                workspace_root=repo,
                authorized_cores=2,
                host_max_cores=4,
                host_max_ram_gib=8.0,
                min_free_ram_gb=4.0,
                stop_floor_free_ram_gb=2.0,
                max_worker_rss_mib=512.0,
                max_group_rss_gib=2.0,
            )

            rc_ok = reserve_run(
                "clean-ok",
                [sys.executable, "-c", "print('ok')"],
                root=repo,
                cfg=cfg,
                reads=1,
                poll_seconds=0.01,
                watchdog_poll_seconds=0.02,
                lease_dir=lease_dir,
                read_free_fn=lambda: 12.0,
                footprint_fn=lambda _pid: (10 * MIB, 10 * MIB),
            )
            self.assertEqual(rc_ok, 0)

            rc_fail = reserve_run(
                "child-fail",
                [sys.executable, "-c", "import sys; sys.exit(7)"],
                root=repo,
                cfg=cfg,
                reads=1,
                poll_seconds=0.01,
                watchdog_poll_seconds=0.02,
                lease_dir=lease_dir,
                read_free_fn=lambda: 12.0,
                footprint_fn=lambda _pid: (10 * MIB, 10 * MIB),
            )
            self.assertEqual(rc_fail, 7)

            rc_timeout = reserve_run(
                "low-ram-timeout",
                [sys.executable, "-c", "print('never')"],
                root=repo,
                cfg=cfg,
                reads=2,
                poll_seconds=0.01,
                max_wait_s=0.04,
                lease_dir=lease_dir,
                read_free_fn=lambda: 1.0,
            )
            self.assertEqual(rc_timeout, 4)

            # Worker RSS overrun triggers watchdog termination and exit code 3.
            rc_kill_rss = reserve_run(
                "rss-breach",
                [sys.executable, "-c", "import time; time.sleep(10)"],
                root=repo,
                cfg=cfg,
                reads=1,
                poll_seconds=0.01,
                watchdog_poll_seconds=0.02,
                lease_dir=lease_dir,
                read_free_fn=lambda: 12.0,
                footprint_fn=lambda _pid: (900 * MIB, 900 * MIB),
            )
            self.assertEqual(rc_kill_rss, 3)

            # Stop-floor host free-RAM breach also triggers exit code 3.
            free_readings = iter([12.0, 12.0, 1.0, 1.0, 1.0])
            rc_kill_floor = reserve_run(
                "free-floor-breach",
                [sys.executable, "-c", "import time; time.sleep(10)"],
                root=repo,
                cfg=cfg,
                reads=1,
                poll_seconds=0.01,
                watchdog_poll_seconds=0.02,
                lease_dir=lease_dir,
                read_free_fn=lambda: next(free_readings, 1.0),
                footprint_fn=lambda _pid: (20 * MIB, 20 * MIB),
            )
            self.assertEqual(rc_kill_floor, 3)

    def test_reserve_adopt_terminates_overrun_group(self) -> None:
        if sys.platform == "win32":
            self.skipTest("Process group adoption via pgid requires POSIX")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = make_governed_repo(tmp_dir / "repo")
            lease_dir = tmp_dir / "leases"
            cfg = HarnessConfig(
                workspace_root=repo,
                authorized_cores=2,
                host_max_cores=4,
                host_max_ram_gib=8.0,
                max_worker_rss_mib=128.0,
                max_group_rss_gib=1.0,
            )
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                start_new_session=True,
            )
            try:
                report = reserve_adopt(
                    "adopted-run",
                    [proc.pid],
                    root=repo,
                    cfg=cfg,
                    watchdog_poll_seconds=0.02,
                    lease_dir=lease_dir,
                    read_free_fn=lambda: 12.0,
                    footprint_fn=lambda _pid: (256 * MIB, 256 * MIB),
                )
                proc.wait(timeout=5.0)
                self.assertTrue(report["stopped"])
                self.assertEqual(report["kind"], "worker_rss_overrun")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5.0)

    def test_stop_hook_uncovered_vs_covered_heavy_processes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = make_governed_repo(tmp_dir / "repo")
            lease_dir = tmp_dir / "leases"
            fake_procs = [
                (4001, 1, 4001, f"python3 {repo}/train_stage.py --units 8"),
            ]
            over_fp = lambda _pid: (2 * GIB, 2 * GIB)  # noqa: E731

            # Uncovered -> blocked on Antigravity ("continue") and Claude Code ("block").
            d_agy = explain_decision(
                {"hookEventName": "Stop", "cwd": str(repo)},
                lease_dir=lease_dir,
                procs=fake_procs,
                footprint_fn=over_fp,
            )
            self.assertEqual(d_agy.rule_id, "lease.uncovered_heavy_process")
            self.assertEqual(d_agy.wire_response.get("decision"), "continue")

            d_cc = explain_decision(
                {"hook_event_name": "Stop", "cwd": str(repo)},
                lease_dir=lease_dir,
                procs=fake_procs,
                footprint_fn=over_fp,
            )
            self.assertEqual(d_cc.rule_id, "lease.uncovered_heavy_process")
            self.assertEqual(d_cc.wire_response.get("decision"), "block")

            # continuationActive / stop_hook_active -> no-op.
            self.assertEqual(
                decide(
                    {"hookEventName": "Stop", "cwd": str(repo), "continuationActive": True},
                    lease_dir=lease_dir,
                    procs=fake_procs,
                    footprint_fn=over_fp,
                ),
                {},
            )
            self.assertEqual(
                decide(
                    {"hook_event_name": "Stop", "cwd": str(repo), "stop_hook_active": True},
                    lease_dir=lease_dir,
                    procs=fake_procs,
                    footprint_fn=over_fp,
                ),
                {},
            )

            # Covered via active lease -> allowed cleanly.
            with acquire_host_lease(
                "covered-job",
                repo_root=repo,
                cores=2,
                limit_gib=4.0,
                member_limit_mib=1024.0,
                host_core_budget=8,
                host_ram_budget=16.0,
                reads=1,
                covered_pgids=[4001],
                lease_dir=lease_dir,
                read_free_fn=lambda: 12.0,
            ):
                d_cov = explain_decision(
                    {"hookEventName": "Stop", "cwd": str(repo)},
                    lease_dir=lease_dir,
                    procs=fake_procs,
                    footprint_fn=over_fp,
                )
                self.assertEqual(d_cov.action, "allow")
                self.assertEqual(d_cov.wire_response, {})

    def test_descendant_pids_and_self_footprint(self) -> None:
        procs = [
            (100, 1, 100, "python3 leader.py"),
            (101, 100, 100, "python3 worker1.py"),
            (102, 101, 200, "python3 grand_child.py"),
            (300, 1, 300, "python3 unrelated.py"),
        ]
        self.assertEqual(descendant_pids([100], procs), [100, 101, 102])
        fp = process_footprint_bytes(os.getpid())
        self.assertIsNotNone(fp)
        assert fp is not None
        self.assertGreater(fp[0], 0)
        self.assertGreaterEqual(fp[1], fp[0])

    def test_stop_hook_ignores_ide_electron_lsp_and_shared_pgid_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = make_governed_repo(tmp_dir / "repo")
            lease_dir = tmp_dir / "leases"
            ide_pgid = 5500

            # Scenario A: IDE / Electron / LSP / VCS processes referencing root with zero compute procs.
            ide_only_procs = [
                (5500, 1, ide_pgid, f"/usr/local/bin/agy --hub --add-dir={repo}"),
                (5501, 5500, ide_pgid, "/Applications/Antigravity.app/Contents/MacOS/Electron --type=renderer"),
                (
                    5502,
                    5500,
                    ide_pgid,
                    "/Applications/Antigravity.app/Contents/Frameworks/Antigravity IDE Helper (Renderer)",
                ),
                (5503, 5500, ide_pgid, f"pyright-langserver --stdio --project {repo}"),
                (5504, 5500, ide_pgid, f"git -C {repo} status"),
                (5505, 5500, ide_pgid, f"python3 -m mypy --strict {repo}/src"),
            ]
            huge_ide_fp = lambda _pid: (5 * GIB, 5 * GIB)  # noqa: E731
            d_ide_only = explain_decision(
                {"hookEventName": "Stop", "cwd": str(repo)},
                lease_dir=lease_dir,
                procs=ide_only_procs,
                footprint_fn=huge_ide_fp,
            )
            self.assertEqual(d_ide_only.action, "allow")
            self.assertEqual(d_ide_only.wire_response, {})

            # Scenario B: IDE / Electron PGID alongside a small Python script (40 MiB) in the same PGID.
            shared_pgid_procs = [
                *ide_only_procs,
                (5510, 5500, ide_pgid, f"python3 {repo}/small_helper.py"),
            ]

            def mixed_fp(pid: int) -> tuple[int, int]:
                if pid == 5510:
                    return (40 * MIB, 40 * MIB)
                return (5 * GIB, 5 * GIB)

            d_shared = explain_decision(
                {"hookEventName": "Stop", "cwd": str(repo)},
                lease_dir=lease_dir,
                procs=shared_pgid_procs,
                footprint_fn=mixed_fp,
            )
            self.assertEqual(d_shared.action, "allow")
            self.assertEqual(d_shared.wire_response, {})

            # Scenario C: Self process (os.getpid()) and its parent chain are excluded even if large.
            self_pid = os.getpid()
            self_parent = 99010
            self_procs = [
                (self_parent, 1, self_parent, f"python3 {repo}/train_stage.py --units 8"),
                (self_pid, self_parent, self_parent, f"python3 {repo}/train_stage.py --units 8"),
            ]
            d_self = explain_decision(
                {"hookEventName": "Stop", "cwd": str(repo)},
                lease_dir=lease_dir,
                procs=self_procs,
                footprint_fn=huge_ide_fp,
            )
            self.assertEqual(d_self.action, "allow")

    def test_pid_start_time_validation_reaps_recycled_and_permission_denied_leases(self) -> None:
        # Live host process start time resolves for current process.
        self_start = process_start_epoch(os.getpid())
        self.assertIsNotNone(self_start)
        assert self_start is not None
        self.assertGreater(self_start, 1_500_000_000.0)
        self.assertLessEqual(self_start, time.time() + 5.0)

        # Linux /proc/<pid>/stat field 22 + /proc/stat btime parser (handles spaces & parens in comm).
        # Fields after ')': 3=state(S), 4..21 (18 fields), 22=starttime(2500 ticks).
        stat_sample = "4321 (python (worker) 1) S " + " ".join(["0"] * 18) + " 2500 0 0\n"
        proc_stat_sample = "cpu  1 2 3\nbtime 1700000000\nprocesses 100\n"
        parsed_linux = _parse_linux_proc_start_epoch(stat_sample, proc_stat_sample, 100.0)
        self.assertEqual(parsed_linux, 1700000025.0)
        zombie_sample = "4321 (worker) Z " + " ".join(["0"] * 18) + " 2500 0 0\n"
        self.assertIsNone(_parse_linux_proc_start_epoch(zombie_sample, proc_stat_sample, 100.0))

        # macOS `ps -o lstart=` parser handles single- and double-space day fields.
        parsed_mac = _parse_macos_lstart("Tue Dec  8 07:56:42 2026")
        self.assertIsNotNone(parsed_mac)
        self.assertIsNone(_parse_macos_lstart("not-a-timestamp"))

        # POSIX PermissionError on os.kill(pid, 0) must NOT be treated as a live own-user lease holder.
        if sys.platform != "win32":
            with mock.patch("os.kill", side_effect=PermissionError("Operation not permitted")):
                self.assertFalse(pid_is_alive(12345))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = tmp_dir / "repo"
            repo.mkdir()
            lease_dir = tmp_dir / "leases"
            lease_dir.mkdir()

            # Acquire a real lease and confirm `holder_start_epoch` is persisted.
            with acquire_host_lease(
                "live-job",
                repo_root=repo,
                cores=2,
                limit_gib=2.0,
                member_limit_mib=512.0,
                host_core_budget=4,
                host_ram_budget=8.0,
                reads=1,
                lease_dir=lease_dir,
                read_free_fn=lambda: 12.0,
            ) as rec:
                self.assertIsNotNone(rec.holder_start_epoch)
                persisted = json.loads((lease_dir / "host_leases.json").read_text(encoding="utf-8"))
                self.assertIsNotNone(persisted["leases"][0]["holder_start_epoch"])
                self.assertTrue(lease_is_alive(rec))

            # Seed two stale recycled-PID leases using our own live PID:
            # (a) explicit holder_start_epoch from an earlier process incarnation,
            # (b) legacy lease without holder_start_epoch whose started_epoch predates current process.
            recycled_store = {
                "version": 1,
                "leases": [
                    {
                        "lease_id": "recycled-exact",
                        "name": "stale-exact",
                        "repo_root": str(repo),
                        "holder_pid": os.getpid(),
                        "cores": 4,
                        "limit_gib": 8.0,
                        "member_limit_mib": 1024.0,
                        "covered_pgids": [os.getpid()],
                        "started_at_utc": "2026-01-01T00:00:00Z",
                        "started_epoch": self_start - 100.0,
                        "holder_start_epoch": self_start - 120.0,
                    },
                    {
                        "lease_id": "recycled-legacy",
                        "name": "stale-legacy",
                        "repo_root": str(repo),
                        "holder_pid": os.getpid(),
                        "cores": 4,
                        "limit_gib": 8.0,
                        "member_limit_mib": 1024.0,
                        "covered_pgids": [os.getpid()],
                        "started_at_utc": "2025-01-01T00:00:00Z",
                        "started_epoch": self_start - 3600.0,
                    },
                ],
            }
            (lease_dir / "host_leases.json").write_text(json.dumps(recycled_store), encoding="utf-8")

            # Both recycled-PID leases are automatically reaped even though `os.getpid()` is live.
            active_after = load_active_leases(lease_dir=lease_dir, reap=True)
            self.assertEqual(active_after, [])
            on_disk = json.loads((lease_dir / "host_leases.json").read_text(encoding="utf-8"))
            self.assertEqual(on_disk["leases"], [])

            # Matching holder_start_epoch within tolerance remains alive.
            good_rec = LeaseRecord(
                lease_id="good-1",
                name="good",
                repo_root=str(repo),
                holder_pid=os.getpid(),
                cores=1,
                limit_gib=1.0,
                member_limit_mib=256.0,
                covered_pgids=[],
                started_at_utc="2026-12-08T00:00:00Z",
                started_epoch=self_start + 5.0,
                holder_start_epoch=self_start + 0.4,
            )
            self.assertTrue(lease_is_alive(good_rec))

    def test_linux_cgroup_v2_memory_max_and_fallback(self) -> None:
        # Parse unified cgroup v2 relative path from `/proc/self/cgroup` text.
        self.assertEqual(
            _parse_cgroup_v2_relpath("1:name=systemd:/foo\n0::/user.slice/user-1000.slice/s1.scope\n"),
            "/user.slice/user-1000.slice/s1.scope",
        )
        self.assertIsNone(_parse_cgroup_v2_relpath("2:memory:/legacy\n"))

        # Seamless fallback to None on macOS and Windows.
        self.assertIsNone(create_cgroup_memory_cap("lease-mac", 2.0, platform_override="darwin"))
        self.assertIsNone(create_cgroup_memory_cap("lease-win", 2.0, platform_override="win32"))
        self.assertIsNone(create_cgroup_memory_cap("lease-zero", 0.0, platform_override="linux"))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            sys_cg = tmp_dir / "sys_cgroup"
            delegated = sys_cg / "user.slice" / "delegated.scope"
            delegated.mkdir(parents=True)
            proc_cg = tmp_dir / "proc_self_cgroup"
            proc_cg.write_text("0::/user.slice/delegated.scope\n", encoding="utf-8")

            # Missing `memory` controller in `cgroup.controllers` -> falls back cleanly to None.
            (delegated / "cgroup.controllers").write_text("cpu pids\n", encoding="utf-8")
            self.assertIsNone(
                resolve_writable_cgroup_v2_dir(
                    platform_override="linux",
                    proc_cgroup_path=proc_cg,
                    sys_cgroup_root=sys_cg,
                )
            )

            # With `memory` controller delegated, resolves parent and falls back if sub-cgroup lacks files.
            (delegated / "cgroup.controllers").write_text("cpu memory pids\n", encoding="utf-8")
            (delegated / "cgroup.procs").write_text("", encoding="utf-8")
            resolved = resolve_writable_cgroup_v2_dir(
                platform_override="linux",
                proc_cgroup_path=proc_cg,
                sys_cgroup_root=sys_cg,
            )
            self.assertEqual(resolved, delegated)
            self.assertIsNone(
                create_cgroup_memory_cap(
                    "unpopulated-1",
                    2.0,
                    platform_override="linux",
                    proc_cgroup_path=proc_cg,
                    sys_cgroup_root=sys_cg,
                )
            )
            self.assertFalse((delegated / "eg_unpopulated-1").exists())

            # Simulated kernel-populated sub-cgroup writes exact `memory.max` bytes and attaches PID.
            sub_dir = delegated / "eg_lease-42"
            sub_dir.mkdir()
            (sub_dir / "memory.max").write_text("max\n", encoding="utf-8")
            (sub_dir / "cgroup.procs").write_text("", encoding="utf-8")

            cap = create_cgroup_memory_cap(
                "lease-42",
                2.5,
                platform_override="linux",
                proc_cgroup_path=proc_cg,
                sys_cgroup_root=sys_cg,
            )
            self.assertIsNotNone(cap)
            assert cap is not None
            expected_bytes = int(2.5 * GIB)
            self.assertEqual(cap.limit_bytes, expected_bytes)
            self.assertEqual((sub_dir / "memory.max").read_text(encoding="utf-8").strip(), str(expected_bytes))
            self.assertTrue(cap.attach_pid(7777))
            self.assertEqual((sub_dir / "cgroup.procs").read_text(encoding="utf-8").strip(), "7777")
            cap.cleanup()

    def test_guard_mode_live_rss_vs_lifetime_peak_sum_and_summary_json(self) -> None:
        self.assertEqual(GUARD_MODES, ("live-rss", "lifetime-peak-sum"))
        self.assertEqual(DEFAULT_GUARD_MODE, "live-rss")

        # LeaseRecord round-trips guard_mode and defaults legacy records to live-rss.
        legacy_rec = LeaseRecord.from_dict(
            {
                "lease_id": "legacy-1",
                "name": "legacy",
                "repo_root": "/tmp/repo",
                "holder_pid": 1234,
                "cores": 2,
                "limit_gib": 4.0,
                "member_limit_mib": 1024.0,
                "covered_pgids": [1234],
                "started_at_utc": "2026-11-29T10:00:00Z",
                "started_epoch": 1795860000.0,
            }
        )
        assert legacy_rec is not None
        self.assertEqual(legacy_rec.guard_mode, "live-rss")
        peak_rec = LeaseRecord.from_dict({**legacy_rec.to_dict(), "guard_mode": "lifetime-peak-sum"})
        assert peak_rec is not None
        self.assertEqual(peak_rec.guard_mode, "lifetime-peak-sum")
        self.assertEqual(peak_rec.to_dict()["guard_mode"], "lifetime-peak-sum")

        # Invalid guard_mode raises ValueError.
        with self.assertRaises(ValueError):
            guard_process_groups([999999], guard_mode="invalid-mode", procs_fn=list)

        # Helper producing two live workers for one poll before exiting.
        def make_two_worker_procs() -> list[list[tuple[int, int, int, str]]]:
            return [
                [
                    (910001, 1, 910001, "python3 worker_a.py"),
                    (910002, 910001, 910001, "python3 worker_b.py"),
                ],
                [],
            ]

        # A. Qualified: live sum (600 MiB) and lifetime peak sum (800 MiB) both <= 2.0 GiB.
        for mode in GUARD_MODES:
            seq = iter(make_two_worker_procs())
            rep_q = guard_process_groups(
                [910001],
                max_group_rss_gib=2.0,
                max_worker_rss_mib=1024.0,
                stop_floor_free_ram_gb=2.0,
                guard_mode=mode,
                watchdog_poll_seconds=0.01,
                procs_fn=lambda s=seq: next(s, []),  # type: ignore[misc]
                footprint_fn=lambda _pid: (300 * MIB, 400 * MIB),
                read_free_fn=lambda: 12.0,
            )
            self.assertFalse(rep_q["stopped"], mode)
            self.assertFalse(rep_q["failed"], mode)
            self.assertEqual(rep_q["guard_mode"], mode)
            self.assertEqual(rep_q["qualification"], "qualified", mode)
            self.assertAlmostEqual(rep_q["top_gib"], round(600 / 1024, 4), places=4)
            self.assertAlmostEqual(rep_q["top_lifetime_peak_sum_gib"], round(800 / 1024, 4), places=4)

        # B. Live sum (800 MiB <= 2.0 GiB), per-worker (1400 MiB <= 2048 MiB),
        #    but lifetime peak sum (2800 MiB = 2.7344 GiB > 2.0 GiB):
        #    live-rss allows and marks did_not_qualify; lifetime-peak-sum stops and fails!
        seq_live = iter(make_two_worker_procs())
        rep_live = guard_process_groups(
            [910001],
            max_group_rss_gib=2.0,
            max_worker_rss_mib=2048.0,
            stop_floor_free_ram_gb=2.0,
            guard_mode="live-rss",
            watchdog_poll_seconds=0.01,
            procs_fn=lambda: next(seq_live, []),
            footprint_fn=lambda _pid: (400 * MIB, 1400 * MIB),
            read_free_fn=lambda: 12.0,
        )
        self.assertFalse(rep_live["stopped"])
        self.assertFalse(rep_live["failed"])
        self.assertEqual(rep_live["kind"], "")
        self.assertEqual(rep_live["qualification"], "did_not_qualify")
        self.assertAlmostEqual(rep_live["top_gib"], round(800 / 1024, 4), places=4)
        self.assertAlmostEqual(rep_live["top_lifetime_peak_sum_gib"], round(2800 / 1024, 4), places=4)

        seq_peak = iter(make_two_worker_procs())
        with mock.patch("execution_governor.broker._terminate_groups") as mock_term:
            rep_peak = guard_process_groups(
                [910001],
                max_group_rss_gib=2.0,
                max_worker_rss_mib=2048.0,
                stop_floor_free_ram_gb=2.0,
                guard_mode="lifetime-peak-sum",
                watchdog_poll_seconds=0.01,
                procs_fn=lambda: next(seq_peak, []),
                footprint_fn=lambda _pid: (400 * MIB, 1400 * MIB),
                read_free_fn=lambda: 12.0,
            )
            mock_term.assert_called_once()
        self.assertTrue(rep_peak["stopped"])
        self.assertTrue(rep_peak["failed"])
        self.assertEqual(rep_peak["kind"], "lifetime_peak_sum_overrun")
        self.assertEqual(rep_peak["qualification"], "did_not_qualify")
        self.assertAlmostEqual(rep_peak["top_lifetime_peak_sum_gib"], round(2800 / 1024, 4), places=4)

        # C. Live concurrent group RSS overrun (2400 MiB > 2.0 GiB) is measured_overrun in both modes.
        for mode in GUARD_MODES:
            seq_over = iter(make_two_worker_procs())
            with mock.patch("execution_governor.broker._terminate_groups") as mock_term:
                rep_over = guard_process_groups(
                    [910001],
                    max_group_rss_gib=2.0,
                    max_worker_rss_mib=2048.0,
                    stop_floor_free_ram_gb=2.0,
                    guard_mode=mode,
                    watchdog_poll_seconds=0.01,
                    procs_fn=lambda s=seq_over: next(s, []),  # type: ignore[misc]
                    footprint_fn=lambda _pid: (1200 * MIB, 1200 * MIB),
                    read_free_fn=lambda: 12.0,
                )
                mock_term.assert_called_once()
            self.assertTrue(rep_over["stopped"], mode)
            self.assertEqual(rep_over["kind"], "group_rss_overrun", mode)
            self.assertEqual(rep_over["qualification"], "measured_overrun", mode)

        # D. End-to-end reserve_run, reserve_adopt, and CLI --guard-mode + lease summary JSON.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = make_governed_repo(tmp_dir / "repo")
            lease_dir = tmp_dir / "leases"
            cfg = HarnessConfig(
                workspace_root=repo,
                authorized_cores=2,
                host_max_cores=4,
                host_max_ram_gib=8.0,
                min_free_ram_gb=4.0,
                stop_floor_free_ram_gb=2.0,
                max_worker_rss_mib=4096.0,
                max_group_rss_gib=2.0,
            )

            # live-rss passes when live RSS <= 2 GiB even if lifetime peak > 2 GiB, and writes summary JSON.
            rc_live = reserve_run(
                "live-mode-ok",
                [sys.executable, "-c", "import time; time.sleep(0.08)"],
                root=repo,
                cfg=cfg,
                guard_mode="live-rss",
                reads=1,
                poll_seconds=0.01,
                watchdog_poll_seconds=0.02,
                lease_dir=lease_dir,
                read_free_fn=lambda: 12.0,
                footprint_fn=lambda _pid: (512 * MIB, 2500 * MIB),
            )
            self.assertEqual(rc_live, 0)
            sum_live = read_last_lease_summary(repo)
            self.assertIsNotNone(sum_live)
            assert sum_live is not None
            self.assertTrue(last_lease_summary_path(repo).is_file())
            self.assertEqual(sum_live["guard_mode"], "live-rss")
            self.assertEqual(sum_live["qualification"], "did_not_qualify")
            self.assertGreater(sum_live["top_lifetime_peak_sum_gib"], 2.0)
            self.assertFalse(sum_live["stopped"])

            # lifetime-peak-sum stops and returns 3 when lifetime peak > 2 GiB, writing did_not_qualify summary.
            rc_peak = reserve_run(
                "peak-mode-stop",
                [sys.executable, "-c", "import time; time.sleep(10)"],
                root=repo,
                cfg=cfg,
                guard_mode="lifetime-peak-sum",
                reads=1,
                poll_seconds=0.01,
                watchdog_poll_seconds=0.02,
                lease_dir=lease_dir,
                read_free_fn=lambda: 12.0,
                footprint_fn=lambda _pid: (512 * MIB, 2500 * MIB),
            )
            self.assertEqual(rc_peak, 3)
            sum_peak = read_last_lease_summary(repo)
            assert sum_peak is not None
            self.assertEqual(sum_peak["guard_mode"], "lifetime-peak-sum")
            self.assertEqual(sum_peak["kind"], "lifetime_peak_sum_overrun")
            self.assertEqual(sum_peak["qualification"], "did_not_qualify")
            self.assertTrue(sum_peak["stopped"])
            self.assertGreater(sum_peak["top_lifetime_peak_sum_gib"], 2.0)

            # reserve_adopt with lifetime-peak-sum terminates and persists lease summary JSON.
            if sys.platform != "win32":
                proc = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(10)"],
                    start_new_session=True,
                )
                try:
                    rep_adopt = reserve_adopt(
                        "adopt-peak-stop",
                        [proc.pid],
                        root=repo,
                        cfg=cfg,
                        guard_mode="lifetime-peak-sum",
                        watchdog_poll_seconds=0.02,
                        lease_dir=lease_dir,
                        read_free_fn=lambda: 12.0,
                        footprint_fn=lambda _pid: (512 * MIB, 2500 * MIB),
                    )
                    proc.wait(timeout=5.0)
                    self.assertTrue(rep_adopt["stopped"])
                    self.assertEqual(rep_adopt["kind"], "lifetime_peak_sum_overrun")
                    self.assertEqual(rep_adopt["qualification"], "did_not_qualify")
                    sum_adopt = read_last_lease_summary(repo)
                    assert sum_adopt is not None
                    self.assertEqual(sum_adopt["guard_mode"], "lifetime-peak-sum")
                    self.assertEqual(sum_adopt["qualification"], "did_not_qualify")
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5.0)

            # CLI parsing for reserve --help, reserve run --guard-mode, reserve adopt --guard-mode,
            # and invalid --guard-mode rejection.
            help_buf = io.StringIO()
            with redirect_stdout(help_buf):
                self.assertEqual(main(["reserve", "--help"]), 0)
            self.assertIn("--guard-mode {live-rss,lifetime-peak-sum}", help_buf.getvalue())

            with mock.patch("execution_governor.cli.reserve_run", return_value=0) as mock_rr:
                rc_cli_run = main(
                    [
                        "reserve",
                        "run",
                        "cli-job",
                        "--guard-mode",
                        "lifetime-peak-sum",
                        "--root",
                        str(repo),
                        "--",
                        sys.executable,
                        "-c",
                        "print('ok')",
                    ]
                )
                self.assertEqual(rc_cli_run, 0)
                self.assertEqual(mock_rr.call_args.kwargs["guard_mode"], "lifetime-peak-sum")

            with mock.patch(
                "execution_governor.cli.reserve_adopt",
                return_value={"stopped": False, "failed": False},
            ) as mock_ra:
                rc_cli_adopt = main(
                    [
                        "reserve",
                        "adopt",
                        "cli-adopt",
                        "--guard-mode",
                        "lifetime-peak-sum",
                        "--root",
                        str(repo),
                        "12345",
                    ]
                )
                self.assertEqual(rc_cli_adopt, 0)
                self.assertEqual(mock_ra.call_args.kwargs["guard_mode"], "lifetime-peak-sum")

            err_buf = io.StringIO()
            with redirect_stderr(err_buf), self.assertRaises(SystemExit) as cm:
                main(["reserve", "run", "bad-mode", "--guard-mode", "bogus", "--", "echo", "hi"])
            self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
