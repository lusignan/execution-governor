"""Tests for host-singleton CPU/RAM lease broker, RSS watchdog, and Stop enforcement."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import make_governed_repo

# isort: split
from execution_governor.adapters import decide, explain_decision
from execution_governor.broker import (
    GIB,
    MIB,
    acquire_host_lease,
    descendant_pids,
    load_active_leases,
    process_footprint_bytes,
    reserve_adopt,
    reserve_run,
    resolve_lease_dir,
)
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


if __name__ == "__main__":
    unittest.main()
