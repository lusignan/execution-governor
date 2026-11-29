"""Tests for config validation, worktree inheritance, cross-harness adapters, and CLI."""
from __future__ import annotations

import datetime as dt
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from tests.helpers import REPO_ROOT, agy_cmd_payload, cc_cmd_payload, make_governed_repo, make_linked_worktree

# isort: split
from execution_governor.adapters import decide, explain_decision
from execution_governor.cli import main
from execution_governor.config import (
    HarnessConfig,
    discover_harness_config,
    effective_host_max_cores,
    effective_host_max_ram_gib,
    load_harness_config_files,
)
from execution_governor.schedule import reset_roadmap_clock


class TestCrossHarnessAdaptersAndConfig(unittest.TestCase):
    def test_config_validation_unknown_keys_and_bool_for_int(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "harness.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "authorized_cores": True,
                        "max_group_rss_gib": False,
                        "unknown_knob": 42,
                        "watched_source_globs": ["src/**/*.py"],
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_harness_config_files([cfg_file], workspace_root=Path(tmp))
            self.assertEqual(cfg.authorized_cores, 4)
            self.assertEqual(cfg.max_group_rss_gib, 8.0)
            self.assertEqual(cfg.watched_source_globs, ("src/**/*.py",))
            warnings_joined = "\n".join(cfg.config_warnings)
            self.assertIn("unknown key 'unknown_knob'", warnings_joined)
            self.assertIn("invalid value for 'authorized_cores'", warnings_joined)
            self.assertIn("invalid value for 'max_group_rss_gib'", warnings_joined)

    def test_linked_worktree_inherits_and_layers_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            main_repo = make_governed_repo(
                tmp_dir / "main_repo",
                {"authorized_cores": 6, "max_stage_wall_minutes": 45},
            )
            wt_inherit = make_linked_worktree(main_repo, tmp_dir / "wt_inherit")
            cfg_base = discover_harness_config(cwd=str(wt_inherit))
            self.assertIsNotNone(cfg_base)
            assert cfg_base is not None
            self.assertEqual(cfg_base.workspace_root, wt_inherit.resolve())
            self.assertEqual(cfg_base.authorized_cores, 6)
            self.assertEqual(cfg_base.max_stage_wall_minutes, 45)

            wt_overlay = make_linked_worktree(
                main_repo,
                tmp_dir / "wt_overlay",
                {"authorized_cores": 2, "required_env": {"MKL_NUM_THREADS": "1"}},
            )
            cfg_layered = discover_harness_config(cwd=str(wt_overlay))
            self.assertIsNotNone(cfg_layered)
            assert cfg_layered is not None
            self.assertEqual(cfg_layered.workspace_root, wt_overlay.resolve())
            self.assertEqual(cfg_layered.authorized_cores, 2)
            self.assertEqual(cfg_layered.max_stage_wall_minutes, 45)
            self.assertEqual(cfg_layered.required_env_dict["MKL_NUM_THREADS"], "1")
            self.assertEqual(cfg_layered.required_env_dict["OMP_NUM_THREADS"], "1")
            self.assertEqual(len(cfg_layered.sources), 2)

    def test_absent_config_fast_noop_both_harnesses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain_repo = Path(tmp) / "plain"
            (plain_repo / ".git").mkdir(parents=True)

            agy_p = agy_cmd_payload("git status --short", plain_repo)
            cc_p = cc_cmd_payload("git status --short", plain_repo)

            self.assertEqual(decide(agy_p), {"decision": "allow"})
            self.assertEqual(decide(cc_p), {})

            t0 = time.perf_counter()
            iters = 50
            for _ in range(iters):
                decide(agy_p)
            avg_ms = ((time.perf_counter() - t0) * 1000.0) / iters
            self.assertLess(avg_ms, 5.0)

    def test_cross_harness_wire_responses_all_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(Path(tmp) / "repo")
            now_dt = dt.datetime(2026, 11, 29, 14, 0, 0, tzinfo=dt.timezone.utc)
            reset_roadmap_clock(repo, original_eta_utc="2026-11-29T13:00:00Z", now_dt=now_dt)

            # PreInvocation / UserPromptSubmit banner
            agy_pre = decide({"hookEventName": "PreInvocation", "cwd": str(repo)}, now=now_dt)
            self.assertIn("injectSteps", agy_pre)
            self.assertIn("[HARNESS CLOCK]", agy_pre["injectSteps"][0]["systemMessage"]["systemMessage"])

            cc_pre = decide({"hook_event_name": "UserPromptSubmit", "cwd": str(repo)}, now=now_dt)
            self.assertEqual(cc_pre["hookSpecificOutput"]["hookEventName"], "UserPromptSubmit")
            self.assertIn("[HARNESS CLOCK]", cc_pre["hookSpecificOutput"]["additionalContext"])

            # PreToolUse required_env rewrite preserving extra tool_input keys on Claude Code
            agy_rw = decide(agy_cmd_payload("pytest -q", repo), now=now_dt)
            self.assertEqual(agy_rw["decision"], "allow")
            self.assertIn("OMP_NUM_THREADS=1", agy_rw["overwrite"]["CommandLine"])

            cc_rw = decide(
                cc_cmd_payload("pytest -q", repo, extra_input={"timeout": 30000}),
                now=now_dt,
            )
            self.assertEqual(cc_rw["hookSpecificOutput"]["permissionDecision"], "allow")
            self.assertEqual(cc_rw["hookSpecificOutput"]["updatedInput"]["timeout"], 30000)
            self.assertIn("OMP_NUM_THREADS=1", cc_rw["hookSpecificOutput"]["updatedInput"]["command"])

            # PreToolUse deny
            agy_deny = decide(agy_cmd_payload("rm -rf artifacts", repo), now=now_dt)
            self.assertEqual(agy_deny["decision"], "deny")
            cc_deny = decide(cc_cmd_payload("rm -rf artifacts", repo), now=now_dt)
            self.assertEqual(cc_deny["hookSpecificOutput"]["permissionDecision"], "deny")

            # Stop slip block
            agy_stop = decide(
                {
                    "hookEventName": "Stop",
                    "cwd": str(repo),
                    "lastAssistantMessage": "Everything is on track for completion.",
                },
                now=now_dt,
                procs=[],
            )
            self.assertEqual(agy_stop["decision"], "continue")
            cc_stop = decide(
                {
                    "hook_event_name": "Stop",
                    "cwd": str(repo),
                    "last_assistant_message": "Everything is on track for completion.",
                },
                now=now_dt,
                procs=[],
            )
            self.assertEqual(cc_stop["decision"], "block")

    def test_cli_subcommands_and_hook_subprocess(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--self-test"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "ok")

        buf_ver = io.StringIO()
        with redirect_stdout(buf_ver):
            rc_ver = main(["--version"])
        self.assertEqual(rc_ver, 0)
        self.assertIn("0.1.0", buf_ver.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(Path(tmp) / "repo")
            (repo / "src").mkdir()
            (repo / "src" / "kernel.py").write_text("x = 1\n", encoding="utf-8")

            buf_dig = io.StringIO()
            with redirect_stdout(buf_dig):
                rc_dig = main(["digest", "--root", str(repo)])
            self.assertEqual(rc_dig, 0)
            self.assertEqual(len(buf_dig.getvalue().strip()), 64)

            buf_exp = io.StringIO()
            with redirect_stdout(buf_exp):
                rc_exp = main(
                    [
                        "explain",
                        "--pretty",
                        "--harness",
                        "claude-code",
                        "--cwd",
                        str(repo),
                        "--command",
                        "python3",
                    ]
                )
            self.assertEqual(rc_exp, 0)
            parsed_exp = json.loads(buf_exp.getvalue())
            self.assertEqual(parsed_exp["rule_id"], "shell.interactive_repl_denied")

            # Direct hook subprocess invocation via piped stdin (never open stdin).
            hook_path = REPO_ROOT / "hooks" / "governor_hook.py"
            proc = subprocess.run(
                [sys.executable, str(hook_path)],
                input=json.dumps(cc_cmd_payload("python3", repo)),
                text=True,
                capture_output=True,
                check=True,
            )
            out = json.loads(proc.stdout)
            self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

            # Malformed stdin fails open safely.
            proc_bad = subprocess.run(
                [sys.executable, str(hook_path)],
                input="{not-valid-json",
                text=True,
                capture_output=True,
                check=True,
            )
            self.assertEqual(json.loads(proc_bad.stdout), {"decision": "allow"})

            # Reserve status JSON smoke check.
            lease_dir = Path(tmp) / "leases"
            old_env = dict(os.environ)
            try:
                os.environ["EXECUTION_GOVERNOR_LEASE_DIR"] = str(lease_dir)
                buf_st = io.StringIO()
                with redirect_stdout(buf_st):
                    rc_st = main(["reserve", "status", "--json"])
                self.assertEqual(rc_st, 0)
                st_data = json.loads(buf_st.getvalue())
                self.assertEqual(st_data["used_cores"], 0)
            finally:
                os.environ.clear()
                os.environ.update(old_env)

        # Verify explain_decision exposes config warnings.
        with tempfile.TemporaryDirectory() as tmp:
            bad_repo = Path(tmp) / "bad_repo"
            (bad_repo / ".git").mkdir(parents=True)
            (bad_repo / ".agents").mkdir(parents=True)
            (bad_repo / ".agents" / "harness.json").write_text(
                json.dumps({"not_a_real_key": 123}),
                encoding="utf-8",
            )
            dec = explain_decision(agy_cmd_payload("echo hi", bad_repo))
            self.assertTrue(any("not_a_real_key" in w for w in dec.config_warnings))

    def test_clock_stamp_and_hardware_budget_cli(self) -> None:
        cfg_default = HarnessConfig()
        self.assertGreaterEqual(effective_host_max_cores(cfg_default), 1)
        self.assertGreater(effective_host_max_ram_gib(cfg_default), 0.0)
        as_dict = cfg_default.to_dict()
        self.assertEqual(as_dict["authorized_cores"], 4)
        self.assertEqual(as_dict["required_env"]["PYTHONHASHSEED"], "0")

        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(Path(tmp) / "repo")
            (repo / "src").mkdir()
            (repo / "src" / "app.py").write_text("x = 42\n", encoding="utf-8")

            buf_pf = io.StringIO()
            with redirect_stdout(buf_pf):
                rc_pf = main(
                    [
                        "stamp-preflight",
                        "--root",
                        str(repo),
                        "--",
                        sys.executable,
                        "-c",
                        "pass",
                    ]
                )
            self.assertEqual(rc_pf, 0)
            self.assertEqual(json.loads(buf_pf.getvalue())["status"], "PASS")

            buf_rst = io.StringIO()
            with redirect_stdout(buf_rst):
                rc_rst = main(
                    [
                        "clock",
                        "reset",
                        "--root",
                        str(repo),
                        "--original-eta",
                        "2026-12-01T18:00:00Z",
                        "--campaign-id",
                        "phase2",
                    ]
                )
            self.assertEqual(rc_rst, 0)
            self.assertEqual(json.loads(buf_rst.getvalue())["original_eta_utc"], "2026-12-01T18:00:00Z")

            buf_clk = io.StringIO()
            with redirect_stdout(buf_clk):
                rc_clk = main(["clock", "status", "--root", str(repo), "--json"])
            self.assertEqual(rc_clk, 0)
            self.assertIn("[HARNESS CLOCK]", json.loads(buf_clk.getvalue())["banner"])


if __name__ == "__main__":
    unittest.main()
