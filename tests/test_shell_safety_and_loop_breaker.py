"""Tests for universal shell hang guards, artifact protection, outcome sweeps, solo-loop breaker, and env injection."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from tests.helpers import (
    agy_cmd_payload,
    agy_edit_payload,
    cc_cmd_payload,
    make_governed_repo,
    make_linked_worktree,
)

# isort: split
from execution_governor.adapters import explain_decision
from execution_governor.config import discover_harness_config
from execution_governor.shell_safety import (
    check_unredirected_heavy_stdout,
    extract_executed_entrypoints,
    inject_required_env,
    is_excluded_non_heavy_command,
)


class TestShellSafetyAndLoopBreaker(unittest.TestCase):
    def test_universal_shell_hang_guards_without_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain = Path(tmp) / "no_config_repo"
            (plain / ".git").mkdir(parents=True)

            # Bare Python REPL variants denied (even behind compound keywords / uv run).
            for bad_repl in (
                "python3",
                "python3 -i",
                "uv run --no-sync python3",
                "if true; then python3; fi",
                "time python3",
            ):
                d = explain_decision(agy_cmd_payload(bad_repl, plain))
                self.assertEqual(d.rule_id, "shell.interactive_repl_denied", bad_repl)

            # Safe Python invocations allowed.
            for ok_py in (
                "python3 -c 'print(1)'",
                "python3 -m unittest discover -s tests",
                "python3 train_stage.py",
                "python3 --version",
                "echo 'print(1)' | python3",
                "python3 < script.py",
                "python3 - <<'EOF'\nprint('ok')\nEOF",
            ):
                d = explain_decision(agy_cmd_payload(ok_py, plain))
                self.assertEqual(d.action, "noop", ok_py)

            # Open-stdin hook script invocations denied; non-blocking flags/stdin allowed.
            for bad_hook in (
                "python3 hooks/governor_hook.py",
                "python3 hooks/suite_dispatch.py",
                "python3 tools/budget_guard.py",
                "python3 scripts/model_router.py",
            ):
                d = explain_decision(agy_cmd_payload(bad_hook, plain))
                self.assertEqual(d.rule_id, "shell.hook_stdin_hang_denied", bad_hook)

            for ok_hook in (
                "python3 hooks/governor_hook.py --self-test",
                "python3 hooks/governor_hook.py --help",
                "python3 hooks/governor_hook.py explain --command 'echo ok'",
                "python3 hooks/governor_hook.py < /dev/null",
                "echo '{}' | python3 hooks/governor_hook.py",
                "python3 hooks/suite_dispatch.py --self-test",
                "python3 hooks/suite_dispatch.py --help",
                "python3 hooks/suite_dispatch.py --version",
                "python3 hooks/suite_dispatch.py < /dev/null",
                "echo '{}' | python3 hooks/suite_dispatch.py",
                "python3 tests/test_budget_guard.py",
            ):
                d = explain_decision(agy_cmd_payload(ok_hook, plain))
                self.assertEqual(d.action, "noop", ok_hook)

            # macOS Polars + fork deadlock denied on darwin, allowed on linux or with spawn.
            fork_cmd = "python3 -c \"import polars, multiprocessing as mp; mp.get_context('fork')\""
            d_mac = explain_decision(agy_cmd_payload(fork_cmd, plain), platform_override="darwin")
            self.assertEqual(d_mac.rule_id, "shell.macos_polars_fork_denied")
            d_lin = explain_decision(agy_cmd_payload(fork_cmd, plain), platform_override="linux")
            self.assertEqual(d_lin.action, "noop")
            spawn_cmd = "python3 -c \"import polars, multiprocessing as mp; mp.get_context('spawn')\""
            d_spawn = explain_decision(agy_cmd_payload(spawn_cmd, plain), platform_override="darwin")
            self.assertEqual(d_spawn.action, "noop")

            # Detached background without wait denied; with wait allowed.
            for bad_bg in (
                "nohup python3 train_stage.py > run.log 2>&1 &",
                "setsid python3 train_stage.py &",
                "python3 train_stage.py & disown",
            ):
                d = explain_decision(agy_cmd_payload(bad_bg, plain))
                self.assertEqual(d.rule_id, "shell.detached_background_denied", bad_bg)

            d_wait = explain_decision(agy_cmd_payload("nohup python3 train_stage.py & wait", plain))
            self.assertEqual(d_wait.action, "noop")

    def test_global_shell_hang_guard_can_be_disabled_in_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(Path(tmp) / "repo", {"enable_global_shell_hang_guard": False})
            d = explain_decision(agy_cmd_payload("python3", repo))
            self.assertNotEqual(d.rule_id, "shell.interactive_repl_denied")

    def test_artifact_force_flags_and_protected_dir_deletes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(Path(tmp) / "repo")

            # Force flag on heavy command denied; override allowed.
            d_force = explain_decision(agy_cmd_payload("python3 train_stage.py --force", repo))
            self.assertEqual(d_force.rule_id, "artifact.force_flag_denied")

            # rm -rf on protected dir denied; scratch/smoke/tests exempt.
            d_rm = explain_decision(agy_cmd_payload("rm -rf artifacts/run_01", repo))
            self.assertEqual(d_rm.rule_id, "artifact.protected_dir_delete_denied")
            d_rm_ok = explain_decision(agy_cmd_payload("rm -rf artifacts/run_01_smoke", repo))
            self.assertEqual(d_rm_ok.action, "allow")

            # Inline python shutil.rmtree on protected dir denied.
            d_in_rm = explain_decision(
                agy_cmd_payload("python3 -c \"import shutil; shutil.rmtree('data/predictions')\"", repo)
            )
            self.assertEqual(d_in_rm.rule_id, "artifact.protected_dir_delete_denied")

            # shutil.rmtree inside finally: in non-tests .py edit denied; allowed in tests/.
            bad_py = "import shutil\ntry:\n    pass\nfinally:\n    shutil.rmtree('tmp_dir')\n"
            d_fin = explain_decision(agy_edit_payload(repo / "src" / "runner.py", bad_py, repo))
            self.assertEqual(d_fin.rule_id, "artifact.protected_dir_delete_denied")
            d_fin_test = explain_decision(agy_edit_payload(repo / "tests" / "test_runner.py", bad_py, repo))
            self.assertEqual(d_fin_test.action, "allow")

            # Direct shutil.rmtree targeting protected dir in non-tests .py edit denied.
            bad_direct = "import shutil\nshutil.rmtree('artifacts/stage1')\n"
            d_dir_edit = explain_decision(agy_edit_payload(repo / "scripts" / "clean.py", bad_direct, repo))
            self.assertEqual(d_dir_edit.rule_id, "artifact.protected_dir_delete_denied")

    def test_inline_outcome_sweep_and_solo_loop_breaker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = make_governed_repo(tmp_dir / "repo", {"max_worker_unedited_probes": 3, "max_worker_solo_seconds": 600})
            now_dt = dt.datetime(2026, 11, 29, 15, 0, 0, tzinfo=dt.timezone.utc)

            # Inline loop over frozen_eval_metrics denied.
            sweep_cmd = "python3 -c \"for alpha in [0.1, 0.2, 0.3]: print(eval_model(alpha, 'val_loss'))\""
            d_sw = explain_decision(agy_cmd_payload(sweep_cmd, repo), now=now_dt)
            self.assertEqual(d_sw.rule_id, "budget.inline_outcome_sweep_denied")

            # Tagged with # outcome-freeze-benchmark: allowed (rewritten with newline export).
            tagged_cmd = "# outcome-freeze-benchmark: baseline\n" + sweep_cmd
            d_tag = explain_decision(agy_cmd_payload(tagged_cmd, repo), now=now_dt)
            self.assertEqual(d_tag.rule_id, "env.required_injected")
            self.assertTrue(d_tag.wire_response["overwrite"]["CommandLine"].startswith("export "))
            self.assertIn("\n# outcome-freeze-benchmark:", d_tag.wire_response["overwrite"]["CommandLine"])

            # Solo-loop breaker on Antigravity worker transcript (3 consecutive unedited probes).
            agy_tr = tmp_dir / "agy_worker.jsonl"
            t_start = (now_dt - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            rows: list[dict[str, Any]] = [
                {
                    "step_index": 0,
                    "type": "SYSTEM_MESSAGE",
                    "created_at": t_start,
                    "content": "[swarm] @worker-1 diagnose error",
                },
            ]
            for idx in range(3):
                rows.append(
                    {
                        "type": "PLANNER_RESPONSE",
                        "created_at": t_start,
                        "toolCalls": [{"name": "run_command", "args": {"CommandLine": f"python3 -c 'print({idx})'"}}],
                    }
                )
            agy_tr.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            d_loop = explain_decision(
                agy_cmd_payload("python3 -c 'print(99)'", repo, transcript_path=str(agy_tr)),
                now=now_dt,
            )
            self.assertEqual(d_loop.rule_id, "solo_loop.circuit_breaker")

            # Verification command (pytest) is exempt from solo-loop breaker.
            d_ver = explain_decision(
                agy_cmd_payload("pytest -q", repo, transcript_path=str(agy_tr)),
                now=now_dt,
            )
            self.assertEqual(d_ver.rule_id, "env.required_injected")

            # Claude Code sidechain worker transcript: edit resets unedited_probes, time cap triggers.
            cc_tr = tmp_dir / "cc_worker.jsonl"
            t_old = (now_dt - dt.timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
            cc_rows = [
                {
                    "type": "user",
                    "isSidechain": True,
                    "timestamp": t_old,
                    "content": "recorded on the board @worker-cc run check",
                },
                {
                    "type": "assistant",
                    "timestamp": t_old,
                    "message": {
                        "content": [
                            {"type": "tool_use", "name": "Bash", "input": {"command": "python3 probe.py"}},
                            {"type": "tool_use", "name": "Edit", "input": {"file_path": "src/a.py"}},
                            {"type": "tool_use", "name": "Bash", "input": {"command": "python3 probe.py"}},
                            {"type": "tool_use", "name": "Bash", "input": {"command": "python3 probe.py"}},
                        ]
                    },
                },
            ]
            cc_tr.write_text("\n".join(json.dumps(r) for r in cc_rows) + "\n", encoding="utf-8")
            d_time = explain_decision(
                cc_cmd_payload("python3 probe.py", repo, transcript_path=str(cc_tr)),
                now=now_dt,
            )
            self.assertEqual(d_time.rule_id, "solo_loop.circuit_breaker")

    def test_required_env_injection_single_heredoc_and_compound(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(Path(tmp) / "repo")

            # Single-clause heredoc receives inline KEY=VAL prefix (not export &&).
            heredoc_cmd = "python3 - <<'EOF'\nimport os\nprint(os.environ['OMP_NUM_THREADS'])\nEOF"
            d_hd = explain_decision(agy_cmd_payload(heredoc_cmd, repo))
            self.assertEqual(d_hd.rule_id, "env.required_injected")
            rewritten_hd = d_hd.wire_response["overwrite"]["CommandLine"]
            self.assertTrue(rewritten_hd.startswith("OMP_NUM_THREADS=1 "))
            self.assertNotIn("export ", rewritten_hd)

            # Compound command receives `export ... &&`.
            comp_cmd = "cd sub && python3 -c 'print(1)'"
            d_cp = explain_decision(agy_cmd_payload(comp_cmd, repo))
            self.assertEqual(d_cp.rule_id, "env.required_injected")
            self.assertTrue(d_cp.wire_response["overwrite"]["CommandLine"].startswith("export OMP_NUM_THREADS=1 "))
            self.assertIn(" && cd sub && ", d_cp.wire_response["overwrite"]["CommandLine"])

            # Non-Python command is untouched.
            d_ls = explain_decision(agy_cmd_payload("ls -la", repo))
            self.assertEqual(d_ls.action, "allow")
            self.assertNotIn("overwrite", d_ls.wire_response)

    def test_protected_dir_rm_root_dot_symlinks_outside_and_dotdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = make_governed_repo(tmp_dir / "repo")
            (repo / "artifacts" / "run1").mkdir(parents=True)
            (repo / ".github" / "workflows").mkdir(parents=True)
            outside = tmp_dir / "other" / "artifacts"
            outside.mkdir(parents=True)

            bad_rms = [
                "rm -rf .",
                "rm -rf ./",
                f"rm -rf {repo}",
                f"rm -rf {repo.resolve()}",
            ]
            symlink_root = tmp_dir / "repo_link"
            try:
                symlink_root.symlink_to(repo, target_is_directory=True)
            except OSError:
                pass
            else:
                bad_rms.extend([f"rm -rf {symlink_root}/artifacts/run1", f"rm -rf {symlink_root}"])

            for bad_rm in bad_rms:
                d = explain_decision(agy_cmd_payload(bad_rm, repo))
                self.assertEqual(d.rule_id, "artifact.protected_dir_delete_denied", bad_rm)

            win_style_repo = str(repo).replace("/", "\\")
            with mock.patch.dict(os.environ, {"EXECUTION_GOVERNOR_PLATFORM": "win32"}):
                for win_rm in (f"rm -rf {win_style_repo}", r"rm -rf .\artifacts\run1"):
                    d_win = explain_decision(agy_cmd_payload(win_rm, repo))
                    self.assertEqual(d_win.rule_id, "artifact.protected_dir_delete_denied", win_rm)

            # Strictly outside repo (../other/artifacts) and .github/ are allowed.
            for ok_rm in (
                "rm -rf ../other/artifacts",
                "rm -rf .github/workflows",
                "rm -rf artifacts/_smoke",
            ):
                d = explain_decision(agy_cmd_payload(ok_rm, repo))
                self.assertEqual(d.action, "allow", ok_rm)

    def test_solo_loop_large_transcript_and_few_probes_time_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = make_governed_repo(
                tmp_dir / "repo",
                {"max_worker_unedited_probes": 10, "max_worker_solo_seconds": 600},
            )
            now_dt = dt.datetime(2026, 11, 29, 16, 0, 0, tzinfo=dt.timezone.utc)
            t_old = (now_dt - dt.timedelta(minutes=25)).strftime("%Y-%m-%dT%H:%M:%SZ")

            # Transcript > 256 KiB where initial @worker message lives only in head_text and < 3 probes ran.
            big_tr = tmp_dir / "large_worker.jsonl"
            lines: list[str] = [
                json.dumps(
                    {
                        "step_index": 0,
                        "type": "SYSTEM_MESSAGE",
                        "created_at": t_old,
                        "content": "[swarm] @worker-1 run task",
                    }
                )
            ]
            filler = "x" * 1024
            for i in range(320):
                lines.append(
                    json.dumps(
                        {
                            "type": "TOOL_RESULT",
                            "created_at": t_old,
                            "content": f"step {i}: {filler}",
                        }
                    )
                )
            lines.append(
                json.dumps(
                    {
                        "type": "PLANNER_RESPONSE",
                        "created_at": t_old,
                        "toolCalls": [
                            {
                                "name": "run_command",
                                "args": {"CommandLine": "execution-governor reserve run p1 -- python3 probe.py"},
                            }
                        ],
                    }
                )
            )
            big_tr.write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.assertGreater(big_tr.stat().st_size, 262_144)

            # Fires with < 3 probes and wrapped `reserve run` / `uv run --no-sync` commands!
            for next_cmd in (
                "python3 probe.py",
                "execution-governor reserve run p2 -- python3 probe.py",
                "uv run --no-sync python3 probe.py",
            ):
                d = explain_decision(
                    agy_cmd_payload(next_cmd, repo, transcript_path=str(big_tr)),
                    now=now_dt,
                )
                self.assertEqual(d.rule_id, "solo_loop.circuit_breaker", next_cmd)

    def test_solo_loop_root_prompt_protection_and_worker_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = make_governed_repo(
                tmp_dir / "repo",
                {"max_worker_unedited_probes": 2, "max_worker_solo_seconds": 600},
            )
            now_dt = dt.datetime(2026, 11, 29, 16, 0, 0, tzinfo=dt.timezone.utc)
            t_old = (now_dt - dt.timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")

            probe_rows = [
                {
                    "type": "PLANNER_RESPONSE",
                    "created_at": t_old,
                    "toolCalls": [{"name": "run_command", "args": {"CommandLine": f"python3 -c 'print({i})'"}}],
                }
                for i in range(4)
            ]

            # 1. Antigravity root USER_INPUT quoting swarm markers is NEVER misclassified as a worker.
            root_agy = tmp_dir / "root_agy.jsonl"
            root_agy_rows: list[dict[str, Any]] = [
                {
                    "step_index": 0,
                    "type": "USER_INPUT",
                    "created_at": t_old,
                    "content": "Inspect [swarm] @coordinator and post_message logs please",
                },
                *probe_rows,
            ]
            root_agy.write_text("\n".join(json.dumps(r) for r in root_agy_rows) + "\n", encoding="utf-8")
            d_root_agy = explain_decision(
                agy_cmd_payload("python3 -c 'print(9)'", repo, transcript_path=str(root_agy)),
                now=now_dt,
            )
            self.assertNotEqual(d_root_agy.rule_id, "solo_loop.circuit_breaker")

            # 2. source == USER_EXPLICIT on line 0 is NEVER misclassified as a worker.
            explicit_tr = tmp_dir / "explicit.jsonl"
            explicit_rows: list[dict[str, Any]] = [
                {
                    "step_index": 0,
                    "type": "SYSTEM_MESSAGE",
                    "source": "USER_EXPLICIT",
                    "created_at": t_old,
                    "content": "[swarm] @worker-1 debug",
                },
                *probe_rows,
            ]
            explicit_tr.write_text("\n".join(json.dumps(r) for r in explicit_rows) + "\n", encoding="utf-8")
            d_exp = explain_decision(
                agy_cmd_payload("python3 -c 'print(9)'", repo, transcript_path=str(explicit_tr)),
                now=now_dt,
            )
            self.assertNotEqual(d_exp.rule_id, "solo_loop.circuit_breaker")

            # 3. Non-sidechain Claude root `user` row without <swarm_worker> is NEVER misclassified.
            root_cc = tmp_dir / "root_cc.jsonl"
            root_cc_rows: list[dict[str, Any]] = [
                {
                    "type": "user",
                    "isSidechain": False,
                    "timestamp": t_old,
                    "content": "Check recorded on the board @worker-1 and SendMessage behavior",
                },
                {
                    "type": "assistant",
                    "timestamp": t_old,
                    "message": {
                        "content": [
                            {"type": "tool_use", "name": "Bash", "input": {"command": "python3 probe.py"}},
                            {"type": "tool_use", "name": "Bash", "input": {"command": "python3 probe.py"}},
                            {"type": "tool_use", "name": "Bash", "input": {"command": "python3 probe.py"}},
                        ]
                    },
                },
            ]
            root_cc.write_text("\n".join(json.dumps(r) for r in root_cc_rows) + "\n", encoding="utf-8")
            d_root_cc = explain_decision(
                cc_cmd_payload("python3 probe.py", repo, transcript_path=str(root_cc)),
                now=now_dt,
            )
            self.assertNotEqual(d_root_cc.rule_id, "solo_loop.circuit_breaker")

            # 4. step_index == 0 SYSTEM_MESSAGE worker (even without swarm marker text) IS enforced.
            sys_worker = tmp_dir / "sys_worker.jsonl"
            sys_worker_rows: list[dict[str, Any]] = [
                {"step_index": 0, "type": "SYSTEM_MESSAGE", "created_at": t_old, "content": "Assigned task."},
                *probe_rows,
            ]
            sys_worker.write_text("\n".join(json.dumps(r) for r in sys_worker_rows) + "\n", encoding="utf-8")
            d_sys = explain_decision(
                agy_cmd_payload("python3 -c 'print(9)'", repo, transcript_path=str(sys_worker)),
                now=now_dt,
            )
            self.assertEqual(d_sys.rule_id, "solo_loop.circuit_breaker")

            # 5. Claude isSidechain == True worker (even without swarm marker text) IS enforced.
            sidechain_cc = tmp_dir / "sidechain_cc.jsonl"
            sidechain_rows: list[dict[str, Any]] = [
                {"type": "user", "isSidechain": True, "timestamp": t_old, "content": "Inspect build."},
                root_cc_rows[1],
            ]
            sidechain_cc.write_text(
                "\n".join(json.dumps(r) for r in sidechain_rows) + "\n", encoding="utf-8"
            )
            d_sc = explain_decision(
                cc_cmd_payload("python3 probe.py", repo, transcript_path=str(sidechain_cc)),
                now=now_dt,
            )
            self.assertEqual(d_sc.rule_id, "solo_loop.circuit_breaker")

    def test_unredirected_heavy_stdout_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_off = make_governed_repo(Path(tmp) / "repo_off")
            cfg_off = discover_harness_config(cwd=str(repo_off))
            assert cfg_off is not None
            self.assertIsNone(check_unredirected_heavy_stdout("python3 train_stage.py --units 1", cfg_off))

            repo = make_governed_repo(Path(tmp) / "repo_on", {"require_heavy_log_redirect": True})
            cfg = discover_harness_config(cwd=str(repo))
            assert cfg is not None

            # Unredirected heavy commands are denied (including stderr-only redirect and quoted '>').
            for bad_cmd in (
                "python3 train_stage.py --units 4",
                "python3 train_stage.py --units 4 2>&1",
                "python3 train_stage.py --units 4 2> err.log",
                "python3 train_stage.py --expr 'x > 1'",
                "echo start > boot.log && python3 train_stage.py --units 4",
                "uv run -q python3 train_stage.py --units 4",
            ):
                d_bad = explain_decision(agy_cmd_payload(bad_cmd, repo))
                self.assertEqual(d_bad.rule_id, "heavy_cmd.unredirected_stdout", bad_cmd)

            # Redirected stdout (>, >>, 1>, &>, | tee) and quiet flags (-q, --quiet) pass stdout guard.
            for ok_cmd in (
                "python3 train_stage.py --units 4 > run.log 2>&1",
                "python3 train_stage.py --units 4 >> run.log",
                "python3 train_stage.py --units 4 1> run.log",
                "python3 train_stage.py --units 4 &> run.log",
                "python3 train_stage.py --units 4 2>&1 | tee run.log",
                "python3 train_stage.py --units 4 -q",
                "python3 train_stage.py --units 4 --quiet",
                "python3 helper_script.py --units 4",
            ):
                self.assertIsNone(check_unredirected_heavy_stdout(ok_cmd, cfg), ok_cmd)

    def test_worktree_port_isolation_env_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            main_repo = make_governed_repo(
                tmp_dir / "main_repo",
                {"isolate_worktree_ports": True},
            )
            wt_a = make_linked_worktree(main_repo, tmp_dir / "wt_alpha")
            wt_b = make_linked_worktree(main_repo, tmp_dir / "wt_beta")
            wt_off = make_linked_worktree(
                main_repo,
                tmp_dir / "wt_disabled",
                {"isolate_worktree_ports": False},
            )

            cfg_main = discover_harness_config(cwd=str(main_repo))
            cfg_a = discover_harness_config(cwd=str(wt_a))
            cfg_b = discover_harness_config(cwd=str(wt_b))
            cfg_off = discover_harness_config(cwd=str(wt_off))
            assert cfg_main is not None and cfg_a is not None and cfg_b is not None and cfg_off is not None

            # Main repo (.git directory) and isolate_worktree_ports=False do not inject worktree vars.
            self.assertIsNone(inject_required_env("docker compose up -d", cfg_main))
            self.assertIsNone(inject_required_env("docker compose up -d", cfg_off))
            main_py = inject_required_env("python3 app.py", cfg_main)
            assert main_py is not None
            self.assertNotIn("COMPOSE_PROJECT_NAME=", main_py)
            self.assertNotIn("GOVERNOR_WORKTREE_PORT_OFFSET=", main_py)

            # Linked worktree deterministically derives COMPOSE_PROJECT_NAME and port offset 1000..8999.
            expected_digest_a = hashlib.sha256(str(wt_a.resolve()).encode("utf-8")).hexdigest()
            expected_proj_a = f"wt_{expected_digest_a[:8]}"
            expected_off_a = 1000 + (int(expected_digest_a[:8], 16) % 8000)
            self.assertGreaterEqual(expected_off_a, 1000)
            self.assertLessEqual(expected_off_a, 8999)

            dc_a = inject_required_env("docker compose up -d", cfg_a)
            assert dc_a is not None
            self.assertIn(f"COMPOSE_PROJECT_NAME={expected_proj_a}", dc_a)
            self.assertIn(f"GOVERNOR_WORKTREE_PORT_OFFSET={expected_off_a}", dc_a)
            self.assertNotIn("OMP_NUM_THREADS=", dc_a)

            # Distinct linked worktrees get distinct deterministic identifiers.
            dc_b = inject_required_env("docker compose up -d", cfg_b)
            assert dc_b is not None
            m_a = re.search(r"COMPOSE_PROJECT_NAME=(wt_[0-9a-f]{8})", dc_a)
            m_b = re.search(r"COMPOSE_PROJECT_NAME=(wt_[0-9a-f]{8})", dc_b)
            self.assertIsNotNone(m_a)
            self.assertIsNotNone(m_b)
            assert m_a is not None and m_b is not None
            self.assertNotEqual(m_a.group(1), m_b.group(1))

            # Python command in linked worktree gets both required_env and worktree isolation vars.
            d_py = explain_decision(agy_cmd_payload("python3 server.py", wt_a))
            self.assertEqual(d_py.rule_id, "env.required_injected")
            rw = d_py.wire_response["overwrite"]["CommandLine"]
            self.assertIn("OMP_NUM_THREADS=1", rw)
            self.assertIn(f"COMPOSE_PROJECT_NAME={expected_proj_a}", rw)
            self.assertIn(f"GOVERNOR_WORKTREE_PORT_OFFSET={expected_off_a}", rw)

            # Already-present assignments are preserved without duplication.
            already = "COMPOSE_PROJECT_NAME=custom GOVERNOR_WORKTREE_PORT_OFFSET=2500 docker compose up"
            self.assertIsNone(inject_required_env(already, cfg_a))

    def test_heavy_script_globs_and_require_lease_for_heavy_commands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / ".agents").mkdir(parents=True)
            (repo / ".agents/harness.json").write_text(
                json.dumps(
                    {
                        "heavy_script_globs": ["pipelines/**/run_*.py"],
                        "require_lease_for_heavy_commands": True,
                        "require_heavy_log_redirect": True,
                    }
                ),
                encoding="utf-8",
            )

            # Unleased heavy glob match is denied
            d_unleased = explain_decision(
                agy_cmd_payload("python3 pipelines/vnext/run_stage_11.py > run.log 2>&1", repo)
            )
            self.assertEqual(d_unleased.action, "deny")
            self.assertEqual(d_unleased.rule_id, "lease.unleased_heavy_command_denied")

            # Unleased with [allow-unleased] passes lease gate (and checks redirect)
            d_override = explain_decision(
                {
                    **agy_cmd_payload("python3 pipelines/vnext/run_stage_11.py > run.log 2>&1", repo),
                    "lastUserInput": "[allow-unleased] run quick check",
                }
            )
            self.assertNotEqual(d_override.rule_id, "lease.unleased_heavy_command_denied")

            # Leased heavy command without redirect still hits stdout redirect guard
            d_noredir = explain_decision(
                agy_cmd_payload(
                    "execution-governor reserve run stage11 -- python3 pipelines/vnext/run_stage_11.py",
                    repo,
                )
            )
            self.assertEqual(d_noredir.action, "deny")
            self.assertEqual(d_noredir.rule_id, "heavy_cmd.unredirected_stdout")

            # Leased + redirected heavy command clears both lease and redirect gates
            d_ok = explain_decision(
                agy_cmd_payload(
                    "execution-governor reserve run stage11 -- python3 pipelines/vnext/run_stage_11.py > run.log 2>&1",
                    repo,
                )
            )
            self.assertNotIn(
                d_ok.rule_id,
                ("lease.unleased_heavy_command_denied", "heavy_cmd.unredirected_stdout"),
            )

    def test_extract_executed_entrypoints_wrappers_and_lease_exclusions(self) -> None:
        # Wrapper unwrapping: env -S, time, nice, timeout, nohup, setsid, stdbuf, caffeinate, uv run,
        # reserve run (.exe, *heavy_reservation.py, -- before script), subshell -c, outer grouping.
        eps_wrapped = extract_executed_entrypoints(
            "time -p env -u PYTHONPATH -C /tmp nice -n 5 timeout -k 5s 120 "
            "nohup setsid stdbuf -oL caffeinate -dims "
            "uv run --offline --no-sync --with numpy python3 -u -X utf8 pipelines/run_fit.py --epochs 3"
        )
        self.assertEqual(len(eps_wrapped), 1)
        self.assertEqual(eps_wrapped[0].script_entrypoint, "pipelines/run_fit.py")
        self.assertTrue(eps_wrapped[0].used_uv_run)
        self.assertFalse(eps_wrapped[0].is_excluded)

        eps_res_exe = extract_executed_entrypoints(
            "execution-governor.exe reserve run job1 -- python3 -m pipelines.run_fit --arg 1"
        )
        self.assertEqual(len(eps_res_exe), 1)
        self.assertTrue(eps_res_exe[0].used_reserve_run)
        self.assertEqual(eps_res_exe[0].module_entrypoint, "pipelines.run_fit")

        eps_custom_res = extract_executed_entrypoints(
            "python3 -u -X utf8 -- tools/custom_heavy_reservation.py run job2 -- ./pipelines/run_fit.py"
        )
        self.assertEqual(len(eps_custom_res), 1)
        self.assertTrue(eps_custom_res[0].used_reserve_run)
        self.assertEqual(eps_custom_res[0].script_entrypoint, "./pipelines/run_fit.py")

        eps_nested_sh = extract_executed_entrypoints(
            'execution-governor reserve run job3 -- bash -c "sh -c \'python3 pipelines/run_fit.py\'"'
        )
        self.assertEqual(len(eps_nested_sh), 1)
        self.assertTrue(eps_nested_sh[0].used_reserve_run)
        self.assertEqual(eps_nested_sh[0].script_entrypoint, "pipelines/run_fit.py")

        eps_grouped = extract_executed_entrypoints(
            "{ env -S 'FOO=1 python3 pipelines/run_fit.py'; }"
        )
        self.assertEqual(len(eps_grouped), 1)
        self.assertEqual(eps_grouped[0].script_entrypoint, "pipelines/run_fit.py")

        # command -v/-V is lookup (excluded + passive), whereas `command python3 ...` executes.
        eps_lookup = extract_executed_entrypoints("command -v pipelines/run_fit.py")
        self.assertEqual(len(eps_lookup), 1)
        self.assertTrue(eps_lookup[0].is_excluded)
        self.assertTrue(eps_lookup[0].is_passive)
        eps_cmd_exec = extract_executed_entrypoints("command -p python3 pipelines/run_fit.py")
        self.assertEqual(eps_cmd_exec[0].script_entrypoint, "pipelines/run_fit.py")
        self.assertFalse(eps_cmd_exec[0].is_excluded)

        # uvx version-pinned tool and non-heavy modules are excluded.
        self.assertTrue(is_excluded_non_heavy_command("uvx --offline ruff@0.9 check pipelines/run_fit.py"))
        self.assertTrue(is_excluded_non_heavy_command("uv run -m pytest tests/test_fit.py"))
        self.assertTrue(is_excluded_non_heavy_command("git add pipelines/run_fit.py && git status"))
        self.assertFalse(is_excluded_non_heavy_command("git status && python3 pipelines/run_fit.py"))
        self.assertFalse(is_excluded_non_heavy_command("python3 -c 'pass'"))

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / ".agents").mkdir(parents=True)
            (repo / ".agents" / "harness.json").write_text(
                json.dumps(
                    {
                        "heavy_script_globs": ["pipelines/**/run_*.py"],
                        "require_lease_for_heavy_commands": True,
                        "require_heavy_log_redirect": True,
                    }
                ),
                encoding="utf-8",
            )

            # Passive/excluded commands referencing heavy glob never hit lease or redirect gates.
            for safe_cmd in (
                "git commit -m 'pipelines/vnext/run_stage_11.py'",
                "ruff check pipelines/vnext/run_stage_11.py",
                "uvx --offline ruff check pipelines/vnext/run_stage_11.py",
                "python3 -m py_compile pipelines/vnext/run_stage_11.py",
                "cat pipelines/vnext/run_stage_11.py",
                "python3 scripts/inspect.py --target pipelines/vnext/run_stage_11.py",
            ):
                d_safe = explain_decision(agy_cmd_payload(safe_cmd, repo))
                self.assertNotIn(
                    d_safe.rule_id,
                    ("lease.unleased_heavy_command_denied", "heavy_cmd.unredirected_stdout"),
                    safe_cmd,
                )

            # Wrapped unleased heavy invocations are denied.
            for unleased in (
                "env FOO=1 timeout 60 uv run python3 -u -X utf8 pipelines/vnext/run_stage_11.py > run.log 2>&1",
                'bash -c "python3 pipelines/vnext/run_stage_11.py" > run.log 2>&1',
                "python3 -m pipelines.vnext.run_stage_11 > run.log 2>&1",
                "./pipelines/vnext/run_stage_11.py > run.log 2>&1",
            ):
                d_deny = explain_decision(agy_cmd_payload(unleased, repo))
                self.assertEqual(d_deny.rule_id, "lease.unleased_heavy_command_denied", unleased)

            # Wrapped leased + redirected heavy commands pass both gates.
            for leased_ok in (
                "env FOO=1 timeout 60 execution-governor reserve run s11 -- python3 pipelines/vnext/run_stage_11.py > run.log 2>&1",
                'execution-governor reserve run s11 -- bash -c "python3 pipelines/vnext/run_stage_11.py" | tee run.log',
            ):
                d_ok = explain_decision(agy_cmd_payload(leased_ok, repo))
                self.assertNotIn(
                    d_ok.rule_id,
                    ("lease.unleased_heavy_command_denied", "heavy_cmd.unredirected_stdout"),
                    leased_ok,
                )

            # Detached background nohup guard remains intact.
            d_bg = explain_decision(agy_cmd_payload("nohup python3 work.py &", repo))
            self.assertEqual(d_bg.rule_id, "shell.detached_background_denied")


if __name__ == "__main__":
    unittest.main()
