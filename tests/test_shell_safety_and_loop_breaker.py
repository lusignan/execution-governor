"""Tests for universal shell hang guards, artifact protection, outcome sweeps, solo-loop breaker, and env injection."""
from __future__ import annotations

import datetime as dt
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from tests.helpers import agy_cmd_payload, agy_edit_payload, cc_cmd_payload, make_governed_repo

# isort: split
from execution_governor.adapters import explain_decision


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

            # Solo-loop breaker on Antigravity transcript (3 consecutive unedited probes).
            agy_tr = tmp_dir / "agy_worker.jsonl"
            t_start = (now_dt - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            rows: list[dict[str, Any]] = [
                {"type": "USER_INPUT", "created_at": t_start, "content": "[swarm] @worker-1 diagnose error"},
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

            # Claude Code transcript: edit resets unedited_probes, but time cap triggers solo_loop.
            cc_tr = tmp_dir / "cc_worker.jsonl"
            t_old = (now_dt - dt.timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
            cc_rows = [
                {"type": "user", "timestamp": t_old, "content": "recorded on the board @worker-cc run check"},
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
                json.dumps({"type": "USER_INPUT", "created_at": t_old, "content": "[swarm] @worker-1 run task"})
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


if __name__ == "__main__":
    unittest.main()
