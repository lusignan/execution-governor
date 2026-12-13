"""Tests for SHA-256 tree digest calculation, stamp-preflight, and dirty-tree PreToolUse gate."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import agy_cmd_payload, make_governed_repo

# isort: split
from execution_governor.adapters import explain_decision
from execution_governor.config import HarnessConfig, discover_harness_config
from execution_governor.preflight import compute_tree_digest, matches_heavy_command, stamp_preflight


class TestPreflightDigestGate(unittest.TestCase):
    def test_tree_digest_contract_and_pycache_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src" / "__pycache__").mkdir(parents=True)
            (root / "configs").mkdir(parents=True)
            f_a = root / "src" / "alpha.py"
            f_b = root / "configs" / "model.toml"
            f_cache = root / "src" / "__pycache__" / "alpha.cpython-312.pyc"
            f_a.write_bytes(b"def alpha():\n    return 1\n")
            f_b.write_bytes(b"lr = 0.01\n")
            f_cache.write_bytes(b"bytecode")

            digest = compute_tree_digest(root, ["src/**/*.py", "configs/**/*.toml"])

            # Verify exact byte-identical SHA-256 contract.
            expected = hashlib.sha256()
            for rel, content in sorted(
                [
                    ("configs/model.toml", b"lr = 0.01\n"),
                    ("src/alpha.py", b"def alpha():\n    return 1\n"),
                ]
            ):
                sha = hashlib.sha256(content).hexdigest()
                expected.update(f"{rel}\0{sha}\n".encode())
            self.assertEqual(digest, expected.hexdigest())

            # Modifying __pycache__ does not change digest; modifying source does.
            f_cache.write_bytes(b"different-bytecode")
            self.assertEqual(compute_tree_digest(root, ["src/**/*.py", "configs/**/*.toml"]), digest)

            f_a.write_bytes(b"def alpha():\n    return 2\n")
            self.assertNotEqual(compute_tree_digest(root, ["src/**/*.py", "configs/**/*.toml"]), digest)

    def test_stamp_preflight_and_dirty_tree_gate_transitions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(Path(tmp) / "repo")
            (repo / "src").mkdir()
            src_file = repo / "src" / "trainer.py"
            src_file.write_text("VALUE = 1\n", encoding="utf-8")

            cfg = discover_harness_config(cwd=str(repo))
            assert cfg is not None
            t0 = dt.datetime(2026, 11, 29, 12, 0, 0, tzinfo=dt.timezone.utc)
            heavy_cmd = (
                "OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 POLARS_MAX_THREADS=1 PYTHONHASHSEED=0 "
                "python3 train_stage.py --units 1"
            )

            # 1. Missing receipt -> denied.
            d_missing = explain_decision(agy_cmd_payload(heavy_cmd, repo), now=t0)
            self.assertEqual(d_missing.rule_id, "preflight.dirty_tree_denied")
            self.assertIn("Missing preflight receipt", d_missing.reason)

            # 2. Exemptions always pass even when dirty/missing.
            for exempt in (
                "python3 train_stage.py --help",
                "python3 train_stage.py --dry-check",
                "execution-governor stamp-preflight -- python3 -m unittest -q",
                "python3 -m unittest -q",
            ):
                d_ex = explain_decision(agy_cmd_payload(exempt, repo), now=t0)
                self.assertNotEqual(d_ex.rule_id, "preflight.dirty_tree_denied")

            # 3. Failing preflight stamps status=FAIL -> still denied.
            rc_fail, rec_fail = stamp_preflight(
                [sys.executable, "-c", "import sys; sys.exit(1)"],
                repo,
                cfg,
                now_dt=t0,
            )
            self.assertEqual(rc_fail, 1)
            self.assertEqual(rec_fail["status"], "FAIL")
            self.assertFalse(rec_fail["passed"])
            d_fail = explain_decision(agy_cmd_payload(heavy_cmd, repo), now=t0)
            self.assertEqual(d_fail.rule_id, "preflight.dirty_tree_denied")

            # 4. Passing preflight stamps green receipt -> allowed.
            rc_ok, rec_ok = stamp_preflight(
                [sys.executable, "-c", "print('green')"],
                repo,
                cfg,
                now_dt=t0,
            )
            self.assertEqual(rc_ok, 0)
            self.assertEqual(rec_ok["status"], "PASS")
            self.assertTrue(rec_ok["passed"])
            d_ok = explain_decision(agy_cmd_payload(heavy_cmd, repo), now=t0 + dt.timedelta(minutes=5))
            self.assertEqual(d_ok.action, "allow")

            # 5. Stale receipt (> preflight_max_age_seconds=3600) -> denied.
            d_stale = explain_decision(agy_cmd_payload(heavy_cmd, repo), now=t0 + dt.timedelta(hours=2))
            self.assertEqual(d_stale.rule_id, "preflight.dirty_tree_denied")
            self.assertIn("stale", d_stale.reason)

            # 6. Dirty source tree after green receipt -> denied.
            src_file.write_text("VALUE = 2\n", encoding="utf-8")
            d_dirty = explain_decision(agy_cmd_payload(heavy_cmd, repo), now=t0 + dt.timedelta(minutes=10))
            self.assertEqual(d_dirty.rule_id, "preflight.dirty_tree_denied")
            self.assertIn("Source tree changed", d_dirty.reason)

            # Verify receipt JSON schema fields.
            receipt_disk = json.loads(
                (repo / ".agents" / "state" / "preflight_receipt.json").read_text(encoding="utf-8")
            )
            for key in ("status", "passed", "tree_digest", "duration_sec", "peak_rss_mib", "timestamp_epoch"):
                self.assertIn(key, receipt_disk)

    def test_compound_command_exemption_bleed_through_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(Path(tmp) / "repo")
            (repo / "src").mkdir()
            (repo / "src" / "trainer.py").write_text("VALUE = 1\n", encoding="utf-8")
            t0 = dt.datetime(2026, 11, 29, 12, 0, 0, tzinfo=dt.timezone.utc)

            # Missing receipt: `-h`, `--help`, or `stamp-preflight` in another clause must NOT exempt heavy clause.
            for bypass_attempt in (
                "df -h /workspace && python3 train_stage.py --units 16",
                "python3 train_stage.py --help && python3 train_stage.py --units 16",
                "execution-governor stamp-preflight -- true && python3 train_stage.py --units 16",
                "python3 train_stage.py --dry-check ; python3 train_stage.py --units 16",
            ):
                d = explain_decision(agy_cmd_payload(bypass_attempt, repo), now=t0)
                self.assertEqual(d.rule_id, "preflight.dirty_tree_denied", bypass_attempt)

            # Exact configured preflight command and all-exempt compound help commands remain allowed.
            d_exact_pf = explain_decision(
                agy_cmd_payload("execution-governor stamp-preflight -- python3 -m unittest -q", repo),
                now=t0,
            )
            self.assertNotEqual(d_exact_pf.rule_id, "preflight.dirty_tree_denied")

            d_all_help = explain_decision(
                agy_cmd_payload("df -h /workspace && python3 train_stage.py --help", repo),
                now=t0,
            )
            self.assertNotEqual(d_all_help.rule_id, "preflight.dirty_tree_denied")

    def test_executed_entrypoint_only_heavy_glob_and_pattern_matching(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(
                Path(tmp) / "repo",
                {
                    "heavy_script_globs": ["pipelines/**/run_*.py", "src/pkg/heavy_*.py"],
                    "heavy_command_patterns": [r"\btrain_stage\.py\b"],
                },
            )
            (repo / "src").mkdir()
            (repo / "src" / "trainer.py").write_text("VALUE = 1\n", encoding="utf-8")
            cfg = discover_harness_config(cwd=str(repo))
            assert cfg is not None
            t0 = dt.datetime(2026, 11, 29, 12, 0, 0, tzinfo=dt.timezone.utc)

            heredoc_git = (
                "git commit -F - <<'EOF'\n"
                "Update pipelines/vnext/run_stage.py and train_stage.py\n"
                "EOF"
            )
            non_heavy_cmds = (
                "git add pipelines/vnext/run_stage.py",
                "git commit -m 'fix pipelines/vnext/run_stage.py and train_stage.py'",
                heredoc_git,
                "gh pr create --title 'pipelines/vnext/run_stage.py' --body 'train_stage.py'",
                "ls -la pipelines/vnext/run_stage.py",
                "stat pipelines/vnext/run_stage.py",
                "wc -l pipelines/vnext/run_stage.py",
                "rg run_stage pipelines/vnext/run_stage.py",
                "grep -n train_stage.py pipelines/vnext/run_stage.py",
                "egrep 'run_stage|train_stage.py' pipelines/vnext/run_stage.py",
                "fgrep train_stage.py pipelines/vnext/run_stage.py",
                "cat pipelines/vnext/run_stage.py",
                "head -n 20 pipelines/vnext/run_stage.py",
                "tail -n 20 pipelines/vnext/run_stage.py",
                "echo 'python3 pipelines/vnext/run_stage.py train_stage.py'",
                "printf '%s\\n' pipelines/vnext/run_stage.py train_stage.py",
                "command -v pipelines/vnext/run_stage.py",
                "command -V train_stage.py",
                "pytest tests/test_run_stage.py pipelines/vnext/run_stage.py",
                "py.test tests/test_train_stage.py",
                "python3 -m pytest pipelines/vnext/run_stage.py",
                "python3 -m unittest tests/test_train_stage.py",
                "python3 -m py_compile pipelines/vnext/run_stage.py train_stage.py",
                "python3 -m compileall pipelines/vnext/run_stage.py",
                "python3 -m mypy pipelines/vnext/run_stage.py",
                "python3 -m ruff check pipelines/vnext/run_stage.py",
                "mypy pipelines/vnext/run_stage.py train_stage.py",
                "ruff check pipelines/vnext/run_stage.py train_stage.py",
                "uvx --offline ruff check pipelines/vnext/run_stage.py train_stage.py",
                "uv tool run ruff check pipelines/vnext/run_stage.py",
                "ast-merge-gate pipelines/vnext/run_stage.py",
                "python3 -m ast_merge_gate --base main",
                "python3 scripts/helper.py --target pipelines/vnext/run_stage.py",
                "execution-governor record-ratchet --status keep --note 'pipelines/vnext/run_stage.py train_stage.py'",
                "execution-governor reserve status",
                "execution-governor stamp-preflight -- python3 -m unittest -q",
            )
            for safe_cmd in non_heavy_cmds:
                self.assertFalse(matches_heavy_command(safe_cmd, cfg), safe_cmd)
                d_safe = explain_decision(agy_cmd_payload(safe_cmd, repo), now=t0)
                self.assertNotEqual(d_safe.rule_id, "preflight.dirty_tree_denied", safe_cmd)

            # Explicit heavy_command_patterns still match excluded non-passive head tokens (e.g. pytest),
            # while passive inspection commands remain ignored.
            pytest_cfg = HarnessConfig(heavy_command_patterns=("pytest",))
            self.assertTrue(matches_heavy_command("pytest tests/test_a.py", pytest_cfg))
            self.assertTrue(matches_heavy_command("python3 -m pytest tests/test_a.py", pytest_cfg))
            self.assertFalse(matches_heavy_command("git commit -m 'run pytest'", pytest_cfg))

            # Positive wrapped execution suite (including macOS /var vs /private/var symlink resolution).
            abs_raw = str(repo / "pipelines" / "vnext" / "run_stage.py")
            abs_resolved = str(repo.resolve() / "pipelines" / "vnext" / "run_stage.py")
            heavy_cmds = (
                "python3 pipelines/vnext/run_stage.py --units 4",
                "python3 -u -X utf8 -P pipelines/vnext/run_stage.py --units 4",
                "pypy3 -u pipelines/vnext/run_stage.py",
                "python3 -- pipelines/vnext/run_stage.py --units 4",
                "env -i FOO=1 nice -n 5 timeout -k 5s 60 uv run --offline --no-sync python3 -u -X utf8 pipelines/vnext/run_stage.py",
                'env -S "FOO=1 python3 pipelines/vnext/run_stage.py" --units 2',
                "stdbuf -oL caffeinate -dims python3 pipelines/vnext/run_stage.py",
                "python3 -u -X utf8 -m pipelines.vnext.run_stage --units 4",
                "python3 -m pkg.heavy_eval --units 4",
                "uv run -m pipelines.vnext.run_stage --units 4",
                "uv run --module=pkg.heavy_eval --units 4",
                "uv run --script pipelines/vnext/run_stage.py --units 4",
                "./pipelines/vnext/run_stage.py --units 4",
                "execution-governor reserve run job -- python3 pipelines/vnext/run_stage.py | tee run.log",
                'bash -c "python3 pipelines/vnext/run_stage.py"',
                "(cd /tmp && python3 pipelines/vnext/run_stage.py)",
                f"python3 {abs_raw} --units 4",
                f"python3 {abs_resolved} --units 4",
            )
            for heavy_cmd in heavy_cmds:
                self.assertTrue(matches_heavy_command(heavy_cmd, cfg), heavy_cmd)
                d_heavy = explain_decision(agy_cmd_payload(heavy_cmd, repo), now=t0)
                self.assertEqual(d_heavy.rule_id, "preflight.dirty_tree_denied", heavy_cmd)


if __name__ == "__main__":
    unittest.main()
