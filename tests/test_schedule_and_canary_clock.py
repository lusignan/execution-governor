"""Tests for immutable Dual-ETA roadmap clock, canary wall ceilings, and swarm budgets."""
from __future__ import annotations

import datetime as dt
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from tests.helpers import (
    agy_cmd_payload,
    agy_edit_payload,
    cc_cmd_payload,
    make_governed_repo,
    make_linked_worktree,
)

# isort: split
from execution_governor.adapters import decide, explain_decision
from execution_governor.cli import main
from execution_governor.preflight import compute_tree_digest
from execution_governor.schedule import (
    read_ratchet_state,
    read_roadmap_clock,
    record_ratchet_outcome,
    reset_roadmap_clock,
)


class TestScheduleAndCanaryClock(unittest.TestCase):
    def test_roadmap_clock_immutable_and_explicit_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(Path(tmp) / "repo")
            t0 = dt.datetime(2026, 11, 29, 10, 0, 0, tzinfo=dt.timezone.utc)

            spec_v1 = "# Stage Spec\nOriginal Target: 2026-11-29T12:00:00Z\n"
            decide(
                agy_edit_payload(repo / "stage_spec.md", spec_v1, repo, event="PostToolUse"),
                now=t0,
            )
            clk1 = read_roadmap_clock(repo)
            self.assertIsNotNone(clk1)
            assert clk1 is not None
            self.assertEqual(clk1["original_eta_utc"], "2026-11-29T12:00:00Z")
            self.assertEqual(clk1["original_eta_iso"], "2026-11-29T12:00:00Z")

            # Subsequent spec edit does not overwrite original_eta_utc.
            spec_v2 = "# Stage Spec\nOriginal Target: 2026-11-29T18:00:00Z\n"
            decide(
                agy_edit_payload(repo / "stage_spec.md", spec_v2, repo, event="PostToolUse"),
                now=t0 + dt.timedelta(minutes=30),
            )
            clk2 = read_roadmap_clock(repo)
            assert clk2 is not None
            self.assertEqual(clk2["original_eta_utc"], "2026-11-29T12:00:00Z")

            # Explicit [reset-roadmap-clock] resets original target.
            decide(
                agy_edit_payload(
                    repo / "stage_spec.md",
                    spec_v2,
                    repo,
                    event="PostToolUse",
                    last_user_input="[reset-roadmap-clock] start phase 2",
                ),
                now=t0 + dt.timedelta(minutes=45),
            )
            clk3 = read_roadmap_clock(repo)
            assert clk3 is not None
            self.assertEqual(clk3["original_eta_utc"], "2026-11-29T18:00:00Z")

    def test_unmeasured_spec_table_gate_and_backtick_exemption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(Path(tmp) / "repo")

            bad_md = (
                "## Timing Budget\n\n"
                "| Stage | Wall Time | Peak RSS |\n"
                "|---|---|---|\n"
                "| train | ESTIMATE | TBD |\n"
            )
            d_bad = explain_decision(agy_edit_payload(repo / "plan.md", bad_md, repo))
            self.assertEqual(d_bad.rule_id, "schedule.unmeasured_estimate_denied")

            # Backticked tokens inside table cells are stripped and pass cleanly.
            backtick_md = (
                "## Timing Budget\n\n"
                "| Rule | Blocked Token |\n"
                "|---|---|\n"
                "| spec | `ESTIMATE`, `TBD`, `MISSING` |\n"
            )
            d_bt = explain_decision(agy_edit_payload(repo / "docs.mdx", backtick_md, repo))
            self.assertEqual(d_bt.action, "allow")

            # tests/ path and [allow-unmeasured-spec] override pass cleanly.
            d_test = explain_decision(agy_edit_payload(repo / "tests" / "fixture.md", bad_md, repo))
            self.assertEqual(d_test.action, "allow")
            d_override = explain_decision(
                agy_edit_payload(repo / "plan.md", bad_md, repo, last_user_input="[allow-unmeasured-spec]")
            )
            self.assertEqual(d_override.action, "allow")

    def test_stop_unreported_slip_negation_and_transcript_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(Path(tmp) / "repo")
            reset_roadmap_clock(
                repo,
                original_eta_utc="2026-11-29T12:00:00Z",
                now_dt=dt.datetime(2026, 11, 29, 10, 0, 0, tzinfo=dt.timezone.utc),
            )
            before_eta = dt.datetime(2026, 11, 29, 11, 30, 0, tzinfo=dt.timezone.utc)
            after_eta = dt.datetime(2026, 11, 29, 12, 10, 0, tzinfo=dt.timezone.utc)

            # Before deadline -> allowed.
            self.assertEqual(
                decide(
                    {"hookEventName": "Stop", "cwd": str(repo), "lastAssistantMessage": "We are on track."},
                    now=before_eta,
                    procs=[],
                ),
                {},
            )

            # Past deadline: unnegated "on track" or bare ETA without original+slip -> blocked.
            for msg in (
                "Everything is on track.",
                "We remain on schedule to wrap up soon.",
                "Updated ETA is 13:00Z.",
            ):
                d = explain_decision(
                    {"hookEventName": "Stop", "cwd": str(repo), "lastAssistantMessage": msg},
                    now=after_eta,
                    procs=[],
                )
                self.assertEqual(d.rule_id, "schedule.unreported_slip_denied", msg)

            # Past deadline: negated "not on track" / "no longer on schedule" without bare ETA -> allowed.
            for msg in (
                "We are not on track because of a build failure.",
                "This run is no longer on schedule; pausing for review.",
            ):
                self.assertEqual(
                    decide(
                        {"hookEventName": "Stop", "cwd": str(repo), "lastAssistantMessage": msg},
                        now=after_eta,
                        procs=[],
                    ),
                    {},
                    msg,
                )

            # Past deadline: explicitly citing both "original" and "slip" -> allowed.
            honest = (
                "Original target was 2026-11-29T12:00:00Z; cumulative slip is +0h 10m; "
                "live measured ETA is 2026-11-29T12:45:00Z."
            )
            self.assertEqual(
                decide(
                    {"hookEventName": "Stop", "cwd": str(repo), "lastAssistantMessage": honest},
                    now=after_eta,
                    procs=[],
                ),
                {},
            )

            # Transcript tail fallback for Claude Code `assistant` rows.
            cc_tr = Path(tmp) / "cc_transcript.jsonl"
            cc_tr.write_text(
                json.dumps(
                    {
                        "type": "assistant",
                        "message": {"content": [{"type": "text", "text": "Live ETA is 12:50Z."}]},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            d_tr = explain_decision(
                {"hook_event_name": "Stop", "cwd": str(repo), "transcript_path": str(cc_tr)},
                now=after_eta,
                procs=[],
            )
            self.assertEqual(d_tr.rule_id, "schedule.unreported_slip_denied")
            self.assertEqual(d_tr.wire_response.get("decision"), "block")

    def test_canary_receipt_wall_ceiling_and_swarm_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = make_governed_repo(tmp_dir / "repo", {"authorized_cores": 4, "max_stage_wall_minutes": 10})
            (repo / "src").mkdir()
            (repo / "src" / "m.py").write_text("x = 1\n", encoding="utf-8")

            t0 = dt.datetime(2026, 11, 29, 10, 0, 0, tzinfo=dt.timezone.utc)
            # Stamp fresh green preflight so preflight gate passes.
            digest = compute_tree_digest(repo, ["src/**/*.py", "configs/**/*.toml"])
            (repo / ".agents" / "state" / "preflight_receipt.json").write_text(
                json.dumps({"status": "PASS", "passed": True, "tree_digest": digest, "timestamp_epoch": t0.timestamp()}),
                encoding="utf-8",
            )

            canary_cmd = (
                "OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 POLARS_MAX_THREADS=1 PYTHONHASHSEED=0 "
                "python3 train_stage.py --units 1"
            )
            # PreToolUse records inflight, PostToolUse records 300s/unit canary receipt.
            decide(agy_cmd_payload(canary_cmd, repo, call_id="c1"), now=t0)
            decide(
                agy_cmd_payload(canary_cmd, repo, event="PostToolUse", call_id="c1", extra={"exitCode": 0}),
                now=t0 + dt.timedelta(seconds=300),
            )

            # 16 units at 300s/unit across 4 cores = 1200s = 20 min > 10 min ceiling -> denied.
            sweep_cmd = (
                "OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 POLARS_MAX_THREADS=1 PYTHONHASHSEED=0 "
                "python3 train_stage.py --units 16"
            )
            d_wall = explain_decision(agy_cmd_payload(sweep_cmd, repo), now=t0 + dt.timedelta(seconds=310))
            self.assertEqual(d_wall.rule_id, "schedule.wall_ceiling_denied")

            # [allow-long-stage] overrides wall ceiling.
            d_long = explain_decision(
                agy_cmd_payload(sweep_cmd, repo, last_user_input="[allow-long-stage]"),
                now=t0 + dt.timedelta(seconds=310),
            )
            self.assertEqual(d_long.action, "allow")

            # Swarm budget: projected finish exceeding compute_cutoff_epoch -> denied.
            cutoff_ts = (t0 + dt.timedelta(seconds=600)).timestamp()
            deadline_ts = (t0 + dt.timedelta(seconds=1200)).timestamp()
            (repo / ".agents" / "swarm_budget.json").write_text(
                json.dumps({"compute_cutoff_epoch": cutoff_ts, "hard_deadline_epoch": deadline_ts}),
                encoding="utf-8",
            )
            # 8 units * 300s / 4 cores = 600s; at t0+310s finish is t0+910s > cutoff(t0+600s).
            med_cmd = (
                "OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 POLARS_MAX_THREADS=1 PYTHONHASHSEED=0 "
                "python3 train_stage.py --units 8"
            )
            d_proj_cut = explain_decision(agy_cmd_payload(med_cmd, repo), now=t0 + dt.timedelta(seconds=310))
            self.assertEqual(d_proj_cut.rule_id, "budget.cutoff_exceeded")

            # Past hard_deadline_epoch: non-verification Python denied, pytest allowed (also in linked worktree).
            wt = make_linked_worktree(repo, tmp_dir / "wt_budget")
            after_deadline = t0 + dt.timedelta(seconds=1500)
            d_dead = explain_decision(cc_cmd_payload("python3 analyze.py", wt), now=after_deadline)
            self.assertEqual(d_dead.rule_id, "budget.cutoff_exceeded")

            d_verify = explain_decision(
                cc_cmd_payload(
                    "OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 POLARS_MAX_THREADS=1 PYTHONHASHSEED=0 pytest -q",
                    wt,
                ),
                now=after_deadline,
            )
            self.assertEqual(d_verify.action, "allow")

    def test_reserve_run_and_uv_run_unwrapping_across_schedule_and_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(
                Path(tmp) / "repo",
                {"authorized_cores": 4, "max_stage_wall_minutes": 10},
            )
            (repo / "src").mkdir()
            (repo / "src" / "m.py").write_text("x = 1\n", encoding="utf-8")
            t0 = dt.datetime(2026, 11, 29, 10, 0, 0, tzinfo=dt.timezone.utc)
            digest = compute_tree_digest(repo, ["src/**/*.py", "configs/**/*.toml"])
            (repo / ".agents" / "state" / "preflight_receipt.json").write_text(
                json.dumps({"status": "PASS", "passed": True, "tree_digest": digest, "timestamp_epoch": t0.timestamp()}),
                encoding="utf-8",
            )

            # Canary recorded via `execution-governor reserve run ... -- python3 train_stage.py --units 1`.
            env_prefix = "OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 POLARS_MAX_THREADS=1 PYTHONHASHSEED=0 "
            canary_res_cmd = (
                f"{env_prefix}execution-governor reserve run canary --cores 1 -- "
                "python3 train_stage.py --units 1"
            )
            decide(agy_cmd_payload(canary_res_cmd, repo, call_id="r1"), now=t0)
            decide(
                agy_cmd_payload(canary_res_cmd, repo, event="PostToolUse", call_id="r1", extra={"exitCode": 0}),
                now=t0 + dt.timedelta(seconds=300),
            )

            # Multi-unit run via `reserve run`, `python3 hooks/governor_hook.py reserve run`, and `uv run --no-sync`.
            for wrapped_sweep in (
                f"{env_prefix}execution-governor reserve run sweep --cores 4 -- python3 train_stage.py --units 16",
                f"{env_prefix}python3 hooks/governor_hook.py reserve run sweep -- python3 train_stage.py --units 16",
                f"{env_prefix}uv run --no-sync python3 train_stage.py --units 16",
            ):
                d_wall = explain_decision(agy_cmd_payload(wrapped_sweep, repo), now=t0 + dt.timedelta(seconds=310))
                self.assertEqual(d_wall.rule_id, "schedule.wall_ceiling_denied", wrapped_sweep)

            # Required env auto-injection triggers on `execution-governor reserve run ... -- python3 ...`.
            d_env = explain_decision(
                agy_cmd_payload("execution-governor reserve run job -- python3 small_job.py", repo),
                now=t0 + dt.timedelta(seconds=310),
            )
            self.assertEqual(d_env.rule_id, "env.required_injected")
            self.assertIn("OMP_NUM_THREADS=1", d_env.wire_response["overwrite"]["CommandLine"])

            # hard_deadline_epoch (without compute_cutoff_epoch) blocks `reserve run` and `uv run --no-sync`.
            (repo / ".agents" / "swarm_budget.json").write_text(
                json.dumps({"hard_deadline_epoch": (t0 + dt.timedelta(seconds=400)).timestamp()}),
                encoding="utf-8",
            )
            after_dl = t0 + dt.timedelta(seconds=500)
            for wrapped_post_dl in (
                "execution-governor reserve run job -- python3 small_job.py",
                "uv run --no-sync python3 small_job.py",
            ):
                d_dl = explain_decision(agy_cmd_payload(wrapped_post_dl, repo), now=after_dl)
                self.assertEqual(d_dl.rule_id, "budget.cutoff_exceeded", wrapped_post_dl)

    def test_ratchet_outcome_persistence_stall_breaker_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_governed_repo(Path(tmp) / "repo", {"max_ratchet_discards": 3})
            (repo / "src").mkdir()
            (repo / "src" / "m.py").write_text("x = 1\n", encoding="utf-8")
            t0 = dt.datetime(2026, 11, 29, 10, 0, 0, tzinfo=dt.timezone.utc)
            digest = compute_tree_digest(repo, ["src/**/*.py", "configs/**/*.toml"])
            (repo / ".agents" / "state" / "preflight_receipt.json").write_text(
                json.dumps(
                    {"status": "PASS", "passed": True, "tree_digest": digest, "timestamp_epoch": t0.timestamp()}
                ),
                encoding="utf-8",
            )

            heavy_cmd = (
                "OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 POLARS_MAX_THREADS=1 PYTHONHASHSEED=0 "
                "python3 train_stage.py --units 1"
            )

            with self.assertRaises(ValueError):
                record_ratchet_outcome(repo, "invalid-status")

            # Two discards (< ceiling 3) still permit heavy compute.
            s1 = record_ratchet_outcome(repo, "discard", metric=0.51, note="trial 1", now_dt=t0)
            s2 = record_ratchet_outcome(repo, "discard", metric=0.52, note="trial 2", now_dt=t0)
            self.assertEqual(s1["consecutive_discards"], 1)
            self.assertEqual(s2["consecutive_discards"], 2)
            self.assertEqual(explain_decision(agy_cmd_payload(heavy_cmd, repo), now=t0).action, "allow")

            # Third discard via CLI reaches ceiling (3) and triggers ratchet stall breaker.
            buf_cli = io.StringIO()
            with redirect_stdout(buf_cli):
                rc = main(
                    [
                        "record-ratchet",
                        "--status",
                        "discard",
                        "--metric",
                        "0.53",
                        "--note",
                        "trial 3",
                        "--cwd",
                        str(repo),
                    ]
                )
            self.assertEqual(rc, 0)
            cli_state = json.loads(buf_cli.getvalue())
            self.assertEqual(cli_state["consecutive_discards"], 3)
            self.assertEqual(cli_state["total_discards"], 3)

            persisted = read_ratchet_state(repo)
            self.assertIsNotNone(persisted)
            assert persisted is not None
            self.assertEqual(persisted["consecutive_discards"], 3)

            d_stall = explain_decision(agy_cmd_payload(heavy_cmd, repo), now=t0)
            self.assertEqual(d_stall.rule_id, "ratchet.stall_human_review_required")
            self.assertEqual(d_stall.wire_response.get("decision"), "deny")

            # Non-heavy commands remain allowed while ratchet is stalled.
            d_non_heavy = explain_decision(agy_cmd_payload("git status --short", repo), now=t0)
            self.assertEqual(d_non_heavy.action, "allow")

            # [allow-ratchet] overrides stall breaker for an authorized turn.
            d_override = explain_decision(
                agy_cmd_payload(heavy_cmd, repo, last_user_input="[allow-ratchet] try one more"),
                now=t0,
            )
            self.assertEqual(d_override.action, "allow")

            # Recording a `keep` resets consecutive_discards and unblocks heavy compute.
            kept = record_ratchet_outcome(repo, "keep", metric=0.41, note="new best", now_dt=t0)
            self.assertEqual(kept["consecutive_discards"], 0)
            self.assertEqual(kept["last_kept_metric"], 0.41)
            self.assertEqual(explain_decision(agy_cmd_payload(heavy_cmd, repo), now=t0).action, "allow")

            # Stall again, then unblock via `record-ratchet --status reset`.
            for idx in range(3):
                record_ratchet_outcome(repo, "discard", note=f"d{idx}", now_dt=t0)
            self.assertEqual(
                explain_decision(agy_cmd_payload(heavy_cmd, repo), now=t0).rule_id,
                "ratchet.stall_human_review_required",
            )
            buf_rst = io.StringIO()
            with redirect_stdout(buf_rst):
                rc_rst = main(["record-ratchet", "--status", "reset", "--note", "reviewed", "--cwd", str(repo)])
            self.assertEqual(rc_rst, 0)
            self.assertEqual(json.loads(buf_rst.getvalue())["consecutive_discards"], 0)
            self.assertEqual(explain_decision(agy_cmd_payload(heavy_cmd, repo), now=t0).action, "allow")


if __name__ == "__main__":
    unittest.main()
