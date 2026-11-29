#!/usr/bin/env python3
"""Latency benchmark suite for Execution Governor (warm decide() paths + cold hook subprocess)."""
from __future__ import annotations

import argparse
import datetime as dt
import gc
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
HOOK_PATH = REPO_ROOT / "hooks" / "governor_hook.py"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from execution_governor.adapters import decide  # noqa: E402
from execution_governor.preflight import compute_tree_digest  # noqa: E402


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def _summarize(label: str, samples_ms: list[float], count: int) -> dict[str, Any]:
    s = sorted(samples_ms)
    total_s = sum(s) / 1000.0
    ops_per_sec = (count / total_s) if total_s > 0 else 0.0
    return {
        "label": label,
        "iterations": count,
        "p50_ms": _percentile(s, 50.0),
        "p95_ms": _percentile(s, 95.0),
        "p99_ms": _percentile(s, 99.0),
        "ops_per_sec": ops_per_sec,
    }


def run_benchmarks(warm_iterations: int = 1800, cold_iterations: int = 15) -> list[dict[str, Any]]:
    """Run 6 warm in-process workloads and cold subprocess invocations of `hooks/governor_hook.py`."""
    now_dt = dt.datetime(2026, 11, 29, 14, 0, 0, tzinfo=dt.timezone.utc)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        unconfigured_repo = tmp_dir / "unconfigured"
        (unconfigured_repo / ".git").mkdir(parents=True)

        governed_repo = tmp_dir / "governed"
        (governed_repo / ".git").mkdir(parents=True)
        (governed_repo / ".agents" / "state").mkdir(parents=True)
        (governed_repo / "src").mkdir(parents=True)
        for idx in range(12):
            (governed_repo / "src" / f"module_{idx:02d}.py").write_text(
                f"def step_{idx}(x: float) -> float:\n    return x * {idx + 1}.0\n",
                encoding="utf-8",
            )

        harness_cfg = {
            "authorized_cores": 4,
            "heavy_command_patterns": [r"\btrain_stage\.py\b"],
            "preflight_command": "execution-governor stamp-preflight -- pytest -q",
            "preflight_receipt": ".agents/state/preflight_receipt.json",
            "watched_source_globs": ["src/**/*.py"],
            "protected_output_dirs": ["artifacts"],
            "frozen_eval_metrics": ["val_loss", "brier_score"],
            "required_env": {
                "OMP_NUM_THREADS": "1",
                "OPENBLAS_NUM_THREADS": "1",
                "POLARS_MAX_THREADS": "1",
                "PYTHONHASHSEED": "0",
            },
        }
        (governed_repo / ".agents" / "harness.json").write_text(
            json.dumps(harness_cfg, indent=2), encoding="utf-8"
        )

        digest = compute_tree_digest(governed_repo, ["src/**/*.py"])
        (governed_repo / ".agents" / "state" / "preflight_receipt.json").write_text(
            json.dumps(
                {
                    "status": "PASS",
                    "passed": True,
                    "tree_digest": digest,
                    "timestamp": "2026-11-29T13:55:00Z",
                    "timestamp_epoch": (now_dt - dt.timedelta(minutes=5)).timestamp(),
                }
            ),
            encoding="utf-8",
        )
        (governed_repo / ".agents" / "state" / "roadmap_clock.json").write_text(
            json.dumps(
                {
                    "campaign_id": "bench_campaign",
                    "started_at_utc": "2026-11-29T10:00:00Z",
                    "started_at_iso": "2026-11-29T10:00:00Z",
                    "original_eta_utc": "2026-11-29T13:00:00Z",
                    "original_eta_iso": "2026-11-29T13:00:00Z",
                    "original_budget_minutes": 180,
                    "active": True,
                }
            ),
            encoding="utf-8",
        )

        lease_dir = tmp_dir / "leases"
        lease_dir.mkdir(parents=True)

        workloads: list[tuple[str, dict[str, Any]]] = [
            (
                "PreToolUse: warm no-op (absent `.agents/harness.json`)",
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(unconfigured_repo),
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "git status --short"},
                    },
                },
            ),
            (
                "PreToolUse: universal shell hang guard (`python3` REPL block)",
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(unconfigured_repo),
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "python3"},
                    },
                },
            ),
            (
                "PreToolUse: `required_env` rewrite (Antigravity `overwrite`)",
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(governed_repo),
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "python3 -m unittest discover -s tests -q"},
                    },
                },
            ),
            (
                "PreToolUse: `required_env` rewrite (Claude Code `updatedInput`)",
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(governed_repo),
                    "tool_name": "Bash",
                    "tool_input": {"command": "pytest -q tests/test_core.py"},
                },
            ),
            (
                "PreToolUse: SHA-256 tree-digest preflight check (12 `.py` files)",
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(governed_repo),
                    "toolCall": {
                        "name": "run_command",
                        "args": {
                            "CommandLine": (
                                "OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 "
                                "POLARS_MAX_THREADS=1 PYTHONHASHSEED=0 "
                                "python3 train_stage.py --units 1"
                            )
                        },
                    },
                },
            ),
            (
                "Stop: Dual-ETA slip check + uncovered-process scan",
                {
                    "hookEventName": "Stop",
                    "cwd": str(governed_repo),
                    "lastAssistantMessage": (
                        "Original target was 2026-11-29T13:00:00Z; cumulative slip is +1h 00m; "
                        "live ETA is 2026-11-29T14:30:00Z."
                    ),
                },
            ),
        ]

        results: list[dict[str, Any]] = []
        per_workload = max(1, warm_iterations // len(workloads))
        remainder = warm_iterations - per_workload * len(workloads)

        # Warmup pass
        for _, payload in workloads:
            decide(payload, now=now_dt, lease_dir=lease_dir, procs=[])

        all_warm_samples: list[float] = []
        for idx, (label, payload) in enumerate(workloads):
            iters = per_workload + (1 if idx < remainder else 0)
            samples_ms: list[float] = []
            gc_was_enabled = gc.isenabled()
            gc.collect()
            gc.disable()
            try:
                for _ in range(iters):
                    t0 = time.perf_counter()
                    decide(payload, now=now_dt, lease_dir=lease_dir, procs=[])
                    samples_ms.append((time.perf_counter() - t0) * 1000.0)
            finally:
                if gc_was_enabled:
                    gc.enable()
            all_warm_samples.extend(samples_ms)
            results.append(_summarize(label, samples_ms, iters))

        results.append(
            _summarize(
                "**Aggregate warm in-process (`decide()`)**",
                all_warm_samples,
                len(all_warm_samples),
            )
        )

        # Cold hook subprocess benchmark
        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").is_file() else sys.executable
        sub_payload = json.dumps(workloads[0][1])
        clean_env: dict[str, str] = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "EXECUTION_GOVERNOR_LEASE_DIR": str(lease_dir),
        }
        for win_key in ("SYSTEMROOT", "SystemRoot", "COMSPEC", "WINDIR", "TEMP", "TMP"):
            if win_key in os.environ:
                clean_env[win_key] = os.environ[win_key]

        cold_samples_ms: list[float] = []
        for _ in range(cold_iterations):
            t0 = time.perf_counter()
            proc = subprocess.run(
                [py_bin, str(HOOK_PATH)],
                input=sub_payload,
                text=True,
                capture_output=True,
                env=clean_env,
                check=True,
            )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if not proc.stdout.strip():
                raise RuntimeError("Empty hook stdout during cold benchmark")
            cold_samples_ms.append(dt_ms)

        results.append(
            _summarize(
                f"Cold hook subprocess (`{Path(py_bin).name} ./hooks/governor_hook.py`)",
                cold_samples_ms,
                cold_iterations,
            )
        )
        return results


def format_markdown_table(results: list[dict[str, Any]]) -> str:
    """Format benchmark rows into a GitHub-Flavored Markdown table."""
    lines = [
        "| Workload | Iterations | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | LLM Tokens |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in results:
        lines.append(
            f"| {row['label']} | {row['iterations']:,} | {row['p50_ms']:.3f} | "
            f"{row['p95_ms']:.3f} | {row['p99_ms']:.3f} | {row['ops_per_sec']:,.0f} | 0 |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark Execution Governor latency.")
    parser.add_argument("--warm-iterations", type=int, default=1800, help="Total warm decide() iterations.")
    parser.add_argument("--cold-iterations", type=int, default=15, help="Cold hook subprocess runs.")
    parser.add_argument(
        "--assert-p50-ms",
        type=float,
        default=None,
        help="Fail if any warm workload p50 exceeds this threshold (ms).",
    )
    parser.add_argument(
        "--assert-p99-ms",
        type=float,
        default=None,
        help="Fail if any warm workload p99 exceeds this threshold (ms).",
    )
    args = parser.parse_args(argv)

    results = run_benchmarks(
        warm_iterations=args.warm_iterations,
        cold_iterations=args.cold_iterations,
    )
    print(f"Environment: Python {platform.python_version()} on {platform.system()} {platform.machine()}")
    print()
    print(format_markdown_table(results))

    warm_rows = [r for r in results if not r["label"].startswith("Cold hook subprocess")]
    if args.assert_p50_ms is not None:
        worst_p50 = max(warm_rows, key=lambda r: r["p50_ms"])
        if worst_p50["p50_ms"] > args.assert_p50_ms:
            print(
                f"\nFAIL: '{worst_p50['label']}' warm p50={worst_p50['p50_ms']:.3f} ms "
                f"exceeded --assert-p50-ms {args.assert_p50_ms:.3f} ms",
                file=sys.stderr,
            )
            return 1
        print(
            f"\nPASS: max warm p50={worst_p50['p50_ms']:.3f} ms <= {args.assert_p50_ms:.3f} ms "
            f"(worst workload: {worst_p50['label']})"
        )

    if args.assert_p99_ms is not None:
        worst_p99 = max(warm_rows, key=lambda r: r["p99_ms"])
        if worst_p99["p99_ms"] > args.assert_p99_ms:
            print(
                f"\nFAIL: '{worst_p99['label']}' warm p99={worst_p99['p99_ms']:.3f} ms "
                f"exceeded --assert-p99-ms {args.assert_p99_ms:.3f} ms",
                file=sys.stderr,
            )
            return 1
        print(
            f"\nPASS: max warm p99={worst_p99['p99_ms']:.3f} ms <= {args.assert_p99_ms:.3f} ms "
            f"(worst workload: {worst_p99['label']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
