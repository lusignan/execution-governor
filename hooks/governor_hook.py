#!/usr/bin/env python3
"""Cross-harness lifecycle hook entrypoint for Execution Governor."""
from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from execution_governor import (  # noqa: E402
    ALLOW_ANTIGRAVITY,
    ALLOW_EMPTY,
    GovernorDecision,
    HarnessConfig,
    LeaseRecord,
    SwarmBudget,
    compute_tree_digest,
    decide,
    detect_harness,
    discover_harness_config,
    explain_decision,
    main,
)

__all__ = [
    "ALLOW_ANTIGRAVITY",
    "ALLOW_EMPTY",
    "GovernorDecision",
    "HarnessConfig",
    "LeaseRecord",
    "SwarmBudget",
    "compute_tree_digest",
    "decide",
    "detect_harness",
    "discover_harness_config",
    "explain_decision",
    "main",
]

if __name__ == "__main__":
    raise SystemExit(main())
