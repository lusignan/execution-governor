"""Repository IP, path, formatting, SVG geometry, and 35-file layout firewall tests."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tests.helpers import REPO_ROOT

# isort: split
import execution_governor

EXPECTED_FILES: frozenset[str] = frozenset(
    {
        ".github/workflows/ci.yml",
        ".gitignore",
        "LICENSE",
        "README.md",
        "plugin.json",
        "hooks.json",
        "pyproject.toml",
        "assets/favicon.svg",
        "assets/logo.svg",
        "assets/opengraph.svg",
        "benchmarks/bench_governor.py",
        "docs/ARCHITECTURE.md",
        "examples/harness.example.json",
        "examples/swarm-budget.example.json",
        "hooks/governor_hook.py",
        "rules/AGENTS.md",
        "skills/governed-campaign/SKILL.md",
        "src/execution_governor/__init__.py",
        "src/execution_governor/__main__.py",
        "src/execution_governor/adapters.py",
        "src/execution_governor/broker.py",
        "src/execution_governor/cli.py",
        "src/execution_governor/config.py",
        "src/execution_governor/preflight.py",
        "src/execution_governor/py.typed",
        "src/execution_governor/schedule.py",
        "src/execution_governor/shell_safety.py",
        "tests/__init__.py",
        "tests/helpers.py",
        "tests/test_broker_and_rss_leases.py",
        "tests/test_cross_harness_adapters.py",
        "tests/test_preflight_digest_gate.py",
        "tests/test_repo_hygiene.py",
        "tests/test_schedule_and_canary_clock.py",
        "tests/test_shell_safety_and_loop_breaker.py",
    }
)

_FORBIDDEN_HEX_TOKENS: tuple[str, ...] = (
    "61706578",
    "702d61706578",
    "705f61706578",
    "6d6c62",
    "6d696c62",
    "7374617463617374",
    "70697463686572",
    "686974746572",
    "686f6d6572",
    "737472696b656f7574",
    "62756c6c70656e",
    "72656c6965766572",
    "70726f7370656374",
    "736b656e6573",
    "736f746f",
    "6c6f7476",
    "723738",
    "73373132",
    "73373133",
    "727375703130",
    "737461725f737572706c7573",
    "617474656d707433",
)

_IGNORED_DIR_PARTS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".venv",
        "venv",
        "build",
        "dist",
        ".agents",
    }
)


def _repo_files() -> list[Path]:
    try:
        proc = subprocess.run(
            ["git", "ls-files"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        tracked = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        if proc.returncode == 0 and tracked:
            return sorted(REPO_ROOT / rel for rel in tracked)
    except OSError:
        pass

    found: list[Path] = []
    for p in REPO_ROOT.rglob("*"):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(REPO_ROOT).parts
        if any(part in _IGNORED_DIR_PARTS or part.endswith(".egg-info") for part in rel_parts):
            continue
        if p.name == ".DS_Store" or p.suffix in (".pyc", ".pyo", ".tmp", ".swp"):
            continue
        found.append(p)
    return sorted(found)


class TestRepoHygiene(unittest.TestCase):
    def test_exact_35_file_layout(self) -> None:
        self.assertEqual(len(EXPECTED_FILES), 35)
        actual = {p.relative_to(REPO_ROOT).as_posix() for p in _repo_files()}
        self.assertEqual(actual, EXPECTED_FILES)

    def test_zero_forbidden_tokens_paths_and_unicode_dashes(self) -> None:
        forbidden_tokens = [bytes.fromhex(hx).decode("ascii") for hx in _FORBIDDEN_HEX_TOKENS]
        self.assertEqual(len(forbidden_tokens), 22)
        forbidden_paths = ["/" + "Users/", "/" + "home/"]
        em_dash = chr(0x2014)
        en_dash = chr(0x2013)

        for path in _repo_files():
            rel = path.relative_to(REPO_ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            low = text.lower()
            for tok in forbidden_tokens:
                self.assertNotIn(tok, low, f"Forbidden token found in {rel}")
            for p_lit in forbidden_paths:
                self.assertNotIn(p_lit, text, f"Machine path literal {p_lit!r} found in {rel}")
            self.assertNotIn(em_dash, text, f"Em-dash found in {rel}")
            self.assertNotIn(en_dash, text, f"En-dash found in {rel}")

    def test_svg_assets_valid_pure_geometry_and_palette(self) -> None:
        expected_svgs = {
            "assets/favicon.svg": ("32", "32", "0 0 32 32"),
            "assets/logo.svg": ("512", "512", "0 0 512 512"),
            "assets/opengraph.svg": ("1280", "640", "0 0 1280 640"),
        }
        allowed_tags = {"svg", "g", "rect", "circle", "path"}
        for rel, (w, h, vb) in expected_svgs.items():
            raw = (REPO_ROOT / rel).read_text(encoding="utf-8")
            root = ET.fromstring(raw)
            self.assertEqual(root.attrib.get("width"), w, rel)
            self.assertEqual(root.attrib.get("height"), h, rel)
            self.assertEqual(root.attrib.get("viewBox"), vb, rel)
            for color in ("#F6F7F2", "#1E292D", "#9FBBCD"):
                self.assertIn(color, raw, f"{rel} missing palette color {color}")
            for elem in root.iter():
                local = elem.tag.split("}", 1)[-1]
                self.assertNotIn(local, ("text", "tspan"), f"Disallowed <{local}> in {rel}")
                self.assertIn(local, allowed_tags, f"Unexpected SVG element <{local}> in {rel}")

    def test_python_future_annotations_and_hook_permissions(self) -> None:
        for path in _repo_files():
            if path.suffix != ".py":
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            self.assertIn("from __future__ import annotations", text, f"Missing future import in {rel}")

        hook = REPO_ROOT / "hooks" / "governor_hook.py"
        first_line = hook.read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(first_line, "#!/usr/bin/env python3")
        if sys.platform != "win32":
            self.assertTrue(os.access(hook, os.X_OK), "hooks/governor_hook.py must be executable")

    def test_readme_contains_mermaid_and_measured_benchmarks(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("```mermaid", readme)
        self.assertIn("| Workload | Iterations | p50 (ms) | p95 (ms) | p99 (ms) |", readme)
        self.assertNotIn("Pending measurement", readme)

    def test_plugin_and_hooks_json_antigravity_wire_schema(self) -> None:
        allowed_plugin_keys = {
            "name",
            "displayName",
            "version",
            "description",
            "author",
            "repository",
            "homepage",
            "logo",
            "suggestedPrompts",
            "disabled",
        }
        plugin_data = json.loads((REPO_ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertTrue(set(plugin_data.keys()).issubset(allowed_plugin_keys))
        self.assertEqual(plugin_data["name"], "execution-governor")
        self.assertEqual(plugin_data["displayName"], "Execution Governor")
        self.assertEqual(len(plugin_data["suggestedPrompts"]), 3)
        self.assertTrue((REPO_ROOT / plugin_data["logo"]).is_file())

        hooks_data = json.loads((REPO_ROOT / "hooks.json").read_text(encoding="utf-8"))
        self.assertEqual(list(hooks_data.keys()), ["execution-governor"])
        spec = hooks_data["execution-governor"]

        for event in ("PreToolUse", "PostToolUse"):
            entries = spec[event]
            self.assertIsInstance(entries, list)
            self.assertGreaterEqual(len(entries), 1)
            for entry in entries:
                self.assertIn("matcher", entry)
                self.assertIn("hooks", entry)

        for event in ("PreInvocation", "Stop"):
            entries = spec[event]
            self.assertIsInstance(entries, list)
            self.assertGreaterEqual(len(entries), 1)
            for entry in entries:
                self.assertEqual(entry["type"], "command")
                self.assertEqual(entry["command"], "python3 ./hooks/governor_hook.py")
                self.assertNotIn("matcher", entry)
                self.assertNotIn("hooks", entry)

    def test_version_sync_and_public_exports(self) -> None:
        pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pyproject_text)
        self.assertIsNotNone(match, "pyproject.toml must declare version")
        assert match is not None
        pyproject_version = match.group(1)

        plugin_data = json.loads((REPO_ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(pyproject_version, "0.2.3")
        self.assertEqual(plugin_data["version"], pyproject_version)
        self.assertEqual(execution_governor.__version__, pyproject_version)

        for sym in (
            "DEFAULT_GUARD_MODE",
            "DRY_RUN_EXEMPT_FLAGS",
            "GUARD_MODES",
            "NON_HEAVY_ENTRYPOINT_BINARIES",
            "NON_HEAVY_PYTHON_MODULES",
            "PASSIVE_INSPECTION_BINARIES",
            "SegmentEntrypoint",
            "check_campaign_probe_loop_breaker",
            "extract_executed_entrypoints",
            "has_human_probe_clearance",
            "has_turn_probe_bypass_token",
            "is_dry_run_exempt_command",
            "is_excluded_non_heavy_command",
            "last_lease_summary_path",
            "probe_loop_state_path",
            "read_last_lease_summary",
            "read_probe_loop_state",
            "record_campaign_probe_run",
            "record_post_tool_probe_run",
            "record_post_tool_source_edit_reset",
            "reset_probe_loop_state",
            "resolve_effective_human_turn_input",
        ):
            self.assertIn(sym, execution_governor.__all__)
            self.assertTrue(hasattr(execution_governor, sym), sym)


if __name__ == "__main__":
    unittest.main()
