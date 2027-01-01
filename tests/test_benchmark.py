"""Tests for the reproducible benchmark helper script."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ctxproof import __version__
from scripts import benchmark


class BenchmarkHelperTests(unittest.TestCase):
    def test_build_repository_creates_deterministic_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tiny"
            info = benchmark.build_repository(root, modules=3, changed=2)
            self.assertEqual(info["changed_files"], 3)
            self.assertEqual(info["tracked_files"], 11)
            modified = (root / "pkg" / "mod_000.py").read_text(encoding="utf-8")
            untouched = (root / "pkg" / "mod_002.py").read_text(encoding="utf-8")
            self.assertIn("def bench_marker", modified)
            self.assertNotIn("def bench_marker", untouched)
            self.assertTrue((root / ".ctxproof-contract.toml").is_file())
            self.assertIn(
                "Updated for 2 changed modules.",
                (root / "docs" / "guide.md").read_text(encoding="utf-8"),
            )

    def test_environment_reports_tool_version(self) -> None:
        env = benchmark._environment()
        self.assertEqual(env["ctxproof"], __version__)
        for key in ("python", "platform", "git", "cpu_count", "date_utc"):
            self.assertIn(key, env)
            self.assertTrue(env[key])


if __name__ == "__main__":
    unittest.main()
