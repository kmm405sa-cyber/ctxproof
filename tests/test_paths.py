"""Tests for path classification and repository containment helpers."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from ctxproof.paths import (
    is_code_path,
    is_doc_path,
    is_dunder_module,
    is_excluded,
    is_historical_doc,
    is_test_path,
    posix,
    repo_path,
    suffix,
)


class ClassificationTests(unittest.TestCase):
    def test_suffix_and_posix(self) -> None:
        self.assertEqual(suffix("SRC\\App.PY"), ".py")
        self.assertEqual(suffix("Makefile"), "")
        self.assertEqual(posix("a\\b\\c.py"), "a/b/c.py")

    def test_doc_code_and_test_paths(self) -> None:
        self.assertTrue(is_doc_path("docs/readme.MD"))
        self.assertTrue(is_doc_path("notes.rst"))
        self.assertFalse(is_doc_path("src/app.py"))
        self.assertTrue(is_code_path("src/app.PY"))
        self.assertFalse(is_code_path("config.yaml"))
        self.assertTrue(is_test_path("tests/test_app.py"))
        self.assertTrue(is_test_path("src/orders.spec.ts"))
        self.assertTrue(is_test_path("spec/models/user_spec.rb"))
        self.assertFalse(is_test_path("src/contest.py"))
        self.assertTrue(is_dunder_module("pkg/__init__.py"))
        self.assertFalse(is_dunder_module("pkg/init.py"))

    def test_historical_docs(self) -> None:
        self.assertTrue(is_historical_doc("CHANGELOG.md"))
        self.assertTrue(is_historical_doc("docs/MIGRATION-v2.md"))
        self.assertFalse(is_historical_doc("README.md"))

    def test_exclude_globs(self) -> None:
        patterns = ("dist/*", "*.min.js", "vendor/**")
        self.assertTrue(is_excluded("dist/bundle.js", patterns))
        self.assertTrue(is_excluded("web/app.min.js", patterns))
        self.assertTrue(is_excluded("vendor/lib/x.py", patterns))
        self.assertFalse(is_excluded("src/app.py", patterns))


class RepoPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ctxproof-paths-")
        self.base = Path(self._tmp.name)
        self.root = self.base / "repo"
        (self.root / "src").mkdir(parents=True)
        (self.root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_accepts_contained_relative_paths(self) -> None:
        resolved = repo_path(self.root, "src/app.py")
        self.assertIsNotNone(resolved)
        self.assertEqual(Path(resolved).name, "app.py")
        self.assertEqual(Path(resolved).parent.name, "src")

    def test_rejects_absolute_traversal_and_invalid_paths(self) -> None:
        outside = self.base / "secret.txt"
        outside.write_text("secret", encoding="utf-8")
        for rel in (
            "",
            ".",
            "../secret.txt",
            "src/../../secret.txt",
            "/etc/passwd",
            "C:/Windows/win.ini",
            "src/\x00bad",
        ):
            with self.subTest(rel=rel):
                self.assertIsNone(repo_path(self.root, rel))

    def test_rejects_symlink_pointer_outside_repository(self) -> None:
        outside = self.base / "outside.txt"
        outside.write_text("outside data", encoding="utf-8")
        link = self.root / "src" / "link.txt"
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            raise unittest.SkipTest("symlink creation is not permitted on this platform")
        self.assertIsNone(repo_path(self.root, "src/link.txt"))

    def test_accepts_symlink_pointing_inside_repository(self) -> None:
        link = self.root / "src" / "alias.py"
        try:
            os.symlink(self.root / "src" / "app.py", link)
        except (OSError, NotImplementedError):
            raise unittest.SkipTest("symlink creation is not permitted on this platform")
        resolved = repo_path(self.root, "src/alias.py")
        self.assertIsNotNone(resolved)
        self.assertEqual(Path(resolved).name, "app.py")


if __name__ == "__main__":
    unittest.main()
