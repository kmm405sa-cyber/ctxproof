"""Tests for the shared rule Context: repository snapshot, caching and safe reads."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ctxproof import context as context_module
from ctxproof.config import Config
from ctxproof.context import Context
from ctxproof.model import ChangeSet, FileChange, Line
from tests.helpers import GitRepo


class ContextTests(unittest.TestCase):
    def setUp(self) -> None:
        self._repo = GitRepo(
            {
                "src/app.py": "def run():\r\n    return 1\r\n",
                "tests/test_app.py": "def test_run():\n    assert True\n",
                "docs/guide.md": "# Guide\n",
                "docs/old.md": "# Old\n",
                "CHANGELOG.md": "# Changes\n",
                "vendor/lib.py": "x = 1\n",
            }
        )
        self.addCleanup(self._repo.cleanup)
        self.repo = self._repo
        self.repo.write_bytes("assets/data.bin", b"\x00\x01\x02binary")
        self.changes = ChangeSet(
            files=[
                FileChange(path="src/app.py", status="modified", added=[Line(2, "    return 2")]),
                FileChange(
                    path="src/new.py",
                    status="renamed",
                    old_path="src/old.py",
                    added=[],
                ),
            ],
            mode="worktree",
            label="working tree vs HEAD",
        )
        self.context = Context(
            self.repo.root,
            self.changes,
            Config(exclude=("vendor/*",)),
        )

    def test_change_helpers(self) -> None:
        self.assertEqual(len(self.context.changed_files), 2)
        self.assertEqual(
            self.context.changed_paths(),
            {"src/app.py", "src/new.py", "src/old.py"},
        )
        self.assertTrue(self.context.is_changed("src/old.py"))
        self.assertFalse(self.context.is_changed("README.md"))

    def test_repository_snapshot_and_case_exact_lookup(self) -> None:
        files = self.context.repo_files()
        self.assertIn("src/app.py", files)
        self.assertIn("assets/data.bin", files)
        self.assertEqual(files, self.context.repo_files())
        self.assertEqual(self.context.repo_file_set(), frozenset(files))
        dirs = self.context.repo_dirs()
        for expected in ("", "src", "docs", "tests", "assets", "vendor"):
            self.assertIn(expected, dirs)
        self.assertTrue(self.context.path_exists("src/app.py"))
        self.assertTrue(self.context.path_exists("src"))
        self.assertTrue(self.context.path_exists("src/"))
        self.assertFalse(self.context.path_exists("SRC/APP.PY"))
        self.assertFalse(self.context.path_exists("src/missing.py"))

    def test_doc_and_code_file_selection(self) -> None:
        docs = self.context.doc_files()
        self.assertIn("README.md", docs)
        self.assertIn("docs/guide.md", docs)
        self.assertNotIn("CHANGELOG.md", docs)  # historical docs are skipped
        self.assertTrue(all(path.endswith(".md") for path in docs))
        code = self.context.code_files()
        self.assertIn("src/app.py", code)
        self.assertIn("tests/test_app.py", code)
        self.assertNotIn("vendor/lib.py", code)  # excluded by config

    def test_read_text_and_read_lines(self) -> None:
        self.assertEqual(self.context.read_text("src/app.py"), "def run():\r\n    return 1\r\n")
        self.assertEqual(
            self.context.read_lines("src/app.py"),
            [(1, "def run():"), (2, "    return 1")],
        )
        self.assertIsNone(self.context.read_text("assets/data.bin"))
        self.assertIsNone(self.context.read_text("missing.txt"))
        self.assertEqual(self.context.read_lines("missing.txt"), [])
        self.assertEqual(self.context.read_lines("docs/guide.md"), [(1, "# Guide")])

    def test_read_text_blocks_traversal_and_oversized_files(self) -> None:
        outside = Path(self.repo.root).parent / "ctxproof-context-outside.txt"
        outside.write_text("outside", encoding="utf-8")
        try:
            self.assertIsNone(self.context.read_text("../" + outside.name))
        finally:
            outside.unlink(missing_ok=True)
        with mock.patch.object(context_module, "MAX_TEXT_BYTES", 7):
            fresh = Context(self.repo.root, self.changes, Config())
            self.assertIsNone(fresh.read_text("docs/guide.md"))  # 8 bytes > 7
            self.assertEqual(fresh.read_text("docs/old.md"), "# Old\n")  # 6 bytes <= 7


if __name__ == "__main__":
    unittest.main()
