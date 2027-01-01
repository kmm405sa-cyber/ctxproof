"""Tests for the language capability registry."""

from __future__ import annotations

import unittest

from ctxproof.languages import (
    LEVEL_AST,
    LEVEL_DOCUMENTATION,
    LEVEL_TEXT_PATTERN,
    LANGUAGES,
    analyze_changes,
    capability_matrix,
    support_for,
)
from ctxproof.model import ChangeSet, FileChange, Line


class LanguageRegistryTests(unittest.TestCase):
    def test_support_lookup(self) -> None:
        python = support_for("src/pkg/app.py")
        self.assertIsNotNone(python)
        self.assertEqual(python.language, "Python")
        self.assertEqual(python.level, LEVEL_AST)
        self.assertEqual(support_for("src/app.ts").level, LEVEL_TEXT_PATTERN)
        self.assertEqual(support_for("docs/guide.md").level, LEVEL_DOCUMENTATION)
        self.assertIsNone(support_for("data/records.parquet"))

    def test_capability_matrix_is_deterministic_and_honest(self) -> None:
        matrix = capability_matrix()
        self.assertEqual(len(matrix), len(LANGUAGES))
        self.assertEqual(matrix, capability_matrix())
        levels = {entry["level"] for entry in matrix}
        self.assertEqual(levels, {LEVEL_AST, LEVEL_TEXT_PATTERN, LEVEL_DOCUMENTATION})
        py = [entry for entry in matrix if entry["language"] == "Python"][0]
        self.assertEqual(py["extensions"], [".py"])
        self.assertIn("AST", py["notes"])
        js = [entry for entry in matrix if entry["language"] == "JavaScript"][0]
        self.assertIn("no AST", js["notes"])
        for entry in matrix:
            self.assertEqual(
                set(entry), {"language", "extensions", "level", "notes"}
            )
            self.assertTrue(entry["extensions"])
            self.assertTrue(entry["notes"])

    def test_analyze_changes_groups_languages_and_counts_unregistered(self) -> None:
        changes = ChangeSet(
            files=[
                FileChange(path="src/a.py", status="modified", added=[Line(1, "x = 1")]),
                FileChange(path="src/b.py", status="added", added=[Line(1, "y = 2")]),
                FileChange(path="web/app.ts", status="modified", added=[Line(1, "x")]),
                FileChange(path="data/config.toml", status="modified", added=[Line(1, "a=1")]),
                FileChange(path="old/gone.py", status="deleted", removed=[Line(1, "x = 1")]),
            ],
            mode="worktree",
            label="working tree vs HEAD",
        )
        summary = analyze_changes(changes)
        languages = {entry["language"]: entry for entry in summary["languages"]}
        self.assertEqual(languages["Python"]["files"], 2)
        self.assertEqual(languages["Python"]["level"], LEVEL_AST)
        self.assertEqual(languages["TypeScript"]["files"], 1)
        self.assertEqual(summary["unregistered_files"], 1)
        self.assertEqual(
            [entry["language"] for entry in summary["languages"]],
            sorted(languages),
        )


if __name__ == "__main__":
    unittest.main()
