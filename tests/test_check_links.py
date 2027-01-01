"""Tests for the relative Markdown link checker used in release validation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts import check_links


class CheckLinksTests(unittest.TestCase):
    def test_valid_links_and_ignored_targets_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")
            (root / "README.md").write_text(
                "# Title\n\n"
                "[Guide](docs/guide.md) and [section](docs/guide.md#intro).\n"
                "[External](https://example.invalid/page) [Anchor](#title).\n"
                "See [docs](docs/) and ![image](docs/guide.md).\n\n"
                "```markdown\n[Fake](missing-inside-fence.md)\n```\n\n"
                "Inline `[fake](missing-inline.md)` is ignored too.\n",
                encoding="utf-8",
            )
            self.assertEqual(check_links.check(root), [])

    def test_missing_and_escaping_links_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text(
                "# Title\n\n"
                "[Missing](docs/missing.md)\n"
                "[Escape](../outside.md)\n",
                encoding="utf-8",
            )
            problems = check_links.check(root)
            self.assertEqual(len(problems), 2, problems)
            joined = "\n".join(problems)
            self.assertIn("missing link target: docs/missing.md", joined)
            self.assertIn("link escapes repository: ../outside.md", joined)

    def test_glob_and_template_placeholders_are_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text(
                "[Template](docs/{{name}}.md) and [Glob](docs/*.md)\n",
                encoding="utf-8",
            )
            self.assertEqual(check_links.check(root), [])


if __name__ == "__main__":
    unittest.main()
