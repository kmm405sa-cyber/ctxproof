"""Tests for DOC001-DOC005 documentation drift rules."""

from __future__ import annotations

import unittest

from tests.helpers import GitRepo, by_rule


class DocumentationRuleTests(unittest.TestCase):
    def test_doc001_flags_broken_relative_link_in_changed_markdown(self) -> None:
        with GitRepo() as repo:
            repo.write(
                "README.md",
                "# Test Repository\n\n"
                "See the [guide](docs/guide.md).\n"
                "See [missing](docs/missing.md).\n",
            )
            findings = by_rule(repo.scan(), "DOC001")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "README.md")
            self.assertEqual(findings[0].line, 4)
            self.assertIn("docs/missing.md", findings[0].message)

    def test_doc001_ignores_external_anchors_and_fenced_code(self) -> None:
        with GitRepo() as repo:
            repo.write(
                "README.md",
                "# Test Repository\n\n"
                "[guide](docs/guide.md) [site](https://example.com) [top](#top)\n"
                "![logo](docs/guide.md)\n"
                "[dir](docs/)\n"
                "```markdown\n"
                "[broken](does/not/exist.md)\n"
                "```\n"
                "Inline `[broken](nope.md)` is code.\n",
            )
            self.assertEqual(by_rule(repo.scan(), "DOC001"), [])

    def test_doc001_is_case_sensitive_like_github(self) -> None:
        with GitRepo({"Docs/Extra.md": "# Extra\n"}) as repo:
            repo.write(
                "README.md",
                "# Test Repository\n\n"
                "See the [guide](docs/guide.md) and [extra](docs/extra.md).\n",
            )
            findings = by_rule(repo.scan(), "DOC001")
            self.assertEqual(len(findings), 1)
            self.assertIn("docs/extra.md", findings[0].message)

    def test_doc001_reference_style_links_and_escapes(self) -> None:
        with GitRepo() as repo:
            repo.write(
                "README.md",
                "# Test Repository\n\n"
                "[guide][g]\n\n"
                "[g]: docs/guide.md\n"
                "[escape](../outside.md)\n",
            )
            findings = by_rule(repo.scan(), "DOC001")
            self.assertEqual(len(findings), 1)
            self.assertIn("escapes repository", findings[0].message)

    def test_doc002_flags_docs_mentioning_removed_symbol(self) -> None:
        initial = {
            "src/calc.py": "def calculate_total(items):\n    return sum(items)\n\n\ndef helper():\n    return 1\n",
            "docs/api.md": "# API\n\nCall `calculate_total` to sum items.\n",
            "CHANGELOG.md": "# Changelog\n\n- calculate_total added\n",
        }
        with GitRepo(initial) as repo:
            repo.write("src/calc.py", "def helper():\n    return 1\n")
            findings = by_rule(repo.scan(), "DOC002")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "docs/api.md")
            self.assertEqual(findings[0].line, 3)
            self.assertIn("calculate_total", findings[0].message)

    def test_doc002_ignores_symbol_still_defined_elsewhere(self) -> None:
        initial = {
            "src/calc.py": "def calculate_total(items):\n    return sum(items)\n",
            "docs/api.md": "# API\n\nCall `calculate_total`.\n",
        }
        with GitRepo(initial) as repo:
            repo.write("src/calc.py", "def helper():\n    return 1\n")
            repo.write("src/calc_v2.py", "def calculate_total(items):\n    return sum(items)\n")
            self.assertEqual(by_rule(repo.scan(), "DOC002"), [])

    def test_doc002_does_not_flag_unrelated_docs(self) -> None:
        initial = {
            "src/calc.py": "def calculate_total(items):\n    return sum(items)\n",
            "docs/api.md": "# API\n\nNothing relevant here.\n",
        }
        with GitRepo(initial) as repo:
            repo.write("src/calc.py", "def helper():\n    return 1\n")
            self.assertEqual(by_rule(repo.scan(), "DOC002"), [])

    def test_doc003_info_when_code_changes_without_docs(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 2\n")
            findings = by_rule(repo.scan(), "DOC003")
            self.assertEqual(len(findings), 1)
            self.assertIsNone(findings[0].file)
            self.assertEqual(findings[0].severity, "info")
            self.assertIn("src/app.py", findings[0].message)

    def test_doc003_absent_when_docs_also_change(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 2\n")
            repo.write("README.md", "# Test Repository\n\nSee the [guide](docs/guide.md).\n\nUpdated.\n")
            self.assertEqual(by_rule(repo.scan(), "DOC003"), [])

    def test_doc004_flags_removed_flag_still_in_docs(self) -> None:
        initial = {
            "src/cli.py": "parser.add_argument('--verbose', action='store_true')\n",
            "docs/cli.md": "# CLI\n\nUse `--verbose` for more output.\n",
        }
        with GitRepo(initial) as repo:
            repo.write("src/cli.py", "parser.add_argument('--quiet', action='store_true')\n")
            findings = by_rule(repo.scan(), "DOC004")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "docs/cli.md")
            self.assertEqual(findings[0].line, 3)
            self.assertIn("--verbose", findings[0].message)

    def test_doc004_ignores_flag_still_present_in_code(self) -> None:
        initial = {
            "src/cli.py": (
                "parser.add_argument('--verbose', action='store_true')\n"
                "HELP = 'pass --verbose to see details'\n"
            ),
            "docs/cli.md": "# CLI\n\nUse `--verbose` for more output.\n",
        }
        with GitRepo(initial) as repo:
            repo.write("src/cli.py", "HELP = 'pass --verbose to see details'\n")
            self.assertEqual(by_rule(repo.scan(), "DOC004"), [])

    def test_doc004_respects_longer_flag_names(self) -> None:
        initial = {
            "src/cli.py": "parser.add_argument('--verbose', action='store_true')\n",
            "docs/cli.md": "# CLI\n\nUse `--verbose-extra` for even more output.\n",
        }
        with GitRepo(initial) as repo:
            repo.write("src/cli.py", "parser.add_argument('--quiet', action='store_true')\n")
            self.assertEqual(by_rule(repo.scan(), "DOC004"), [])

    def test_doc005_flags_unchanged_doc_linking_deleted_file(self) -> None:
        initial = {
            "docs/index.md": "# Index\n\nRead the [old guide](old-guide.md).\n",
            "docs/old-guide.md": "# Old guide\n",
        }
        with GitRepo(initial) as repo:
            repo.remove("docs/old-guide.md")
            findings = by_rule(repo.scan(), "DOC005")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "docs/index.md")
            self.assertEqual(findings[0].line, 3)
            self.assertIn("docs/old-guide.md", findings[0].message)

    def test_doc005_flags_link_to_renamed_old_path(self) -> None:
        with GitRepo({"docs/handbook.md": "# Handbook\n"}) as repo:
            repo.git("mv", "docs/guide.md", "docs/manual.md")
            findings = by_rule(repo.scan(), "DOC005")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "README.md")
            self.assertIn("docs/guide.md", findings[0].message)

    def test_doc005_skips_changed_docs_handled_by_doc001(self) -> None:
        with GitRepo() as repo:
            repo.remove("docs/guide.md")
            repo.write("README.md", "# Test Repository\n\nThe guide was removed.\n")
            report = repo.scan()
            self.assertEqual(by_rule(report, "DOC005"), [])
            self.assertEqual(by_rule(report, "DOC001"), [])


if __name__ == "__main__":
    unittest.main()
