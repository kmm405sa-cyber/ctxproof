"""Tests for Python AST rules AST001 and AST002."""

from __future__ import annotations

import unittest

from tests.helpers import GitRepo, by_rule


class SyntaxRuleTests(unittest.TestCase):
    def test_ast001_flags_syntax_error_on_added_line(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\ndef broken(:\n    pass\n")
            report = repo.scan()
            findings = by_rule(report, "AST001")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "src/app.py")
            self.assertEqual(findings[0].line, 2)
            self.assertEqual(findings[0].severity, "error")
            self.assertEqual(findings[0].confidence, "high")
            self.assertIn("Python syntax error", findings[0].message)

    def test_ast001_new_file_with_syntax_error(self) -> None:
        with GitRepo() as repo:
            repo.write("src/new_bad.py", "def oops(:\n    return 1\n")
            findings = by_rule(repo.scan(), "AST001")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "src/new_bad.py")
            self.assertEqual(findings[0].line, 1)

    def test_ast001_ignores_pre_existing_error_outside_added_lines(self) -> None:
        with GitRepo({"src/bad.py": "def broken(:\n    pass\n"}) as repo:
            repo.write("src/bad.py", "def broken(:\n    pass\n# trailing note\n")
            findings = by_rule(repo.scan(), "AST001")
            self.assertEqual(findings, [])

    def test_ast001_ignores_valid_python_and_deleted_files(self) -> None:
        with GitRepo({"src/good.py": "def ok():\n    return 1\n"}) as repo:
            repo.write("src/good.py", "def ok():\n    return 2\n")
            self.assertEqual(by_rule(repo.scan(), "AST001"), [])
            repo.remove("src/good.py")
            self.assertEqual(by_rule(repo.scan(), "AST001"), [])

    def test_ast001_flags_deeply_nested_expression_as_unparseable(self) -> None:
        deep = "x = " + "(" * 400 + "1" + ")" * 400 + "\n"
        with GitRepo({"src/deep.py": "x = 1\n"}) as repo:
            repo.write("src/deep.py", deep)
            findings = by_rule(repo.scan(), "AST001")
            self.assertEqual(len(findings), 1)
            self.assertTrue(
                findings[0].message.startswith(("Python syntax error", "Python source could not be parsed"))
            )


class MutableDefaultRuleTests(unittest.TestCase):
    def test_ast002_flags_added_mutable_defaults(self) -> None:
        with GitRepo({"src/app.py": "def existing():\n    return 1\n"}) as repo:
            repo.write(
                "src/app.py",
                "def existing():\n"
                "    return 1\n"
                "\n"
                "def collect(items=[]):\n"
                "    return items\n"
                "\n"
                "def mapping(options={}, *, flags=set()):\n"
                "    return options, flags\n"
                "\n"
                "def generated(rows=[row for row in range(3)]):\n"
                "    return rows\n"
                "\n"
                "def fine(values=None, pair=(1, 2)):\n"
                "    return values, pair\n",
            )
            findings = by_rule(repo.scan(), "AST002")
            by_name = {finding.line: finding.message for finding in findings}
            self.assertEqual(set(by_name), {4, 7, 10})
            self.assertIn("collect", by_name[4])
            self.assertIn("mapping", by_name[7])
            self.assertIn("generated", by_name[10])
            self.assertTrue(all(f.confidence == "high" for f in findings))

    def test_ast002_ignores_untouched_pre_existing_mutable_default(self) -> None:
        original = "def legacy(items=[]):\n    return items\n"
        with GitRepo({"src/legacy.py": original}) as repo:
            repo.write("src/legacy.py", original + "\n\ndef fresh():\n    return 1\n")
            self.assertEqual(by_rule(repo.scan(), "AST002"), [])

            repo.write("src/legacy.py", "def legacy(items=[], extra={}):\n    return items\n")
            findings = by_rule(repo.scan(), "AST002")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].line, 1)
            self.assertIn("legacy", findings[0].message)

    def test_ast002_flags_mutable_default_in_new_file(self) -> None:
        with GitRepo() as repo:
            repo.write("src/new.py", "def f(rows=[]):\n    return rows\n")
            findings = by_rule(repo.scan(), "AST002")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].line, 1)

    def test_ast002_skips_files_with_syntax_errors(self) -> None:
        with GitRepo() as repo:
            repo.write("src/bad.py", "def broken(:\n    pass\n")
            self.assertEqual(by_rule(repo.scan(), "AST002"), [])


if __name__ == "__main__":
    unittest.main()
