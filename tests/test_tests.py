"""Tests for TST rule edge cases: naming conventions, skips and deletions."""

from __future__ import annotations

import unittest

from ctxproof.config import Config
from ctxproof.rules.tests import check_tst001, check_tst002, check_tst003
from tests.helpers import GitRepo, by_rule


class TestIntelligenceRuleTests(unittest.TestCase):
    def test_tst001_naming_conventions_across_languages(self) -> None:
        with GitRepo() as repo:
            repo.write("src/orders.py", "def validate():\n    return True\n")
            repo.write("tests/test_orders.py", "def test_validate():\n    assert True\n")
            repo.write("web/checkout.ts", "export const pay = () => 1;\n")
            repo.write("web/checkout.spec.ts", "export {};\n")
            repo.write("pkg/service.go", "package pkg\n")
            repo.write("pkg/service_test.go", "package pkg\n")
            repo.write("src/billing.py", "def charge():\n    return 1\n")
            repo.write("web/refund.ts", "export const refund = () => 1;\n")
            repo.write("pkg/payment.go", "package pkg\n")
            report = repo.scan()
            flagged = {(finding.rule, finding.file) for finding in report.findings}
            self.assertNotIn(("TST001", "src/orders.py"), flagged)
            self.assertNotIn(("TST001", "web/checkout.ts"), flagged)
            self.assertNotIn(("TST001", "pkg/service.go"), flagged)
            self.assertIn(("TST001", "src/billing.py"), flagged)
            self.assertIn(("TST001", "web/refund.ts"), flagged)
            self.assertIn(("TST001", "pkg/payment.go"), flagged)
            self.assertEqual(len(by_rule(report, "TST001")), 3)

    def test_tst001_skips_plumbing_examples_docs_and_excluded_paths(self) -> None:
        with GitRepo() as repo:
            repo.write("pkg/__init__.py", "VALUE = 1\n")
            repo.write("examples/demo.py", "print('demo')\n")
            repo.write("docs/conf.py", "project = 'docs'\n")
            repo.write("tests/test_existing.py", "def test_ok():\n    assert True\n")
            repo.write("tests/test_orders.py", "def test_ok():\n    assert True\n")
            repo.write("vendor/generated.py", "x = 1\n")
            repo.write("src/app.py", "def main():\n    return 1\n")
            config = Config(exclude=("vendor/*",))
            report = repo.scan(config=config)
            self.assertEqual(by_rule(report, "TST001"), [])

    def test_tst001_flags_new_file_and_skips_docs_only_edits(self) -> None:
        with GitRepo({"src/orders.py": "VALUE = 1\n"}) as repo:
            repo.write("src/orders.py", "# comment only change\nVALUE = 1\n")
            self.assertIn("TST001", {f.rule for f in repo.scan().findings})
            repo.write("README.md", "# Test Repository\n\nSee the [guide](docs/guide.md).\n\nEdit.\n")
            self.assertIn("TST001", {f.rule for f in repo.scan().findings})

    def test_tst002_flags_deleted_and_renamed_test_files(self) -> None:
        with GitRepo({"tests/test_orders.py": "def test_validate():\n    assert True\n"}) as repo:
            (repo.root / "lib").mkdir()
            repo.git("mv", "tests/test_orders.py", "lib/orders_check.py")
            report = repo.scan()
            findings = by_rule(report, "TST002")
            self.assertEqual(len(findings), 1, report.findings)
            self.assertEqual(findings[0].file, "lib/orders_check.py")
            self.assertIn("renamed to non-test path", findings[0].message)

        with GitRepo({"tests/test_orders.py": "def test_validate():\n    assert True\n"}) as repo:
            repo.remove("tests/test_orders.py")
            findings = by_rule(repo.scan(), "TST002")
            self.assertEqual([(f.rule, f.file) for f in findings], [("TST002", "tests/test_orders.py")])
            self.assertIn("deleted", findings[0].message)

    def test_tst003_distinguishes_comments_from_code(self) -> None:
        skip_marker = "@unittest." + 'skip("later")\ndef test_a():\n    pass\n'
        with GitRepo({"tests/test_base.py": "def test_base():\n    assert True\n"}) as repo:
            repo.write("tests/test_commented.py", "# " + skip_marker.replace("\n", "\n# ") + "def test_b():\n    pass\n")
            repo.write("src/helper.py", "x = 1\n")
            repo.write("tests/test_clean.py", "def test_clean():\n    assert True\n")
            self.assertEqual(by_rule(repo.scan(), "TST003"), [])
            repo.write("tests/test_skip.py", skip_marker)
            findings = by_rule(repo.scan(), "TST003")
            self.assertEqual(len(findings), 1)
            self.assertEqual((findings[0].file, findings[0].line), ("tests/test_skip.py", 1))
            self.assertIn("unittest skip decorator", findings[0].message)


if __name__ == "__main__":
    unittest.main()
