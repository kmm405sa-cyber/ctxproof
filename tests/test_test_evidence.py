"""Tests for structured test report parsing and execution evidence collection."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from ctxproof.budgets import ResourceLimitError
from ctxproof.execsec import ExecutionPolicy
from ctxproof.test_evidence import (
    parse_junit_xml_report,
    parse_pytest_output,
    parse_tap_report,
    parse_unittest_output,
    run_and_collect_test_evidence,
)


class StructuredParserTests(unittest.TestCase):
    def test_junit_xml_parsing_and_xxe_rejection(self) -> None:
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            "<testsuites>"
            '<testsuite name="s1" tests="3">'
            '<testcase classname="pkg.t" name="test_ok"/>'
            '<testcase classname="pkg.t" name="test_fail"><failure message="bad"/></testcase>'
            '<testcase classname="pkg.t" name="test_skip"><skipped/></testcase>'
            "</testsuite></testsuites>"
        )
        res = parse_junit_xml_report(xml)
        self.assertEqual(res["framework"], "junit-xml")
        self.assertEqual(res["tests_discovered"], 3)
        self.assertEqual(res["tests_executed"], 2)
        self.assertEqual(res["tests_passed"], 1)
        self.assertEqual(res["tests_failed"], 1)
        self.assertEqual(res["tests_skipped"], 1)

        res_attr = parse_junit_xml_report('<testsuite tests="4" failures="1" errors="0" skipped="1"/>')
        self.assertEqual((res_attr["tests_discovered"], res_attr["tests_executed"], res_attr["tests_passed"], res_attr["tests_failed"]), (4, 3, 2, 1))
        with self.assertRaises(ResourceLimitError):
            parse_junit_xml_report("<unknownroot/>")
        with self.assertRaises(ResourceLimitError):
            parse_junit_xml_report('<!DOCTYPE test [<!ENTITY e "x">]><testsuite/>')

    def test_tap_unittest_and_pytest_parsers(self) -> None:
        tap = parse_tap_report("1..3\nok 1 - a\nnot ok 2 - b\nok 3 - c # SKIP slow\n")
        self.assertIsNotNone(tap)
        assert tap is not None
        self.assertEqual((tap["tests_discovered"], tap["tests_executed"], tap["tests_passed"], tap["tests_failed"], tap["tests_skipped"]), (3, 2, 1, 1, 1))

        ut = parse_unittest_output("...\n-----\nRan 12 tests in 0.4s\n\nFAILED (failures=2, skipped=1)\n")
        self.assertIsNotNone(ut)
        assert ut is not None
        self.assertEqual((ut["tests_discovered"], ut["tests_executed"], ut["tests_passed"], ut["tests_failed"], ut["tests_skipped"]), (12, 11, 9, 2, 1))

        pt = parse_pytest_output("============================= test session starts ==============================\ncollected 5 items\n5 passed, 1 skipped in 0.12s\n")
        self.assertIsNotNone(pt)
        assert pt is not None
        self.assertEqual((pt["tests_discovered"], pt["tests_passed"], pt["tests_skipped"]), (5, 5, 1))


class TestEvidenceCollectionTests(unittest.TestCase):
    def test_collect_junit_empty_contradictory_and_stale_detection(self) -> None:
        pol = ExecutionPolicy(allow_execution=True, timeout_seconds=15)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Valid fresh JUnit report
            ev_ok = run_and_collect_test_evidence(
                [
                    sys.executable,
                    "-c",
                    "import pathlib; pathlib.Path('report.xml').write_text("
                    "'<testsuite tests=\"2\"><testcase classname=\"a\" name=\"t1\"/><testcase classname=\"a\" name=\"t2\"/></testsuite>', encoding='utf-8')",
                ],
                root,
                pol,
                report_path="report.xml",
            )
            self.assertEqual(ev_ok["tests_passed"], 2)
            self.assertFalse(ev_ok["stale_report"])
            self.assertFalse(ev_ok["empty_suite"])
            self.assertFalse(ev_ok["contradictory"])
            self.assertEqual(ev_ok["report_source"], "structured_file")

            # 2. Stale report (unchanged digest & mtime!)
            ev_stale = run_and_collect_test_evidence(
                [sys.executable, "-c", "print('did not write report')"],
                root,
                pol,
                report_path="report.xml",
            )
            self.assertTrue(ev_stale["stale_report"])

            # 3. Contradictory: exit 0 yet report contains failure!
            ev_contra = run_and_collect_test_evidence(
                [
                    sys.executable,
                    "-c",
                    "import pathlib; pathlib.Path('bad.xml').write_text("
                    "'<testsuite><testcase name=\"t1\"><failure/></testcase></testsuite>', encoding='utf-8')",
                ],
                root,
                pol,
                report_path="bad.xml",
            )
            self.assertTrue(ev_contra["contradictory"])

            # 4. Empty test suite
            ev_empty = run_and_collect_test_evidence(
                [sys.executable, "-c", "print('Ran 0 tests in 0.001s\\n\\nOK')"],
                root,
                pol,
            )
            self.assertTrue(ev_empty["empty_suite"])

            # 5. TAP structured file + malformed TAP + missing report
            ev_tap = run_and_collect_test_evidence(
                [sys.executable, "-c", "import pathlib; pathlib.Path('out.tap').write_text('1..1\\nok 1 - done\\n', encoding='utf-8')"],
                root,
                pol,
                report_path="out.tap",
                report_format="tap",
            )
            self.assertEqual(ev_tap["tests_passed"], 1)
            self.assertEqual(ev_tap["report_source"], "structured_file")

            (root / "bad.tap").write_text("not tap at all", encoding="utf-8")
            ev_bad_tap = run_and_collect_test_evidence(
                [sys.executable, "-c", "pass"],
                root,
                pol,
                report_path="bad.tap",
                report_format="tap",
            )
            self.assertIn("not valid TAP", str(ev_bad_tap["malformed_report"]))

            ev_missing = run_and_collect_test_evidence(
                [sys.executable, "-c", "pass"],
                root,
                pol,
                report_path="never_created.xml",
            )
            self.assertIn("missing", str(ev_missing["malformed_report"]))


if __name__ == "__main__":
    unittest.main()
