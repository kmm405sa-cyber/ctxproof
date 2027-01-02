"""Tests for centralized resource budgets and bounded JSON/XML parsers."""

from __future__ import annotations

import unittest

from ctxproof.budgets import (
    DEFAULT_BUDGET,
    BudgetTracker,
    ResourceBudget,
    ResourceLimitError,
    measure_json_depth,
    parse_json_bounded,
    safe_parse_xml,
)


class BudgetTrackerTests(unittest.TestCase):
    def test_admit_file_limits_and_deduplication(self) -> None:
        budget = ResourceBudget(max_file_bytes=10, max_files=2, max_total_bytes=15)
        tracker = BudgetTracker(budget)
        self.assertTrue(tracker.coverage_complete)
        self.assertTrue(tracker.admit_file("a.py", 8))
        self.assertFalse(tracker.admit_file("huge.py", 12))
        self.assertFalse(tracker.coverage_complete)
        self.assertTrue(tracker.admit_file("b.py", 7))
        # Third admitted file would exceed max_files=2
        self.assertFalse(tracker.admit_file("c.py", 1))
        summary = tracker.to_dict()
        self.assertFalse(summary["coverage_complete"])
        self.assertEqual(summary["files_processed"], 2)
        self.assertEqual(summary["bytes_processed"], 15)
        resources = [e["resource"] for e in summary["limit_events"]]
        self.assertEqual(resources, ["file_bytes", "files_analyzed"])

        # Total bytes exceeded triggers total_bytes limit event
        tracker2 = BudgetTracker(ResourceBudget(max_file_bytes=20, max_files=5, max_total_bytes=15))
        self.assertTrue(tracker2.admit_file("a.py", 10))
        self.assertFalse(tracker2.admit_file("b.py", 10))
        self.assertEqual(tracker2.events[0].resource, "total_bytes")


class BoundedJsonTests(unittest.TestCase):
    def test_depth_measurement_ignores_braces_in_strings(self) -> None:
        self.assertEqual(measure_json_depth('{"a": "{{[[[[1]]]]}}"}'), 1)
        self.assertEqual(measure_json_depth('{"a": {"b": [1, 2]}}'), 3)

    def test_parse_json_bounded_enforces_bytes_depth_and_syntax(self) -> None:
        parsed = parse_json_bounded('{"ok": true}')
        self.assertEqual(parsed, {"ok": True})
        with self.assertRaises(ResourceLimitError):
            parse_json_bounded('{"a": "' + ("x" * 100) + '"}', max_bytes=32)
        deep = "[" * (DEFAULT_BUDGET.max_json_depth + 2) + "1" + "]" * (DEFAULT_BUDGET.max_json_depth + 2)
        with self.assertRaises(ResourceLimitError):
            parse_json_bounded(deep)
        with self.assertRaises(ResourceLimitError):
            parse_json_bounded("{not-json")


class SafeXmlTests(unittest.TestCase):
    def test_safe_parse_xml_valid_and_xxe_rejected(self) -> None:
        root = safe_parse_xml('<testsuite tests="1"><testcase name="t1"/></testsuite>')
        self.assertEqual(root.tag, "testsuite")

        for hostile in (
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "pwn">]><r>&xxe;</r>',
            '<!ENTITY bar "1"><testsuite/>',
            "<r>\x00</r>",
            "<broken",
        ):
            with self.subTest(hostile=hostile[:30]):
                with self.assertRaises(ResourceLimitError):
                    safe_parse_xml(hostile)

    def test_safe_parse_xml_size_count_and_depth_caps(self) -> None:
        with self.assertRaises(ResourceLimitError):
            safe_parse_xml("<r>" + ("a" * 50) + "</r>", max_bytes=20)
        with self.assertRaises(ResourceLimitError):
            safe_parse_xml("<r><a/><b/><c/></r>", max_elements=2)
        with self.assertRaises(ResourceLimitError):
            safe_parse_xml("<a><b><c><d/></c></b></a>", max_depth=3)


if __name__ == "__main__":
    unittest.main()
