"""Tests for the rule catalog and rule metadata."""

from __future__ import annotations

import unittest

from ctxproof.catalog import (
    CATEGORY_TITLES,
    CONFIDENCE_LEVELS,
    RULES,
    SEVERITY_ORDER,
    get_rule,
    rule_metadata,
    rules_in_display_order,
)


class CatalogTests(unittest.TestCase):
    def test_every_rule_has_valid_metadata(self) -> None:
        self.assertEqual(len(RULES), 29)
        for rule_id, rule in RULES.items():
            with self.subTest(rule=rule_id):
                self.assertEqual(rule.id, rule_id)
                self.assertIn(rule.severity, SEVERITY_ORDER)
                self.assertIn(rule.confidence, CONFIDENCE_LEVELS)
                self.assertIn(rule.category, CATEGORY_TITLES)
                self.assertTrue(rule.title)
                self.assertTrue(rule.summary)
                self.assertTrue(rule.fix)

    def test_new_v2_rules_are_registered(self) -> None:
        expected = {
            "AST001": ("error", "syntax"),
            "AST002": ("warning", "syntax"),
            "AST003": ("warning", "syntax"),
            "AST004": ("warning", "syntax"),
            "DEP002": ("warning", "dependencies"),
            "SEC001": ("error", "security"),
            "SEC002": ("error", "security"),
            "TST003": ("warning", "tests"),
            "TST004": ("warning", "tests"),
        }
        for rule_id, (severity, category) in expected.items():
            with self.subTest(rule=rule_id):
                rule = RULES[rule_id]
                self.assertEqual(rule.severity, severity)
                self.assertEqual(rule.category, category)

    def test_rot_rules_are_registered(self) -> None:
        self.assertEqual(CATEGORY_TITLES["rot"], "Context rot & stale state")
        expected = {
            "ROT001": ("warning", "rot", "high"),
            "ROT002": ("warning", "rot", "high"),
            "ROT003": ("info", "rot", "medium"),
            "ROT004": ("warning", "rot", "medium"),
        }
        for rule_id, (severity, category, confidence) in expected.items():
            with self.subTest(rule=rule_id):
                rule = RULES[rule_id]
                self.assertEqual(rule.severity, severity)
                self.assertEqual(rule.category, category)
                self.assertEqual(rule.confidence, confidence)

    def test_display_order_is_severity_then_id(self) -> None:
        ordered = rules_in_display_order()
        keys = [(-SEVERITY_ORDER[rule.severity], rule.id) for rule in ordered]
        self.assertEqual(keys, sorted(keys))

    def test_metadata_shape_and_unknown_rule(self) -> None:
        meta = rule_metadata(RULES["SP001"])
        self.assertEqual(
            set(meta),
            {"id", "title", "severity", "category", "summary", "fix", "confidence"},
        )
        self.assertEqual(meta["id"], "SP001")
        with self.assertRaises(KeyError):
            get_rule("NOPE")


if __name__ == "__main__":
    unittest.main()
