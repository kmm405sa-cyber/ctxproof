"""Tests for the explainable risk assessment (ctxproof-risk-v1)."""

from __future__ import annotations

import unittest

from ctxproof.assessment import (
    BREADTH_PENALTY,
    DIMENSIONS,
    METHODOLOGY,
    SEVERITY_RISK,
    assess_report,
    describe_assessment,
    risk_level,
)
from ctxproof.model import ChangeSet, Finding, Report


def _report(*findings: Finding) -> Report:
    return Report(
        repository="demo",
        mode="worktree",
        label="working tree vs HEAD",
        changes=ChangeSet(files=[], mode="worktree", label="working tree vs HEAD"),
        findings=list(findings),
    )


class AssessmentMathTests(unittest.TestCase):
    def test_clean_report_is_low_risk(self) -> None:
        assessment = assess_report(_report())
        self.assertEqual(assessment["methodology"], METHODOLOGY)
        self.assertEqual(assessment["score"], 0)
        self.assertEqual(assessment["level"], "low")
        self.assertEqual(assessment["drivers"], [])
        self.assertEqual(assessment["affected_dimensions"], 0)
        self.assertEqual(set(assessment["dimensions"]), set(DIMENSIONS))
        self.assertTrue(all(value == 0 for value in assessment["dimensions"].values()))
        self.assertEqual(describe_assessment(assessment), "low risk (no findings)")

    def test_single_security_error(self) -> None:
        assessment = assess_report(_report(Finding(rule="SP001", message="secret", file="a.py", line=1)))
        self.assertEqual(assessment["dimensions"]["security"], SEVERITY_RISK["error"])
        self.assertEqual(assessment["score"], 40)
        self.assertEqual(assessment["level"], "high")
        self.assertEqual(assessment["affected_dimensions"], 1)
        driver = assessment["drivers"][0]
        self.assertEqual(driver["dimension"], "security")
        self.assertEqual(driver["breakdown"], {"error": 1, "warning": 0, "info": 0})
        self.assertIn("high risk driven by security (1 error)", describe_assessment(assessment))

    def test_single_warning_is_moderate_and_info_is_low(self) -> None:
        warning = assess_report(_report(Finding(rule="TST001", message="no test", file="a.py")))
        self.assertEqual(warning["dimensions"]["tests"], 15)
        self.assertEqual((warning["score"], warning["level"]), (15, "moderate"))
        info = assess_report(_report(Finding(rule="DOC003", message="undocumented", file="a.py")))
        self.assertEqual(info["dimensions"]["documentation"], 4)
        self.assertEqual((info["score"], info["level"]), (4, "low"))

    def test_breadth_adds_risk_for_problems_across_dimensions(self) -> None:
        one = _report(Finding(rule="SP001", message="s", file="a.py", line=1))
        two = _report(
            Finding(rule="SP001", message="s", file="a.py", line=1),
            Finding(rule="AST001", message="syntax", file="b.py", line=1),
        )
        first = assess_report(one)
        second = assess_report(two)
        self.assertEqual(second["dimensions"]["correctness"], 40)
        self.assertEqual(second["score"], 40 + BREADTH_PENALTY)
        self.assertGreater(second["score"], first["score"])
        self.assertEqual(second["level"], "high")

    def test_dimension_scores_cap_at_100_and_duplicate_findings_count(self) -> None:
        findings = [
            Finding(rule="SP001", message=f"secret {index}", file="a.py", line=index)
            for index in range(1, 6)
        ]
        assessment = assess_report(_report(*findings))
        self.assertEqual(assessment["dimensions"]["security"], 100)
        self.assertEqual(assessment["score"], 100)
        self.assertEqual(assessment["level"], "critical")

    def test_every_category_maps_to_a_known_dimension(self) -> None:
        # Exercise each category with one info finding and make sure nothing crashes.
        rule_ids = ["SP001", "SEC001", "AST001", "TST001", "DOC001", "QLT001", "REPO001", "RSK001", "DEP001"]
        findings = [Finding(rule=rule_id, message="x", file="a.py", line=1) for rule_id in rule_ids]
        assessment = assess_report(_report(*findings))
        counted = sum(driver["findings"] for driver in assessment["drivers"])
        self.assertEqual(counted, len(rule_ids))
        for driver in assessment["drivers"]:
            self.assertIn(driver["dimension"], DIMENSIONS)
        self.assertEqual(assessment["score"], 100)
        self.assertEqual(assessment["level"], "critical")

    def test_risk_level_boundaries(self) -> None:
        self.assertEqual(risk_level(0), "low")
        self.assertEqual(risk_level(9), "low")
        self.assertEqual(risk_level(10), "moderate")
        self.assertEqual(risk_level(34), "moderate")
        self.assertEqual(risk_level(35), "high")
        self.assertEqual(risk_level(64), "high")
        self.assertEqual(risk_level(65), "critical")
        self.assertEqual(risk_level(100), "critical")

    def test_description_lists_at_most_three_drivers(self) -> None:
        findings = [
            Finding(rule=rule_id, message="x", file="a.py", line=1)
            for rule_id in ("SP001", "AST001", "TST001", "DOC001")
        ]
        assessment = assess_report(_report(*findings))
        text = describe_assessment(assessment)
        self.assertIn("+1 more", text)
        self.assertEqual(len(assessment["drivers"]), 4)


if __name__ == "__main__":
    unittest.main()
