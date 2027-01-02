"""Tests for trusted operator policies and config-weakening defense."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ctxproof.config import Config, Suppression
from ctxproof.policy import (
    PolicyError,
    TrustedPolicy,
    enforce_config_ceiling,
    evaluate_policy,
    load_policy,
    parse_policy,
)
from tests.helpers import GitRepo, invoke


class PolicyValidationTests(unittest.TestCase):
    def test_in_repo_policy_is_rejected_and_malformed_policies_fail(self) -> None:
        with GitRepo() as repo, tempfile.TemporaryDirectory() as ext_dir:
            in_repo_pol = repo.root / "policy.toml"
            in_repo_pol.write_text('schema = 1\n[policy]\nid = "p1"\n', encoding="utf-8")
            with self.assertRaises(PolicyError):
                load_policy(in_repo_pol, repo_root=repo.root)

            ext_pol = Path(ext_dir) / "policy.toml"
            ext_pol.write_text('schema = 99\n[policy]\nid = "p"\n', encoding="utf-8")
            with self.assertRaises(PolicyError):
                load_policy(ext_pol, repo_root=repo.root)

            with self.assertRaises(PolicyError):
                parse_policy({"schema": 1, "policy": {"id": "p", "required_rules": ["FAKE999"]}})
            with self.assertRaises(PolicyError):
                parse_policy({"schema": 1, "policy": {"id": "p", "unknown_field": True}})
            with self.assertRaises(PolicyError):
                parse_policy({"schema": 1, "policy": {"id": "p", "min_confidence": "certain"}})
            ok_pol = parse_policy({"schema": 1, "policy": {"id": "p", "min_confidence": "high"}})
            self.assertEqual(ok_pol.min_confidence, "high")

            # Exercise remaining schema validation error paths & kill surviving mutants
            for bad in (
                {"extra_top": 1, "policy": {"id": "p"}},
                {"schema": 1},
                {"schema": 1, "policy": {"id": "   "}},
                {"schema": 1, "policy": {"id": "p", "fail_on": "always"}},
                {"schema": 1, "policy": {"id": "p", "allowed_commands": "pytest"}},
                {"schema": 1, "policy": {"id": "p", "allowed_commands": [[]]}},
                {"schema": 1, "policy": {"id": "p", "allow_execution": "yes"}},
                {"schema": 1, "policy": {"id": "p", "max_files": 0}},
                {"schema": 1, "policy": {"id": "p", "max_files": True}},
                {"schema": 1, "policy": {"id": "p", "trust_store": ""}},
                {"schema": 1, "policy": {"id": "p", "forbidden_paths": [""]}},
            ):
                with self.subTest(bad=bad):
                    with self.assertRaises(PolicyError):
                        parse_policy(bad)

            with self.assertRaises(PolicyError):
                load_policy(Path(ext_dir) / "does-not-exist.toml")

            big_pol = Path(ext_dir) / "big.toml"
            big_pol.write_bytes(b"#" * (1024 * 1024 + 5))
            with self.assertRaises(PolicyError):
                load_policy(big_pol)

    def test_config_ceiling_blocks_weakening_attempts(self) -> None:
        pol = TrustedPolicy(
            id="strict-gate",
            fail_on="error",
            required_rules=("SP001", "SEC001"),
            forbidden_suppressions=("SP001",),
            max_files=10,
            max_lines=200,
            active=True,
        )
        weak_cfg = Config(
            ignore=("SP001", "DOC003"),
            max_files=500,
            max_lines=10000,
            fail_on="never",
            suppressions=(Suppression(rule="SP001", reason="ignore"),),
        )
        effective, violations = enforce_config_ceiling(weak_cfg, pol)
        codes = {v.code for v in violations}
        self.assertEqual(
            codes,
            {
                "POL_IGNORED_REQUIRED_RULE",
                "POL_WEAKENED_MAX_FILES",
                "POL_WEAKENED_MAX_LINES",
                "POL_WEAKENED_FAIL_ON",
                "POL_FORBIDDEN_SUPPRESSION",
            },
        )
        self.assertNotIn("SP001", effective.ignore)
        self.assertIn("DOC003", effective.ignore)
        self.assertEqual(effective.max_files, 10)
        self.assertEqual(effective.max_lines, 200)
        self.assertEqual(effective.fail_on, "error")
        self.assertEqual(effective.suppressions, ())


class PolicyCliEnforcementTests(unittest.TestCase):
    def test_policy_blocks_weakening_repo_config_and_forbidden_paths(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n", "secrets/prod.txt": "safe\n"}) as repo, tempfile.TemporaryDirectory() as ext:
            pol_path = Path(ext) / "org-policy.toml"
            pol_path.write_text(
                'schema = 1\n[policy]\nid = "org-baseline"\nfail_on = "warning"\n'
                'required_rules = ["SP001", "SEC001"]\n'
                'forbidden_suppressions = ["SP001"]\n'
                'forbidden_paths = ["secrets/*"]\n'
                "require_complete_coverage = true\n",
                encoding="utf-8",
            )
            repo.write(".ctxproof.toml", '[ctxproof]\nignore = ["SP001"]\nfail_on = "never"\n')
            repo.write("secrets/prod.txt", "changed\n")

            # policy check reports non-compliance cleanly
            code, out, err = invoke(["-C", str(repo.root), "policy", "check", "--policy", str(pol_path), "--format", "json"])
            self.assertEqual(code, 1, err)
            pcheck = json.loads(out)
            self.assertFalse(pcheck["compliant"])

            # ctxproof check still enforces SP001 & fails due to policy violations
            code, out, err = invoke(["-C", str(repo.root), "check", "--policy", str(pol_path), "--format", "json"])
            self.assertEqual(code, 1, err)
            payload = json.loads(out)
            self.assertEqual(payload["summary"]["result"], "fail")
            v_codes = {v["code"] for v in payload["analysis"]["policy"]["violations"]}
            self.assertIn("POL_IGNORED_REQUIRED_RULE", v_codes)
            self.assertIn("POL_WEAKENED_FAIL_ON", v_codes)
            self.assertIn("POL_FORBIDDEN_PATH", v_codes)

    def test_evaluate_policy_coverage_signature_and_structured_test_rules(self) -> None:
        pol = TrustedPolicy(
            id="ci-strict",
            require_complete_coverage=True,
            require_fresh_evidence=True,
            require_signature=True,
            require_structured_tests=True,
            min_tests=3,
            active=True,
        )
        fake_verification = type(
            "Ver",
            (),
            {
                "claims": (
                    type(
                        "Claim",
                        (),
                        {
                            "id": "C1",
                            "kind": "test_passes",
                            "evidence": {"executed": True, "report_source": "exit_code_only", "tests_executed": None},
                        },
                    )(),
                )
            },
        )()
        ev = evaluate_policy(
            pol,
            coverage_complete=False,
            verification=fake_verification,
            evidence_status={"status": "stale", "authenticity": "unsigned"},
        )
        self.assertFalse(ev.passed)
        codes = {v.code for v in ev.violations}
        self.assertEqual(
            codes,
            {
                "POL_INCOMPLETE_COVERAGE",
                "POL_UNSTRUCTURED_TESTS",
                "POL_MIN_TESTS_NOT_MET",
                "POL_EVIDENCE_NOT_CURRENT",
                "POL_UNTRUSTED_SIGNATURE",
            },
        )

        # Exact min_tests boundary passes; missing required rules, forbidden finding, and confidence-gated threshold fail cleanly.
        exact_pol = TrustedPolicy(id="exact", min_tests=3, require_structured_tests=True, active=True)
        exact_ver = type(
            "Ver",
            (),
            {
                "claims": (
                    type(
                        "Claim",
                        (),
                        {
                            "id": "C1",
                            "kind": "test_passes",
                            "evidence": {"executed": True, "report_source": "structured_file", "tests_executed": 3},
                        },
                    )(),
                )
            },
        )()
        self.assertTrue(evaluate_policy(exact_pol, verification=exact_ver).passed)

        # Config without any forbidden overrides keeps unrelated ignores intact (kills In->NotIn mutant).
        no_weak_cfg = Config(ignore=("DOC003",), fail_on="warning", max_files=5, max_lines=50)
        kept_cfg, no_weak_viol = enforce_config_ceiling(no_weak_cfg, TrustedPolicy(id="p", required_rules=("SP001",), active=True))
        self.assertEqual(kept_cfg.ignore, ("DOC003",))
        self.assertEqual(no_weak_viol, [])

        # Missing test claims when require_structured_tests=True, allowed_paths violation, forbidden suppression in active report
        from ctxproof.model import ChangeSet, FileChange, Finding, Report, SuppressedFinding

        empty_ver = type("Ver", (), {"claims": ()})()
        rep = Report(
            repository="demo",
            mode="worktree",
            label="wt",
            changes=ChangeSet(files=[FileChange(path="docs/extra.md", status="added")], mode="worktree", label="wt"),
            findings=[Finding(rule="QLT002", message="todo", file="a.py", line=1)],
            suppressed=[SuppressedFinding(finding=Finding(rule="SEC001", message="eval"), source="baseline", reason="b")],
            analysis={"rules_enabled": ["SP001"]},
        )
        gate_pol = TrustedPolicy(
            id="gate",
            required_rules=("SP001", "SEC001"),
            forbidden_findings=("QLT002",),
            forbidden_suppressions=("SEC001",),
            allowed_paths=("src/*",),
            fail_on="info",
            min_confidence="medium",
            require_structured_tests=True,
            active=True,
        )
        gate_ev = evaluate_policy(gate_pol, report=rep, verification=empty_ver)
        gate_codes = {v.code for v in gate_ev.violations}
        self.assertEqual(
            gate_codes,
            {
                "POL_MISSING_REQUIRED_RULE",
                "POL_FORBIDDEN_SUPPRESSION_ACTIVE",
                "POL_FORBIDDEN_FINDING",
                "POL_THRESHOLD_FINDING",
                "POL_OUT_OF_SCOPE_PATH",
                "POL_MISSING_TEST_EVIDENCE",
            },
        )
        # All required rules present => no POL_MISSING_REQUIRED_RULE (kills NotIn->In mutant on line 398)
        rep_full = Report(
            repository="demo",
            mode="worktree",
            label="wt",
            changes=ChangeSet(files=[], mode="worktree", label="wt"),
            findings=[],
            analysis={"rules_enabled": ["SP001", "SEC001"]},
        )
        self.assertTrue(evaluate_policy(TrustedPolicy(id="ok", required_rules=("SP001", "SEC001"), active=True), report=rep_full).passed)


if __name__ == "__main__":
    unittest.main()
