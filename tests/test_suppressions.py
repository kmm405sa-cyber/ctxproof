"""Tests for finding suppression: config suppressions, baselines and expiry."""

from __future__ import annotations

import datetime as dt
import json
import unittest

from ctxproof.config import Config, Suppression
from ctxproof.model import Finding
from ctxproof.suppressions import (
    BaselineError,
    apply_suppressions,
    baseline_payload,
    load_baseline,
    normalize_baseline_path,
    write_baseline,
)
from tests.helpers import GitRepo, by_rule, invoke

FIXTURE_LINE = 'AWS_KEY = "' + "AKIA" + "Z7Q2LMN4RT9WX3KP" + '"\n'


def _secret_finding() -> Finding:
    return Finding(rule="SP001", message="hardcoded secret", file="src/app.py", line=2)


class SuppressionUnitTests(unittest.TestCase):
    def test_normalize_baseline_path(self) -> None:
        self.assertEqual(normalize_baseline_path("./reports/base.json"), "reports/base.json")
        for bad in ("", "../base.json", "a/../../b.json", "/abs.json", "C:/x.json"):
            with self.subTest(bad=bad):
                with self.assertRaises(BaselineError):
                    normalize_baseline_path(bad)

    def test_apply_suppressions_precedence_and_expiry(self) -> None:
        finding = _secret_finding()
        config = Config(
            suppressions=(
                Suppression(rule="SP001", reason="expired", expires="2020-01-01"),
                Suppression(rule="SP001", path="src/*", reason="first live"),
                Suppression(rule="SP001", reason="second live"),
            )
        )
        active, suppressed = apply_suppressions(
            [finding], config, None, today=dt.date(2025, 1, 1)  # type: ignore[arg-type]
        )
        self.assertEqual(active, [])
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(suppressed[0].source, "config")
        self.assertEqual(suppressed[0].reason, "first live")

        # Once expired, the next matching live rule applies.
        active, suppressed = apply_suppressions(
            [finding],
            Config(suppressions=(config.suppressions[1],)),
            None,  # type: ignore[arg-type]
            today=dt.date(2030, 1, 1),
        )
        self.assertEqual(active, [])
        self.assertEqual(suppressed[0].reason, "first live")

    def test_expired_only_suppression_does_not_hide_finding(self) -> None:
        finding = _secret_finding()
        config = Config(
            suppressions=(Suppression(rule="SP001", reason="old", expires="2020-01-01"),)
        )
        active, suppressed = apply_suppressions(
            [finding], config, None, today=dt.date(2025, 1, 1)  # type: ignore[arg-type]
        )
        self.assertEqual(active, [finding])
        self.assertEqual(suppressed, [])

    def test_baseline_payload_is_deterministic_and_sorted(self) -> None:
        findings = [
            Finding(rule="TST001", message="b", file="z.py", line=1),
            Finding(rule="SP001", message="a", file="a.py", line=1),
        ]
        first = baseline_payload(findings)
        second = baseline_payload(list(reversed(findings)))
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], 1)
        self.assertEqual([entry["rule"] for entry in first["findings"]], ["SP001", "TST001"])


class SuppressionIntegrationTests(unittest.TestCase):
    def test_config_suppression_hides_finding_and_reports_it(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\n" + FIXTURE_LINE)
            report = repo.scan()
            self.assertEqual(len(by_rule(report, "SP001")), 1)

            config = Config(suppressions=(Suppression(rule="SP001", reason="fixture key"),))
            suppressed_report = repo.scan(config=config)
            self.assertEqual(by_rule(suppressed_report, "SP001"), [])
            self.assertEqual(len(suppressed_report.suppressed), 1)
            item = suppressed_report.suppressed[0]
            self.assertEqual(item.source, "config")
            self.assertEqual(item.reason, "fixture key")
            self.assertEqual(item.finding.rule, "SP001")
            payload = suppressed_report.to_dict()
            self.assertEqual(payload["summary"]["suppressed"], 1)
            self.assertEqual(payload["suppressed"][0]["reason"], "fixture key")

    def test_fingerprint_suppression_is_specific(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\n" + FIXTURE_LINE)
            finding = by_rule(repo.scan(), "SP001")[0]
            matching = Config(
                suppressions=(
                    Suppression(rule="SP001", reason="specific", fingerprint=finding.fingerprint),
                )
            )
            self.assertEqual(by_rule(repo.scan(config=matching), "SP001"), [])
            other = Config(
                suppressions=(Suppression(rule="SP001", reason="other", fingerprint="0" * 16),)
            )
            self.assertEqual(len(by_rule(repo.scan(config=other), "SP001")), 1)

    def test_expired_config_suppression_is_ignored_and_counted(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\n" + FIXTURE_LINE)
            config = Config(
                suppressions=(Suppression(rule="SP001", reason="old", expires="2020-01-01"),)
            )
            report = repo.scan(config=config)
            self.assertEqual(len(by_rule(report, "SP001")), 1)
            self.assertEqual(report.suppressed, [])
            self.assertEqual(report.analysis["expired_suppressions"], 1)

    def test_baseline_roundtrip_suppresses_all_known_findings(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\n" + FIXTURE_LINE)
            initial = repo.scan(use_suppressions=False)
            self.assertGreater(len(initial.findings), 0)
            _path, payload = write_baseline(repo.root, ".ctxproof-baseline.json", initial.findings)
            self.assertEqual(len(payload["findings"]), len(initial.findings))

            baseline_config = Config(baseline=".ctxproof-baseline.json")
            report = repo.scan(config=baseline_config)
            self.assertEqual(report.findings, [])
            self.assertEqual(report.score, 100)
            self.assertEqual(len(report.suppressed), len(initial.findings))
            self.assertTrue(all(item.source == "baseline" for item in report.suppressed))
            # The baseline file itself must not be treated as part of the change.
            self.assertNotIn(".ctxproof-baseline.json", report.changes.paths())

            # A new finding is not covered by the baseline.
            repo.write("src/extra.py", "y = 2\n" + FIXTURE_LINE)
            new_report = repo.scan(config=baseline_config)
            self.assertEqual(len(by_rule(new_report, "SP001")), 1)
            self.assertEqual(by_rule(new_report, "SP001")[0].file, "src/extra.py")

    def test_baseline_argument_overrides_config_and_config_suppression_wins(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\n" + FIXTURE_LINE)
            findings = repo.scan(use_suppressions=False).findings
            write_baseline(repo.root, "baselines/one.json", findings)
            write_baseline(repo.root, "baselines/two.json", findings)

            config = Config(
                baseline="baselines/one.json",
                suppressions=(Suppression(rule="SP001", reason="explicit"),),
            )
            report = repo.scan(config=config, baseline="baselines/two.json")
            secret = [item for item in report.suppressed if item.finding.rule == "SP001"]
            self.assertEqual(len(secret), 1)
            self.assertEqual(secret[0].source, "config")
            self.assertEqual(secret[0].reason, "explicit")

    def test_missing_or_malformed_baseline_is_config_error(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            with self.assertRaises(BaselineError):
                repo.scan(config=Config(baseline="missing.json"))
            repo.write("bad.json", "{not json")
            with self.assertRaises(BaselineError):
                repo.scan(config=Config(baseline="bad.json"))
            repo.write("version.json", json.dumps({"schema": 99, "findings": []}))
            with self.assertRaises(BaselineError):
                load_baseline(repo.root, "version.json")
            repo.write(
                "entries.json",
                json.dumps({"schema": 1, "findings": [{"fingerprint": "not-hex"}]}),
            )
            with self.assertRaises(BaselineError):
                load_baseline(repo.root, "entries.json")


class SuppressionCliTests(unittest.TestCase):
    def test_baseline_cli_then_check_with_baseline(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\n" + FIXTURE_LINE)
            code, out, err = invoke(["-C", str(repo.root), "baseline"])
            self.assertEqual(code, 0, err)
            self.assertIn("wrote baseline with", out)
            self.assertTrue((repo.root / ".ctxproof-baseline.json").is_file())

            code, out, err = invoke(
                [
                    "-C",
                    str(repo.root),
                    "check",
                    "--baseline",
                    ".ctxproof-baseline.json",
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(code, 0, out + err)
            payload = json.loads(out)
            baseline_doc = json.loads(
                (repo.root / ".ctxproof-baseline.json").read_text(encoding="utf-8")
            )
            self.assertGreaterEqual(len(baseline_doc["findings"]), 1)
            self.assertEqual(payload["findings"], [])
            self.assertEqual(payload["summary"]["suppressed"], len(baseline_doc["findings"]))
            self.assertEqual(payload["summary"]["score"], 100)
            self.assertTrue(
                all(item["source"] == "baseline" for item in payload["suppressed"])
            )

    def test_check_reports_missing_baseline_as_exit_two(self) -> None:
        with GitRepo() as repo:
            code, _, err = invoke(
                ["-C", str(repo.root), "check", "--baseline", "nope.json"]
            )
            self.assertEqual(code, 2)
            self.assertIn("baseline file not found", err)


if __name__ == "__main__":
    unittest.main()
