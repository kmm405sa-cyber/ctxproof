"""Tests for schema 2 configuration: profiles, suppressions, baseline and env."""

from __future__ import annotations

import datetime as dt
import tempfile
import unittest
from pathlib import Path

from ctxproof.config import Config, ConfigError, Suppression, load_config
from ctxproof.model import Finding


class ConfigV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ctxproof-config2-")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, text: str, name: str = ".ctxproof.toml") -> Path:
        path = self.root / name
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    def test_full_schema_2_document(self) -> None:
        self.write(
            "schema = 2\n"
            "[ctxproof]\n"
            'profile = "strict"\n'
            'fail_on = "warning"\n'
            'baseline = "./.ctxproof-baseline.json"\n'
            "[[ctxproof.suppress]]\n"
            'rule = "sp001"\n'
            'path = "./src/*"\n'
            'reason = "  Test fixture   key  "\n'
            'expires = "2030-01-31"\n'
            "[[ctxproof.suppress]]\n"
            'rule = "DOC003"\n'
            'fingerprint = "0123456789ABCDEF"\n'
            'reason = "Legacy doc"\n'
        )
        config = load_config(self.root, env={})
        self.assertEqual(config.profile, "strict")
        self.assertEqual(config.fail_on, "warning")
        self.assertEqual(config.baseline, ".ctxproof-baseline.json")
        self.assertEqual(len(config.suppressions), 2)
        first, second = config.suppressions
        self.assertEqual(first.rule, "SP001")
        self.assertEqual(first.path, "src/*")
        self.assertEqual(first.reason, "Test fixture key")
        self.assertEqual(first.expires, "2030-01-31")
        self.assertEqual(second.fingerprint, "0123456789abcdef")
        self.assertIsNone(second.path)
        self.assertIsNone(second.expires)

    def test_schema_1_remains_valid(self) -> None:
        self.write("schema = 1\n[ctxproof]\nmax_files = 7\n")
        config = load_config(self.root, env={})
        self.assertEqual(config.max_files, 7)
        self.assertEqual(config.profile, "default")

    def test_unsupported_schema_and_unknown_top_level_keys_rejected(self) -> None:
        self.write("schema = 3\n[ctxproof]\n")
        with self.assertRaises(ConfigError) as ctx:
            load_config(self.root, env={})
        self.assertIn("unsupported config schema", str(ctx.exception))

        self.write("tool = 'other'\n[ctxproof]\n")
        with self.assertRaises(ConfigError) as ctx:
            load_config(self.root, env={})
        self.assertIn("tool", str(ctx.exception))

    def test_invalid_profile_fail_on_and_baseline(self) -> None:
        cases = [
            ("unknown profile 'paranoid'", '[ctxproof]\nprofile = "paranoid"\n'),
            ("invalid fail_on value 'fatal'", '[ctxproof]\nfail_on = "fatal"\n'),
            ("'profile' must be a non-empty string", "[ctxproof]\nprofile = 3\n"),
            ("must not contain '..'", '[ctxproof]\nbaseline = "../outside.json"\n'),
            ("'baseline' must be a relative path", '[ctxproof]\nbaseline = "C:/temp/x.json"\n'),
        ]
        for expected, text in cases:
            with self.subTest(text=text):
                self.write(text)
                with self.assertRaises(ConfigError) as ctx:
                    load_config(self.root, env={})
                self.assertIn(expected, str(ctx.exception))

    def test_oversized_config_is_rejected(self) -> None:
        self.write("[ctxproof]\n# " + "x" * (1024 * 1024) + "\n")
        with self.assertRaises(ConfigError) as ctx:
            load_config(self.root, env={})
        self.assertIn("larger than", str(ctx.exception))

    def test_suppression_validation(self) -> None:
        cases = [
            "[[ctxproof.suppress]]\nrule = 'SP001'\n",
            "[[ctxproof.suppress]]\nreason = 'Why'\n",
            "[[ctxproof.suppress]]\nrule = 'SP001'\nreason = '   '\n",
            "[[ctxproof.suppress]]\nrule = 'SP999'\nreason = 'Why'\n",
            "[[ctxproof.suppress]]\nrule = 'SP001'\nreason = 'Why'\nfingerprint = 'XYZ'\n",
            "[[ctxproof.suppress]]\nrule = 'SP001'\nreason = 'Why'\nexpires = 'next tuesday'\n",
            "[[ctxproof.suppress]]\nrule = 'SP001'\nreason = 'Why'\nowner = 'me'\n",
            "[[ctxproof.suppress]]\nrule = 'SP001'\nreason = 'Why'\npath = ''\n",
            "ctxproof = { suppress = ['bad'] }\n",
        ]
        for text in cases:
            with self.subTest(text=text):
                self.write(text)
                with self.assertRaises(ConfigError):
                    load_config(self.root, env={})

    def test_suppression_reason_length_limit(self) -> None:
        self.write("[[ctxproof.suppress]]\nrule = 'SP001'\nreason = '" + "x" * 241 + "'\n")
        with self.assertRaises(ConfigError) as ctx:
            load_config(self.root, env={})
        self.assertIn("240", str(ctx.exception))

    def test_environment_precedence(self) -> None:
        self.write('[ctxproof]\nprofile = "security"\nfail_on = "info"\n')
        other = self.write('[ctxproof]\nprofile = "lightweight"\n', name="other.toml")
        config = load_config(self.root, env={})
        self.assertEqual((config.profile, config.fail_on), ("security", "info"))

        env_config = load_config(self.root, env={"CTXPROOF_CONFIG": str(other)})
        self.assertEqual(env_config.profile, "lightweight")

        explicit = load_config(
            self.root, str(self.root / ".ctxproof.toml"), env={"CTXPROOF_CONFIG": str(other)}
        )
        self.assertEqual(explicit.profile, "security")

        overridden = load_config(
            self.root,
            env={"CTXPROOF_PROFILE": "strict", "CTXPROOF_FAIL_ON": "WARNING"},
        )
        self.assertEqual((overridden.profile, overridden.fail_on), ("strict", "warning"))

    def test_invalid_environment_values_are_config_errors(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            load_config(self.root, env={"CTXPROOF_PROFILE": "nope"})
        self.assertIn("CTXPROOF_PROFILE", str(ctx.exception))
        with self.assertRaises(ConfigError) as ctx:
            load_config(self.root, env={"CTXPROOF_FAIL_ON": "sometimes"})
        self.assertIn("CTXPROOF_FAIL_ON", str(ctx.exception))

    def test_environment_applies_even_without_config_file(self) -> None:
        config = load_config(self.root, env={"CTXPROOF_PROFILE": "security", "CTXPROOF_FAIL_ON": "never"})
        self.assertEqual(config.profile, "security")
        self.assertEqual(config.fail_on, "never")
        self.assertEqual(load_config(None, env={}), Config())


class SuppressionModelTests(unittest.TestCase):
    def test_matches_rule_path_and_fingerprint(self) -> None:
        finding = Finding(rule="SP001", message="secret", file="src/a.py", line=3)
        repo_finding = Finding(rule="RSK001", message="large change")
        by_rule = Suppression(rule="SP001", reason="fixture")
        self.assertTrue(by_rule.matches(finding))
        self.assertFalse(by_rule.matches(repo_finding))
        self.assertFalse(Suppression(rule="SP001", reason="x", path="other/*").matches(finding))
        self.assertTrue(Suppression(rule="SP001", reason="x", path="src/*").matches(finding))
        self.assertFalse(Suppression(rule="RSK001", reason="x", path="*").matches(repo_finding))
        self.assertTrue(Suppression(rule="RSK001", reason="x").matches(repo_finding))
        self.assertTrue(
            Suppression(rule="SP001", reason="x", fingerprint=finding.fingerprint).matches(finding)
        )
        self.assertFalse(
            Suppression(rule="SP001", reason="x", fingerprint="0" * 16).matches(finding)
        )

    def test_expiry_is_inclusive_and_timezone_free(self) -> None:
        suppression = Suppression(rule="SP001", reason="x", expires="2026-06-30")
        self.assertFalse(suppression.is_expired(dt.date(2026, 6, 30)))
        self.assertTrue(suppression.is_expired(dt.date(2026, 7, 1)))
        self.assertFalse(Suppression(rule="SP001", reason="x").is_expired(dt.date(9999, 1, 1)))


if __name__ == "__main__":
    unittest.main()
