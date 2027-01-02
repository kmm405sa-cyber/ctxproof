"""Tests for centralized subprocess execution security and sandbox capabilities."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ctxproof.execsec import (
    ExecutionPolicy,
    ExecutionSecurityError,
    build_sanitized_env,
    detect_sandbox_backends,
    execute_command,
    redact_secrets,
    sanitize_single_line,
    secret_values_from_env,
    select_backend,
    validate_command,
)


class ExecutionSecurityTests(unittest.TestCase):
    def test_env_allowlist_strips_secrets_and_unknown_vars(self) -> None:
        fake_env = {
            "PATH": "/usr/bin",
            "GITHUB_" + "TOKEN": "ghp_" + "9fK2mQ7xR4tV8wZ1nC6bH3jL5sD0pY2aE",
            "AWS_" + "SECRET_ACCESS_KEY": "super-" + "secret-value-1234",
            "CUSTOM_LEAK": "should-not-propagate",
        }
        with tempfile.TemporaryDirectory() as tmp:
            clean = build_sanitized_env(
                base_env=fake_env,
                temp_dir=Path(tmp),
                extra={"SAFE_FLAG": "1", "EXTRA_TOKEN": "nope"},
            )
            self.assertEqual(clean.get("PATH"), "/usr/bin")
            self.assertEqual(clean.get("SAFE_FLAG"), "1")
            self.assertNotIn("EXTRA_TOKEN", clean)
            self.assertNotIn("GITHUB_TOKEN", clean)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", clean)
            self.assertNotIn("CUSTOM_LEAK", clean)
            self.assertEqual(clean["TMPDIR"], tmp)
            if os.name == "nt":
                self.assertEqual(clean.get("USERPROFILE"), tmp)
            secrets = secret_values_from_env(fake_env)
            self.assertEqual(len(secrets), 2)

    def test_redact_secrets_masks_tokens_urls_and_private_keys(self) -> None:
        gh_tok = "ghp_" + "9fK2mQ7xR4tV8wZ1nC6bH3jL5sD0pY2aE7uG"
        aws_id = "AKIA" + "XKQ2M7Z4R3T6W5YB"
        pem = "-----BEGIN " + "PRIVATE KEY-----\nABCDEF\n-----END " + "PRIVATE KEY-----"
        db_uri = "https://" + "user:Pass" + "1234@db.local/app"
        raw = f"tok={gh_tok} aws={aws_id} {db_uri}\n{pem}\nmy-env-secret-value"
        masked = redact_secrets(raw, extra_secrets=["my-env-secret-value"])
        self.assertNotIn(gh_tok, masked)
        self.assertNotIn(aws_id, masked)
        self.assertNotIn("Pass1234", masked)
        self.assertNotIn("ABCDEF", masked)
        self.assertNotIn("my-env-secret-value", masked)
        self.assertIn("[REDACTED]", masked)
        self.assertIn("[REDACTED_PRIVATE_KEY]", masked)
        self.assertEqual(sanitize_single_line("a\nb\x1b[31m"), "a b")

    def test_sandbox_selection_fails_closed_when_isolated_unavailable(self) -> None:
        backends = detect_sandbox_backends()
        self.assertIn("restricted-direct", backends)
        self.assertFalse(backends["restricted-direct"].isolated)
        self.assertEqual(backends["restricted-direct"].isolation_level, "restricted-direct")

        with mock.patch("ctxproof.execsec.shutil.which", return_value=None):
            with self.assertRaises(ExecutionSecurityError):
                select_backend(ExecutionPolicy(allow_execution=True, require_sandbox=True))
            with self.assertRaises(ExecutionSecurityError):
                select_backend(ExecutionPolicy(allow_execution=True, preferred_sandbox="bwrap"))
            with self.assertRaises(ExecutionSecurityError):
                select_backend(ExecutionPolicy(allow_execution=True, preferred_sandbox="unknown-sb"))

        with mock.patch("ctxproof.execsec.sys.platform", "linux"), mock.patch(
            "ctxproof.execsec.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b == "bwrap" else None
        ):
            chosen = select_backend(ExecutionPolicy(allow_execution=True, require_sandbox=True))
            self.assertEqual(chosen.name, "bwrap")
            self.assertTrue(chosen.isolated)
            self.assertTrue(chosen.network_restricted)

    def test_command_validation_blocks_traversal_and_unlisted_prefixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ExecutionSecurityError):
                validate_command([], root, ExecutionPolicy(allow_execution=True))
            with self.assertRaises(ExecutionSecurityError):
                validate_command(["python", "bad\x00arg"], root, ExecutionPolicy(allow_execution=True))
            outside = os.path.join("..", "evil.sh")
            with self.assertRaises(ExecutionSecurityError):
                validate_command([outside], root, ExecutionPolicy(allow_execution=True))
            allow_pol = ExecutionPolicy(
                allow_execution=True,
                allowed_command_prefixes=((sys.executable, "-m", "unittest"),),
            )
            with self.assertRaises(ExecutionSecurityError):
                validate_command([sys.executable, "-c", "print(1)"], root, allow_pol)
            ok = validate_command([sys.executable, "-m", "unittest", "-q"], root, allow_pol)
            self.assertEqual(ok[0], sys.executable)

    def test_execute_command_disabled_by_default_redacts_caps_and_kills_on_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ExecutionSecurityError):
                execute_command([sys.executable, "-c", "print(1)"], root, ExecutionPolicy())

            runtime_tok = "SECRET_RUNTIME_" + "TOKEN_987654"
            pol = ExecutionPolicy(allow_execution=True, max_output_bytes=1024, timeout_seconds=10)
            with mock.patch.dict(os.environ, {"MY_APP_SECRET": runtime_tok}):
                res = execute_command(
                    [
                        sys.executable,
                        "-c",
                        "import os, sys; print('env=' + str(os.environ.get('MY_APP_SECRET'))); "
                        f"print('leaked=' + '{runtime_tok}'); "
                        "print('noise=' + ('A' * 3000))",
                    ],
                    root,
                    pol,
                )
            self.assertTrue(res.executed)
            self.assertEqual(res.exit_code, 0)
            self.assertFalse(res.timed_out)
            self.assertTrue(res.truncated)
            self.assertTrue(res.env_allowlisted)
            self.assertEqual(len(res.output_sha256), 64)
            self.assertIn("env=None", res.stdout)
            self.assertNotIn(runtime_tok, res.stdout)
            self.assertGreater(res.stdout_bytes, 3000)

            timeout_pol = ExecutionPolicy(allow_execution=True, timeout_seconds=1)
            timed = execute_command(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                root,
                timeout_pol,
            )
            self.assertTrue(timed.timed_out)
            self.assertIsNone(timed.exit_code)


if __name__ == "__main__":
    unittest.main()
