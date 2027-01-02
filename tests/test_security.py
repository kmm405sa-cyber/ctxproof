"""Tests for SP001-SP003 secret detection rules."""

from __future__ import annotations

import unittest

from ctxproof.render import render_json, render_markdown, render_sarif, render_text
from tests.helpers import GitRepo, by_rule

AWS_KEY = "AKIA" + "Z7Q2RT5YUJ8KLMNP"


class SecretRuleTests(unittest.TestCase):
    def test_sp001_detects_aws_key_without_echoing_value(self) -> None:
        with GitRepo({"src/settings.py": "# settings\n"}) as repo:
            repo.write("src/settings.py", f'# settings\naws_access_key_id = "{AWS_KEY}"\n')
            report = repo.scan()
            findings = by_rule(report, "SP001")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "src/settings.py")
            self.assertEqual(findings[0].line, 2)
            self.assertIn("AWS access key ID", findings[0].message)
            for output in (
                render_text(report),
                render_json(report),
                render_markdown(report),
                render_sarif(report),
            ):
                self.assertNotIn(AWS_KEY, output)

    def test_sp001_detects_github_token_in_json(self) -> None:
        token = "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
        with GitRepo({"src/settings.py": "# settings\n"}) as repo:
            repo.write("config/deploy.json", f'{{"github_token": "{token}"}}\n')
            report = repo.scan()
            findings = by_rule(report, "SP001")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "config/deploy.json")
            self.assertEqual(findings[0].line, 1)
            self.assertIn("GitHub token", findings[0].message)
            self.assertNotIn(token, findings[0].message)

    def test_sp001_ignores_documented_example_key(self) -> None:
        with GitRepo({"src/settings.py": "# settings\n"}) as repo:
            repo.write(
                "src/settings.py",
                '# settings\naws_access_key_id = "AKIAIOSFODNN7EXAMPLE"\n',
            )
            self.assertEqual(by_rule(repo.scan(), "SP001"), [])

    def test_sp001_ignores_environment_references_and_placeholders(self) -> None:
        content = (
            "# settings\n"
            'api_key = os.environ["API_KEY"]\n'
            'password = get_password()\n'
            'password = "your_password_here"\n'
            'client_secret = "changeme"\n'
            'auth_token = "<token>"\n'
            'secret = "{{ vault_secret }}"\n'
        )
        with GitRepo({"src/settings.py": "x = 1\n"}) as repo:
            repo.write("src/settings.py", content)
            self.assertEqual(by_rule(repo.scan(), "SP001"), [])

    def test_sp001_detects_generic_quoted_and_env_assignments(self) -> None:
        with GitRepo({"src/settings.py": "x = 1\n"}) as repo:
            repo.write(
                "src/settings.py",
                'x = 1\nclient_secret = "s3cr3t' + 'V4lu3-XYZ9"\n',
            )
            repo.write("config/app.env", "API_KEY=abcd1234efgh5678\n")
            report = repo.scan()
            findings = by_rule(report, "SP001")
            by_file = {f.file: f for f in findings}
            self.assertIn("src/settings.py", by_file)
            self.assertIn("client_secret", by_file["src/settings.py"].message)
            self.assertIn("config/app.env", by_file)
            self.assertIn("api_key", by_file["config/app.env"].message)

    def test_sp001_ignores_sample_markers_and_env_function_calls(self) -> None:
        content = (
            "x = 1\n"
            'api_key = "EXAMPLE_API_KEY_VALUE"\n'
            'token = "dummy-token-value-for-tests"\n'
            "PASSWORD=load_password_from_vault()\n"
        )
        with GitRepo({"src/settings.py": "x = 1\n"}) as repo:
            repo.write("src/settings.py", content)
            self.assertEqual(by_rule(repo.scan(), "SP001"), [])

    def test_sp002_flags_env_key_and_credential_files(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write(".env", "DEBUG=true\n")
            repo.write("certs/server.key", "opaque\n")
            repo.write("deploy/.netrc", "machine example.com\n")
            report = repo.scan()
            files = {f.file for f in by_rule(report, "SP002")}
            self.assertEqual(files, {".env", "certs/server.key", "deploy/.netrc"})
            messages = {f.file: f.message for f in by_rule(report, "SP002")}
            self.assertIn("environment file", messages[".env"])

    def test_sp002_allows_env_templates(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write(".env.example", "API_KEY=changeme\n")
            repo.write(".env.sample", "API_KEY=changeme\n")
            self.assertEqual(by_rule(repo.scan(), "SP002"), [])

    def test_sp002_does_not_flag_removed_sensitive_file(self) -> None:
        with GitRepo({".env": "API_KEY=changeme\n"}) as repo:
            repo.remove(".env")
            self.assertEqual(by_rule(repo.scan(), "SP002"), [])

    def test_sp003_flags_high_entropy_literal_on_key_like_name(self) -> None:
        value = "Xk9mQ2vR7pL4tW8zB3nF6hJ1cY5dG0aE"
        with GitRepo({"src/auth.py": "x = 1\n"}) as repo:
            repo.write("src/auth.py", f'x = 1\nsigning_key = "{value}"\n')
            report = repo.scan()
            sp001 = by_rule(report, "SP001")
            sp003 = by_rule(report, "SP003")
            self.assertEqual(sp001, [])
            self.assertEqual(len(sp003), 1)
            self.assertEqual(sp003[0].line, 2)
            self.assertIn("high-entropy", sp003[0].message)
            self.assertIn("signing_key", sp003[0].message)
            self.assertNotIn(value, sp003[0].message)

    def test_sp003_skips_low_entropy_and_test_files(self) -> None:
        value = "Xk9mQ2vR7pL4tW8zB3nF6hJ1cY5dG0aE"
        with GitRepo({"src/auth.py": "x = 1\n", "tests/test_auth.py": "x = 1\n"}) as repo:
            repo.write("src/auth.py", 'x = 1\nsigning_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n')
            repo.write("tests/test_auth.py", f'x = 1\nsigning_key = "{value}"\n')
            self.assertEqual(by_rule(repo.scan(), "SP003"), [])

    def test_sp001_ignores_tokenizer_and_plural_token_metadata_while_catching_auth_tokens(self) -> None:
        sample_auth = "Val9876" + "54321Unit"
        content = (
            "x = 1\n"
            'default_tokenizer = "chars-per-4"\n'
            'tokenizer = "o200k_base"\n'
            'tokens = "tiktoken-bpe-cache"\n'
            'token_mode = "code-aware"\n'
            f'authToken = "{sample_auth}"\n'
        )
        with GitRepo({"src/settings.py": "x = 1\n"}) as repo:
            repo.write("src/settings.py", content)
            findings = by_rule(repo.scan(), "SP001")
            self.assertEqual(len(findings), 1)
            self.assertIn("authtoken", findings[0].message)

    def test_existing_secret_line_is_not_reported_when_only_surroundings_change(self) -> None:
        with GitRepo({"src/settings.py": f'key = "{AWS_KEY}"\n'}) as repo:
            repo.write("src/settings.py", f'key = "{AWS_KEY}"\n# trailing note\n')
            findings = by_rule(repo.scan(), "SP001")
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
