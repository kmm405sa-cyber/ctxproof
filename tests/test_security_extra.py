"""Tests for SEC001, SEC002, TST003 and extended SP001 detection."""

from __future__ import annotations

import unittest

from ctxproof.render import render_html, render_json, render_markdown, render_sarif, render_text
from tests.helpers import GitRepo, by_rule


class DangerousApiRuleTests(unittest.TestCase):
    def test_sec001_flags_dangerous_added_calls(self) -> None:
        cases = {
            "result = eval(user_input)\n": "dynamic code evaluation",
            "run = exec(payload, {})\n": "dynamic code evaluation",
            "handler = new Function('return 1')\n": "dynamic code evaluation",
            "data = yaml.load(raw)\n": "unsafe YAML load",
            "obj = pickle.loads(blob)\n": "unsafe deserialization",
            "os.system(cmd)\n": "shell command execution",
            "child_process.exec(line)\n": "shell command execution",
            "subprocess.run(cmd, shell=True)\n": "shell command execution",
        }
        for line, expected in cases.items():
            with self.subTest(line=line.strip()):
                with GitRepo({"src/app.py": "x = 1\n"}) as repo:
                    repo.write("src/app.py", "x = 1\n" + line)
                    findings = by_rule(repo.scan(), "SEC001")
                    self.assertEqual(len(findings), 1, findings)
                    self.assertIn(expected, findings[0].message)
                    self.assertEqual(findings[0].line, 2)
                    self.assertEqual(findings[0].severity, "error")

    def test_sec001_allows_safe_variants_and_skips_non_code(self) -> None:
        safe = (
            "model.eval()\n"
            "regex.exec(text)\n"
            "loader = yaml.load(raw, Loader=yaml.SafeLoader)\n"
            "data = yaml.safe_load(raw)\n"
            "# eval(user_input) in a comment\n"
        )
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\n" + safe)
            self.assertEqual(by_rule(repo.scan(), "SEC001"), [])

        with GitRepo({"tests/test_app.py": "x = 1\n", "docs/guide.md": "guide\n"}) as repo:
            repo.write("tests/test_app.py", "x = 1\nresult = eval(user_input)\n")
            repo.write("docs/guide.md", "guide\n\n    eval(user_input)\n")
            self.assertEqual(by_rule(repo.scan(), "SEC001"), [])

    def test_sec001_does_not_echo_the_source_line(self) -> None:
        marker = "SENSITIVE_PAYLOAD_TOKEN"
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\nresult = eval(" + marker + ")\n")
            report = repo.scan()
            self.assertEqual(len(by_rule(report, "SEC001")), 1)
            for output in (
                render_text(report),
                render_json(report),
                render_markdown(report),
                render_sarif(report),
                render_html(report),
            ):
                self.assertNotIn(marker, output)


class TlsVerificationRuleTests(unittest.TestCase):
    def test_sec002_flags_disabled_tls_verification(self) -> None:
        cases = (
            "requests.get(url, verify=False)\n",
            "ctx = ssl._create_unverified_context()\n",
            "ctx.verify_mode = ssl.CERT_NONE\n",
            "const agent = { rejectUnauthorized: false };\n",
            "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
            "transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}\n",
            "git config http.sslVerify false\n",
            "ctx.check_hostname = False\n",
        )
        for line in cases:
            with self.subTest(line=line.strip()):
                with GitRepo({"src/app.ts": "const x = 1;\n"}) as repo:
                    repo.write("src/app.ts", "const x = 1;\n" + line)
                    findings = by_rule(repo.scan(), "SEC002")
                    self.assertEqual(len(findings), 1, findings)
                    self.assertEqual(findings[0].line, 2)
                    self.assertEqual(findings[0].severity, "error")
                    self.assertIn("TLS", findings[0].message + findings[0].title)

    def test_sec002_skips_safe_code_comments_tests_and_docs(self) -> None:
        safe = (
            "requests.get(url, verify=True)\n"
            "ctx = ssl.create_default_context()\n"
            "# verify=False is only mentioned in this comment\n"
            "options = {'verify': True}\n"
        )
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\n" + safe)
            self.assertEqual(by_rule(repo.scan(), "SEC002"), [])

        with GitRepo({"tests/test_api.py": "x = 1\n", "docs/tls.md": "# TLS\n"}) as repo:
            repo.write("tests/test_api.py", "x = 1\nrequests.get(url, verify=False)\n")
            repo.write("docs/tls.md", "# TLS\n\nverify=False\n")
            self.assertEqual(by_rule(repo.scan(), "SEC002"), [])


class ExtendedSecretRuleTests(unittest.TestCase):
    def test_sp001_detects_slack_and_discord_webhooks(self) -> None:
        slack = "https://hooks.slack.com/" + "services/T00000000/B00000000/" + "abcdefghijklmnopqrstuvwx"
        discord = "https://discord.com/" + "api/webhooks/123456789012345678/" + "abcdefghijklmnopqrstuvwxyz"
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\n")
            repo.write("config/alerts.toml", f'url = "{slack}"\nwebhook = "{discord}"\n')
            findings = by_rule(repo.scan(), "SP001")
            labels = {f.line: f.message for f in findings}
            self.assertEqual(set(labels), {1, 2})
            self.assertIn("Slack webhook", labels[1])
            self.assertIn("Discord webhook", labels[2])
            self.assertNotIn(slack, " ".join(labels.values()))
            self.assertNotIn(discord, " ".join(labels.values()))

    def test_sp001_detects_embedded_url_credentials_but_not_placeholders(self) -> None:
        real = "https://svc:" + "Kq8vR2mZ7pL4" + "@db.example.com/orders"
        placeholder = "https://user:" + "password" + "@db.example.com/orders"
        template = "https://user:" + "${DB_PASSWORD}" + "@db.example.com/orders"
        with GitRepo({"config/settings.yaml": "db: postgres://localhost/app\n"}) as repo:
            repo.write(
                "config/settings.yaml",
                f"db: postgres://localhost/app\nprimary: {real}\nplaceholder: {placeholder}\ntemplate: {template}\n",
            )
            findings = by_rule(repo.scan(), "SP001")
            self.assertEqual(len(findings), 1, findings)
            self.assertEqual(findings[0].line, 2)
            self.assertIn("embedded credentials", findings[0].message)
            self.assertNotIn("Kq8vR2mZ7pL4", findings[0].message)


class SkippedTestRuleTests(unittest.TestCase):
    def test_tst003_flags_added_skip_markers_in_tests(self) -> None:
        cases = {
            "python_unittest": "@unittest." + 'skip("flaky")\ndef test_a():\n    pass\n',
            "python_pytest": "@pytest." + 'mark.skip(reason="flaky")\ndef test_b():\n    pass\n',
            "python_skip_call": "def test_c():\n    pytest." + 'skip("later")\n',
            "python_skip_test": "class T:\n    def test_d(self):\n        self." + 'skipTest("later")\n',
            "js_test_skip": 'describe.' + 'skip("suite", () => {});\n',
            "js_xit": "xit" + '("pending", () => {});\n',
            "go_skip": "func TestX(t *testing.T) {\n    t." + 'Skip("not yet")\n}\n',
            "rust_ignore": "#[" + "ignore]\nfn test_x() {}\n",
            "java_disabled": "@" + "Disabled\nvoid testX() {}\n",
            "csharp_skip": "[" + 'Fact(Skip = "later")]\npublic void TestX() {}\n',
            "php_skip": "public function testX() {\n    $this->" + 'markTest' + 'Skipped("later");\n}\n',
        }
        filenames = {
            "python_unittest": "tests/test_a.py",
            "python_pytest": "tests/test_b.py",
            "python_skip_call": "tests/test_c.py",
            "python_skip_test": "tests/test_d.py",
            "js_test_skip": "src/__tests__/a.test.ts",
            "js_xit": "src/a.test.js",
            "go_skip": "pkg/a_test.go",
            "rust_ignore": "tests/integration.rs",
            "java_disabled": "src/test/java/AppTest.java",
            "csharp_skip": "tests/AppTests.cs",
            "php_skip": "tests/AppTest.php",
        }
        for name, content in cases.items():
            with self.subTest(name=name):
                with GitRepo({"tests/test_base.py": "def test_base():\n    assert True\n"}) as repo:
                    repo.write(filenames[name], content)
                    findings = by_rule(repo.scan(), "TST003")
                    self.assertGreaterEqual(len(findings), 1, (name, content))
                    self.assertTrue(all(f.confidence == "high" for f in findings))

    def test_tst003_ignores_non_test_files_comments_and_regular_tests(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\n# pytest." + 'skip("only a comment")\n')
            self.assertEqual(by_rule(repo.scan(), "TST003"), [])

        with GitRepo({"tests/test_ok.py": "def test_ok():\n    assert True\n"}) as repo:
            repo.write(
                "tests/test_ok.py",
                "import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
            )
            self.assertEqual(by_rule(repo.scan(), "TST003"), [])


if __name__ == "__main__":
    unittest.main()
