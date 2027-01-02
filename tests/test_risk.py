"""Tests for risk, supply-chain dependency rules (DEP001/DEP002), and repository checks."""

from __future__ import annotations

import unittest

from tests.helpers import GitRepo, by_rule


class DependencyAndRiskRulesTests(unittest.TestCase):
    def test_dep002_flags_unpinned_wildcards_http_and_git_urls(self) -> None:
        with GitRepo({"package.json": '{"dependencies": {"zod": "3.22.0"}}\n'}) as repo:
            repo.write(
                "package.json",
                '{\n  "dependencies": {\n    "zod": "3.22.0",\n    "foo": "latest",\n    "bar": "*"\n  }\n}\n',
            )
            hits = by_rule(repo.scan(), "DEP002")
            self.assertEqual(len(hits), 2)
            self.assertTrue(all(h.severity == "warning" for h in hits))

        with GitRepo({"requirements.txt": "requests==2.32.0\n"}) as repo:
            repo.write(
                "requirements.txt",
                "# safe comment with http://example.com\n"
                "requests==2.32.0\n"
                "--extra-index-url http://insecure.local/simple\n"
                "pkg @ git+https://github.com/org/repo.git@main\n",
            )
            hits = by_rule(repo.scan(), "DEP002")
            self.assertEqual(len(hits), 2)

    def test_dep002_allows_pinned_dependencies_and_non_manifests(self) -> None:
        with GitRepo({"pyproject.toml": '[project]\ndependencies = ["pkg==1.2.3"]\n'}) as repo:
            repo.write(
                "pyproject.toml",
                '[project]\ndependencies = ["pkg==1.2.3", "other>=2.0.0"]\n',
            )
            repo.write("notes.txt", 'bad = "*"\nurl = "http://example.com"\n')
            self.assertEqual(by_rule(repo.scan(), "DEP002"), [])


if __name__ == "__main__":
    unittest.main()
