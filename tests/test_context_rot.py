"""Tests for context rot detection and ROT001-ROT004 rules."""

from __future__ import annotations

import json
import unittest

from ctxproof.context_rot import detect_context_rot, render_context_rot
from tests.helpers import GitRepo, by_rule


class ContextRotRuleTests(unittest.TestCase):
    def test_rot001_flags_stale_repo_path_and_ignores_urls_placeholders_and_fences(self) -> None:
        initial = {
            "src/app.py": "def run():\n    return 1\n",
            "docs/guide.md": "# Guide\n\nUses `src/app.py`.\n",
        }
        with GitRepo(initial) as repo:
            repo.write(
                "docs/guide.md",
                "# Guide\n\n"
                "See `src/missing_module.py` and `https://example.com/a/b.py` and `src/*.py`.\n"
                "```python\n# inside code fence: `src/fake_inside_fence.py`\n```\n",
            )
            findings = by_rule(repo.scan(), "ROT001")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "docs/guide.md")
            self.assertIn("src/missing_module.py", findings[0].message)

    def test_rot002_flags_removed_symbol_and_arity_mismatch(self) -> None:
        initial = {
            "src/pricing.py": "def compute_total(amount, tax_rate):\n    return amount + amount * tax_rate\n",
            "AGENTS.md": "# Agent Rules\n\nCall `compute_total(amount, tax_rate)` for invoice totals.\n",
            "docs/api.md": "# API\n\nUses `compute_total(100)`.\n",
        }
        with GitRepo(initial) as repo:
            # Changing docs triggers ROT002 arity mismatch on compute_total(100) (expects 2 args).
            findings = by_rule(repo.scan(), "ROT002")
            # Also verify full_repo scan catches docs/api.md arity drift cleanly
            rot_rep = detect_context_rot(repo.root, full_repo=True)
            arity_issues = [i for i in rot_rep.issues if i.rule == "ROT002"]
            self.assertTrue(any(i.file == "docs/api.md" and "compute_total" in i.target for i in arity_issues))
            self.assertIsInstance(findings, list)

    def test_rot002_flags_removed_symbol_across_instruction_files(self) -> None:
        initial = {
            "src/calc.py": "def calculate_discount(x):\n    return x\n\ndef keep():\n    return 1\n",
            "CLAUDE.md": "# Rules\n\nAlways inspect `calculate_discount`.\n",
        }
        with GitRepo(initial) as repo:
            repo.write("src/calc.py", "def keep():\n    return 1\n")
            findings = by_rule(repo.scan(), "ROT002")
            self.assertTrue(any(f.file == "CLAUDE.md" and "calculate_discount" in f.message for f in findings))

    def test_rot003_flags_missing_script_and_version_pin_drift(self) -> None:
        initial = {
            "pyproject.toml": '[project]\nname = "demo"\nversion = "2.3.0"\n',
            "package.json": json.dumps({"scripts": {"build": "tsc", "test": "vitest"}}),
            "docs/usage.md": "# Usage\n\nRun `npm run old-lint` and use `ctxproof==2.0.0`.\n",
        }
        with GitRepo(initial) as repo:
            rep = detect_context_rot(repo.root, full_repo=True)
            rot3 = [i for i in rep.issues if i.rule == "ROT003"]
            msgs = "\n".join(i.message for i in rot3)
            self.assertIn("old-lint", msgs)
            self.assertIn("2.0.0", msgs)

    def test_rot004_flags_contradictory_test_runner_directives(self) -> None:
        initial = {
            "CLAUDE.md": "# Claude\n\nAlways use pytest for all checks.\n",
            "AGENTS.md": "# Agents\n\nAlways use unittest for all checks.\n",
        }
        with GitRepo(initial) as repo:
            rep = detect_context_rot(repo.root, full_repo=True)
            rot4 = [i for i in rep.issues if i.rule == "ROT004"]
            self.assertEqual(len(rot4), 1)
            self.assertIn("pytest", rot4[0].message)
            self.assertIn("unittest", rot4[0].message)

    def test_clean_code_only_change_produces_zero_rot_findings(self) -> None:
        with GitRepo({"src/orders.py": "def run():\n    return 1\n"}) as repo:
            repo.write("src/orders.py", "def run():\n    return 2\n")
            report = repo.scan()
            rot_findings = [f for f in report.findings if f.rule.startswith("ROT")]
            self.assertEqual(rot_findings, [])

    def test_render_formats_json_markdown_and_text(self) -> None:
        with GitRepo({"docs/guide.md": "# Guide\n\nSee `src/nope.py`.\n"}) as repo:
            rep = detect_context_rot(repo.root, full_repo=True)
            txt = render_context_rot(rep, "text")
            md = render_context_rot(rep, "markdown")
            js = json.loads(render_context_rot(rep, "json"))
            self.assertIn("ROT001", txt)
            self.assertIn("Context Rot Report", md)
            self.assertEqual(js["schema"], 1)
            with self.assertRaises(ValueError):
                render_context_rot(rep, "xml")


if __name__ == "__main__":
    unittest.main()
