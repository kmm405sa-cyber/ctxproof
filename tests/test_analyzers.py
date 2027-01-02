"""Tests for analyzer capability honesty and extended Python AST semantics."""

from __future__ import annotations

import unittest

from ctxproof import astpy, lang_parsers
from ctxproof.analyzers import analyzer_capabilities, extract_symbols_for_path
from tests.helpers import GitRepo, by_rule


class AnalyzerCapabilityTests(unittest.TestCase):
    def test_capability_levels_match_actual_analyzer(self) -> None:
        py_ok = extract_symbols_for_path("src/app.py", "def run(x):\n    return x\n")
        self.assertEqual(py_ok.capability_level, "ast-aware")
        self.assertTrue(py_ok.supported)
        self.assertIn("run", py_ok.symbols)

        py_bad = extract_symbols_for_path("src/bad.py", "def bad(:\n")
        self.assertEqual(py_bad.capability_level, "ast-aware")
        self.assertEqual(py_bad.symbols, {})
        self.assertIn("parse failed", py_bad.note)

        js_ok = extract_symbols_for_path("web/app.ts", "export function verifyOrder(x) { return true; }\n")
        self.assertEqual(js_ok.capability_level, "syntax-aware")
        self.assertIn("verifyOrder", js_ok.symbols)
        self.assertIn("not a full", js_ok.note)

        kt_ok = extract_symbols_for_path("src/App.kt", "class WidgetHelper {}\n")
        self.assertEqual(kt_ok.capability_level, "text-based")
        self.assertIn("WidgetHelper", kt_ok.symbols)

        doc = extract_symbols_for_path("README.md", "# Docs\n")
        self.assertEqual(doc.capability_level, "documentation-links")
        self.assertFalse(doc.supported)

        unknown = extract_symbols_for_path("data/blob.custom", "raw")
        self.assertEqual(unknown.capability_level, "unsupported")
        self.assertFalse(unknown.supported)

        caps = analyzer_capabilities()
        self.assertIsInstance(caps["tree_sitter_available"], bool)
        self.assertGreaterEqual(len(caps["parsers"]), 16)

    def test_multilanguage_lexers_and_comment_immune_security(self) -> None:
        ts_safe = (
            "/* block comment:\n"
            "   eval(untrusted)\n"
            "   rejectUnauthorized: false\n"
            "*/\n"
            "export function ok(name: string) { return name.trim(); } // new Function('x')\n"
        )
        with GitRepo({"src/app.ts": "export const v = 1;\n"}) as repo:
            repo.write("src/app.ts", ts_safe)
            report = repo.scan()
            self.assertEqual(by_rule(report, "SEC001"), [])
            self.assertEqual(by_rule(report, "SEC002"), [])

        luau_src = (
            "--[[\n loadstring('commented out') \n]]\n"
            "export type Item = { name: string }\n"
            "local function localFn(v: number): number return v end\n"
            "function Inventory:Add(item: Item) return localFn(1) end\n"
        )
        syn = lang_parsers.analyze_syntax("src/Inventory.luau", luau_src)
        self.assertEqual(syn.language, "luau")
        self.assertEqual([s.name for s in syn.symbols], ["Item", "localFn", "Inventory:Add"])
        self.assertEqual(syn.security_hits, ())

    def test_python_dataflow_ast003_ast004_and_tst004(self) -> None:
        tainted_src = (
            "import os\n"
            "def run_cmd(user_input: str):\n"
            "    cmd = user_input\n"
            "    return os.system(cmd)\n"
        )
        t_tree = astpy.parse_source(tainted_src).tree
        assert t_tree is not None
        flow = astpy.python_dataflow_hits(t_tree)
        self.assertTrue(any(h["sink"] == "os.system" and h["variable"] == "cmd" for h in flow))

        with GitRepo(
            {
                "src/svc.py": "def ok():\n    return 1\n",
                "web/handler.ts": "export function h() { return 1; }\n",
                "tests/test_svc.py": "def test_real():\n    assert 2 + 2 == 4\n",
                "tests/app.test.ts": "test('ok', () => { expect(2).toBe(2); });\n",
            }
        ) as repo:
            repo.write(
                "src/svc.py",
                "def bad(flag: bool) -> int:\n"
                "    try:\n"
                "        risky()\n"
                "    except Exception:\n"
                "        pass\n"
                "    return 1\n"
                "    dead = 99\n"
                "    return dead\n"
                "def specific_ok() -> None:\n"
                "    try:\n"
                "        int('x')\n"
                "    except ValueError:\n"
                "        pass\n",
            )
            repo.write(
                "web/handler.ts",
                "export function h() { try { work(); } catch (e) {} return 1; }\n",
            )
            repo.write(
                "tests/test_svc.py",
                "def test_fake():\n    assert True\n\ndef test_empty():\n    pass\n",
            )
            repo.write(
                "tests/app.test.ts",
                "test('fake', () => { expect(true).toBe(true); });\n",
            )
            report = repo.scan()
            ast3 = by_rule(report, "AST003")
            ast4 = by_rule(report, "AST004")
            tst4 = by_rule(report, "TST004")
            self.assertEqual(len(ast3), 2, ast3)  # Python broad silent except + TS empty catch; NOT specific_ok
            self.assertTrue(any("src/svc.py" == f.file for f in ast4), ast4)
            self.assertEqual(len(tst4), 3, tst4)  # assert True, def test_empty, expect(true).toBe(true)


class PythonAstSemanticsTests(unittest.TestCase):
    def test_sec001_sec002_eliminate_string_and_docstring_false_positives(self) -> None:
        benign_python = (
            '"""Documentation example:\n'
            "Do not call eval(x) or yaml.load(raw) or requests.get(u, verify=False) or os.system(cmd).\n"
            '"""\n'
            'HELP_TEXT = "Never run subprocess.run(cmd, shell=True) or ssl._create_unverified_context()"\n'
            'REGEX_NOTE = "eval(input)"\n'
            "def safe(model, pattern):\n"
            "    model.eval()\n"
            "    return pattern.exec('ok')\n"
        )
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", benign_python)
            report = repo.scan()
            self.assertEqual(by_rule(report, "SEC001"), [])
            self.assertEqual(by_rule(report, "SEC002"), [])

    def test_sec001_catches_aliased_builtins_and_pickle(self) -> None:
        risky_python = (
            "from builtins import eval as dyn_eval\n"
            "import pickle as pkl\n"
            "def bad(x, blob):\n"
            "    return dyn_eval(x), pkl.loads(blob)\n"
        )
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", risky_python)
            sec1 = by_rule(repo.scan(), "SEC001")
            self.assertGreaterEqual(len(sec1), 1)

    def test_signatures_api_compat_imports_and_summary(self) -> None:
        old_src = (
            "import json as j\n"
            "async def fetch(url: str, *, timeout: int = 5) -> str:\n"
            "    return url\n"
            "def helper(x: int) -> int:\n"
            "    return x\n"
        )
        new_compatible = (
            "from typing import Any\n"
            "import json as j\n"
            "async def fetch(url: str, *, timeout: int = 5, retries: int = 1) -> str:\n"
            "    return url\n"
            "def helper(x: int) -> int:\n"
            "    return x\n"
        )
        new_breaking = (
            "@staticmethod\n"
            "async def fetch(url: str, retries: int, *, timeout: int = 5) -> str:\n"
            "    return url\n"
        )
        old_tree = astpy.parse_source(old_src).tree
        ok_tree = astpy.parse_source(new_compatible).tree
        bad_tree = astpy.parse_source(new_breaking).tree
        assert old_tree and ok_tree and bad_tree

        self.assertEqual(astpy.check_python_api_compatibility(old_tree, ok_tree), [])
        breaking = astpy.check_python_api_compatibility(old_tree, bad_tree)
        self.assertTrue(any("helper" in msg for msg in breaking))
        self.assertTrue(any("fetch" in msg for msg in breaking))

        refs = astpy.import_references(old_tree)
        self.assertEqual(refs[0].aliases, (("json", "j"),))
        summary = astpy.summarize_ast_structures(bad_tree)
        self.assertEqual(summary["async_functions"], 1)
        self.assertEqual(summary["decorators"], 1)


if __name__ == "__main__":
    unittest.main()
