"""Tests for Python AST helpers."""

from __future__ import annotations

import unittest

from ctxproof import astpy


class ParseSourceTests(unittest.TestCase):
    def test_valid_source(self) -> None:
        result = astpy.parse_source("def f():\n    return 1\n")
        self.assertIsNotNone(result.tree)
        self.assertIsNone(result.error_kind)
        self.assertIsNone(result.error_line)

    def test_syntax_error_reports_kind_line_and_message(self) -> None:
        result = astpy.parse_source("def broken(:\n    pass\n")
        self.assertIsNone(result.tree)
        self.assertEqual(result.error_kind, "syntax")
        self.assertEqual(result.error_line, 1)
        self.assertTrue(result.error_message)

    def test_null_byte_source_fails_without_crashing(self) -> None:
        result = astpy.parse_source("x = 1\x00\n")
        self.assertIsNone(result.tree)
        self.assertIn(result.error_kind, ("syntax", "value"))
        self.assertTrue(result.error_message)


class AstHelperTests(unittest.TestCase):
    def test_mutable_default_arguments(self) -> None:
        source = (
            "def a(items=[]):\n"
            "    return items\n"
            "\n"
            "def b(mapping={}, *, options=None):\n"
            "    return mapping\n"
            "\n"
            "def c(values=set()):\n"
            "    return values\n"
            "\n"
            "def d(items=[i for i in range(3)]):\n"
            "    return items\n"
            "\n"
            "async def e(rows=[1]):\n"
            "    return rows\n"
            "\n"
            "def ok(x=(1, 2), y='text', z=None):\n"
            "    return x\n"
        )
        parsed = astpy.parse_source(source)
        self.assertIsNotNone(parsed.tree)
        hits = astpy.mutable_default_arguments(parsed.tree)
        names = [name for _, _, name in hits]
        self.assertEqual(names, ["a", "b", "c", "d", "e"])
        self.assertEqual(hits[0][0], 1)
        self.assertEqual(hits[1][0], 4)

    def test_defined_symbols_only_top_level(self) -> None:
        source = (
            "import os\n"
            "VALUE = 1\n"
            "TYPED: int = 2\n"
            "\n"
            "def func():\n"
            "    nested = 3\n"
            "    def inner():\n"
            "        pass\n"
            "    return inner\n"
            "\n"
            "class Widget:\n"
            "    method = 1\n"
            "\n"
            "async def coro():\n"
            "    pass\n"
        )
        parsed = astpy.parse_source(source)
        symbols = astpy.defined_symbols(parsed.tree)
        self.assertEqual(symbols["VALUE"], 2)
        self.assertEqual(symbols["TYPED"], 3)
        self.assertEqual(symbols["func"], 5)
        self.assertEqual(symbols["Widget"], 11)
        self.assertEqual(symbols["coro"], 14)
        self.assertNotIn("inner", symbols)
        self.assertNotIn("method", symbols)
        self.assertNotIn("os", symbols)

    def test_import_references(self) -> None:
        source = (
            "import os, sys as system\n"
            "from . import sibling\n"
            "from ..pkg import helper as h, other\n"
            "from pkg.mod import value\n"
        )
        parsed = astpy.parse_source(source)
        refs = astpy.import_references(parsed.tree)
        summary = [(ref.module, ref.names, ref.level, ref.line) for ref in refs]
        self.assertIn(("os", (), 0, 1), summary)
        self.assertIn(("sys", (), 0, 1), summary)
        self.assertIn(("", ("sibling",), 1, 2), summary)
        self.assertIn(("pkg", ("helper", "other"), 2, 3), summary)
        self.assertIn(("pkg.mod", ("value",), 0, 4), summary)
        self.assertEqual(summary, sorted(summary, key=lambda item: (item[3], item[0], item[2], item[1])))


if __name__ == "__main__":
    unittest.main()
