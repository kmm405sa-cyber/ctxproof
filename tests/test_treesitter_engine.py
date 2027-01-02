"""Tests for the optional multi-language Tree-sitter CST engine and fallback behavior."""

from __future__ import annotations

import importlib
import importlib.util
import sys
import types
import unittest
from dataclasses import dataclass, field
from unittest import mock

from ctxproof import analyzers, lang_parsers, languages
from ctxproof.lang_parsers import (
    ExceptionHandlerFinding,
    ParsedImport,
    ParsedSymbol,
    WeakAssertionFinding,
    analyze_syntax,
    parser_capability_matrix,
    tree_sitter_available,
    treesitter_status,
)
from ctxproof.treesitter_engine import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_LINES,
    DEFAULT_MAX_NODES,
    SUPPORTED_TREESITTER_LANGUAGES,
    TreeSitterLimitError,
    TreeSitterStatus,
    analyze_with_treesitter,
    detect_treesitter_languages,
    iter_cst_nodes,
)


@dataclass
class MockNode:
    """Deterministic mock matching the ``tree-sitter >= 0.22`` Node protocol."""

    type: str
    text: bytes | str = b""
    start_point: tuple[int, int] = (0, 0)
    end_point: tuple[int, int] = (0, 0)
    start_byte: int = 0
    end_byte: int = 0
    children: list[MockNode] = field(default_factory=list)
    fields: dict[str, MockNode] = field(default_factory=dict)
    is_named: bool = True
    has_error: bool = False
    is_error: bool = False
    is_missing: bool = False

    @property
    def named_children(self) -> list[MockNode]:
        return [child for child in self.children if child.is_named]

    def child_by_field_name(self, name: str) -> MockNode | None:
        return self.fields.get(name)


@dataclass
class MockTree:
    """Mock matching ``tree_sitter.Tree``."""

    root_node: MockNode


class MockLanguage:
    """Mock matching ``tree_sitter.Language(ptr)``."""

    def __init__(self, capsule: object) -> None:
        self.capsule = capsule


class MockParser:
    """Mock matching ``tree_sitter.Parser(language)`` (>= 0.22 API)."""

    def __init__(self, language: object = None, *, tree_factory=None) -> None:
        self.language = language
        self._tree_factory = tree_factory

    def parse(self, source: bytes) -> MockTree:
        assert isinstance(source, bytes)
        if callable(self._tree_factory):
            return self._tree_factory(source, self.language)
        return MockTree(MockNode(type="program", text=source))


def _ident(name: str, line: int) -> MockNode:
    row = line - 1
    return MockNode(type="identifier", text=name.encode("utf-8"), start_point=(row, 0), end_point=(row, len(name)))


def _str_node(raw: str, line: int, *, node_type: str = "string") -> MockNode:
    row = line - 1
    return MockNode(type=node_type, text=raw.encode("utf-8"), start_point=(row, 0), end_point=(row, len(raw)))


def _js_call(func_node: MockNode, args: list[MockNode], line: int, text: str = "") -> MockNode:
    row = line - 1
    args_node = MockNode(type="arguments", children=args, start_point=(row, 0), end_point=(row, 0))
    return MockNode(
        type="call_expression",
        text=text.encode("utf-8"),
        start_point=(row, 0),
        end_point=(row, len(text)),
        children=[func_node, args_node],
        fields={"function": func_node, "arguments": args_node},
    )


def _member_expr(obj: MockNode, prop: str, line: int, text: str = "") -> MockNode:
    row = line - 1
    prop_node = MockNode(type="property_identifier", text=prop.encode("utf-8"), start_point=(row, 0), end_point=(row, len(prop)))
    return MockNode(
        type="member_expression",
        text=text.encode("utf-8"),
        start_point=(row, 0),
        end_point=(row, len(text)),
        children=[obj, prop_node],
        fields={"object": obj, "property": prop_node},
    )


class TreeSitterDetectionTests(unittest.TestCase):
    def test_absent_runtime_reports_clean_status_and_fallbacks(self) -> None:
        with mock.patch.dict(sys.modules, {"tree_sitter": None, "tree_sitter_language_pack": None, "tree_sitter_languages": None}):
            with mock.patch("importlib.util.find_spec", return_value=None):
                status = detect_treesitter_languages()
                self.assertIsInstance(status, TreeSitterStatus)
                self.assertFalse(status.runtime_available)
                self.assertEqual(status.installed_languages, ())
                self.assertEqual(status.missing_languages, SUPPORTED_TREESITTER_LANGUAGES)
                self.assertEqual(len(status.missing_languages), 14)

                as_dict = status.to_dict()
                self.assertFalse(as_dict["runtime_available"])
                self.assertEqual(as_dict["installed_languages"], [])
                self.assertEqual(as_dict["missing_languages"], list(SUPPORTED_TREESITTER_LANGUAGES))

                self.assertIsNone(analyze_with_treesitter("javascript", "export function ok() {}\n"))
                self.assertFalse(tree_sitter_available())
                self.assertEqual(treesitter_status()["installed_languages"], [])

                js_res = analyze_syntax("src/app.ts", "export function ok(x: number) { return x; }\n")
                self.assertEqual(js_res.capability_level, "syntax-aware")
                self.assertEqual(js_res.parser_backend, "ctxproof-lexer-v1")
                self.assertFalse(js_res.tree_sitter_available)

                py_res = analyze_syntax("src/app.py", "def ok(x: int) -> int:\n    return x\n")
                self.assertEqual(py_res.capability_level, "ast-aware")
                self.assertEqual(py_res.parser_backend, "python-stdlib-ast")

    def test_dynamic_per_language_package_detection(self) -> None:
        installed_specs = {"tree_sitter", "tree_sitter_javascript", "tree_sitter_go", "tree_sitter_c_sharp"}

        def fake_find_spec(name: str):
            return object() if name in installed_specs else None

        with mock.patch("importlib.util.find_spec", side_effect=fake_find_spec):
            status = detect_treesitter_languages()
            self.assertTrue(status.runtime_available)
            self.assertEqual(status.installed_languages, ("csharp", "go", "javascript"))
            self.assertNotIn("javascript", status.missing_languages)
            self.assertIn("rust", status.missing_languages)

            matrix = {row["language"]: row for row in parser_capability_matrix()}
            self.assertEqual(matrix["javascript"]["capability_level"], "ast-aware")
            self.assertEqual(matrix["javascript"]["parser_backend"], "tree-sitter-javascript")
            self.assertEqual(matrix["go"]["parser_backend"], "tree-sitter-go")
            self.assertEqual(matrix["rust"]["capability_level"], "syntax-aware")
            self.assertEqual(matrix["rust"]["parser_backend"], "ctxproof-lexer-v1")
            self.assertEqual(matrix["python"]["parser_backend"], "python-stdlib-ast")

    def test_language_pack_and_broken_pack_safe_handling(self) -> None:
        fake_ts = types.ModuleType("tree_sitter")
        fake_ts.__version__ = "0.23.0"
        fake_ts.Language = MockLanguage
        fake_ts.Parser = MockParser

        fake_pack = types.ModuleType("tree_sitter_language_pack")

        def fake_get_language(name: str):
            if name in {"rust", "c_sharp"}:
                return MockLanguage(f"capsule:{name}")
            raise LookupError(f"missing {name}")

        fake_pack.get_language = fake_get_language

        with mock.patch.dict(sys.modules, {"tree_sitter": fake_ts, "tree_sitter_language_pack": fake_pack}):
            status = detect_treesitter_languages()
            self.assertTrue(status.runtime_available)
            self.assertTrue(status.language_pack_available)
            self.assertIn("rust", status.installed_languages)
            self.assertIn("csharp", status.installed_languages)

        # Broken pack must never raise
        broken_pack = types.ModuleType("tree_sitter_language_pack")

        def broken_get_language(name: str):
            raise RuntimeError("corrupt shared library")

        broken_pack.get_language = broken_get_language
        with mock.patch.dict(sys.modules, {"tree_sitter": fake_ts, "tree_sitter_language_pack": broken_pack}):
            status = detect_treesitter_languages()
            self.assertTrue(status.runtime_available)
            self.assertEqual(status.installed_languages, ())

    def test_old_treesitter_version_rejected_safely(self) -> None:
        old_ts = types.ModuleType("tree_sitter")
        old_ts.__version__ = "0.20.4"
        old_ts.Language = MockLanguage
        old_ts.Parser = MockParser
        with mock.patch.dict(sys.modules, {"tree_sitter": old_ts}):
            status = detect_treesitter_languages()
            self.assertFalse(status.runtime_available)
            self.assertIsNone(analyze_with_treesitter("python", "def x(): pass\n"))


class TreeSitterCSTExtractionTests(unittest.TestCase):
    def test_javascript_cst_symbols_imports_catches_weak_asserts_and_security(self) -> None:
        src = (
            "// eval('comment only')\n"
            'import { verify } from "./auth";\n'
            'const cfg = require("./cfg");\n'
            "export class AuthService {\n"
            "  verify(id) {\n"
            "    try { return id; } catch (e) {}\n"
            "  }\n"
            "}\n"
            "export function runDangerous(userInput, el, model) {\n"
            "  model.eval();\n"
            "  eval(userInput);\n"
            "  el.innerHTML = userInput;\n"
            "  const fn = new Function(userInput);\n"
            '  const s = "eval(not_executed)";\n'
            "  expect(true).toBe(true);\n"
            "  expect(userInput).toBe(userInput);\n"
            "}\n"
        )

        # Build deterministic mock Tree-sitter CST
        comment_node = MockNode(type="comment", text=b"// eval('comment only')", start_point=(0, 0), end_point=(0, 23))

        imp_src = _str_node('"./auth"', 2)
        imp_stmt = MockNode(type="import_statement", start_point=(1, 0), end_point=(1, 32), children=[imp_src], fields={"source": imp_src})

        req_call = _js_call(_ident("require", 3), [_str_node('"./cfg"', 3)], 3, 'require("./cfg")')
        req_decl = MockNode(type="variable_declaration", start_point=(2, 0), end_point=(2, 29), children=[req_call])

        empty_catch_body = MockNode(type="statement_block", text=b"{}", start_point=(5, 33), end_point=(5, 35), children=[])
        catch_node = MockNode(type="catch_clause", start_point=(5, 23), end_point=(5, 35), children=[empty_catch_body], fields={"body": empty_catch_body})
        try_node = MockNode(type="try_statement", start_point=(5, 4), end_point=(5, 36), children=[catch_node])

        method_name = MockNode(type="property_identifier", text=b"verify", start_point=(4, 2), end_point=(4, 8))
        method_params = MockNode(type="formal_parameters", text=b"(id)", start_point=(4, 8), end_point=(4, 12))
        method_body = MockNode(type="statement_block", start_point=(4, 13), end_point=(6, 3), children=[try_node])
        method_def = MockNode(
            type="method_definition",
            start_point=(4, 2),
            end_point=(6, 3),
            children=[method_name, method_params, method_body],
            fields={"name": method_name, "parameters": method_params, "body": method_body},
        )
        class_name = _ident("AuthService", 4)
        class_body = MockNode(type="class_body", start_point=(3, 25), end_point=(7, 1), children=[method_def])
        class_decl = MockNode(
            type="class_declaration",
            start_point=(3, 7),
            end_point=(7, 1),
            children=[class_name, class_body],
            fields={"name": class_name, "body": class_body},
        )
        export_class = MockNode(type="export_statement", start_point=(3, 0), end_point=(7, 1), children=[class_decl], fields={"declaration": class_decl})

        # Calls inside runDangerous
        safe_model_eval = _js_call(_member_expr(_ident("model", 10), "eval", 10, "model.eval"), [], 10, "model.eval()")
        bad_eval = _js_call(_ident("eval", 11), [_ident("userInput", 11)], 11, "eval(userInput)")
        inner_html_assign = MockNode(
            type="assignment_expression",
            start_point=(11, 2),
            end_point=(11, 26),
            fields={"left": _member_expr(_ident("el", 12), "innerHTML", 12, "el.innerHTML"), "right": _ident("userInput", 12)},
            children=[_member_expr(_ident("el", 12), "innerHTML", 12, "el.innerHTML"), _ident("userInput", 12)],
        )
        new_fn = MockNode(
            type="new_expression",
            start_point=(12, 13),
            end_point=(12, 37),
            children=[_ident("Function", 12), MockNode(type="arguments", children=[_ident("userInput", 12)])],
            fields={"constructor": _ident("Function", 12)},
        )
        str_decoy = _str_node('"eval(not_executed)"', 14)

        expect_true = _js_call(_ident("expect", 15), [MockNode(type="true", text=b"true", start_point=(14, 9), end_point=(14, 13))], 15)
        weak_1 = _js_call(
            _member_expr(expect_true, "toBe", 15, "expect(true).toBe"),
            [MockNode(type="true", text=b"true", start_point=(14, 19), end_point=(14, 23))],
            15,
            "expect(true).toBe(true)",
        )
        expect_var = _js_call(_ident("expect", 16), [_ident("userInput", 16)], 16)
        weak_2 = _js_call(_member_expr(expect_var, "toBe", 16, "expect(userInput).toBe"), [_ident("userInput", 16)], 16, "expect(userInput).toBe(userInput)")

        fn_name = _ident("runDangerous", 9)
        fn_params = MockNode(type="formal_parameters", text=b"(userInput, el, model)", start_point=(8, 28), end_point=(8, 50))
        fn_body = MockNode(
            type="statement_block",
            start_point=(8, 51),
            end_point=(16, 1),
            children=[safe_model_eval, bad_eval, inner_html_assign, new_fn, str_decoy, weak_1, weak_2],
        )
        fn_decl = MockNode(
            type="function_declaration",
            start_point=(8, 7),
            end_point=(16, 1),
            children=[fn_name, fn_params, fn_body],
            fields={"name": fn_name, "parameters": fn_params, "body": fn_body},
        )
        export_fn = MockNode(type="export_statement", start_point=(8, 0), end_point=(16, 1), children=[fn_decl], fields={"declaration": fn_decl})

        root = MockNode(
            type="program",
            children=[comment_node, imp_stmt, req_decl, export_class, export_fn],
        )
        parser = MockParser(tree_factory=lambda _src, _lang: MockTree(root))

        res = analyze_syntax("web/auth.js", src, loader=lambda lang: parser if lang == "javascript" else None)
        self.assertEqual(res.language, "javascript")
        self.assertEqual(res.capability_level, "ast-aware")
        self.assertEqual(res.parser_backend, "tree-sitter-javascript")
        self.assertTrue(res.supported)

        by_name = {sym.name: sym for sym in res.symbols}
        self.assertEqual(by_name["AuthService"], ParsedSymbol("AuthService", "class", 4, "", True, None))
        self.assertEqual(by_name["verify"], ParsedSymbol("verify", "method", 5, "(id)", None, "AuthService"))
        self.assertEqual(
            by_name["runDangerous"],
            ParsedSymbol("runDangerous", "function", 9, "(userInput, el, model)", True, None),
        )

        self.assertEqual(
            res.imports,
            (ParsedImport("./auth", 2, "import"), ParsedImport("./cfg", 3, "require")),
        )
        self.assertEqual(len(res.exception_handlers), 1)
        self.assertIsInstance(res.exception_handlers[0], ExceptionHandlerFinding)
        self.assertEqual(res.exception_handlers[0].kind, "empty_catch")
        self.assertEqual(res.exception_handlers[0].line, 6)

        self.assertEqual(len(res.weak_assertions), 2)
        self.assertTrue(all(isinstance(w, WeakAssertionFinding) for w in res.weak_assertions))

        hit_names = {(h["name"], h["line"]) for h in res.security_hits}
        self.assertIn(("eval", 11), hit_names)
        self.assertIn(("innerHTML", 12), hit_names)
        self.assertIn(("new Function", 13), hit_names)
        self.assertFalse(any(h["line"] in {1, 10, 14} for h in res.security_hits))

    def test_python_cst_keeps_stdlib_primary_without_loader_and_supports_explicit_loader(self) -> None:
        src = (
            "import subprocess\n"
            "def run(cmd: str):\n"
            "    try:\n"
            "        subprocess.run(cmd, shell=True)\n"
            "    except Exception:\n"
            "        pass\n"
        )
        # Default call preserves python-stdlib-ast as primary even when tree_sitter_python exists
        fake_ts = types.ModuleType("tree_sitter")
        fake_ts.__version__ = "0.23.1"
        fake_ts.Language = MockLanguage
        fake_ts.Parser = MockParser
        fake_py = types.ModuleType("tree_sitter_python")
        fake_py.language = lambda: "py-capsule"

        with mock.patch.dict(sys.modules, {"tree_sitter": fake_ts, "tree_sitter_python": fake_py}):
            default_py = analyze_syntax("src/runner.py", src)
            self.assertEqual(default_py.capability_level, "ast-aware")
            self.assertEqual(default_py.parser_backend, "python-stdlib-ast")

        # Direct analyze_with_treesitter for python extracts symbols, imports, shell=True, silent except
        imp_mod = MockNode(type="dotted_name", text=b"subprocess", start_point=(0, 7), end_point=(0, 17))
        imp_node = MockNode(type="import_statement", start_point=(0, 0), end_point=(0, 17), children=[imp_mod])

        subproc_fn = MockNode(type="attribute", text=b"subprocess.run", start_point=(3, 8), end_point=(3, 22))
        kw_shell = MockNode(
            type="keyword_argument",
            start_point=(3, 28),
            end_point=(3, 38),
            fields={"name": _ident("shell", 4), "value": MockNode(type="true", text=b"True", start_point=(3, 34), end_point=(3, 38))},
        )
        arg_list = MockNode(type="argument_list", children=[_ident("cmd", 4), kw_shell])
        subproc_call = MockNode(
            type="call",
            start_point=(3, 8),
            end_point=(3, 39),
            children=[subproc_fn, arg_list],
            fields={"function": subproc_fn, "arguments": arg_list},
        )
        pass_node = MockNode(type="pass_statement", text=b"pass", start_point=(5, 8), end_point=(5, 12))
        exc_block = MockNode(type="block", children=[pass_node])
        exc_clause = MockNode(
            type="except_clause",
            start_point=(4, 4),
            end_point=(5, 12),
            children=[_ident("Exception", 5), exc_block],
            fields={"value": _ident("Exception", 5), "body": exc_block},
        )
        fn_body = MockNode(type="block", children=[subproc_call, exc_clause])
        fn_node = MockNode(
            type="function_definition",
            start_point=(1, 0),
            end_point=(5, 12),
            fields={
                "name": _ident("run", 2),
                "parameters": MockNode(type="parameters", text=b"(cmd: str)", start_point=(1, 7), end_point=(1, 17)),
                "body": fn_body,
            },
            children=[_ident("run", 2), fn_body],
        )
        py_root = MockNode(type="module", children=[imp_node, fn_node])
        py_parser = MockParser(tree_factory=lambda _s, _l: MockTree(py_root))

        direct = analyze_with_treesitter("python", src, loader=lambda _l: py_parser)
        assert direct is not None
        self.assertEqual(direct["parser_backend"], "tree-sitter-python")
        self.assertEqual(direct["symbols"], [ParsedSymbol("run", "function", 2, "(cmd: str)", True, None)])
        self.assertEqual(direct["imports"], [ParsedImport("subprocess", 1, "import")])
        self.assertTrue(any("subprocess.run" in h["name"] and "shell=True" in h["name"] for h in direct["security_hits"]))
        self.assertEqual(len(direct["exception_handlers"]), 1)
        self.assertEqual(direct["exception_handlers"][0].kind, "broad_silent_except")

        explicit = analyze_syntax("src/runner.py", src, loader=lambda _l: py_parser)
        self.assertEqual(explicit.capability_level, "ast-aware")
        self.assertEqual(explicit.parser_backend, "tree-sitter-python")

        # If explicit loader returns broken/None for Python, falls back cleanly to python-stdlib-ast
        broken_fallback = analyze_syntax("src/runner.py", src, loader=lambda _l: None)
        self.assertEqual(broken_fallback.parser_backend, "python-stdlib-ast")

    def test_runtime_language_package_dispatch_without_explicit_loader(self) -> None:
        go_src = 'package main\nimport "os/exec"\nfunc Run(cmd string) { exec.Command(cmd) }\n'
        imp_path = _str_node('"os/exec"', 2, node_type="interpreted_string_literal")
        imp_spec = MockNode(type="import_spec", start_point=(1, 7), end_point=(1, 16), fields={"path": imp_path}, children=[imp_path])
        imp_decl = MockNode(type="import_declaration", start_point=(1, 0), end_point=(1, 16), children=[imp_spec])

        exec_sel = MockNode(type="selector_expression", text=b"exec.Command", start_point=(2, 23), end_point=(2, 35))
        exec_call = _js_call(exec_sel, [_ident("cmd", 3)], 3, "exec.Command(cmd)")
        params_node = MockNode(type="parameter_list", text=b"(cmd string)")
        body_node = MockNode(type="block", children=[exec_call])
        name_node = _ident("Run", 3)
        go_fn = MockNode(
            type="function_declaration",
            start_point=(2, 0),
            end_point=(2, 42),
            children=[name_node, params_node, body_node],
            fields={
                "name": name_node,
                "parameters": params_node,
                "body": body_node,
            },
        )
        go_root = MockNode(type="source_file", children=[imp_decl, go_fn])

        class GoMockParser(MockParser):
            def parse(self, source: bytes) -> MockTree:
                return MockTree(go_root)

        fake_ts = types.ModuleType("tree_sitter")
        fake_ts.__version__ = "0.24.0"
        fake_ts.Language = MockLanguage
        fake_ts.Parser = GoMockParser

        fake_go = types.ModuleType("tree_sitter_go")
        fake_go.language = lambda: "go-capsule"

        with mock.patch.dict(sys.modules, {"tree_sitter": fake_ts, "tree_sitter_go": fake_go}):
            res = analyze_syntax("cmd/main.go", go_src)
            self.assertEqual(res.capability_level, "ast-aware")
            self.assertEqual(res.parser_backend, "tree-sitter-go")
            self.assertTrue(res.tree_sitter_available)
            self.assertEqual(res.symbols[0], ParsedSymbol("Run", "function", 3, "(cmd string)", True, None))
            self.assertEqual(res.imports[0], ParsedImport("os/exec", 2, "import"))
            self.assertEqual(res.security_hits[0]["name"], "exec.Command")

            outcome = analyzers.extract_symbols_for_path("cmd/main.go", go_src)
            self.assertEqual(outcome.capability_level, "ast-aware")
            self.assertIn("Run", outcome.symbols)

    def test_tsx_rust_c_java_lua_bash_sql_and_python_negative_controls(self) -> None:
        # 1. TSX variant selection + export const arrow function
        tsx_src = "export const Card = (props) => null;\n"
        arrow_node = MockNode(
            type="arrow_function",
            start_point=(0, 20),
            fields={"parameters": MockNode(type="formal_parameters", text=b"(props)")},
        )
        var_decl = MockNode(
            type="variable_declarator",
            start_point=(0, 13),
            fields={"name": _ident("Card", 1), "value": arrow_node},
            children=[_ident("Card", 1), arrow_node],
        )
        lex_decl = MockNode(type="lexical_declaration", start_point=(0, 7), children=[var_decl])
        tsx_root = MockNode(
            type="program",
            children=[MockNode(type="export_statement", start_point=(0, 0), children=[lex_decl])],
        )
        seen_variants: list[str] = []

        class TsxParser(MockParser):
            def parse(self, source: bytes) -> MockTree:
                return MockTree(tsx_root)

        fake_ts = types.ModuleType("tree_sitter")
        fake_ts.__version__ = "0.24.0"
        fake_ts.Language = MockLanguage
        fake_ts.Parser = TsxParser

        fake_ts_lang = types.ModuleType("tree_sitter_typescript")
        fake_ts_lang.language_typescript = lambda: seen_variants.append("ts") or "ts-cap"
        fake_ts_lang.language_tsx = lambda: seen_variants.append("tsx") or "tsx-cap"

        with mock.patch.dict(sys.modules, {"tree_sitter": fake_ts, "tree_sitter_typescript": fake_ts_lang}):
            tsx_res = analyze_syntax("web/Card.tsx", tsx_src)
            self.assertEqual(seen_variants, ["tsx"])
            self.assertEqual(tsx_res.parser_backend, "tree-sitter-typescript")
            self.assertEqual(tsx_res.symbols[0], ParsedSymbol("Card", "function", 1, "(props)", True, None))

        # 2. Rust: pub trait + impl + unsafe_block + use
        rs_root = MockNode(
            type="source_file",
            children=[
                MockNode(
                    type="use_declaration",
                    start_point=(0, 0),
                    fields={"argument": MockNode(type="scoped_identifier", text=b"std::io::Read")},
                ),
                MockNode(
                    type="trait_item",
                    start_point=(1, 0),
                    children=[MockNode(type="visibility_modifier", text=b"pub")],
                    fields={"name": MockNode(type="type_identifier", text=b"Reader")},
                ),
                MockNode(
                    type="impl_item",
                    start_point=(2, 0),
                    fields={"type": MockNode(type="type_identifier", text=b"BufReader")},
                    children=[
                        MockNode(
                            type="function_item",
                            start_point=(3, 2),
                            children=[MockNode(type="visibility_modifier", text=b"pub")],
                            fields={
                                "name": _ident("read_all", 4),
                                "parameters": MockNode(type="parameters", text=b"(&self)"),
                            },
                        ),
                        MockNode(type="unsafe_block", start_point=(4, 4)),
                    ],
                ),
            ],
        )
        rs_out = analyze_with_treesitter(
            "rust",
            "use std::io::Read;\n",
            loader=lambda _l: MockParser(tree_factory=lambda _s, _g: MockTree(rs_root)),
        )
        assert rs_out is not None
        self.assertEqual(rs_out["imports"], [ParsedImport("std::io::Read", 1, "use")])
        self.assertIn(ParsedSymbol("Reader", "trait", 2, "", True, None), rs_out["symbols"])
        self.assertIn(ParsedSymbol("read_all", "method", 4, "(&self)", True, "BufReader"), rs_out["symbols"])
        self.assertEqual(rs_out["security_hits"], [{"kind": "unsafe_block", "name": "unsafe {}", "line": 5}])

        # 3. C: #include + pointer_declarator function_definition + struct_specifier with body
        c_root = MockNode(
            type="translation_unit",
            children=[
                MockNode(
                    type="preproc_include",
                    start_point=(0, 0),
                    fields={"path": MockNode(type="system_lib_string", text=b"<stdio.h>")},
                ),
                MockNode(
                    type="struct_specifier",
                    start_point=(1, 0),
                    fields={
                        "name": MockNode(type="type_identifier", text=b"Conn"),
                        "body": MockNode(type="field_declaration_list"),
                    },
                ),
                MockNode(
                    type="function_definition",
                    start_point=(3, 0),
                    fields={
                        "declarator": MockNode(
                            type="pointer_declarator",
                            fields={
                                "declarator": MockNode(
                                    type="function_declarator",
                                    fields={
                                        "declarator": _ident("open_conn", 4),
                                        "parameters": MockNode(type="parameter_list", text=b"(int port)"),
                                    },
                                )
                            },
                        )
                    },
                ),
            ],
        )
        c_out = analyze_with_treesitter(
            "c",
            "#include <stdio.h>\n",
            loader=lambda _l: MockParser(tree_factory=lambda _s, _g: MockTree(c_root)),
        )
        assert c_out is not None
        self.assertEqual(c_out["imports"], [ParsedImport("stdio.h", 1, "include")])
        self.assertIn(ParsedSymbol("Conn", "struct", 2, "", None, None), c_out["symbols"])
        self.assertIn(ParsedSymbol("open_conn", "function", 4, "(int port)", None, None), c_out["symbols"])

        # 4. Lua CST (real tree-sitter-lua function_call) + Protocol loader (.get_parser)
        lua_req_args = MockNode(type="arguments", children=[_str_node('"utils"', 1)])
        lua_req_fn = _ident("require", 1)
        lua_root = MockNode(
            type="chunk",
            children=[
                MockNode(
                    type="function_call",
                    start_point=(0, 0),
                    children=[lua_req_fn, lua_req_args],
                    fields={"name": lua_req_fn, "arguments": lua_req_args},
                ),
                MockNode(
                    type="local_function_declaration",
                    start_point=(1, 0),
                    fields={
                        "name": _ident("helper", 2),
                        "parameters": MockNode(type="parameters", text=b"(x)"),
                    },
                ),
                MockNode(
                    type="function_call",
                    start_point=(2, 0),
                    fields={
                        "name": _ident("loadstring", 3),
                        "arguments": MockNode(type="arguments", children=[_ident("payload", 3)]),
                    },
                ),
            ],
        )

        class ProtocolLoader:
            def get_parser(self, language: str):
                if language == "lua":
                    return MockParser(tree_factory=lambda _s, _g: MockTree(lua_root))
                return None

        lua_res = analyze_syntax("mod/init.lua", "local x = 1\n", loader=ProtocolLoader())
        self.assertEqual(lua_res.parser_backend, "tree-sitter-lua")
        self.assertEqual(lua_res.imports, (ParsedImport("utils", 1, "require"),))
        self.assertEqual(lua_res.symbols[0].exported, False)
        self.assertEqual(lua_res.security_hits[0]["name"], "loadstring")

        # 5. Python negative vs positive controls (shell=False, model.eval(), yaml SafeLoader, specific except)
        py_ctrl_root = MockNode(
            type="module",
            children=[
                _js_call(_member_expr(_ident("model", 1), "eval", 1, "model.eval"), [], 1),
                MockNode(
                    type="call",
                    start_point=(1, 0),
                    fields={
                        "function": MockNode(type="attribute", text=b"subprocess.run"),
                        "arguments": MockNode(
                            type="argument_list",
                            children=[
                                MockNode(
                                    type="keyword_argument",
                                    fields={
                                        "name": _ident("shell", 2),
                                        "value": MockNode(type="false", text=b"False"),
                                    },
                                )
                            ],
                        ),
                    },
                ),
                MockNode(
                    type="call",
                    start_point=(2, 0),
                    fields={
                        "function": MockNode(type="attribute", text=b"yaml.load"),
                        "arguments": MockNode(
                            type="argument_list",
                            children=[_ident("raw", 3), MockNode(type="attribute", text=b"yaml.SafeLoader")],
                        ),
                    },
                ),
                MockNode(
                    type="except_clause",
                    start_point=(3, 0),
                    fields={
                        "value": _ident("ValueError", 4),
                        "body": MockNode(type="block", children=[MockNode(type="pass_statement", text=b"pass")]),
                    },
                ),
                MockNode(
                    type="assert_statement",
                    start_point=(4, 0),
                    children=[MockNode(type="true", text=b"True")],
                ),
                MockNode(
                    type="function_definition",
                    start_point=(5, 0),
                    fields={
                        "name": _ident("test_empty", 6),
                        "parameters": MockNode(type="parameters", text=b"()"),
                        "body": MockNode(type="block", children=[MockNode(type="pass_statement", text=b"pass")]),
                    },
                ),
            ],
        )
        py_ctrl = analyze_with_treesitter(
            "python",
            "x",
            loader=lambda _l: MockParser(tree_factory=lambda _s, _g: MockTree(py_ctrl_root)),
        )
        assert py_ctrl is not None
        self.assertEqual(py_ctrl["security_hits"], [])
        self.assertEqual(py_ctrl["exception_handlers"], [])
        self.assertEqual(len(py_ctrl["weak_assertions"]), 2)

        # 6. SQL & Bash CST
        sql_root = MockNode(
            type="program",
            children=[
                MockNode(
                    type="create_view",
                    start_point=(0, 0),
                    fields={"name": _ident("active_users", 1)},
                ),
                MockNode(type="identifier", text=b"xp_cmdshell", start_point=(1, 5)),
            ],
        )
        sql_out = analyze_with_treesitter(
            "sql",
            "CREATE VIEW active_users AS SELECT 1;\nEXEC xp_cmdshell 'id';\n",
            loader=lambda _l: MockParser(tree_factory=lambda _s, _g: MockTree(sql_root)),
        )
        assert sql_out is not None
        self.assertEqual(sql_out["symbols"][0].name, "active_users")
        self.assertEqual(sql_out["security_hits"][0]["name"], "xp_cmdshell")

        bash_root = MockNode(
            type="program",
            children=[
                MockNode(
                    type="command",
                    start_point=(0, 0),
                    children=[
                        MockNode(type="command_name", text=b"source"),
                        MockNode(type="word", text=b"./env.sh"),
                    ],
                ),
                MockNode(
                    type="function_definition",
                    start_point=(1, 0),
                    fields={"name": MockNode(type="word", text=b"deploy")},
                ),
                MockNode(
                    type="command",
                    start_point=(2, 0),
                    children=[MockNode(type="command_name", text=b"eval")],
                ),
            ],
        )
        bash_out = analyze_with_treesitter(
            "bash",
            "source ./env.sh\n",
            loader=lambda _l: MockParser(tree_factory=lambda _s, _g: MockTree(bash_root)),
        )
        assert bash_out is not None
        self.assertEqual(bash_out["imports"], [ParsedImport("./env.sh", 1, "source")])
        self.assertEqual(bash_out["symbols"][0].name, "deploy")
        self.assertEqual(bash_out["security_hits"], [{"kind": "dynamic_eval", "name": "eval", "line": 3}])

        # 7. Java, C#, Ruby, PHP, and legacy tree_sitter_languages get_parser support
        java_root = MockNode(
            type="program",
            children=[
                MockNode(type="import_declaration", text=b"import java.util.List;", start_point=(0, 0)),
                MockNode(
                    type="class_declaration",
                    start_point=(1, 0),
                    children=[MockNode(type="modifiers", text=b"public")],
                    fields={
                        "name": _ident("Svc", 2),
                        "body": MockNode(
                            type="class_body",
                            children=[
                                MockNode(
                                    type="method_declaration",
                                    start_point=(2, 2),
                                    children=[MockNode(type="modifiers", text=b"public")],
                                    fields={
                                        "name": _ident("run", 3),
                                        "parameters": MockNode(type="formal_parameters", text=b"(int x)"),
                                        "body": MockNode(
                                            type="block",
                                            children=[
                                                MockNode(
                                                    type="catch_clause",
                                                    start_point=(3, 4),
                                                    fields={"body": MockNode(type="block", children=[])},
                                                ),
                                                _js_call(_ident("assertTrue", 5), [MockNode(type="true", text=b"true")], 5),
                                            ],
                                        ),
                                    },
                                )
                            ],
                        ),
                    },
                ),
            ],
        )
        java_out = analyze_with_treesitter(
            "java",
            "import java.util.List;\n",
            loader=lambda _l: MockParser(tree_factory=lambda _s, _g: MockTree(java_root)),
        )
        assert java_out is not None
        self.assertEqual(java_out["imports"], [ParsedImport("java.util.List", 1, "import")])
        self.assertEqual(len(java_out["exception_handlers"]), 1)
        self.assertEqual(len(java_out["weak_assertions"]), 1)
        self.assertIn(ParsedSymbol("run", "method", 3, "(int x)", True, "Svc"), java_out["symbols"])

        csharp_root = MockNode(
            type="compilation_unit",
            children=[
                MockNode(type="using_directive", start_point=(0, 0), fields={"name": _ident("System", 1)}),
                MockNode(
                    type="class_declaration",
                    start_point=(1, 0),
                    children=[MockNode(type="modifier", text=b"public")],
                    fields={"name": _ident("Worker", 2)},
                ),
            ],
        )
        legacy_mod = types.ModuleType("tree_sitter_languages")
        legacy_mod.get_parser = lambda name: (
            MockParser(tree_factory=lambda _s, _g: MockTree(csharp_root))
            if name in {"c_sharp", "csharp"}
            else None
        )
        fake_ts_leg = types.ModuleType("tree_sitter")
        fake_ts_leg.__version__ = "0.23.0"
        fake_ts_leg.Language = MockLanguage
        fake_ts_leg.Parser = MockParser
        with mock.patch.dict(sys.modules, {"tree_sitter": fake_ts_leg, "tree_sitter_languages": legacy_mod}):
            cs_res = analyze_syntax("src/Worker.cs", "using System;\npublic class Worker {}\n")
            self.assertEqual(cs_res.capability_level, "ast-aware")
            self.assertEqual(cs_res.parser_backend, "tree-sitter-csharp")
            self.assertEqual(cs_res.imports, (ParsedImport("System", 1, "using"),))
            self.assertEqual(cs_res.symbols[0], ParsedSymbol("Worker", "class", 2, "", True, None))

        php_root = MockNode(
            type="program",
            children=[
                MockNode(type="eval_intrinsic", start_point=(0, 0)),
            ],
        )
        php_out = analyze_with_treesitter(
            "php",
            "<?php eval($x);\n",
            loader=lambda _l: MockParser(tree_factory=lambda _s, _g: MockTree(php_root)),
        )
        assert php_out is not None
        self.assertEqual(php_out["security_hits"], [{"kind": "process_or_eval", "name": "eval", "line": 1}])

        ruby_root = MockNode(
            type="program",
            children=[
                MockNode(
                    type="call",
                    start_point=(0, 0),
                    fields={
                        "method": _ident("require", 1),
                        "arguments": MockNode(type="argument_list", children=[_str_node("'json'", 1)]),
                    },
                ),
                MockNode(
                    type="rescue",
                    start_point=(1, 0),
                    fields={"body": MockNode(type="then", children=[])},
                ),
            ],
        )
        ruby_out = analyze_with_treesitter(
            "ruby",
            "require 'json'\n",
            loader=lambda _l: MockParser(tree_factory=lambda _s, _g: MockTree(ruby_root)),
        )
        assert ruby_out is not None
        self.assertEqual(ruby_out["imports"], [ParsedImport("json", 1, "require")])
        self.assertEqual(ruby_out["exception_handlers"][0].kind, "empty_rescue")


class TreeSitterLimitsAndFallbackTests(unittest.TestCase):
    def test_byte_and_line_limits_return_none_and_fallback(self) -> None:
        parser = MockParser(tree_factory=lambda s, _l: MockTree(MockNode(type="program")))
        big_text = "export function a() {}\n" * 100
        self.assertIsNone(
            analyze_with_treesitter("javascript", big_text, loader=lambda _l: parser, max_bytes=100)
        )
        self.assertIsNone(
            analyze_with_treesitter("javascript", big_text, loader=lambda _l: parser, max_lines=10)
        )
        self.assertEqual(DEFAULT_MAX_BYTES, 512_000)
        self.assertEqual(DEFAULT_MAX_NODES, 150_000)
        self.assertEqual(DEFAULT_MAX_DEPTH, 256)
        self.assertEqual(DEFAULT_MAX_LINES, 25_000)

    def test_node_and_depth_limits_are_iterative_and_safe(self) -> None:
        # Build a 400-level deep chain (exceeds DEFAULT_MAX_DEPTH=256) without recursion
        deep_leaf = MockNode(type="identifier", text=b"x")
        cur = deep_leaf
        for _ in range(400):
            cur = MockNode(type="parenthesized_expression", children=[cur])

        with self.assertRaises(TreeSitterLimitError):
            list(iter_cst_nodes(cur, max_depth=DEFAULT_MAX_DEPTH))

        deep_parser = MockParser(tree_factory=lambda _s, _l: MockTree(cur))
        self.assertIsNone(analyze_with_treesitter("javascript", "x", loader=lambda _l: deep_parser))

        # Node count limit
        wide_root = MockNode(type="program", children=[MockNode(type="identifier", text=b"a") for _ in range(25)])
        with self.assertRaises(TreeSitterLimitError):
            list(iter_cst_nodes(wide_root, max_nodes=10))

        wide_parser = MockParser(tree_factory=lambda _s, _l: MockTree(wide_root))
        self.assertIsNone(
            analyze_with_treesitter("javascript", "let a = 1;", loader=lambda _l: wide_parser, max_nodes=10)
        )

    def test_broken_syntax_and_raising_parser_fall_back_seamlessly(self) -> None:
        src = "export function validFallback(x) { return x; }\n"
        err_root = MockNode(
            type="program",
            has_error=True,
            children=[MockNode(type="ERROR", is_error=True, text=b"???")],
        )
        err_parser = MockParser(tree_factory=lambda _s, _l: MockTree(err_root))
        res_err = analyze_syntax("web/broken.js", src, loader=lambda _l: err_parser)
        self.assertEqual(res_err.capability_level, "syntax-aware")
        self.assertEqual(res_err.parser_backend, "ctxproof-lexer-v1")
        self.assertTrue(any(s.name == "validFallback" for s in res_err.symbols))

        class CrashingParser:
            def parse(self, _source: bytes):
                raise RuntimeError("grammar crash")

        res_crash = analyze_syntax("web/crash.js", src, loader=lambda _l: CrashingParser())
        self.assertEqual(res_crash.capability_level, "syntax-aware")
        self.assertEqual(res_crash.parser_backend, "ctxproof-lexer-v1")

    def test_analyzer_capabilities_and_language_notes_integrity(self) -> None:
        caps = analyzers.analyzer_capabilities()
        self.assertIn("tree_sitter_available", caps)
        self.assertIn("parsers", caps)
        self.assertIn("treesitter_status", caps)
        self.assertIsInstance(caps["treesitter_status"], dict)
        self.assertIn("installed_languages", caps["treesitter_status"])
        self.assertIn("missing_languages", caps["treesitter_status"])

        js_support = languages.support_for("src/app.js")
        self.assertIsNotNone(js_support)
        self.assertIn("no AST", js_support.notes)
        self.assertIn("Tree-sitter", js_support.notes)


if __name__ == "__main__":
    unittest.main()
