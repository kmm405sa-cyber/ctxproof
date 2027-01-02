"""Tests for deterministic multi-language lexers and syntax-aware extractors."""

from __future__ import annotations

import unittest

from ctxproof.lang_parsers import (
    analyze_syntax,
    compare_syntax_apis,
    detect_language,
    lex_source,
    parser_capability_matrix,
    strip_comments,
    tree_sitter_available,
)


class MultiLanguageLexerTests(unittest.TestCase):
    def test_detect_language_covers_aliases_and_extensions(self) -> None:
        self.assertEqual(detect_language("src/mod.luau"), "luau")
        self.assertEqual(detect_language("migrations/001.sql"), "sql")
        self.assertEqual(detect_language("scripts/deploy.ps1"), "powershell")
        self.assertEqual(detect_language("src/main.rs"), "rust")
        self.assertEqual(detect_language("unknown.xyz"), "unknown")

    def test_js_ts_regex_vs_division_and_comments(self) -> None:
        src = (
            "// eval('comment')\n"
            "const re = /foo\"bar/gi;\n"
            "const ratio = a / b;\n"
            "export class AuthService {\n"
            "  verify(id: string) { try { return id; } catch (e) {} }\n"
            "}\n"
            "export function runHelper(x: number) { return x; }\n"
        )
        res = analyze_syntax("src/auth.ts", src)
        self.assertEqual(res.language, "typescript")
        self.assertEqual(res.capability_level, "syntax-aware")
        self.assertTrue(res.supported)
        names = [s.name for s in res.symbols]
        self.assertIn("AuthService", names)
        self.assertIn("runHelper", names)
        self.assertEqual(res.security_hits, ())
        self.assertEqual(len(res.exception_handlers), 1)
        self.assertEqual(res.code_only_text.splitlines()[0].strip(), "")
        self.assertEqual(len(src.splitlines()), len(res.code_only_text.splitlines()))

    def test_go_and_rust_nested_comments_lifetimes_and_apis(self) -> None:
        go_src = (
            'package svc\n'
            'import (\n  "fmt"\n  "os/exec"\n)\n'
            'type Config struct { Host string }\n'
            'func (c *Config) Connect(timeout int) error { return nil }\n'
            'func PublicFn(id string) string { return fmt.Sprint(id) }\n'
        )
        go_res = analyze_syntax("pkg/svc.go", go_src)
        self.assertEqual([i.module for i in go_res.imports], ["fmt", "os/exec"])
        self.assertTrue(any(s.name == "Connect" and s.kind == "method" for s in go_res.symbols))
        self.assertTrue(any(s.name == "PublicFn" and s.exported is True for s in go_res.symbols))

        rs_src = (
            '/* outer /* nested eval() comment */ still comment */\n'
            'use std::io::Read;\n'
            'pub fn parse_ref<\'a>(raw: &\'a str) -> &\'a str {\n'
            '    let ch = \'z\';\n'
            '    let raw_str = r#"no // comment inside"#;\n'
            '    raw\n'
            '}\n'
        )
        rs_res = analyze_syntax("src/lib.rs", rs_src)
        self.assertEqual([i.module for i in rs_res.imports], ["std::io::Read"])
        self.assertEqual([s.name for s in rs_res.symbols], ["parse_ref"])
        self.assertEqual(rs_res.symbols[0].exported, True)
        self.assertIn("syntax-aware", rs_res.capability_level)

    def test_c_cpp_csharp_java_ruby_php_bash_powershell_lua_sql(self) -> None:
        cases = [
            ("include/net.c", '#include <stdio.h>\nint connect_port(int p) {\n  return p;\n}\n', "c", "connect_port"),
            ("src/App.java", "import java.util.List;\npublic class App { public int run(int x) { return x; } }\n", "java", "App"),
            ("src/Svc.cs", "using System;\npublic class Svc { public void Run(int x) { try {} catch {} } }\n", "csharp", "Svc"),
            ("lib/task.rb", "require 'json'\nclass Worker\n  def run\n  end\nend\n", "ruby", "Worker"),
            ("app/index.php", "<?php\nfunction handle($id) { return $id; }\n", "php", "handle"),
            ("bin/build.sh", "# eval('comment')\nsource ./env.sh\nfunction deploy() {\n  echo ok\n}\n", "bash", "deploy"),
            ("scripts/check.ps1", "<#\n Invoke-Expression 'comment'\n#>\nImport-Module Pester\nfunction Test-Safe { 'ok' }\n", "powershell", "Test-Safe"),
            ("mod/init.lua", "local x = [=[not a -- comment]=]\nfunction M.init(cfg) return x end\n", "lua", "M.init"),
            ("db/init.sql", "-- DROP TABLE users;\nCREATE VIEW active_users AS SELECT 1;\n", "sql", "active_users"),
        ]
        for path, code, expected_lang, expected_sym in cases:
            with self.subTest(path=path):
                res = analyze_syntax(path, code)
                self.assertEqual(res.language, expected_lang)
                self.assertTrue(res.supported)
                self.assertTrue(any(s.name == expected_sym for s in res.symbols), res.symbols)

    def test_compare_syntax_apis_and_capability_matrix(self) -> None:
        old_res = analyze_syntax("src/api.ts", "export function login(user: string) { return true; }\n")
        new_res = analyze_syntax("src/api.ts", "export function login(user: string, otp: string) { return true; }\n")
        diff = compare_syntax_apis(old_res, new_res)
        self.assertFalse(diff["compatible"])
        self.assertEqual(diff["signature_changed"], ["login"])

        matrix = parser_capability_matrix()
        self.assertGreaterEqual(len(matrix), 16)
        self.assertIsInstance(tree_sitter_available(), bool)
        self.assertEqual(strip_comments("unknown.xyz", "raw"), "raw")
        toks, _ = lex_source("luau", "-- comment\nlocal x = `hi {name}`\n")
        self.assertTrue(any(t.kind == "string" for t in toks))


if __name__ == "__main__":
    unittest.main()
