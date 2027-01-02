"""Tests for the deterministic multi-language repository symbol map."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ctxproof.budgets import BudgetTracker, ResourceBudget
from ctxproof.cache import VerificationCache, default_cache_dir
from ctxproof.config import Config, config_digest
from ctxproof.symbol_map import (
    SymbolEntry,
    SymbolMap,
    build_symbol_map,
    query_symbol_map,
    render_symbol_map,
)
from tests.helpers import GitRepo


class SymbolMapExtractionTests(unittest.TestCase):
    def test_multilanguage_extraction_qualified_names_and_determinism(self) -> None:
        files = {
            "src/pkg/__init__.py": "",
            "src/pkg/util.py": (
                "DEFAULT_RATE = 2\n"
                "def helper(value: int) -> int:\n"
                "    return value * DEFAULT_RATE\n"
            ),
            "src/pkg/service.py": (
                "import os\n"
                "from .util import helper\n"
                "\n"
                "class AuthService:\n"
                "    def __init__(self, secret: str) -> None:\n"
                "        self.secret = secret\n"
                "\n"
                "    def verify(self, token: str) -> bool:\n"
                "        return bool(token)\n"
                "\n"
                "    def _sign(self) -> str:\n"
                "        return self.secret\n"
                "\n"
                "async def run_check(x: int = 1) -> int:\n"
                "    return helper(x)\n"
            ),
            "web/lib/fmt.ts": (
                "export function formatId(id: string | number) {\n"
                "  return String(id);\n"
                "}\n"
            ),
            "web/app.ts": (
                "import { formatId } from './lib/fmt';\n"
                "export interface Order {\n"
                "  id: string;\n"
                "}\n"
                "export class OrderController {\n"
                "  run() { return formatId(1); }\n"
                "}\n"
                "export const buildOrder = (id: string) => formatId(id);\n"
            ),
            "web/legacy.js": (
                "const helper = require('./lib/fmt');\n"
                "export function loadLegacy(x) { return helper(x); }\n"
                "function internalOnly() { return 0; }\n"
            ),
            "pkg/net.go": (
                "package net\n"
                'import (\n  "fmt"\n  "os/exec"\n)\n'
                "type Client struct { Host string }\n"
                "func (c *Client) Connect(timeout int) error { return nil }\n"
                "func DialHost(host string) string { return fmt.Sprint(host) }\n"
                "func internalDial() {}\n"
            ),
            "crates/engine.rs": (
                "use std::collections::HashMap;\n"
                "pub struct Engine {\n"
                "    count: usize,\n"
                "}\n"
                "impl Engine {\n"
                "    pub fn new(count: usize) -> Self {\n"
                "        Self { count }\n"
                "    }\n"
                "    fn reset(&mut self) {\n"
                "        self.count = 0;\n"
                "    }\n"
                "}\n"
                "pub fn boot_engine() {}\n"
            ),
        }
        with GitRepo(files) as repo:
            sym_map = build_symbol_map(repo.root)
            self.assertIsInstance(sym_map, SymbolMap)
            self.assertEqual(sym_map.root, str(repo.root))
            self.assertEqual(sym_map.total_files, len(files))
            self.assertEqual(sym_map.indexed_files, len(files))
            self.assertTrue(sym_map.coverage_complete)
            self.assertEqual(sym_map.cache_hits, 0)
            self.assertEqual(sym_map.cache_misses, 0)
            self.assertEqual(
                sym_map.backends,
                {"ctxproof-lexer-v1": 5, "python-stdlib-ast": 3},
            )

            # Sorted deterministically by (path, line, qualified_name, kind)
            sort_keys = [
                (s.path, s.line, s.qualified_name, s.kind) for s in sym_map.symbols
            ]
            self.assertEqual(sort_keys, sorted(sort_keys))

            by_qual = {(s.path, s.qualified_name): s for s in sym_map.symbols}

            # Python symbols + qualified Parent.method names
            self.assertEqual(by_qual[("src/pkg/util.py", "DEFAULT_RATE")].kind, "constant")
            self.assertEqual(
                by_qual[("src/pkg/util.py", "helper")].signature,
                "(value: int) -> int",
            )
            auth_cls = by_qual[("src/pkg/service.py", "AuthService")]
            self.assertEqual(auth_cls.kind, "class")
            self.assertTrue(auth_cls.exported)
            self.assertEqual(auth_cls.backend, "python-stdlib-ast")

            verify_m = by_qual[("src/pkg/service.py", "AuthService.verify")]
            self.assertEqual(verify_m.kind, "method")
            self.assertEqual(verify_m.name, "verify")
            self.assertEqual(verify_m.signature, "(self, token: str) -> bool")
            self.assertTrue(verify_m.exported)

            sign_m = by_qual[("src/pkg/service.py", "AuthService._sign")]
            self.assertFalse(sign_m.exported)
            self.assertTrue(by_qual[("src/pkg/service.py", "AuthService.__init__")].exported)
            self.assertEqual(
                by_qual[("src/pkg/service.py", "run_check")].kind, "async_function"
            )

            # TypeScript / JavaScript
            fmt_fn = by_qual[("web/lib/fmt.ts", "formatId")]
            self.assertEqual(fmt_fn.language, "typescript")
            self.assertEqual(fmt_fn.backend, "ctxproof-lexer-v1")
            self.assertTrue(fmt_fn.exported)
            self.assertEqual(by_qual[("web/app.ts", "Order")].kind, "interface")
            self.assertEqual(by_qual[("web/app.ts", "buildOrder")].kind, "function")
            self.assertIsNone(by_qual[("web/legacy.js", "internalOnly")].exported)

            # Go
            self.assertEqual(by_qual[("pkg/net.go", "Client")].kind, "struct")
            self.assertTrue(by_qual[("pkg/net.go", "Connect")].exported)
            self.assertEqual(by_qual[("pkg/net.go", "Connect")].kind, "method")
            self.assertFalse(by_qual[("pkg/net.go", "internalDial")].exported)

            # Rust impl qualified names + visibility
            rs_new = by_qual[("crates/engine.rs", "Engine.new")]
            self.assertEqual(rs_new.kind, "method")
            self.assertEqual(rs_new.name, "new")
            self.assertTrue(rs_new.exported)
            rs_reset = by_qual[("crates/engine.rs", "Engine.reset")]
            self.assertEqual(rs_reset.kind, "method")
            self.assertFalse(rs_reset.exported)
            self.assertTrue(by_qual[("crates/engine.rs", "boot_engine")].exported)

            # Imports by file
            self.assertEqual(sym_map.imports_by_file["src/pkg/service.py"], (".util", "os"))
            self.assertEqual(sym_map.imports_by_file["web/app.ts"], ("./lib/fmt",))
            self.assertEqual(sym_map.imports_by_file["web/legacy.js"], ("./lib/fmt",))
            self.assertEqual(sym_map.imports_by_file["pkg/net.go"], ("fmt", "os/exec"))
            self.assertEqual(
                sym_map.imports_by_file["crates/engine.rs"],
                ("std::collections::HashMap",),
            )

            # Reverse dependents via depgraph
            self.assertEqual(
                sym_map.dependents_by_file["src/pkg/util.py"], ("src/pkg/service.py",)
            )
            self.assertEqual(
                sym_map.dependents_by_file["web/lib/fmt.ts"],
                ("web/app.ts", "web/legacy.js"),
            )

            # Repeat build produces identical serialized output
            sym_map_again = build_symbol_map(repo.root)
            self.assertEqual(sym_map.to_dict(), sym_map_again.to_dict())

    def test_resilience_on_broken_binary_and_unsupported_files(self) -> None:
        with GitRepo(
            {
                "src/ok.py": "def valid():\n    return 1\n",
                "src/broken.py": "def broken(:\n    pass\n",
                "src/extra.kt": "class KotlinClass {}\n",
            }
        ) as repo:
            repo.write_bytes("src/binary.py", b"\x00\x01\x02binary")
            sym_map = build_symbol_map(repo.root)
            self.assertEqual(sym_map.total_files, 4)
            self.assertEqual(sym_map.indexed_files, 1)
            self.assertTrue(sym_map.coverage_complete)
            self.assertEqual([s.qualified_name for s in sym_map.symbols], ["valid"])

    def test_excludes_and_include_paths_scoping(self) -> None:
        files = {
            "src/util.py": "def shared():\n    return 1\n",
            "src/app.py": "from .util import shared\ndef main():\n    return shared()\n",
            "vendor/gen.py": "def generated():\n    return 2\n",
        }
        with GitRepo(files) as repo:
            cfg = Config(exclude=("vendor/*",))
            sym_map = build_symbol_map(repo.root, config=cfg)
            self.assertEqual(sym_map.total_files, 2)
            self.assertNotIn("vendor/gen.py", {s.path for s in sym_map.symbols})

            scoped = build_symbol_map(
                repo.root, config=cfg, include_paths={"./src/util.py"}
            )
            self.assertEqual(scoped.total_files, 1)
            self.assertEqual(scoped.indexed_files, 1)
            self.assertEqual([s.path for s in scoped.symbols], ["src/util.py"])
            # Reverse dependents outside include_paths are still preserved.
            self.assertEqual(scoped.dependents_by_file["src/util.py"], ("src/app.py",))

            empty_scoped = build_symbol_map(repo.root, config=cfg, include_paths=set())
            self.assertEqual(empty_scoped.total_files, 0)
            self.assertEqual(empty_scoped.indexed_files, 0)
            self.assertEqual(empty_scoped.symbols, ())


class SymbolMapCacheAndBudgetTests(unittest.TestCase):
    def test_verification_cache_hits_invalidation_and_bypass(self) -> None:
        files = {
            "src/a.py": "def alpha(x: int) -> int:\n    return x\n",
            "web/b.ts": "export function beta(s: string) { return s; }\n",
        }
        with GitRepo(files) as repo, tempfile.TemporaryDirectory() as tmp:
            cfg = Config()
            cfg_dig = config_digest(cfg)
            cache_dir = Path(tmp) / "symcache"
            default_dir = default_cache_dir(repo.root)
            self.assertNotIn(str(repo.root.resolve()), str(default_dir.resolve()))

            c1 = VerificationCache(cache_dir, config_digest=cfg_dig)
            m1 = build_symbol_map(repo.root, config=cfg, cache=c1)
            self.assertEqual(m1.cache_hits, 0)
            self.assertEqual(m1.cache_misses, 2)
            self.assertFalse((repo.root / ".ctxproof" / "cache").exists())

            # Reloading from disk hits cache for all unchanged files
            c2 = VerificationCache(cache_dir, config_digest=cfg_dig)
            m2 = build_symbol_map(repo.root, config=cfg, cache=c2)
            self.assertEqual(m2.cache_hits, 2)
            self.assertEqual(m2.cache_misses, 0)
            self.assertEqual(m2.symbols, m1.symbols)

            # Updating one file produces 1 miss + 1 hit and refreshed symbols
            repo.write(
                "src/a.py",
                "def alpha(x: int) -> int:\n    return x\n\ndef gamma() -> None:\n    pass\n",
            )
            c3 = VerificationCache(cache_dir, config_digest=cfg_dig)
            m3 = build_symbol_map(repo.root, config=cfg, cache=c3)
            self.assertEqual(m3.cache_hits, 1)
            self.assertEqual(m3.cache_misses, 1)
            self.assertIn("gamma", {s.name for s in m3.symbols})

            # Tampering on-disk cache invalidates it completely without trusting corrupted values
            store = c3.store_path
            assert store is not None and store.is_file()
            raw = json.loads(store.read_text(encoding="utf-8"))
            first_key = next(iter(raw["entries"]))
            raw["entries"][first_key]["value"]["symbols"] = []
            store.write_text(json.dumps(raw), encoding="utf-8")

            c4 = VerificationCache(cache_dir, config_digest=cfg_dig)
            self.assertEqual(c4.invalidations, 1)
            m4 = build_symbol_map(repo.root, config=cfg, cache=c4)
            self.assertEqual(m4.cache_hits, 0)
            self.assertEqual(m4.cache_misses, 2)
            self.assertEqual(m4.symbols, m3.symbols)

            # cache=None (--no-cache) bypasses cache completely
            m_bypass = build_symbol_map(repo.root, config=cfg, cache=None)
            self.assertEqual(m_bypass.cache_hits, 0)
            self.assertEqual(m_bypass.cache_misses, 0)
            self.assertEqual(m_bypass.symbols, m3.symbols)

    def test_budget_limits_record_events_and_mark_incomplete(self) -> None:
        files = {
            "src/a.py": "def one():\n    return 1\n",
            "src/b.py": "def two():\n    return 2\n",
            "src/huge.py": "def oversized():\n    return '" + ("x" * 200) + "'\n",
        }
        with GitRepo(files) as repo:
            # 1. max_file_bytes skips oversized file and continues indexing smaller files
            b_file = BudgetTracker(ResourceBudget(max_file_bytes=80))
            m_file = build_symbol_map(repo.root, budget=b_file)
            self.assertFalse(m_file.coverage_complete)
            self.assertEqual(m_file.total_files, 3)
            self.assertEqual(m_file.indexed_files, 2)
            self.assertEqual([e.resource for e in b_file.events], ["file_bytes"])

            # 2. max_files stops after admitting max_files
            b_count = BudgetTracker(ResourceBudget(max_files=1))
            m_count = build_symbol_map(repo.root, budget=b_count)
            self.assertFalse(m_count.coverage_complete)
            self.assertEqual(m_count.indexed_files, 1)
            self.assertTrue(any(e.resource == "files_analyzed" for e in b_count.events))

            # 3. max_total_bytes enforces cumulative read budget
            b_total = BudgetTracker(ResourceBudget(max_total_bytes=30))
            m_total = build_symbol_map(repo.root, budget=b_total)
            self.assertFalse(m_total.coverage_complete)
            self.assertLess(m_total.indexed_files, 3)
            self.assertTrue(any(e.resource == "total_bytes" for e in b_total.events))

            # 4. Python AST node cap marks coverage incomplete without crashing
            b_ast = BudgetTracker(ResourceBudget(max_ast_nodes=3))
            m_ast = build_symbol_map(repo.root, budget=b_ast)
            self.assertFalse(m_ast.coverage_complete)
            self.assertTrue(any(e.resource == "python_ast" for e in b_ast.events))

            # 5. Graph file cap marks coverage incomplete without crashing
            b_graph = BudgetTracker(ResourceBudget(max_graph_files=1))
            m_graph = build_symbol_map(repo.root, budget=b_graph)
            self.assertFalse(m_graph.coverage_complete)
            self.assertTrue(any(e.resource == "graph_truncation" for e in b_graph.events))


class SymbolMapQueryAndRenderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = GitRepo(
            {
                "src/util.py": "def helper(x: int) -> int:\n    return x\n",
                "src/service.py": (
                    "from .util import helper\n"
                    "class OrderService:\n"
                    "    def validate(self, order_id: str) -> bool:\n"
                    "        return bool(helper(len(order_id)))\n"
                ),
                "web/ui.ts": (
                    "export function renderPipe(v: string | number) { return String(v); }\n"
                ),
            }
        )
        self.addCleanup(self.repo.cleanup)
        self.sym_map = build_symbol_map(self.repo.root)

    def test_query_filtering_limit_and_max_tokens(self) -> None:
        all_res = query_symbol_map(self.sym_map)
        self.assertFalse(all_res["truncated"])
        self.assertEqual(all_res["matched_symbols"], len(self.sym_map.symbols))
        self.assertEqual(all_res["returned_symbols"], len(self.sym_map.symbols))

        by_qual = query_symbol_map(self.sym_map, symbol="OrderService.validate")
        self.assertEqual(by_qual["returned_symbols"], 1)
        self.assertEqual(by_qual["symbols"][0]["qualified_name"], "OrderService.validate")

        by_glob = query_symbol_map(self.sym_map, symbol="Order*")
        self.assertEqual(
            [s["qualified_name"] for s in by_glob["symbols"]],
            ["OrderService", "OrderService.validate"],
        )

        by_path = query_symbol_map(self.sym_map, path="src/util.py")
        self.assertEqual([s["name"] for s in by_path["symbols"]], ["helper"])
        self.assertEqual(by_path["dependents_by_file"], {"src/util.py": ["src/service.py"]})

        by_dir = query_symbol_map(self.sym_map, path="src/")
        self.assertTrue(all(s["path"].startswith("src/") for s in by_dir["symbols"]))

        limited = query_symbol_map(self.sym_map, limit=2)
        self.assertTrue(limited["truncated"])
        self.assertEqual(limited["returned_symbols"], 2)
        self.assertEqual(limited["matched_symbols"], len(self.sym_map.symbols))

        # Tiny token budget bounds output and sets truncated=True
        token_bounded = query_symbol_map(self.sym_map, max_tokens=30)
        self.assertTrue(token_bounded["truncated"])
        self.assertLess(token_bounded["returned_symbols"], len(self.sym_map.symbols))
        self.assertLessEqual(token_bounded["estimated_tokens"], 30)

        with self.assertRaises(ValueError):
            query_symbol_map(self.sym_map, limit=-1)
        with self.assertRaises(ValueError):
            query_symbol_map(self.sym_map, max_tokens=0)

    def test_render_text_json_and_markdown_sanitized(self) -> None:
        payload = query_symbol_map(self.sym_map)

        text_out = render_symbol_map(payload, fmt="text")
        self.assertIn("symbol map", text_out)
        self.assertIn("OrderService.validate(self, order_id: str) -> bool", text_out)
        self.assertIn("src/util.py <- src/service.py", text_out)
        self.assertIn("src/service.py -> .util", text_out)

        json_out = render_symbol_map(payload, fmt="json")
        parsed = json.loads(json_out)
        self.assertEqual(parsed["total_files"], 3)
        self.assertEqual(parsed["returned_symbols"], len(self.sym_map.symbols))

        md_out = render_symbol_map(payload, fmt="markdown")
        self.assertIn("# ctxproof symbol map", md_out)
        self.assertIn("| `src/service.py:3` | `OrderService.validate` | method |", md_out)
        # Union pipe inside TS signature must be escaped in GFM table cell
        self.assertIn("string \\| number", md_out)
        self.assertIn("## Reverse Dependents", md_out)

        # Untrusted text with HTML / ANSI escapes is neutralized in text & markdown
        untrusted_map = SymbolMap(
            root="/tmp/\x1b[31m<evil>",
            total_files=1,
            indexed_files=1,
            symbols=(
                SymbolEntry(
                    name="fn",
                    qualified_name="fn|pipe",
                    kind="function",
                    path="src/evil.ts",
                    line=1,
                    signature="(x: <script>alert(1)</script>)",
                    exported=True,
                    language="typescript",
                    backend="ctxproof-lexer-v1",
                ),
            ),
            imports_by_file={},
            dependents_by_file={},
            backends={"ctxproof-lexer-v1": 1},
            cache_hits=0,
            cache_misses=0,
            coverage_complete=True,
        )
        raw_dict = untrusted_map.to_dict()
        safe_text = render_symbol_map(raw_dict, "text")
        self.assertNotIn("\x1b", safe_text)
        safe_md = render_symbol_map(raw_dict, "markdown")
        self.assertNotIn("<script>", safe_md)
        self.assertIn("&lt;script&gt;", safe_md)
        self.assertIn("fn\\|pipe", safe_md)

        empty_payload = query_symbol_map(self.sym_map, symbol="NonExistentSymbol")
        self.assertIn("(none)", render_symbol_map(empty_payload, "text"))
        self.assertIn("No matching symbols.", render_symbol_map(empty_payload, "markdown"))

        with self.assertRaises(ValueError):
            render_symbol_map(payload, fmt="xml")


if __name__ == "__main__":
    unittest.main()
