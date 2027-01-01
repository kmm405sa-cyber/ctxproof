"""Tests for the deterministic import graph and change impact analysis."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ctxproof.depgraph import (
    Edge,
    ImportGraph,
    analyze_impact,
    build_graph,
    related_tests,
    render_impact_text,
)


class GraphFixture(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ctxproof-graph-")
        self.root = Path(self._tmp.name)
        self.files: set[str] = set()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def add(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        self.files.add(rel)


class PythonGraphTests(GraphFixture):
    def test_relative_absolute_and_src_layout_imports(self) -> None:
        self.add("src/pkg/__init__.py", "")
        self.add("src/pkg/orders.py", "from .util import helper\nfrom . import sibling\n")
        self.add("src/pkg/util.py", "def helper(x):\n    return x\n")
        self.add("src/pkg/sibling.py", "VALUE = 1\n")
        self.add("src/pkg/sub/mod.py", "from ..util import helper\n")
        self.add("tests/test_orders.py", "from pkg.orders import helper\nimport os\n")
        graph = build_graph(self.root, sorted(self.files))
        edges = {(edge.source, edge.target): edge.line for edge in graph.edges}
        self.assertEqual(
            edges,
            {
                ("src/pkg/orders.py", "src/pkg/util.py"): 1,
                ("src/pkg/orders.py", "src/pkg/sibling.py"): 2,
                ("src/pkg/sub/mod.py", "src/pkg/util.py"): 1,
                ("tests/test_orders.py", "src/pkg/orders.py"): 1,
            },
        )
        self.assertEqual(graph.direct_dependents("src/pkg/util.py"), ["src/pkg/orders.py", "src/pkg/sub/mod.py"])
        self.assertEqual(graph.unparsed, [])
        self.assertIn("src/pkg/orders.py", graph.nodes)
        self.assertEqual(graph.edges, sorted(graph.edges, key=lambda e: (e.source, e.target, e.line or 0, e.kind)))

    def test_syntax_error_is_unparsed_and_has_no_edges(self) -> None:
        self.add("src/broken.py", "def broken(:\n    pass\n")
        self.add("src/ok.py", "VALUE = 1\n")
        graph = build_graph(self.root, sorted(self.files))
        self.assertEqual(graph.unparsed, ["src/broken.py"])
        self.assertEqual(graph.edges, [])
        self.assertEqual(graph.nodes, ["src/broken.py", "src/ok.py"])

    def test_self_imports_are_ignored(self) -> None:
        self.add("pkg/__init__.py", "from . import mod\n")
        self.add("pkg/mod.py", "from . import mod as me\n")
        graph = build_graph(self.root, sorted(self.files))
        edges = {(edge.source, edge.target) for edge in graph.edges}
        self.assertEqual(edges, {("pkg/__init__.py", "pkg/mod.py")})


class JavaScriptGraphTests(GraphFixture):
    def test_relative_imports_require_dynamic_and_resolution(self) -> None:
        self.add("web/app.ts", "import { api } from './lib/api';\nimport React from 'react';\n")
        self.add("web/lib/api.ts", "const u = require('./helpers');\nconst lazy = import('./lazy');\n")
        self.add("web/lib/helpers/index.js", "module.exports = {};\n")
        self.add("web/lib/lazy.js", "export const x = 1;\n")
        self.add("web/other.js", "// import { ghost } from './ghost';\nimport fs from 'node:fs';\n")
        graph = build_graph(self.root, sorted(self.files))
        edges = {(edge.source, edge.target, edge.line) for edge in graph.edges}
        self.assertEqual(
            edges,
            {
                ("web/app.ts", "web/lib/api.ts", 1),
                ("web/lib/api.ts", "web/lib/helpers/index.js", 1),
                ("web/lib/api.ts", "web/lib/lazy.js", 2),
            },
        )
        self.assertEqual(graph.unparsed, [])

    def test_parent_relative_import_does_not_escape_repository(self) -> None:
        self.add("web/app.js", "import x from '../outside';\nimport y from './util';\n")
        self.add("web/util.js", "export const y = 1;\n")
        graph = build_graph(self.root, sorted(self.files))
        self.assertEqual([(e.source, e.target) for e in graph.edges], [("web/app.js", "web/util.js")])


class GraphModelTests(unittest.TestCase):
    def test_distances_and_depth(self) -> None:
        graph = ImportGraph(
            nodes=["a.py", "b.py", "c.py", "d.py"],
            edges=[
                Edge("b.py", "a.py", 1),
                Edge("c.py", "b.py", 1),
                Edge("d.py", "c.py", 1),
                Edge("c.py", "a.py", 2),
            ],
        )
        self.assertEqual(graph.direct_dependents("a.py"), ["b.py", "c.py"])
        self.assertEqual(graph.distances_from({"a.py"}), {"b.py": 1, "c.py": 1, "d.py": 2})
        self.assertEqual(graph.distances_from({"a.py"}, max_depth=1), {"b.py": 1, "c.py": 1})
        self.assertEqual(graph.distances_from({"a.py", "b.py"}), {"c.py": 1, "d.py": 2})
        self.assertEqual(graph.distances_from(set()), {})

    def test_cycle_is_terminated(self) -> None:
        graph = ImportGraph(
            nodes=["a.py", "b.py"],
            edges=[Edge("a.py", "b.py", 1), Edge("b.py", "a.py", 2)],
        )
        self.assertEqual(graph.distances_from({"a.py"}), {"b.py": 1})

    def test_to_dict_and_dot_are_sorted_and_escaped(self) -> None:
        graph = ImportGraph(
            nodes=['z"quote.py', "a.py"],
            edges=[Edge('z"quote.py', "a.py", 3)],
            unparsed=["bad.py"],
        )
        payload = graph.to_dict()
        self.assertEqual(payload["schema"], 1)
        self.assertEqual([node["path"] for node in payload["nodes"]], ["a.py", 'z"quote.py'])
        self.assertEqual(payload["nodes"][0]["language"], "Python")
        self.assertEqual(payload["edges"], [{"from": 'z"quote.py', "to": "a.py", "line": 3, "kind": "import"}])
        self.assertEqual(payload["unparsed"], ["bad.py"])
        dot = graph.to_dot()
        self.assertTrue(dot.startswith("digraph ctxproof {\n"))
        self.assertIn('  "a.py";', dot)
        self.assertIn('  "z\\"quote.py" -> "a.py";', dot)
        self.assertTrue(dot.rstrip().endswith("}"))


class ImpactTests(GraphFixture):
    def setUp(self) -> None:
        super().setUp()
        self.add("src/pkg/__init__.py", "")
        self.add("src/pkg/orders.py", "from .util import helper\n\ndef validate():\n    return helper(1)\n")
        self.add("src/pkg/util.py", "def helper(x):\n    return x\n")
        self.add("src/pkg/api.py", "from .orders import validate\n\ndef endpoint():\n    return validate()\n")
        self.add("src/pkg/consumer.py", "from .api import endpoint\n")
        self.add("tests/test_orders.py", "def test_validate():\n    assert True\n")
        self.add("src/pkg/orders_extra.py", "from .orders import validate\n")
        self.add("docs/architecture.md", "# Architecture\n\nThe orders module validates requests.\n")
        self.add("docs/guide.md", "# Guide\n\nNothing relevant here.\n")
        self.add("CHANGELOG.md", "# Changelog\n\norders.py changed.\n")
        self.add("docs/MIGRATION-orders.md", "# Old\n\norders.py notes.\n")

    def test_analyze_impact_dependents_tests_docs(self) -> None:
        impact = analyze_impact(self.root, ["src/pkg/orders.py"], sorted(self.files))
        self.assertEqual(impact["schema"], 1)
        self.assertEqual(impact["changed"], ["src/pkg/orders.py"])
        self.assertEqual(impact["direct_dependents"], ["src/pkg/api.py", "src/pkg/orders_extra.py"])
        self.assertEqual(
            impact["transitive_dependents"],
            [{"path": "src/pkg/consumer.py", "distance": 2}],
        )
        self.assertEqual(impact["related_tests"], ["tests/test_orders.py"])
        self.assertEqual(
            [entry["path"] for entry in impact["related_docs"]],
            ["docs/architecture.md"],
        )
        self.assertEqual(
            impact["related_docs"][0],
            {"path": "docs/architecture.md", "changed": ["src/pkg/orders.py"], "matched": ["orders"]},
        )
        self.assertEqual(impact["graph"], {"nodes": len(self.files) - 4, "edges": 4})

        limited = analyze_impact(self.root, ["src/pkg/orders.py"], sorted(self.files), max_depth=1)
        self.assertEqual(limited["transitive_dependents"], [])

        text = render_impact_text(impact)
        self.assertIn("ctxproof impact analysis", text)
        self.assertIn("Direct dependents (2)", text)
        self.assertIn("src/pkg/api.py", text)
        self.assertIn("src/pkg/consumer.py (distance 2)", text)
        self.assertIn("Related tests (1)", text)
        self.assertIn("Related docs (1)", text)
        self.assertNotIn("CHANGELOG.md", text)

    def test_analyze_impact_excludes_and_empty_changed(self) -> None:
        impact = analyze_impact(
            self.root,
            ["src/pkg/orders.py"],
            sorted(self.files),
            exclude=("src/pkg/consumer.py",),
        )
        self.assertEqual(impact["transitive_dependents"], [])
        empty = analyze_impact(self.root, [], sorted(self.files))
        self.assertEqual(empty["direct_dependents"], [])
        self.assertEqual(empty["related_tests"], [])
        self.assertEqual(empty["related_docs"], [])
        self.assertIn("(none)", render_impact_text(empty))

    def test_related_tests_naming_conventions(self) -> None:
        files = [
            "src/orders.py",
            "tests/test_orders.py",
            "src/billing.ts",
            "web/billing.spec.ts",
            "pkg/service.go",
            "pkg/service_test.go",
            "src/user.rb",
            "spec/user_spec.rb",
            "src/orders_extra.py",
            "tests/test_other.py",
        ]
        related = related_tests(["src/orders.py", "src/billing.ts", "pkg/service.go", "src/user.rb", "tests/test_other.py"], files)
        self.assertEqual(
            related,
            ["pkg/service_test.go", "spec/user_spec.rb", "tests/test_orders.py", "web/billing.spec.ts"],
        )


if __name__ == "__main__":
    unittest.main()
