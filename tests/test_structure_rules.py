"""Tests for TST, QLT, RSK, DEP and REPO rules."""

from __future__ import annotations

import unittest

from ctxproof.config import Config
from tests.helpers import GitRepo, by_rule


class TestRuleTests(unittest.TestCase):
    def test_tst001_flags_source_without_matching_test(self) -> None:
        with GitRepo() as repo:
            repo.write("src/billing.py", "def charge(amount):\n    return amount * 2\n")
            findings = by_rule(repo.scan(), "TST001")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "src/billing.py")
            self.assertIn("billing.py", findings[0].message)

    def test_tst001_passes_when_python_test_exists(self) -> None:
        with GitRepo() as repo:
            repo.write("src/billing.py", "def charge(amount):\n    return amount * 2\n")
            repo.write("tests/test_billing.py", "def test_charge():\n    assert True\n")
            self.assertEqual(by_rule(repo.scan(), "TST001"), [])

    def test_tst001_skips_dunder_examples_and_config_files(self) -> None:
        with GitRepo() as repo:
            repo.write("src/__init__.py", "")
            repo.write("src/__main__.py", "print('hi')\n")
            repo.write("examples/demo.py", "print('demo')\n")
            repo.write("src/vite.config.ts", "export default {}\n")
            repo.write("src/types.d.ts", "export type X = string;\n")
            repo.write("src/index.ts", "export * from './billing';\n")
            self.assertEqual(by_rule(repo.scan(), "TST001"), [])

    def test_tst001_typescript_spec_and_jest_layouts(self) -> None:
        with GitRepo() as repo:
            repo.write("src/util.ts", "export const add = (a: number, b: number) => a + b;\n")
            repo.write("src/util.spec.ts", "test('add', () => {});\n")
            repo.write("src/parser.ts", "export function parse() { return 1; }\n")
            repo.write("__tests__/parser.ts", "test('parse', () => {});\n")
            self.assertEqual(by_rule(repo.scan(), "TST001"), [])

    def test_tst001_go_requires_same_directory_test(self) -> None:
        with GitRepo() as repo:
            repo.write("pkg/foo.go", "package pkg\n\nfunc Foo() int { return 1 }\n")
            self.assertEqual(len(by_rule(repo.scan(), "TST001")), 1)
            repo.write("pkg/foo_test.go", "package pkg\n")
            self.assertEqual(by_rule(repo.scan(), "TST001"), [])

    def test_tst001_java_and_csharp_naming(self) -> None:
        with GitRepo() as repo:
            repo.write("src/OrderService.java", "class OrderService {}\n")
            repo.write("tests/OrderServiceTest.java", "class OrderServiceTest {}\n")
            repo.write("src/InvoiceService.cs", "class InvoiceService {}\n")
            self.assertEqual(
                [f.file for f in by_rule(repo.scan(), "TST001")], ["src/InvoiceService.cs"]
            )
            repo.write("tests/InvoiceServiceTests.cs", "class InvoiceServiceTests {}\n")
            self.assertEqual(by_rule(repo.scan(), "TST001"), [])

    def test_tst002_flags_deleted_test_file(self) -> None:
        with GitRepo({"tests/test_orders.py": "def test_orders():\n    assert True\n"}) as repo:
            repo.remove("tests/test_orders.py")
            findings = by_rule(repo.scan(), "TST002")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "tests/test_orders.py")

    def test_tst002_flags_test_renamed_to_non_test_path(self) -> None:
        with GitRepo({"tests/test_orders.py": "def test_orders():\n    assert True\n"}) as repo:
            (repo.root / "src").mkdir()
            repo.git("mv", "tests/test_orders.py", "src/orders.py")
            findings = by_rule(repo.scan(), "TST002")
            self.assertEqual(len(findings), 1)
            self.assertIn("src/orders.py", findings[0].message)


class HygieneRuleTests(unittest.TestCase):
    def test_qlt001_flags_conflict_markers(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write(
                "src/app.py",
                "x = 1\n<<<<<<< HEAD\ny = 2\n=======\ny = 3\n>>>>>>> feature\n",
            )
            findings = by_rule(repo.scan(), "QLT001")
            self.assertEqual([f.line for f in findings], [2, 4, 6])

    def test_qlt001_ignores_markdown_underline(self) -> None:
        with GitRepo() as repo:
            repo.write(
                "README.md",
                "# Test Repository\n\n"
                "See the [guide](docs/guide.md).\n\n"
                "Heading\n=======\n",
            )
            self.assertEqual(by_rule(repo.scan(), "QLT001"), [])

    def test_qlt002_flags_todo_and_stubs_in_added_code(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write(
                "src/app.py",
                "x = 1\n# TODO: handle retries\n# todo lowercase is ignored\n"
                "def unfinished():\n    raise NotImplementedError\n",
            )
            findings = by_rule(repo.scan(), "QLT002")
            self.assertEqual([f.line for f in findings], [2, 5])
            self.assertIn("TODO", findings[0].message)
            self.assertIn("NotImplementedError", findings[1].message)

    def test_qlt002_ignores_tests_docs_and_rust_macro(self) -> None:
        with GitRepo({"tests/test_app.py": "x = 1\n", "src/lib.rs": "fn a() {}\n"}) as repo:
            repo.write("tests/test_app.py", "# TODO: later\nx = 1\n")
            repo.write("src/lib.rs", "fn a() {}\nfn b() { todo!() }\n")
            findings = by_rule(repo.scan(), "QLT002")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "src/lib.rs")
            self.assertIn("todo!()", findings[0].message)

    def test_qlt003_flags_debug_statements(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n", "src/ui.js": "const a = 1;\n"}) as repo:
            repo.write(
                "src/app.py",
                "x = 1\nbreakpoint()\nimport pdb\n",
            )
            repo.write(
                "src/ui.js",
                "const a = 1;\ndebugger;\nconsole.log('kept');\n",
            )
            findings = by_rule(repo.scan(), "QLT003")
            self.assertEqual(
                [(f.file, f.line) for f in findings],
                [("src/app.py", 2), ("src/app.py", 3), ("src/ui.js", 2)],
            )

    def test_qlt003_ignores_regular_output_calls(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "x = 1\nprint('hello')\n")
            self.assertEqual(by_rule(repo.scan(), "QLT003"), [])


class RiskDependencyRepoRuleTests(unittest.TestCase):
    def test_rsk001_flags_file_and_line_limits(self) -> None:
        with GitRepo() as repo:
            for index in range(3):
                repo.write(f"docs/note{index}.md", "hello\n")
            findings = by_rule(repo.scan(config=Config(max_files=2, max_lines=400)), "RSK001")
            self.assertEqual(len(findings), 1)
            self.assertIsNone(findings[0].file)
            self.assertIn("3 files", findings[0].message)
            self.assertIn("limits: 2 files", findings[0].message)

        with GitRepo() as repo:
            repo.write("docs/long.md", "\n".join(f"line {i}" for i in range(12)) + "\n")
            findings = by_rule(repo.scan(config=Config(max_files=15, max_lines=10)), "RSK001")
            self.assertEqual(len(findings), 1)
            self.assertIn("12 changed lines", findings[0].message)

    def test_rsk001_silent_within_limits(self) -> None:
        with GitRepo() as repo:
            repo.write("docs/note.md", "hello\nworld\n")
            self.assertEqual(by_rule(repo.scan(config=Config(max_files=15, max_lines=400)), "RSK001"), [])

    def test_dep001_flags_lockfile_without_manifest(self) -> None:
        with GitRepo() as repo:
            repo.write("package-lock.json", '{"lockfileVersion": 3}\n')
            findings = by_rule(repo.scan(), "DEP001")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "package-lock.json")
            self.assertIn("package.json", findings[0].message)

    def test_dep001_passes_when_manifest_changes_too(self) -> None:
        with GitRepo() as repo:
            repo.write("package-lock.json", '{"lockfileVersion": 3}\n')
            repo.write("package.json", '{"name": "demo"}\n')
            self.assertEqual(by_rule(repo.scan(), "DEP001"), [])

    def test_dep001_go_and_nuget_lockfiles(self) -> None:
        initial = {"go.sum": "old\n", "App/packages.lock.json": "{}\n"}
        with GitRepo(initial) as repo:
            repo.write("go.sum", "new\n")
            repo.write("App/packages.lock.json", '{"version": 2}\n')
            findings = by_rule(repo.scan(), "DEP001")
            self.assertEqual(
                {f.file for f in findings}, {"go.sum", "App/packages.lock.json"}
            )
            repo.write("go.mod", "module example.com/demo\n")
            repo.write("App/App.csproj", "<Project />\n")
            self.assertEqual(by_rule(repo.scan(), "DEP001"), [])

    def test_dep001_ignores_deleted_lockfile(self) -> None:
        with GitRepo({"package-lock.json": "{}\n"}) as repo:
            repo.remove("package-lock.json")
            self.assertEqual(by_rule(repo.scan(), "DEP001"), [])

    def test_repo001_flags_missing_readme(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}, readme=False) as repo:
            findings = by_rule(repo.scan(), "REPO001")
            self.assertEqual(len(findings), 1)
            self.assertIsNone(findings[0].file)
            self.assertIn("README", findings[0].message)

    def test_repo001_accepts_readme_variants(self) -> None:
        with GitRepo({"readme.md": "# Demo\n"}, readme=False) as repo:
            self.assertEqual(by_rule(repo.scan(), "REPO001"), [])


if __name__ == "__main__":
    unittest.main()
