"""Tests for the deterministic offline token optimization engine."""

from __future__ import annotations

import json
import math
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

from ctxproof.agent import ContractError
from ctxproof.config import Config
from ctxproof.gitio import collect_changes
from ctxproof.model import ChangeSet, FileChange, Finding, Line, Report
from ctxproof.token_opt import (
    OmittedItem,
    OptimizedContext,
    PackedItem,
    available_tokenizers,
    count_tokens,
    estimate_tokens,
    optimize_context,
    render_optimized_context,
    resolve_tokenizer,
)
from tests.helpers import GitRepo

_FAKE_AWS = "AKIA" + "Z7Q2LMN4RT9WX3KP"
_FAKE_GHP = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3"
_FAKE_PASS = "Sup3rS3cretP@ssword!"


class EstimateTokensTests(unittest.TestCase):
    def test_empty_and_chars_per_four_ceiling(self) -> None:
        self.assertEqual(estimate_tokens(""), 0)
        self.assertEqual(estimate_tokens("a"), 1)
        self.assertEqual(estimate_tokens("abcd"), 1)
        self.assertEqual(estimate_tokens("abcde"), 2)
        sample = "def calculate_tax(amount: float) -> float:\n    return amount * 0.2\n"
        first = estimate_tokens(sample)
        second = estimate_tokens(sample)
        self.assertEqual(first, math.ceil(len(sample) / 4))
        self.assertGreater(first, 0)
        self.assertEqual(first, second)


class DataModelAndValidationTests(unittest.TestCase):
    def test_dataclasses_and_to_dict(self) -> None:
        packed = PackedItem(
            kind="finding",
            path="src/auth.py",
            title="SEC001: eval",
            content="[ERROR] SEC001 src/auth.py:3",
            priority=100,
            tokens=7,
        )
        omitted = OmittedItem(
            kind="contract",
            path=".ctxproof-contract.toml",
            title="contract T1",
            tokens=40,
            reason="budget_exceeded",
        )
        opt = OptimizedContext(
            schema=1,
            budget_tokens=200,
            baseline_tokens=1000,
            optimized_tokens=7,
            saved_tokens=993,
            reduction_percent=99.3,
            truncated=True,
            items=(packed,),
            omitted=(omitted,),
            metadata={"estimator": "chars-per-4"},
        )
        self.assertEqual(packed.to_dict()["kind"], "finding")
        self.assertEqual(omitted.to_dict()["reason"], "budget_exceeded")
        payload = opt.to_dict()
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["budget_tokens"], 200)
        self.assertEqual(payload["baseline_tokens"], 1000)
        self.assertEqual(payload["optimized_tokens"], 7)
        self.assertEqual(payload["saved_tokens"], 993)
        self.assertEqual(payload["reduction_percent"], 99.3)
        self.assertTrue(payload["truncated"])
        self.assertEqual(len(payload["items"]), 1)
        self.assertEqual(len(payload["omitted"]), 1)
        json.dumps(payload)

    def test_rejects_invalid_budget_tokens(self) -> None:
        with GitRepo() as repo:
            changes = ChangeSet(files=[], mode="worktree", label="empty")
            for bad in (-10, 0, 1, 63, False, True):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        optimize_context(
                            repo.root,
                            changes,
                            config=Config(),
                            budget_tokens=bad,  # type: ignore[arg-type]
                        )

    def test_rejects_escaping_or_invalid_contract_path(self) -> None:
        with GitRepo() as repo:
            changes = ChangeSet(files=[], mode="worktree", label="empty")
            for bad in ("../outside.toml", "/etc/passwd", "C:\\temp\\contract.toml", "", "CON.toml"):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        optimize_context(
                            repo.root,
                            changes,
                            config=Config(),
                            contract_path=bad,
                        )

    def test_invalid_render_format_raises_value_error(self) -> None:
        opt = OptimizedContext(
            schema=1,
            budget_tokens=100,
            baseline_tokens=0,
            optimized_tokens=0,
            saved_tokens=0,
            reduction_percent=0.0,
            truncated=False,
            items=(),
            omitted=(),
            metadata={"estimator": "chars-per-4"},
        )
        with self.assertRaises(ValueError):
            render_optimized_context(opt, fmt="xml")


def _make_report(
    repo_name: str,
    changes: ChangeSet,
    findings: list[Finding] | None = None,
) -> Report:
    return Report(
        repository=repo_name,
        mode=changes.mode,
        label=changes.label,
        changes=changes,
        findings=findings or [],
    )


class OptimizationEngineTests(unittest.TestCase):
    def _build_multi_file_repo(self) -> GitRepo:
        filler = "\n".join(f"    value += {i}  # deterministic padding line for baseline size" for i in range(45))
        orders_initial = (
            "def untouched_helper(seed: int) -> int:\n"
            "    # UNCHANGED_BODY_MARKER_ALPHA\n"
            "    value = seed\n"
            f"{filler}\n"
            "    return value\n\n"
            "def calculate_total(price: float, qty: int) -> float:\n"
            "    return price * qty\n"
        )
        api_initial = (
            "from orders import calculate_total\n\n"
            "def checkout(price: float, qty: int) -> float:\n"
            "    return calculate_total(price, qty)\n"
        )
        test_initial = (
            "import unittest\n"
            "from orders import calculate_total\n\n"
            "class OrdersTests(unittest.TestCase):\n"
            "    def test_total(self) -> None:\n"
            "        self.assertEqual(calculate_total(2.0, 3), 6.0)\n"
            + "\n".join(f"    # extra test line {i}" for i in range(25))
            + "\n"
        )
        doc_initial = (
            "# Orders Module\n\n"
            "See `orders.py` and `calculate_total` for order calculation rules.\n"
            + "\n".join(f"Documentation line {i} explaining orders behavior." for i in range(25))
            + "\n"
        )
        repo = GitRepo(
            {
                "orders.py": orders_initial,
                "api.py": api_initial,
                "tests/test_orders.py": test_initial,
                "docs/orders.md": doc_initial,
            }
        )
        return repo

    def test_baseline_reduction_and_priority_order_with_contract(self) -> None:
        contract_toml = (
            "schema = 1\n\n"
            "[task]\n"
            'id = "TASK-42"\n'
            'title = "Discount support"\n'
            'description = "Add discount and validate"\n\n'
            "[[claims]]\n"
            'id = "C1"\n'
            'statement = "orders.py changed"\n'
            'kind = "file_changed"\n'
            'path = "orders.py"\n'
        )
        with self._build_multi_file_repo() as repo:
            repo.commit({".ctxproof-contract.toml": contract_toml}, "add contract")
            repo.write(
                "orders.py",
                repo.root.joinpath("orders.py").read_text(encoding="utf-8").replace(
                    "    return price * qty\n",
                    "    if eval('qty > 0'):\n        return price * qty\n    return 0.0\n",
                ),
            )
            changes = collect_changes(repo.root)
            report = _make_report(
                repo.root.name,
                changes,
                findings=[
                    Finding("SEC001", "eval() call detected", file="orders.py", line=51),
                    Finding("TST001", "missing test update", file="orders.py", line=1),
                ],
            )
            opt = optimize_context(
                repo.root,
                changes,
                config=Config(),
                budget_tokens=4000,
                report=report,
                contract_path=".ctxproof-contract.toml",
            )

            expected_baseline = sum(
                estimate_tokens(repo.root.joinpath(p).read_text(encoding="utf-8"))
                for p in ("orders.py", "tests/test_orders.py", "docs/orders.md")
            )
            self.assertEqual(opt.schema, 1)
            self.assertEqual(opt.baseline_tokens, expected_baseline)
            self.assertLess(opt.optimized_tokens, opt.baseline_tokens)
            self.assertEqual(opt.saved_tokens, opt.baseline_tokens - opt.optimized_tokens)
            self.assertGreater(opt.reduction_percent, 0.0)
            self.assertFalse(opt.truncated)
            self.assertEqual(opt.omitted, ())
            self.assertLessEqual(opt.optimized_tokens, opt.budget_tokens)
            self.assertEqual(sum(item.tokens for item in opt.items), opt.optimized_tokens)

            # Estimator metadata never claims vendor BPE exactness
            self.assertEqual(opt.metadata["estimator"], "chars-per-4")
            self.assertFalse(opt.metadata["exact_tokenizer"])
            self.assertTrue(opt.metadata["exact_bytes_verified"])
            self.assertGreater(opt.metadata["baseline_bytes"], opt.metadata["optimized_bytes"])
            self.assertGreater(opt.metadata["byte_reduction_percent"], 0.0)
            self.assertIn("estimated_packed_token_range", opt.metadata)
            note = str(opt.metadata.get("estimator_note", "")).lower()
            self.assertIn("chars-per-4", note)
            self.assertIn("not", note)

            # Verify prioritization order across item kinds
            kinds = [item.kind for item in opt.items]
            for expected_kind in ("finding", "diff", "symbol", "impact", "doc", "contract"):
                self.assertIn(expected_kind, kinds)
            first_idx = {k: kinds.index(k) for k in ("finding", "diff", "symbol", "impact", "doc", "contract")}
            self.assertLess(first_idx["finding"], first_idx["diff"])
            self.assertLess(first_idx["diff"], first_idx["symbol"])
            self.assertLess(first_idx["symbol"], first_idx["impact"])
            self.assertLess(first_idx["impact"], first_idx["doc"])
            self.assertLess(first_idx["doc"], first_idx["contract"])

            # Verify priorities are non-increasing
            priorities = [item.priority for item in opt.items]
            self.assertEqual(priorities, sorted(priorities, reverse=True))

            # Unchanged body marker must be omitted when include_bodies=False
            symbol_text = "\n".join(i.content for i in opt.items if i.kind == "symbol")
            self.assertNotIn("UNCHANGED_BODY_MARKER_ALPHA", symbol_text)
            self.assertIn("calculate_total", symbol_text)

            # Impact mentions reverse dependent api.py and test tests/test_orders.py
            impact_text = "\n".join(i.content for i in opt.items if i.kind == "impact")
            self.assertIn("api.py", impact_text)
            self.assertIn("tests/test_orders.py", impact_text)

            # Contract summary included
            contract_text = "\n".join(i.content for i in opt.items if i.kind == "contract")
            self.assertIn("TASK-42", contract_text)
            self.assertIn("C1", contract_text)

    def test_include_bodies_controls_unchanged_bodies(self) -> None:
        with self._build_multi_file_repo() as repo:
            repo.write(
                "orders.py",
                repo.root.joinpath("orders.py").read_text(encoding="utf-8").replace(
                    "    return price * qty\n",
                    "    return round(price * qty, 2)\n",
                ),
            )
            changes = collect_changes(repo.root)
            report = _make_report(repo.root.name, changes)
            without_bodies = optimize_context(
                repo.root, changes, config=Config(), report=report, include_bodies=False
            )
            with_bodies = optimize_context(
                repo.root, changes, config=Config(), report=report, include_bodies=True
            )
            sym_no = "\n".join(i.content for i in without_bodies.items if i.kind == "symbol")
            sym_yes = "\n".join(i.content for i in with_bodies.items if i.kind == "symbol")
            self.assertNotIn("UNCHANGED_BODY_MARKER_ALPHA", sym_no)
            self.assertIn("UNCHANGED_BODY_MARKER_ALPHA", sym_yes)
            self.assertGreater(with_bodies.optimized_tokens, without_bodies.optimized_tokens)

    def test_budget_exceeded_records_omitted_items_and_sets_truncated(self) -> None:
        with self._build_multi_file_repo() as repo:
            repo.write(
                "orders.py",
                repo.root.joinpath("orders.py").read_text(encoding="utf-8").replace(
                    "    return price * qty\n",
                    "    if eval('qty > 0'):\n        return price * qty\n    return 0.0\n",
                ),
            )
            changes = collect_changes(repo.root)
            report = _make_report(
                repo.root.name,
                changes,
                findings=[Finding("SEC001", "eval() call detected", file="orders.py", line=51)],
            )
            opt = optimize_context(
                repo.root, changes, config=Config(), budget_tokens=64, report=report
            )
            self.assertLessEqual(opt.optimized_tokens, 64)
            self.assertTrue(opt.truncated)
            self.assertGreater(len(opt.omitted), 0)
            for om in opt.omitted:
                self.assertEqual(om.reason, "budget_exceeded")
                self.assertGreater(om.tokens, 0)
            # Highest-priority items (errors/findings) pack first if they fit
            if opt.items:
                self.assertEqual(opt.items[0].kind, "finding")

    def test_reuses_passed_report_without_rescanning(self) -> None:
        with GitRepo({"app.py": "def fn():\n    return 1\n"}) as repo:
            repo.write("app.py", "def fn():\n    return 2\n")
            changes = collect_changes(repo.root)
            custom_report = Report(
                repository=repo.root.name,
                mode="worktree",
                label="custom",
                changes=changes,
                findings=[Finding("QLT001", "custom debug print", file="app.py", line=2)],
            )
            with mock.patch("ctxproof.token_opt.scan") as scan_mock:
                opt = optimize_context(
                    repo.root,
                    changes,
                    config=Config(),
                    report=custom_report,
                )
            scan_mock.assert_not_called()
            findings = [i for i in opt.items if i.kind == "finding"]
            self.assertEqual(len(findings), 1)
            self.assertIn("QLT001", findings[0].content)

    def test_secret_redaction_in_diffs_and_snippets(self) -> None:
        with GitRepo({"cfg.py": "def get_cfg():\n    return {}\n"}) as repo:
            sample_val = "EnvSuperSecretToken987654"
            repo.write(
                "cfg.py",
                "def get_cfg():\n"
                f'    aws = "{_FAKE_AWS}"\n'
                f'    gh = "{_FAKE_GHP}"\n'
                f'    password = "{_FAKE_PASS}"\n'
                f'    custom = "{sample_val}"\n'
                "    return aws, gh, password, custom\n",
            )
            changes = collect_changes(repo.root)
            report = _make_report(
                repo.root.name,
                changes,
                findings=[Finding("SP001", f"secret {_FAKE_AWS} in line", file="cfg.py", line=2)],
            )
            with mock.patch.dict("os.environ", {"MY_API_SECRET": sample_val}, clear=False):
                opt = optimize_context(
                    repo.root,
                    changes,
                    config=Config(),
                    report=report,
                    include_bodies=True,
                )
            serialized = json.dumps(opt.to_dict())
            for secret in (_FAKE_AWS, _FAKE_GHP, _FAKE_PASS, sample_val):
                self.assertNotIn(secret, serialized)
            self.assertIn("[REDACTED]", serialized)
            for fmt in ("text", "markdown", "json"):
                rendered = render_optimized_context(opt, fmt=fmt)
                for secret in (_FAKE_AWS, _FAKE_GHP, _FAKE_PASS, sample_val):
                    self.assertNotIn(secret, rendered)

    def test_symbol_map_injection_and_module_fallback(self) -> None:
        with GitRepo({"web/app.ts": "export function greet(name: string) { return name; }\n"}) as repo:
            repo.write(
                "web/app.ts",
                "export function greet(name: string) { return 'hi ' + name; }\n"
                "export function unused(x: number) { return x; }\n",
            )
            changes = collect_changes(repo.root)
            report = _make_report(repo.root.name, changes)

            injected = {
                "web/app.ts": [
                    {
                        "name": "greet",
                        "kind": "function",
                        "line": 1,
                        "end_line": 1,
                        "signature": "greet(name: string)",
                    }
                ]
            }
            opt_injected = optimize_context(
                repo.root,
                changes,
                config=Config(),
                report=report,
                symbol_map=injected,
            )
            sym_items = [i for i in opt_injected.items if i.kind == "symbol"]
            self.assertEqual(len(sym_items), 1)
            self.assertIn("greet(name: string)", sym_items[0].content)
            self.assertEqual(opt_injected.metadata["symbol_source"], "symbol_map")

            # Real ctxproof.symbol_map.build_symbol_map path
            opt_real_map = optimize_context(
                repo.root, changes, config=Config(), report=report
            )
            real_syms = "\n".join(i.content for i in opt_real_map.items if i.kind == "symbol")
            self.assertIn("greet", real_syms)
            self.assertEqual(opt_real_map.metadata["symbol_source"], "symbol_map")

            # Fallback to lang_parsers.analyze_syntax when ctxproof.symbol_map is unavailable
            with mock.patch.dict(sys.modules, {"ctxproof.symbol_map": None}):
                opt_fallback = optimize_context(
                    repo.root, changes, config=Config(), report=report
                )
            fallback_syms = "\n".join(i.content for i in opt_fallback.items if i.kind == "symbol")
            self.assertIn("greet", fallback_syms)
            self.assertEqual(opt_fallback.metadata["symbol_source"], "ast/syntax")

            # Defensive import of ctxproof.symbol_map.build_symbol_map with custom module
            fake_mod = types.ModuleType("ctxproof.symbol_map")
            fake_mod.build_symbol_map = mock.Mock(return_value=injected)  # type: ignore[attr-defined]
            with mock.patch.dict(sys.modules, {"ctxproof.symbol_map": fake_mod}):
                opt_mod = optimize_context(
                    repo.root, changes, config=Config(), report=report
                )
            fake_mod.build_symbol_map.assert_called_once()
            self.assertEqual(opt_mod.metadata["symbol_source"], "symbol_map")

    def test_empty_changeset_produces_zero_counts(self) -> None:
        with GitRepo({"app.py": "VALUE = 1\n"}) as repo:
            changes = ChangeSet(files=[], mode="worktree", label="no changes")
            report = Report(
                repository=repo.root.name,
                mode="worktree",
                label="no changes",
                changes=changes,
                findings=[],
            )
            opt = optimize_context(repo.root, changes, config=Config(), report=report)
            self.assertEqual(opt.baseline_tokens, 0)
            self.assertEqual(opt.optimized_tokens, 0)
            self.assertEqual(opt.saved_tokens, 0)
            self.assertEqual(opt.reduction_percent, 0.0)
            self.assertFalse(opt.truncated)
            self.assertEqual(opt.items, ())
            self.assertEqual(opt.omitted, ())

    def test_render_text_markdown_and_json_formats(self) -> None:
        with GitRepo({"mod.py": "def f():\n    return 'ok'\n"}) as repo:
            repo.write(
                "mod.py",
                "def f():\n    # ```fence-break\n    return 'changed'\n",
            )
            changes = collect_changes(repo.root)
            report = _make_report(repo.root.name, changes)
            opt = optimize_context(
                repo.root, changes, config=Config(), budget_tokens=72, report=report
            )

            as_json = render_optimized_context(opt, fmt="json")
            parsed = json.loads(as_json)
            self.assertEqual(parsed["schema"], 1)
            self.assertEqual(parsed["budget_tokens"], 72)

            as_md = render_optimized_context(opt, fmt="markdown")
            self.assertIn("# ctxproof optimized context", as_md)
            self.assertIn("chars-per-4", as_md)
            self.assertIn("````", as_md)  # safe fence when content contains ```

            as_text = render_optimized_context(opt, fmt="text")
            self.assertIn("optimized context", as_text)
            self.assertIn("chars-per-4", as_text)
            if opt.truncated:
                self.assertIn("budget_exceeded", as_text)
                self.assertIn("budget_exceeded", as_md)

    def test_missing_contract_inside_repo_raises_contract_error(self) -> None:
        with GitRepo() as repo:
            changes = ChangeSet(files=[], mode="worktree", label="empty")
            report = _make_report(repo.root.name, changes)
            with self.assertRaises(ContractError):
                optimize_context(
                    repo.root,
                    changes,
                    config=Config(),
                    report=report,
                    contract_path=".ctxproof-contract.toml",
                )

    def test_shifted_hunks_pair_and_control_chars_strip(self) -> None:
        lines = [f"line_{i} = {i}" for i in range(1, 35)]
        with GitRepo({"shifted.py": "\n".join(lines) + "\n"}) as repo:
            updated = list(lines)
            # First hunk: replace line 3 with 10 new lines (shifts subsequent lines by +9)
            updated[2:3] = [f"inserted_{k} = {k}" for k in range(10)]
            # Second hunk: replace old line 25 (now further down)
            idx25 = updated.index("line_25 = 25")
            updated[idx25] = "line_25 = '\x1b[31mred\x1b[0m\u202espoof'"
            repo.write("shifted.py", "\n".join(updated) + "\n")
            changes = collect_changes(repo.root)
            report = _make_report(repo.root.name, changes)
            opt = optimize_context(repo.root, changes, config=Config(), report=report)
            diffs = [i for i in opt.items if i.kind == "diff"]
            self.assertEqual(len(diffs), 2)
            self.assertIn("- line_3 = 3", diffs[0].content)
            self.assertIn("- line_25 = 25", diffs[1].content)
            self.assertIn("+ line_25 =", diffs[1].content)
            for item in opt.items:
                self.assertNotIn("\x1b", item.content)
                self.assertNotIn("\u202e", item.content)

    def test_binary_deleted_and_scan_forwarding(self) -> None:
        with GitRepo({"keep.go": "package main\nfunc Run(x int) int { return x }\n", "gone.py": "x = 1\n"}) as repo:
            repo.remove("gone.py")
            repo.write_bytes("blob.bin", b"\x00\x01\x02\x03")
            repo.write("keep.go", "package main\nfunc Run(x int) int { return x + 1 }\n")
            changes = collect_changes(repo.root)
            stub_report = _make_report(repo.root.name, changes)
            with mock.patch("ctxproof.token_opt.scan", return_value=stub_report) as scan_spy:
                opt = optimize_context(repo.root, changes, config=Config(), use_cache=False)
            self.assertEqual(scan_spy.call_args.kwargs["use_cache"], False)
            diffs = [i for i in opt.items if i.kind == "diff"]
            self.assertTrue(any("binary" in d.content for d in diffs))
            self.assertTrue(any(d.path == "gone.py" for d in diffs))
            syms = [i for i in opt.items if i.kind == "symbol" and i.path == "keep.go"]
            self.assertTrue(any("Run" in s.content for s in syms))

    def test_real_scan_invoked_when_report_omitted(self) -> None:
        with GitRepo({"mod.py": "def fn():\n    return 1\n"}) as repo:
            repo.write("mod.py", "def fn():\n    return eval('1')\n")
            changes = collect_changes(repo.root)
            opt = optimize_context(repo.root, changes, config=Config())
            findings = [i for i in opt.items if i.kind == "finding"]
            self.assertTrue(any("SEC001" in f.content for f in findings))

    def test_python_ast_fallback_class_and_async_signatures(self) -> None:
        src = (
            "class Store:\n"
            "    async def fetch(self, item_id: str, limit: int = 10) -> list[str]:\n"
            "        return [item_id]\n"
        )
        with GitRepo({"store.py": src}) as repo:
            repo.write("store.py", src.replace("[item_id]", "[item_id][:limit]"))
            changes = collect_changes(repo.root)
            report = _make_report(repo.root.name, changes)
            with mock.patch.dict(sys.modules, {"ctxproof.symbol_map": None}):
                opt = optimize_context(repo.root, changes, config=Config(), report=report)
            sym_text = "\n".join(i.content for i in opt.items if i.kind == "symbol")
            self.assertIn("async def Store.fetch", sym_text)
            self.assertEqual(opt.metadata["symbol_source"], "ast/syntax")

    def test_non_git_directory_fallback_and_staged_forwarding(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory(prefix="ctxproof-nongit-") as tmp:
            root = Path(tmp)
            (root / "plain.py").write_text("def alpha(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            changes = ChangeSet(
                files=[
                    FileChange(
                        path="plain.py",
                        status="modified",
                        added=[Line(2, "    return x + 1")],
                    )
                ],
                mode="staged",
                label="staged changes vs HEAD",
            )
            with mock.patch("ctxproof.token_opt.scan", side_effect=__import__("ctxproof.gitio", fromlist=["GitError"]).GitError("not a git repo")) as scan_mock:
                opt = optimize_context(root, changes, config=Config())
            scan_mock.assert_called_once()
            self.assertTrue(scan_mock.call_args.kwargs.get("staged"))
            self.assertIn("scan_fallback", opt.metadata)
            self.assertGreater(opt.baseline_tokens, 0)
            self.assertTrue(any(i.kind == "symbol" and "alpha" in i.content for i in opt.items))

    def test_code_aware_and_optional_tiktoken_tokenizer_modes(self) -> None:
        sample = "def process_order(order_id: str) -> dict[str, int]:\n    return {'أمر': 1}\n"
        self.assertGreater(count_tokens(sample, tokenizer="code-aware"), count_tokens("a", tokenizer="code-aware"))
        self.assertGreater(
            count_tokens("تقدير التوكنز عبر النماذج", tokenizer="code-aware"),
            count_tokens("تقدير التوكنز عبر النماذج", tokenizer="chars-per-4"),
        )
        with self.assertRaises(ValueError):
            resolve_tokenizer("unsupported-tokenizer")

        with mock.patch("ctxproof.token_opt.importlib.util.find_spec", return_value=None):
            with mock.patch.dict(sys.modules, {"tiktoken": None}):
                with self.assertRaises(ValueError):
                    resolve_tokenizer("o200k_base")
                name, exact, _ = resolve_tokenizer("auto")
                self.assertEqual(name, "code-aware")
                self.assertFalse(exact)
                avail = available_tokenizers()
                self.assertFalse(avail["tiktoken_available"])

        fake_tiktoken = types.ModuleType("tiktoken")

        class _FakeEnc:
            def encode(self, text: str, **_kwargs) -> list[int]:
                return list(range(len(text.split()) + text.count(":")))

        fake_tiktoken.get_encoding = mock.Mock(return_value=_FakeEnc())  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"tiktoken": fake_tiktoken}):
            with GitRepo({"src/app.py": "def fn(x: int) -> int:\n    return x\n"}) as repo:
                repo.write("src/app.py", "def fn(x: int) -> int:\n    return x + 1\n")
                changes = collect_changes(repo.root)
                report = _make_report(repo.root.name, changes)
                opt_exact = optimize_context(
                    repo.root, changes, config=Config(), report=report, tokenizer="cl100k_base"
                )
                self.assertEqual(opt_exact.metadata["estimator"], "cl100k_base")
                self.assertTrue(opt_exact.metadata["exact_tokenizer"])
                self.assertIn("exact BPE", render_optimized_context(opt_exact, "text"))

                opt_auto = optimize_context(
                    repo.root, changes, config=Config(), report=report, tokenizer="auto"
                )
                self.assertEqual(opt_auto.metadata["estimator"], "o200k_base")
                self.assertTrue(opt_auto.metadata["exact_tokenizer"])

                opt_ca = optimize_context(
                    repo.root, changes, config=Config(), report=report, tokenizer="code-aware"
                )
                self.assertEqual(opt_ca.metadata["estimator"], "code-aware")
                self.assertFalse(opt_ca.metadata["exact_tokenizer"])
                self.assertIn("Bytes", render_optimized_context(opt_ca, "text"))
                self.assertIn("Saved UTF-8 bytes", render_optimized_context(opt_ca, "markdown"))


if __name__ == "__main__":
    unittest.main()
