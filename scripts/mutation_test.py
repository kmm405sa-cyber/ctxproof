#!/usr/bin/env python3
"""Targeted AST mutation testing for critical ctxproof security modules.

Applies deterministic single-site AST operator and boolean-guard mutations
(Compare, BoolOp, UnaryOp Not, boolean Constant defaults) to a temporary copy
of critical security modules (never modifying workspace sources), runs each
target's unit/security tests in an isolated subprocess, and reports kill rates.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

TARGETS: list[tuple[str, list[str]]] = [
    ("ctxproof/budgets.py", ["tests/test_budgets.py"]),
    ("ctxproof/execsec.py", ["tests/test_execsec.py"]),
    ("ctxproof/signing.py", ["tests/test_signing.py", "tests/test_archives.py"]),
    ("ctxproof/policy.py", ["tests/test_policy.py", "tests/test_archives.py", "tests/test_security_v22.py"]),
    ("ctxproof/astpy.py", ["tests/test_python_ast.py", "tests/test_analyzers.py", "tests/test_security_v22.py"]),
    ("ctxproof/archives.py", ["tests/test_archives.py", "tests/test_security_v22.py"]),
]

_COMPARE_SWAPS: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Gt: ast.LtE,
    ast.GtE: ast.Lt,
    ast.Lt: ast.GtE,
    ast.LtE: ast.Gt,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}


@dataclass(frozen=True)
class MutantSite:
    lineno: int
    kind: str  # "compare" | "boolop" | "unary_not" | "bool_const"
    index: int
    description: str


def _is_main_guard(node: ast.If) -> bool:
    test = node.test
    return (
        isinstance(test, ast.Compare)
        and isinstance(test.left, ast.Name)
        and test.left.id == "__name__"
    )


def _is_type_checking_guard(node: ast.If) -> bool:
    test = node.test
    return isinstance(test, ast.Name) and test.id == "TYPE_CHECKING"


class MutantCollector(ast.NodeVisitor):
    """Collect candidate single-site AST mutations in security modules."""

    def __init__(self) -> None:
        self.sites: list[MutantSite] = []
        self._counts = {"compare": 0, "boolop": 0, "unary_not": 0, "bool_const": 0}

    def visit_If(self, node: ast.If) -> None:
        if _is_main_guard(node) or _is_type_checking_guard(node):
            return
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        if len(node.ops) == 1:
            op_type = type(node.ops[0])
            dst_type = _COMPARE_SWAPS.get(op_type)
            if dst_type is not None:
                idx = self._counts["compare"]
                self._counts["compare"] += 1
                self.sites.append(
                    MutantSite(
                        lineno=node.lineno,
                        kind="compare",
                        index=idx,
                        description=f"{op_type.__name__}->{dst_type.__name__}",
                    )
                )
        self.generic_visit(node)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        op_type = type(node.op)
        if op_type in (ast.And, ast.Or):
            dst = "Or" if op_type is ast.And else "And"
            idx = self._counts["boolop"]
            self._counts["boolop"] += 1
            self.sites.append(
                MutantSite(
                    lineno=node.lineno,
                    kind="boolop",
                    index=idx,
                    description=f"{op_type.__name__}->{dst}",
                )
            )
        self.generic_visit(node)

    def visit_UnaryOp(self, node: ast.UnaryOp) -> None:
        if isinstance(node.op, ast.Not):
            idx = self._counts["unary_not"]
            self._counts["unary_not"] += 1
            self.sites.append(
                MutantSite(
                    lineno=node.lineno,
                    kind="unary_not",
                    index=idx,
                    description="Not->identity",
                )
            )
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, bool):
            idx = self._counts["bool_const"]
            self._counts["bool_const"] += 1
            self.sites.append(
                MutantSite(
                    lineno=node.lineno,
                    kind="bool_const",
                    index=idx,
                    description=f"{node.value!r}->{not node.value!r}",
                )
            )


def apply_mutation(tree: ast.AST, site: MutantSite) -> ast.AST:
    """Apply exactly one AST operator or boolean mutation identified by ``site``."""

    counts = {"compare": 0, "boolop": 0, "unary_not": 0, "bool_const": 0}

    class Mutator(ast.NodeTransformer):
        def visit_If(self, node: ast.If):
            if _is_main_guard(node) or _is_type_checking_guard(node):
                return node
            return self.generic_visit(node)

        def visit_Compare(self, node: ast.Compare):
            if len(node.ops) == 1 and type(node.ops[0]) in _COMPARE_SWAPS:
                cur = counts["compare"]
                counts["compare"] += 1
                if site.kind == "compare" and cur == site.index:
                    node.ops[0] = _COMPARE_SWAPS[type(node.ops[0])]()
            return self.generic_visit(node)

        def visit_BoolOp(self, node: ast.BoolOp):
            if type(node.op) in (ast.And, ast.Or):
                cur = counts["boolop"]
                counts["boolop"] += 1
                if site.kind == "boolop" and cur == site.index:
                    node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
            return self.generic_visit(node)

        def visit_UnaryOp(self, node: ast.UnaryOp):
            if isinstance(node.op, ast.Not):
                cur = counts["unary_not"]
                counts["unary_not"] += 1
                if site.kind == "unary_not" and cur == site.index:
                    return self.generic_visit(node.operand)
            return self.generic_visit(node)

        def visit_Constant(self, node: ast.Constant):
            if isinstance(node.value, bool):
                cur = counts["bool_const"]
                counts["bool_const"] += 1
                if site.kind == "bool_const" and cur == site.index:
                    return ast.Constant(value=not node.value)
            return node

    return ast.fix_missing_locations(Mutator().visit(tree))


def _test_command(test_files: list[str]) -> list[str]:
    if importlib.util.find_spec("pytest") is not None:
        return [sys.executable, "-m", "pytest", *test_files, "-q", "-x"]
    modules = [f.replace("/", ".").removesuffix(".py") for f in test_files]
    return [sys.executable, "-m", "unittest", *modules, "-f"]


def run_module_mutations(rel_module: str, test_files: list[str], max_mutants: int = 16) -> dict[str, object]:
    src_path = ROOT / rel_module
    source = src_path.read_text(encoding="utf-8")
    orig_tree = ast.parse(source)
    collector = MutantCollector()
    collector.visit(orig_tree)

    total_candidates = len(collector.sites)
    # Sample evenly across the module so every section and operator class gets tested quickly
    if total_candidates > max_mutants:
        step = total_candidates / max_mutants
        indices = [int(i * step) for i in range(max_mutants)]
    else:
        indices = list(range(total_candidates))

    killed = 0
    survived: list[dict[str, object]] = []
    t0 = time.perf_counter()
    test_cmd = _test_command(test_files)

    with tempfile.TemporaryDirectory(prefix="ctxproof-mut-") as tmp:
        stage_root = Path(tmp) / "repo"
        shutil.copytree(ROOT / "ctxproof", stage_root / "ctxproof")
        shutil.copytree(ROOT / "tests", stage_root / "tests")
        if (ROOT / "schemas").is_dir():
            shutil.copytree(ROOT / "schemas", stage_root / "schemas")
        if (ROOT / "examples").is_dir():
            shutil.copytree(ROOT / "examples", stage_root / "examples")

        mut_target = stage_root / rel_module
        env = dict(os.environ, PYTHONPATH=str(stage_root), PYTHONDONTWRITEBYTECODE="1")

        # Baseline clean test run inside staging directory
        base = subprocess.run(
            test_cmd,
            cwd=str(stage_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        if base.returncode != 0:
            return {
                "module": rel_module,
                "error": "baseline tests failed in isolated clone",
                "stderr": (base.stdout + "\n" + base.stderr)[-500:],
            }

        for idx in indices:
            site = collector.sites[idx]
            fresh_tree = ast.parse(source)
            mutated = apply_mutation(fresh_tree, site)
            mut_target.write_text(ast.unparse(mutated) + "\n", encoding="utf-8")
            try:
                res = subprocess.run(
                    test_cmd,
                    cwd=str(stage_root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=45,
                )
                if res.returncode != 0:
                    killed += 1
                else:
                    survived.append(
                        {"line": site.lineno, "kind": site.kind, "mutation": site.description}
                    )
            except subprocess.TimeoutExpired:
                killed += 1

    tested = len(indices)
    score = round(100.0 * killed / tested, 1) if tested else 100.0
    return {
        "module": rel_module,
        "candidate_sites": total_candidates,
        "tested_mutants": tested,
        "killed": killed,
        "survived": len(survived),
        "mutation_score_pct": score,
        "surviving_details": survived,
        "duration_s": round(time.perf_counter() - t0, 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run deterministic AST mutation tests on ctxproof security modules.")
    parser.add_argument("--max-mutants", type=int, default=16, help="Max sampled mutants per module (default: 16).")
    parser.add_argument("--module", action="append", default=None, help="Filter to specific module path(s).")
    args = parser.parse_args(argv)
    if args.max_mutants < 1:
        parser.error("--max-mutants must be >= 1")

    selected = [
        (mod, tests)
        for mod, tests in TARGETS
        if not args.module or mod in args.module
    ]
    t0 = time.perf_counter()
    results = [run_module_mutations(mod, tests, max_mutants=args.max_mutants) for mod, tests in selected]
    tested = sum(int(r.get("tested_mutants", 0)) for r in results)
    killed = sum(int(r.get("killed", 0)) for r in results)
    payload = {
        "total_tested": tested,
        "total_killed": killed,
        "overall_kill_rate_pct": round(100.0 * killed / tested, 1) if tested else 0.0,
        "duration_s": round(time.perf_counter() - t0, 2),
        "modules": results,
    }
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
