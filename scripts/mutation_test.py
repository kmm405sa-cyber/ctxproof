#!/usr/bin/env python3
"""Targeted AST mutation testing for critical ctxproof security modules.

Applies deterministic AST operator/constant mutations to a temporary copy of
critical security modules (never modifying workspace sources), runs each target's
unit/security tests in an isolated subprocess, and reports kill rates cleanly.
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

TARGETS: list[tuple[str, list[str]]] = [
    ("ctxproof/budgets.py", ["tests/test_budgets.py"]),
    ("ctxproof/execsec.py", ["tests/test_execsec.py"]),
    ("ctxproof/signing.py", ["tests/test_signing.py"]),
    ("ctxproof/policy.py", ["tests/test_policy.py"]),
]


class MutantCollector(ast.NodeVisitor):
    """Collect candidate single-site AST mutations in security modules."""

    def __init__(self) -> None:
        self.sites: list[tuple[int, str, ast.AST]] = []

    def visit_Compare(self, node: ast.Compare) -> None:
        if len(node.ops) == 1:
            op = node.ops[0]
            swaps = {
                ast.Eq: ast.NotEq,
                ast.NotEq: ast.Eq,
                ast.Gt: ast.LtE,
                ast.GtE: ast.Lt,
                ast.Lt: ast.GtE,
                ast.LtE: ast.Gt,
                ast.In: ast.NotIn,
                ast.NotIn: ast.In,
            }
            for src_t, dst_t in swaps.items():
                if type(op) is src_t:
                    self.sites.append((node.lineno, f"{src_t.__name__}->{dst_t.__name__}", node))
                    break
        self.generic_visit(node)


def apply_compare_mutation(tree: ast.AST, target_lineno: int, occurrence_idx: int) -> ast.AST:
    swaps = {
        ast.Eq: ast.NotEq,
        ast.NotEq: ast.Eq,
        ast.Gt: ast.LtE,
        ast.GtE: ast.Lt,
        ast.Lt: ast.GtE,
        ast.LtE: ast.Gt,
        ast.In: ast.NotIn,
        ast.NotIn: ast.In,
    }
    count = 0

    class Mutator(ast.NodeTransformer):
        def visit_Compare(self, node: ast.Compare):
            nonlocal count
            self.generic_visit(node)
            if len(node.ops) == 1 and type(node.ops[0]) in swaps:
                if count == occurrence_idx:
                    node.ops[0] = swaps[type(node.ops[0])]()
                count += 1
            return node

    return ast.fix_missing_locations(Mutator().visit(tree))


def run_module_mutations(rel_module: str, test_files: list[str], max_mutants: int = 12) -> dict[str, object]:
    src_path = ROOT / rel_module
    source = src_path.read_text(encoding="utf-8")
    orig_tree = ast.parse(source)
    collector = MutantCollector()
    collector.visit(orig_tree)

    total_candidates = len(collector.sites)
    # Sample evenly across the module so every section gets tested quickly
    if total_candidates > max_mutants:
        step = total_candidates / max_mutants
        indices = [int(i * step) for i in range(max_mutants)]
    else:
        indices = list(range(total_candidates))

    killed = 0
    survived: list[dict[str, object]] = []
    t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="ctxproof-mut-") as tmp:
        stage_root = Path(tmp) / "repo"
        shutil.copytree(ROOT / "ctxproof", stage_root / "ctxproof")
        shutil.copytree(ROOT / "tests", stage_root / "tests")
        if (ROOT / "schemas").is_dir():
            shutil.copytree(ROOT / "schemas", stage_root / "schemas")

        mut_target = stage_root / rel_module
        env = dict(os.environ, PYTHONPATH=str(stage_root), PYTHONDONTWRITEBYTECODE="1")

        # Baseline clean test run inside staging directory
        base = subprocess.run(
            [sys.executable, "-m", "pytest", *test_files, "-q", "-x"],
            cwd=str(stage_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if base.returncode != 0:
            return {
                "module": rel_module,
                "error": "baseline tests failed in isolated clone",
                "stderr": base.stdout[-500:],
            }

        for idx in indices:
            lineno, desc, _ = collector.sites[idx]
            fresh_tree = ast.parse(source)
            mutated = apply_compare_mutation(fresh_tree, lineno, idx)
            mut_target.write_text(ast.unparse(mutated) + "\n", encoding="utf-8")
            try:
                res = subprocess.run(
                    [sys.executable, "-m", "pytest", *test_files, "-q", "-x"],
                    cwd=str(stage_root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if res.returncode != 0:
                    killed += 1
                else:
                    survived.append({"line": lineno, "mutation": desc})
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


def main() -> int:
    t0 = time.perf_counter()
    results = [run_module_mutations(mod, tests) for mod, tests in TARGETS]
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
