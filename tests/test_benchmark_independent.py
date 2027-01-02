"""Unit tests for the reproducible independent benchmark harness."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.benchmark_independent import (
    EXTERNAL_TARGETS,
    RepoTarget,
    benchmark_repo_target,
    main as bench_main,
    measure_tokenizer_accuracy,
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


class IndependentBenchmarkTests(unittest.TestCase):
    """Offline tests covering benchmark execution, schema, and accuracy comparisons."""

    def test_external_targets_have_full_pinned_shas(self) -> None:
        self.assertGreaterEqual(len(EXTERNAL_TARGETS), 4)
        for target in EXTERNAL_TARGETS:
            self.assertEqual(len(target.base_sha), 40, target.name)
            self.assertEqual(len(target.head_sha), 40, target.name)
            self.assertTrue(target.external)

    def test_measure_tokenizer_accuracy_reports_heuristics_and_bytes(self) -> None:
        report = measure_tokenizer_accuracy()
        samples = report["samples"]
        self.assertGreaterEqual(len(samples), 5)
        for row in samples:
            self.assertGreater(row["utf8_bytes"], 0)
            self.assertGreater(row["chars_per_4"], 0)
            self.assertGreater(row["code_aware"], 0)

    def test_benchmark_repo_target_on_local_synthetic_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "sample"
            repo.mkdir()
            _git(repo, "init")
            _git(repo, "config", "user.name", "Test User")
            _git(repo, "config", "user.email", "test@example.invalid")

            (repo / "app.py").write_text(
                "def greet(name: str) -> str:\n    return f'hello {name}'\n",
                encoding="utf-8",
            )
            (repo / "README.md").write_text("# Sample\n\nInitial docs.\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "initial")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # Introduce substantial padding so packed context is materially smaller than raw files.
            body = "\n".join(f"def helper_{idx}(x: int) -> int:\n    return x + {idx}\n" for idx in range(60))
            (repo / "app.py").write_text(
                "def greet(name: str) -> str:\n    return f'hi {name}'\n\n" + body,
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "update")
            head_sha = _git(repo, "rev-parse", "HEAD")

            target = RepoTarget(
                name="local/sample",
                url="local",
                language="Python",
                base_sha=base_sha,
                head_sha=head_sha,
                external=False,
                local_path=repo,
            )
            metrics = benchmark_repo_target(target, repo, iterations=2, budget_tokens=400)
            self.assertEqual(metrics["tracked_files"], 2)
            self.assertEqual(metrics["changed_files"], 1)
            self.assertGreaterEqual(metrics["scan"]["warm_cache_hits"], 0)
            self.assertIn("chars-per-4", metrics["context_packing"])
            self.assertIn("code-aware", metrics["context_packing"])
            self.assertGreater(metrics["context_packing"]["chars-per-4"]["baseline_bytes"], 0)

    def test_cli_local_only_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "bench.json"
            rc = bench_main(["--local-only", "--no-self", "--iterations", "1", "--json-out", str(out_path)])
            self.assertEqual(rc, 0)
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["schema"], 1)
            self.assertEqual(loaded["repositories"], [])
            self.assertGreaterEqual(len(loaded["tokenizer_accuracy"]["samples"]), 5)


if __name__ == "__main__":
    unittest.main()
