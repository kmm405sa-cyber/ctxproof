"""Independent benchmark harness for ctxproof across external open-source repos.

Measures:
  1. Scan, symbol map, context-rot, and instruction-validation latency and peak heap
     on pinned commits of real, third-party open-source repositories (Python, Go,
     TypeScript, Rust) plus optional local ctxproof reference.
  2. Context packing efficiency (exact UTF-8 byte reduction alongside heuristic and
     optional BPE ``tiktoken`` token savings).
  3. Cross-model tokenizer estimation variance (``chars-per-4`` and ``code-aware``
     compared against exact ``o200k_base``, ``cl100k_base``, and ``p50k_base`` when
     ``tiktoken`` is installed).

Usage examples:
    python scripts/benchmark_independent.py --repos-dir C:/path/to/cache --json-out out.json
    python scripts/benchmark_independent.py --local-only --json-out local.json
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as _dt
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ctxproof import __version__  # noqa: E402
from ctxproof.cache import VerificationCache  # noqa: E402
from ctxproof.context_rot import detect_context_rot  # noqa: E402
from ctxproof.gitio import collect_changes, git_version_string, list_repo_files  # noqa: E402
from ctxproof.instructions import validate_instructions  # noqa: E402
from ctxproof.scanner import scan  # noqa: E402
from ctxproof.symbol_map import SYMBOL_MAP_ANALYZER_NAME, build_symbol_map  # noqa: E402
from ctxproof.token_opt import (  # noqa: E402
    EXACT_TOKENIZERS,
    available_tokenizers,
    count_tokens,
    optimize_context,
    render_optimized_context,
)


@dataclasses.dataclass(frozen=True)
class RepoTarget:
    """Pinned repository and commit range for reproducible benchmarking."""

    name: str
    url: str
    language: str
    base_sha: str
    head_sha: str
    external: bool = True
    local_path: Path | None = None


EXTERNAL_TARGETS: tuple[RepoTarget, ...] = (
    RepoTarget(
        name="pallets/click",
        url="https://github.com/pallets/click.git",
        language="Python",
        base_sha="4f776f287abe8ccccad8085ecfd8e1dbf33466f0",
        head_sha="fb0a8e1a6283e5267478120a6cc0a01909fff3b0",
        external=True,
    ),
    RepoTarget(
        name="psf/requests",
        url="https://github.com/psf/requests.git",
        language="Python",
        base_sha="3c7baaa05ab4aa49cc819ce3a819d260de19c157",
        head_sha="c184a0aa7339f34552864ca8adcd1b9b5191e9ea",
        external=True,
    ),
    RepoTarget(
        name="go-chi/chi",
        url="https://github.com/go-chi/chi.git",
        language="Go",
        base_sha="843cbef288a6b5a0c38e68591e67e0376e2a85bd",
        head_sha="7a71d40988a63728d8a700c0667325ed29fd3933",
        external=True,
    ),
    RepoTarget(
        name="sindresorhus/ky",
        url="https://github.com/sindresorhus/ky.git",
        language="TypeScript",
        base_sha="242c32728a4be7eacfa08bca1ae0b209444f83d1",
        head_sha="1feef4d0774c3704a5bf1e36f3c9f4e10367b72a",
        external=True,
    ),
    RepoTarget(
        name="BurntSushi/ripgrep",
        url="https://github.com/BurntSushi/ripgrep.git",
        language="Rust",
        base_sha="d225390134dcf45fbf8d928983aca7b4bd04eda5",
        head_sha="496a9db8afade4e21334133af92fabff15f7cf4e",
        external=True,
    ),
)

ACCURACY_SAMPLES: tuple[tuple[str, str, str], ...] = (
    (
        "python_module",
        "Python AST module",
        '''"""Payment verification helpers."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence


@dataclass(frozen=True)
class AuditRecord:
    actor_id: str
    digest: str
    passed: bool


def verify_records(records: Sequence[AuditRecord], *, strict: bool = True) -> dict[str, int]:
    """Validate audit records deterministically without mutating inputs."""
    passed = sum(1 for item in records if item.passed and len(item.digest) == 64)
    failed = len(records) - passed
    if strict and failed > 0:
        raise ValueError(f"verification failed for {failed} record(s)")
    return {"total": len(records), "passed": passed, "failed": failed}
''',
    ),
    (
        "go_router",
        "Go HTTP middleware",
        '''package middleware

import (
	"context"
	"net/http"
	"time"
)

type ctxKey string

const RequestStartKey ctxKey = "request_start"

func RequestTimer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), RequestStartKey, time.Now().UTC())
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
''',
    ),
    (
        "typescript_client",
        "TypeScript async client",
        '''export interface RequestOptions {
  readonly timeoutMs: number;
  readonly retryLimit: number;
  readonly headers?: Record<string, string>;
}

export async function fetchVerifiedJson<T>(
  endpoint: string,
  options: RequestOptions,
): Promise<{ status: number; payload: T }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs);
  try {
    const response = await fetch(endpoint, {
      headers: { Accept: "application/json", ...options.headers },
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error(`Unexpected status ${response.status} from ${endpoint}`);
    }
    return { status: response.status, payload: (await response.json()) as T };
  } finally {
    clearTimeout(timer);
  }
}
''',
    ),
    (
        "json_manifest",
        "JSON evidence manifest",
        json.dumps(
            {
                "schema": 2,
                "repository": "example-service",
                "commit": "a" * 40,
                "policy_digest": "b" * 64,
                "claims": [
                    {"id": "C1", "kind": "file_changed", "status": "verified"},
                    {"id": "C2", "kind": "test_passes", "status": "verified", "executed": 42},
                    {"id": "C3", "kind": "scope_respected", "status": "verified"},
                ],
                "limitations": ["No external network checks executed during passive verification."],
            },
            indent=2,
        )
        + "\n",
    ),
    (
        "markdown_docs",
        "English technical documentation",
        """# Trusted Policy Evaluation

Policies placed outside the inspected repository constrain local config overrides.
When `enforce_config_ceiling` runs before scanning, repository files cannot widen
`max_files`, silence `required_rules`, or weaken `fail_on` severity thresholds.

- Use `ctxproof check --policy /etc/ctxproof/policy.toml` in CI workflows.
- Treat any report marked `coverage_complete = false` as incomplete evidence.
""",
    ),
    (
        "multilingual_utf8",
        "Multilingual UTF-8 prose and comments",
        """# ملاحظات التحقق والأمان — Verification Notes
# 日本語コメント: トークン数の比較テスト
def check_policy_header(name: str) -> bool:
    \"\"\"التحقق من صحة عنوان السياسة قبل قبول التقرير النهائي.\"\"\"
    return bool(name.strip()) and name.isascii()
""",
    ),
)


def _git_env() -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("GIT_")
        or key in {"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_CONFIG_NOSYSTEM"}
    }
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _run_git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=_git_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return proc.stdout.strip()


def _resolve_commit(cwd: Path, rev: str) -> bool:
    proc = subprocess.run(
        ["git", "cat-file", "-e", f"{rev}^{{commit}}"],
        cwd=str(cwd),
        env=_git_env(),
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def ensure_repo_checkout(target: RepoTarget, repos_dir: Path, *, allow_network: bool = True) -> Path:
    """Ensure ``target`` is available locally at its pinned ``head_sha`` commit."""

    if target.local_path is not None:
        return target.local_path

    slug = target.name.replace("/", "__")
    short_name = target.name.split("/")[-1]
    dest = repos_dir / slug
    if not dest.exists() and (repos_dir / short_name).is_dir():
        dest = repos_dir / short_name
    if not dest.exists():
        if not allow_network:
            raise RuntimeError(f"Repository cache missing for {target.name} and network clone disabled")
        dest.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "clone", "--depth=120", "--no-tags", "--quiet", target.url, str(dest)],
            env=_git_env(),
            check=True,
        )

    for sha in (target.base_sha, target.head_sha):
        if not _resolve_commit(dest, sha):
            if not allow_network:
                raise RuntimeError(f"Pinned commit {sha} missing in cached clone for {target.name}")
            subprocess.run(
                ["git", "fetch", "--depth=1", "--quiet", "origin", sha],
                cwd=str(dest),
                env=_git_env(),
                check=False,
            )
            if not _resolve_commit(dest, sha):
                subprocess.run(
                    ["git", "fetch", "--unshallow", "--quiet"],
                    cwd=str(dest),
                    env=_git_env(),
                    check=True,
                )

    _run_git(dest, "checkout", "--quiet", "--force", target.head_sha)
    return dest


def _stats(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)
    return {
        "median_ms": round(statistics.median(ordered), 2),
        "min_ms": round(ordered[0], 2),
        "max_ms": round(ordered[-1], 2),
        "mean_ms": round(statistics.fmean(ordered), 2),
    }


def _pct_error(estimate: int, truth: int) -> float | None:
    if truth <= 0:
        return None
    return round(((estimate - truth) / truth) * 100.0, 2)


def _baseline_text_for_changes(root: Path, changes: Any) -> str:
    """Reproduce the naive baseline concatenation matching ``optimize_context`` inputs."""

    chunks: list[str] = []
    for change in sorted(changes.files, key=lambda item: item.path):
        if getattr(change, "is_deleted", False):
            continue
        target = root / change.path
        if not target.is_file():
            continue
        try:
            raw = target.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw:
            continue
        chunks.append(raw.decode("utf-8", errors="replace"))
    return "\n\n".join(chunks)


def benchmark_repo_target(
    target: RepoTarget,
    repo_path_dir: Path,
    *,
    iterations: int = 3,
    budget_tokens: int = 4000,
) -> dict[str, Any]:
    """Measure timing, memory, byte savings, and token savings on one repository."""

    range_spec = f"{target.base_sha}..{target.head_sha}"
    tracked_files = len(list_repo_files(repo_path_dir))
    changes = collect_changes(repo_path_dir, range_spec=range_spec)
    avail = available_tokenizers()
    has_tiktoken = bool(avail.get("tiktoken_available") and avail.get("tiktoken_cache_present"))

    # 1. Cold & warm scan measurements
    scan_cold_ms: list[float] = []
    scan_cold_peaks_mb: list[float] = []
    last_report = None
    for _ in range(iterations):
        with tempfile.TemporaryDirectory() as cache_tmp:
            tracemalloc.start()
            t0 = time.perf_counter()
            last_report = scan(
                repo_path_dir,
                range_spec=range_spec,
                use_cache=True,
                cache_dir=Path(cache_tmp),
            )
            elapsed = (time.perf_counter() - t0) * 1000.0
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            scan_cold_ms.append(elapsed)
            scan_cold_peaks_mb.append(peak / (1024.0 * 1024.0))

    scan_warm_ms: list[float] = []
    warm_hits = 0
    with tempfile.TemporaryDirectory() as warm_cache_tmp:
        warm_dir = Path(warm_cache_tmp)
        scan(repo_path_dir, range_spec=range_spec, use_cache=True, cache_dir=warm_dir)
        for _ in range(max(iterations, 3)):
            t0 = time.perf_counter()
            warm_rep = scan(repo_path_dir, range_spec=range_spec, use_cache=True, cache_dir=warm_dir)
            scan_warm_ms.append((time.perf_counter() - t0) * 1000.0)
            cache_stats = warm_rep.analysis.get("cache", {})
            if isinstance(cache_stats, dict):
                warm_hits = int(cache_stats.get("hits", 0))

    cold_scan_stats = _stats(scan_cold_ms)
    warm_scan_stats = _stats(scan_warm_ms)
    scan_speedup = (
        round(cold_scan_stats["median_ms"] / warm_scan_stats["median_ms"], 2)
        if warm_scan_stats["median_ms"] > 0
        else None
    )

    # 2. Symbol map cold vs warm
    map_cold_ms: list[float] = []
    last_smap = None
    for _ in range(iterations):
        with tempfile.TemporaryDirectory() as map_cache_tmp:
            cache = VerificationCache(Path(map_cache_tmp), enabled=True, config_digest=SYMBOL_MAP_ANALYZER_NAME)
            t0 = time.perf_counter()
            last_smap = build_symbol_map(repo_path_dir, cache=cache)
            map_cold_ms.append((time.perf_counter() - t0) * 1000.0)

    map_warm_ms: list[float] = []
    with tempfile.TemporaryDirectory() as warm_map_tmp:
        warm_map_cache = VerificationCache(Path(warm_map_tmp), enabled=True, config_digest=SYMBOL_MAP_ANALYZER_NAME)
        build_symbol_map(repo_path_dir, cache=warm_map_cache)
        for _ in range(max(iterations, 3)):
            t0 = time.perf_counter()
            warm_smap = build_symbol_map(repo_path_dir, cache=warm_map_cache)
            map_warm_ms.append((time.perf_counter() - t0) * 1000.0)
            last_smap = warm_smap

    cold_map_stats = _stats(map_cold_ms)
    warm_map_stats = _stats(map_warm_ms)
    map_speedup = (
        round(cold_map_stats["median_ms"] / warm_map_stats["median_ms"], 2)
        if warm_map_stats["median_ms"] > 0
        else None
    )

    # 3. Context rot & agent instruction validation
    rot_ms: list[float] = []
    last_rot = None
    for _ in range(iterations):
        t0 = time.perf_counter()
        last_rot = detect_context_rot(repo_path_dir, changes=changes, symbol_map=last_smap)
        rot_ms.append((time.perf_counter() - t0) * 1000.0)

    ins_ms: list[float] = []
    last_ins = None
    for _ in range(iterations):
        t0 = time.perf_counter()
        last_ins = validate_instructions(repo_path_dir)
        ins_ms.append((time.perf_counter() - t0) * 1000.0)

    # 4. Token optimization & exact byte/BPE comparison
    baseline_full_text = _baseline_text_for_changes(repo_path_dir, changes)
    baseline_bpe: dict[str, int] = {}
    if has_tiktoken:
        for enc in ("o200k_base", "cl100k_base", "p50k_base"):
            baseline_bpe[enc] = count_tokens(baseline_full_text, tokenizer=enc)

    tok_modes = ["chars-per-4", "code-aware"]
    if has_tiktoken:
        tok_modes.extend(["o200k_base", "cl100k_base"])

    packer_runs: dict[str, dict[str, Any]] = {}
    for mode in tok_modes:
        pack_ms: list[float] = []
        last_opt = None
        for _ in range(iterations):
            t0 = time.perf_counter()
            last_opt = optimize_context(
                repo_path_dir,
                changes,
                budget_tokens=budget_tokens,
                report=last_report,
                symbol_map=last_smap,
                use_cache=False,
                tokenizer=mode,
            )
            pack_ms.append((time.perf_counter() - t0) * 1000.0)
        rendered_md = render_optimized_context(last_opt, fmt="markdown")
        entry: dict[str, Any] = {
            "timing": _stats(pack_ms),
            "exact_tokenizer": bool(last_opt.metadata.get("exact_tokenizer", False)),
            "budget_tokens": budget_tokens,
            "baseline_tokens_reported": last_opt.baseline_tokens,
            "packed_tokens_reported": last_opt.optimized_tokens,
            "token_reduction_percent": last_opt.reduction_percent,
            "baseline_bytes": int(last_opt.metadata.get("baseline_bytes", 0)),
            "packed_bytes": int(last_opt.metadata.get("optimized_bytes", 0)),
            "saved_bytes": int(last_opt.metadata.get("saved_bytes", 0)),
            "byte_reduction_percent": float(last_opt.metadata.get("byte_reduction_percent", 0.0)),
            "rendered_markdown_bytes": len(rendered_md.encode("utf-8")),
            "items_packed": len(last_opt.items),
            "items_omitted": len(last_opt.omitted),
        }
        if has_tiktoken:
            packed_payload = "\n\n".join(item.content for item in last_opt.items)
            exact_bpe_stats: dict[str, Any] = {}
            for enc in ("o200k_base", "cl100k_base"):
                base_n = baseline_bpe[enc]
                packed_n = count_tokens(packed_payload, tokenizer=enc)
                rendered_n = count_tokens(rendered_md, tokenizer=enc)
                exact_red = round(((base_n - packed_n) / base_n) * 100.0, 2) if base_n > 0 else 0.0
                exact_bpe_stats[enc] = {
                    "baseline_tokens": base_n,
                    "packed_payload_tokens": packed_n,
                    "rendered_markdown_tokens": rendered_n,
                    "exact_payload_reduction_percent": exact_red,
                    "reported_error_vs_payload_percent": _pct_error(last_opt.optimized_tokens, packed_n),
                }
            entry["exact_bpe_cross_check"] = exact_bpe_stats
        packer_runs[mode] = entry

    return {
        "name": target.name,
        "url": target.url,
        "language": target.language,
        "external": target.external,
        "range_spec": range_spec,
        "base_sha": target.base_sha,
        "head_sha": target.head_sha,
        "tracked_files": tracked_files,
        "changed_files": len(changes.files),
        "baseline_changed_files_utf8_bytes": len(baseline_full_text.encode("utf-8")),
        "scan": {
            "cold": cold_scan_stats,
            "warm": warm_scan_stats,
            "speedup": scan_speedup,
            "warm_cache_hits": warm_hits,
            "peak_memory_mb": round(max(scan_cold_peaks_mb), 2),
            "findings": len(last_report.findings) if last_report else 0,
            "coverage_complete": bool(last_report.analysis.get("coverage", {}).get("coverage_complete"))
            if last_report
            else False,
        },
        "symbol_map": {
            "cold": cold_map_stats,
            "warm": warm_map_stats,
            "speedup": map_speedup,
            "indexed_files": last_smap.indexed_files if last_smap else 0,
            "total_symbols": len(last_smap.symbols) if last_smap else 0,
            "backends": dict(sorted(last_smap.backends.items())) if last_smap else {},
        },
        "context_rot": {
            "timing": _stats(rot_ms),
            "issues": len(last_rot.issues) if last_rot else 0,
            "files_checked": len(last_rot.files_checked) if last_rot else 0,
        },
        "instructions": {
            "timing": _stats(ins_ms),
            "files_scanned": len(last_ins.files_scanned) if last_ins else 0,
            "findings": len(last_ins.findings) if last_ins else 0,
        },
        "context_packing": packer_runs,
    }


def measure_tokenizer_accuracy() -> dict[str, Any]:
    """Compare zero-dependency heuristics against exact ``tiktoken`` BPE encodings."""

    avail = available_tokenizers()
    has_exact = bool(avail.get("tiktoken_available") and avail.get("tiktoken_cache_present"))
    rows: list[dict[str, Any]] = []
    for sample_id, label, text in ACCURACY_SAMPLES:
        utf8_bytes = len(text.encode("utf-8"))
        chars = len(text)
        c4 = count_tokens(text, tokenizer="chars-per-4")
        ca = count_tokens(text, tokenizer="code-aware")
        row: dict[str, Any] = {
            "id": sample_id,
            "label": label,
            "utf8_bytes": utf8_bytes,
            "chars": chars,
            "chars_per_4": c4,
            "code_aware": ca,
        }
        if has_exact:
            exact_counts = {enc: count_tokens(text, tokenizer=enc) for enc in EXACT_TOKENIZERS}
            o200 = exact_counts["o200k_base"]
            cl100 = exact_counts["cl100k_base"]
            row["exact"] = exact_counts
            row["chars_per_4_error_vs_o200k_pct"] = _pct_error(c4, o200)
            row["code_aware_error_vs_o200k_pct"] = _pct_error(ca, o200)
            row["chars_per_4_error_vs_cl100k_pct"] = _pct_error(c4, cl100)
            row["code_aware_error_vs_cl100k_pct"] = _pct_error(ca, cl100)
            row["cl100k_over_o200k_ratio"] = round(cl100 / o200, 3) if o200 > 0 else None
        rows.append(row)
    return {
        "exact_bpe_evaluated": has_exact,
        "available_tokenizers": avail,
        "samples": rows,
    }


def _collect_environment() -> dict[str, Any]:
    tok_info = available_tokenizers()
    tiktoken_version: str | None = None
    if tok_info.get("tiktoken_available"):
        try:
            import tiktoken  # type: ignore

            tiktoken_version = getattr(tiktoken, "__version__", "unknown")
        except ImportError:
            tiktoken_version = None
    return {
        "ctxproof_version": __version__,
        "timestamp_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform": platform.platform(),
        "system": platform.system(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "git_version": git_version_string(REPO_ROOT),
        "tiktoken_version": tiktoken_version,
        "available_tokenizers": tok_info,
    }


def run_suite(
    *,
    repos_dir: Path | None = None,
    keep_repos: bool = False,
    local_only: bool = False,
    include_self: bool = True,
    iterations: int = 3,
    budget_tokens: int = 4000,
) -> dict[str, Any]:
    """Run the full independent benchmark suite and return a structured report."""

    results: list[dict[str, Any]] = []
    if not local_only:
        if repos_dir is not None:
            repos_dir.mkdir(parents=True, exist_ok=True)
            for target in EXTERNAL_TARGETS:
                repo_dir = ensure_repo_checkout(target, repos_dir, allow_network=True)
                results.append(
                    benchmark_repo_target(
                        target,
                        repo_dir,
                        iterations=iterations,
                        budget_tokens=budget_tokens,
                    )
                )
        else:
            with tempfile.TemporaryDirectory() as tmp:
                base_tmp = Path(tmp)
                for target in EXTERNAL_TARGETS:
                    repo_dir = ensure_repo_checkout(target, base_tmp, allow_network=True)
                    results.append(
                        benchmark_repo_target(
                            target,
                            repo_dir,
                            iterations=iterations,
                            budget_tokens=budget_tokens,
                        )
                    )

    if include_self:
        base_ref = "HEAD~1"
        head_ref = "HEAD"
        if _resolve_commit(REPO_ROOT, "v2.2.0") and _resolve_commit(REPO_ROOT, "HEAD"):
            base_sha = _run_git(REPO_ROOT, "rev-parse", "v2.2.0")
            head_sha = _run_git(REPO_ROOT, "rev-parse", "HEAD")
        else:
            base_sha = _run_git(REPO_ROOT, "rev-parse", base_ref)
            head_sha = _run_git(REPO_ROOT, "rev-parse", head_ref)
        self_target = RepoTarget(
            name="kmm405sa-cyber/ctxproof (internal reference)",
            url="https://github.com/kmm405sa-cyber/ctxproof.git",
            language="Python",
            base_sha=base_sha,
            head_sha=head_sha,
            external=False,
            local_path=REPO_ROOT,
        )
        results.append(
            benchmark_repo_target(
                self_target,
                REPO_ROOT,
                iterations=iterations,
                budget_tokens=budget_tokens,
            )
        )

    external_only = [item for item in results if item["external"]]
    summary: dict[str, Any] = {
        "external_repo_count": len(external_only),
        "external_total_tracked_files": sum(int(item["tracked_files"]) for item in external_only),
        "external_total_changed_files": sum(int(item["changed_files"]) for item in external_only),
        "external_total_symbols": sum(int(item["symbol_map"]["total_symbols"]) for item in external_only),
    }
    if external_only:
        byte_reds = [
            float(item["context_packing"]["chars-per-4"]["byte_reduction_percent"])
            for item in external_only
        ]
        summary["external_byte_reduction_percent_range"] = [min(byte_reds), max(byte_reds)]
        summary["external_byte_reduction_percent_mean"] = round(statistics.fmean(byte_reds), 2)
        if all("o200k_base" in item["context_packing"] for item in external_only):
            o200_reds = [
                float(
                    item["context_packing"]["o200k_base"]["exact_bpe_cross_check"]["o200k_base"][
                        "exact_payload_reduction_percent"
                    ]
                )
                for item in external_only
            ]
            summary["external_o200k_reduction_percent_range"] = [min(o200_reds), max(o200_reds)]
            summary["external_o200k_reduction_percent_mean"] = round(statistics.fmean(o200_reds), 2)

    return {
        "schema": 1,
        "environment": _collect_environment(),
        "methodology": {
            "iterations_per_measurement": iterations,
            "budget_tokens": budget_tokens,
            "git_clones_reused_dir": str(repos_dir) if (repos_dir and keep_repos) else "disposable_temp_or_cache",
            "note": (
                "Cold scans clear VerificationCache before every measured iteration; "
                "warm scans reuse a populated cache directory. Byte reduction compares exact "
                "UTF-8 bytes of packed payload against naive concatenation of non-deleted changed files."
            ),
        },
        "summary": summary,
        "tokenizer_accuracy": measure_tokenizer_accuracy(),
        "repositories": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run reproducible ctxproof benchmarks against pinned external OSS repositories."
    )
    parser.add_argument(
        "--repos-dir",
        type=Path,
        default=None,
        help="Optional directory to store or reuse cloned external repositories.",
    )
    parser.add_argument(
        "--keep-repos",
        action="store_true",
        help="Keep repositories cloned into --repos-dir for offline reruns.",
    )
    parser.add_argument(
        "--local-only",
        action="store_true",
        help="Skip cloning external repositories and benchmark local ctxproof + tokenizer accuracy only.",
    )
    parser.add_argument(
        "--no-self",
        action="store_true",
        help="Exclude the internal ctxproof repository reference row.",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=3,
        help="Iterations per benchmark measurement (default: 3).",
    )
    parser.add_argument(
        "--budget",
        type=int,
        default=4000,
        help="Token budget used for optimize_context comparison (default: 4000).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Write full structured JSON output to this file path.",
    )
    args = parser.parse_args(argv)
    if args.iterations < 1:
        parser.error("--iterations must be >= 1")
    if args.budget < 64:
        parser.error("--budget must be >= 64")

    payload = run_suite(
        repos_dir=args.repos_dir,
        keep_repos=args.keep_repos,
        local_only=args.local_only,
        include_self=not args.no_self,
        iterations=args.iterations,
        budget_tokens=args.budget,
    )
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
