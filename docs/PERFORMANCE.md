# Performance Methodology & Benchmarks (CTXPROOF v2.3.1)

`ctxproof` measures offline verification speed, incremental AST/symbol cache behavior,
import graph latency, renderer overhead, and peak memory with deterministic
temporary Git repositories using `scripts/benchmark.py`.

## Methodology

- **Fixtures:** Fresh disposable Git repositories across four workloads (`small`: 53 files / 6 changed; `medium`: 503 files / 51 changed; `large`: 1,503 files / 101 changed; `heavy_ast_binary`: 262,144 B binary asset + 60 complex async AST functions).
- **Measurements:** Wall-clock median timings via `time.perf_counter()` across `scan()` (no-cache vs warm cache), CLI `check --format json`, `agent verify`, `evidence create`, `evidence verify`, import graph construction (`depgraph`), and peak Python heap allocation (`tracemalloc`).
- **Scope caveat:** Local results reflect one Windows workstation environment (`Windows-10-10.0.26300-SP0`, `AMD64`, `16` logical CPUs, `CPython 3.11.1`, `git version 2.56.1.windows.1`) running all 29 rules including context rot checks (`ROT001`–`ROT004`); Linux, macOS, network filesystems, and repositories with larger dependency trees differ.

## Independent External OSS Benchmarks (`ctxproof 2.3.1`)

Evaluated across **5 pinned third-party repositories** (`pallets/click`, `psf/requests`, `go-chi/chi`, `sindresorhus/ky`, `BurntSushi/ripgrep`; `824` tracked files, `207` changed files, `5,361` symbols) with exact `tiktoken 0.14.0` BPE verification on Windows 11 (`AMD64`, `16` logical CPUs, CPython `3.11.1`):

- **Packed candidate byte reduction (`chars-per-4` default):** `92.97%` – `98.59%` (mean **`96.64%`**).
- **Exact `o200k_base` BPE reduction vs. strict raw changed files:** `92.55%` – `98.34%` (mean **`95.98%`**).
- **Warm cache speedup (`scan` / `map`):** `1.43x` – `7.39x` (`scan`), `1.35x` – `5.07x` (`map`); peak heap `64.43`–`68.79 MB`.

Full tables, Markdown appendix caveats, and cross-model tokenizer accuracy analysis: [engineering/INDEPENDENT_BENCHMARKS.md](engineering/INDEPENDENT_BENCHMARKS.md) and [`engineering/benchmark-independent-v2.3.1.json`](engineering/benchmark-independent-v2.3.1.json).

---

## Synthetic Baseline Summary (`ctxproof 2.3.0`)

| Scenario | Cold Scan | Warm Cache Scan | Agent Verify | Evidence Create | Evidence Verify | Peak Memory |
|---|---:|---:|---:|---:|---:|---:|
| `small` (53f) | 1,420.56 ms | 1,353.52 ms (`5` hits) | 2,052.45 ms | 5,816.08 ms | 1,907.18 ms | 64.53 MB |
| `medium` (503f) | 2,351.20 ms | 1,895.97 ms (`50` hits) | 2,610.28 ms | 6,653.87 ms | 2,229.38 ms | 65.32 MB |
| `large` (1,503f) | 4,323.96 ms | 3,027.48 ms (`100` hits) | 3,610.83 ms | 8,380.24 ms | 2,903.47 ms | 65.79 MB |
| `heavy_ast_binary` | 1,624.47 ms | — | — | — | — | — |

Full raw measurements, renderer timings (`text`, `json`, `markdown`, `sarif` with 29 rules, `html`, `junit`), and historical notes are recorded in [engineering/BENCHMARK_RESULTS.md](engineering/BENCHMARK_RESULTS.md).

## Reproduce Locally

```bash
# Synthetic workload suite
python scripts/benchmark.py --json-out docs/engineering/benchmark-v2.3.0.json

# External open-source repository suite (Python, Go, TypeScript, Rust + tiktoken cross-check)
python scripts/benchmark_independent.py --keep-repos --repos-dir .bench-repos --json-out bench-independent.json
```
