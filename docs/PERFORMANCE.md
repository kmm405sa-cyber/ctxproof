# Performance Methodology & Benchmarks (CTXPROOF v2.2.0)

`ctxproof` measures offline verification speed, incremental AST cache behavior,
import graph latency, renderer overhead, and peak memory with deterministic
temporary Git repositories using `scripts/benchmark.py`.

## Methodology

- **Fixtures:** Fresh disposable Git repositories across four workloads (`small`: 53 files / 6 changed; `medium`: 503 files / 51 changed; `large`: 1,503 files / 101 changed; `heavy_ast_binary`: 262 KiB binary asset + 60 complex async AST functions).
- **Measurements:** Wall-clock median timings via `time.perf_counter()` across `scan()` (no-cache vs warm cache), CLI `check --format json`, `agent verify`, `evidence create`, `evidence verify`, import graph construction (`depgraph`), and peak Python heap allocation (`tracemalloc`).
- **Scope caveat:** Local results reflect one Windows workstation environment (`AMD64`, CPython `3.11.1`, `git 2.56.1.windows.1`); Linux, macOS, network filesystems, and repositories with larger dependency trees differ.

## Summary Results (`ctxproof 2.2.0`)

| Scenario | Cold Scan | Warm Cache Scan | Agent Verify | Evidence Create | Evidence Verify | Peak Memory |
|---|---:|---:|---:|---:|---:|---:|
| `small` (53f) | 467.25 ms | 438.23 ms (`5` hits) | 619.11 ms | 1,030.80 ms | 585.15 ms | 64.24 MB |
| `medium` (503f) | 945.46 ms | 709.89 ms (`50` hits) | 915.09 ms | 1,630.71 ms | 884.44 ms | 65.23 MB |
| `large` (1,503f) | 1,829.34 ms | 1,234.71 ms (`100` hits) | 1,442.76 ms | 2,810.92 ms | 1,539.20 ms | 65.47 MB |
| `heavy_ast_binary` | 713.54 ms | — | — | — | — | — |

Full raw measurements, renderer timings (`text`, `json`, `markdown`, `sarif`, `html`, `junit`), and historical v2.1.0 comparison data are recorded in [engineering/BENCHMARK_RESULTS.md](engineering/BENCHMARK_RESULTS.md).

## Reproduce Locally

```bash
python scripts/benchmark.py --json-out docs/engineering/benchmark-v2.2.0.json
```
