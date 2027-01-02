# CTXPROOF v2.2.0 — Benchmark Results

Recorded: 2027-01-02 (disposable temporary Git repositories via `scripts/benchmark.py`).

## Environment

| Item | Value |
|---|---|
| Tool | `ctxproof 2.2.0` |
| Python | CPython `3.11.1` |
| Operating system | `Windows-10-10.0.26300-SP0` (`AMD64`) |
| Git | `git version 2.56.1.windows.1` |
| Command | `python scripts/benchmark.py --json-out docs/engineering/benchmark-v2.2.0.json` |

## Scenarios

| Scenario | Tracked files | Changed files | Changed lines | Findings |
|---|---:|---:|---:|---:|
| `small` | 53 | 6 | 21 | 0 |
| `medium` | 503 | 51 | 201 | 1 (`RSK001`) |
| `large` | 1,503 | 101 | 401 | 1 (`RSK001`) |
| `heavy_ast_binary` | ~246 | 42 | 120+ async defs | 1 (`RSK001`), 262 KiB binary asset |

## End-to-End Timings (Median ms)

| Scenario | Scan (cold) | Scan (warm) | CLI `check` | Agent verify | Evidence create | Evidence verify | Peak mem | Graph build |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `small` | 467.25 | 438.23 (`5` hits) | 617.20 | 619.11 | 1,030.80 | 585.15 | 64.24 MB | 32.89 ms (50n/47e) |
| `medium` | 945.46 | 709.89 (`50` hits) | 918.93 | 915.09 | 1,630.71 | 884.44 | 65.23 MB | 326.57 ms (500n/497e) |
| `large` | 1,829.34 | 1,234.71 (`100` hits) | 1,449.44 | 1,442.76 | 2,810.92 | 1,539.20 | 65.47 MB | 977.04 ms (1,500n/1,497e) |
| `heavy_ast_binary` | 713.54 | — | — | — | — | — | — | — |

### Renderer Timings & Output Sizes

| Scenario | text | json | markdown | sarif | html | junit |
|---|---|---|---|---|---|---|
| `small` | 0.03 ms / 537 B | 0.14 ms / 4,971 B | 0.23 ms / 1,398 B | 0.63 ms / 27,370 B | 0.17 ms / 7,901 B | 0.09 ms / 879 B |
| `medium` | 0.06 ms / 691 B | 0.42 ms / 18,035 B | 0.54 ms / 4,686 B | 0.65 ms / 27,976 B | 0.53 ms / 14,174 B | 0.15 ms / 1,069 B |
| `large` | 0.06 ms / 692 B | 0.69 ms / 31,490 B | 1.00 ms / 7,988 B | 0.66 ms / 27,976 B | 0.88 ms / 20,726 B | 0.15 ms / 1,069 B |

## Comparison vs. CTXPROOF v2.1.0 Baseline

- Cold scans improved slightly on `small` (`467.25 ms` vs `504.02 ms`), `medium` (`945.46 ms` vs `997.45 ms`), and `heavy_ast_binary` (`713.54 ms` vs `746.08 ms`); `large` cold scan increased `4.8%` (`1,829.34 ms` vs `1,744.97 ms`) with additional `analyzer_capabilities` / `finding_explanations` computation, while `large` warm scan stayed essentially identical (`1,234.71 ms` vs `1,233.31 ms`).
- JSON and Markdown outputs grew due to v2.2.0 explainability metadata (`analyzer_capabilities`, `verification_limitations`, `finding_explanations`), and SARIF grew from `24,377 B` to `27,976 B` to register `25` rules (up from `22`).
- Peak `tracemalloc` heap stayed flat at `64.24`–`65.47 MB` across 53 to 1,503 files.
