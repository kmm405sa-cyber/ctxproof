> **Update (`v2.3.1`):** For independent benchmarks measured across five real, pinned third-party open-source repositories (`pallets/click`, `psf/requests`, `go-chi/chi`, `sindresorhus/ky`, and `BurntSushi/ripgrep`) with exact UTF-8 byte metrics and `tiktoken` (`o200k_base` / `cl100k_base`) cross-validation, see [INDEPENDENT_BENCHMARKS.md](INDEPENDENT_BENCHMARKS.md) and [`benchmark-independent-v2.3.1.json`](benchmark-independent-v2.3.1.json).

# CTXPROOF v2.3.0 Local Synthetic Benchmark Results

**Run date (UTC):** `2027-01-02T07:28:14Z`  
**Version:** `ctxproof 2.3.0` (branch `release/v2.3.0`)  
**Host environment:** Windows 11 (`Windows-10-10.0.26300-SP0`), `AMD64` (`16` logical CPUs), `CPython 3.11.1`, `git version 2.56.1.windows.1`  
**Methodology:** [scripts/benchmark.py](../../scripts/benchmark.py) (`--json-out docs/engineering/benchmark-v2.3.0.json`), measuring disposable temporary Git repositories with working-tree edits across `small` (`53`), `medium` (`503`), and `large` (`1,503`) tracked files plus `heavy_ast_binary`. Each core/CLI timing is the median of 3 runs (graph build: 2 runs; renderers: 5 runs). Raw machine-readable output is stored in [benchmark-v2.3.0.json](benchmark-v2.3.0.json).

---

## End-to-End Timing Summary

| Scenario | Tracked files | Changed files / lines | Findings / Risk | Scan no-cache (ms) | Scan warm cache (ms) | Cache speedup vs no-cache | Graph build (ms) | CLI `check --json` (ms) | `agent verify` (ms) | `evidence create` (ms) | `evidence verify` (ms) | Peak traced heap |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `small` | 53 | 6 / 21 | 0 / 0 | 1,420.56 | 1,353.52 (`5` hits) | `4.7%` | 32.62 (`50n`/`47e`) | 3,365.75 | 2,052.45 | 5,816.08 | 1,907.18 | 64.53 MB |
| `medium` | 503 | 51 / 201 | 1 / 15 | 2,351.20 | 1,895.97 (`50` hits) | `19.4%` | 352.18 (`500n`/`497e`) | 3,829.26 | 2,610.28 | 6,653.87 | 2,229.38 | 65.32 MB |
| `large` | 1,503 | 101 / 401 | 1 / 15 | 4,323.96 | 3,027.48 (`100` hits) | `30.0%` | 1,045.97 (`1,500n`/`1,497e`) | 4,951.77 | 3,610.83 | 8,380.24 | 2,903.47 | 65.79 MB |

- **`heavy_ast_binary`:** `1,624.47 ms` core no-cache scan over a `120`-module repository modified with `60` async typed Python functions and a `262,144 B` binary file (`coverage_complete` preserved; binary excluded cleanly from UTF-8 parsing).
- **Peak memory stability:** `tracemalloc` peak traced allocation remained flat across a 28x increase in tracked files (`64.53 MB` on `small` to `65.79 MB` on `large`, comparable to the `64.24`–`65.47 MB` range observed in `v2.2.0`).

---

## Renderer Median Latency & Payload Size

SARIF 2.1.0 output in `v2.3.0` embeds all **29 rule descriptors** (up from 25 in `v2.2.0`), while JSON schema 2 reports add `ROT001`–`ROT004` to `rules_enabled` and expanded analyzer metadata.

| Scenario | `text` | `json` | `markdown` | `sarif` (29 rules) | `html` | `junit` |
|---|---|---|---|---|---|---|
| `small` | `0.03 ms` / `537 B` | `0.14 ms` / `5,036 B` | `0.14 ms` / `1,398 B` | `0.79 ms` / `32,496 B` | `0.18 ms` / `7,901 B` | `0.09 ms` / `879 B` |
| `medium` | `0.06 ms` / `691 B` | `0.41 ms` / `18,100 B` | `0.66 ms` / `4,686 B` | `0.74 ms` / `33,102 B` | `0.56 ms` / `14,174 B` | `0.16 ms` / `1,069 B` |
| `large` | `0.06 ms` / `692 B` | `0.67 ms` / `31,555 B` | `0.98 ms` / `7,988 B` | `0.76 ms` / `33,102 B` | `0.89 ms` / `20,726 B` | `0.15 ms` / `1,069 B` |

---

## Notes & Limitations

- Single-machine measurements are hardware- and OS-process-creation-bound (`Windows` spawns child `python` and `git` processes with higher overhead than Linux fork/exec).
- Out-of-repo incremental AST caching (`cache.py`) reduced core scan latency by **`19.4%`** on `medium` and **`30.0%`** on `large`, while cold/warm equality uses `min`/`median` across 3 repeats.
- All scenarios evaluated 29 enabled rules (`default` profile) including context rot detection (`ROT001`–`ROT004`) over changed files and documentation.
