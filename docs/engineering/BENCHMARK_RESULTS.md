# Benchmark Results - ctxproof 2.1.0

Recorded: 2027-01-02T01:28:40Z (disposable temporary git repositories).

These are local, machine-dependent measurements from `scripts/benchmark.py` running
on `ctxproof 2.1.0`. They measure end-to-end scaling, incremental AST cache
effectiveness, import graph construction, peak traced allocation (`tracemalloc`),
and complex AST/binary handling. No synthetic numbers are reported.

## Environment

| Item | Value |
|---|---|
| Tool | `ctxproof 2.1.0` |
| Python | CPython 3.11.1 |
| Operating system | Windows-10-10.0.26300-SP0 (`AMD64`) |
| Processor | AMD64 Family 25 Model 33 Stepping 0, AuthenticAMD (16 logical CPUs) |
| Git | `git version 2.56.1.windows.1` |
| Command | `python scripts/benchmark.py --json-out <scratch>/bench_2_1_0.json` |

## Scenarios

| Scenario | Tracked files | Changed files | Changed lines | Findings |
|---|---|---|---|---|
| `small` | 53 | 6 | 21 | 0 |
| `medium` | 503 | 51 | 201 | 1 warning (`RSK001`) |
| `large` | 1,503 | 101 | 401 | 1 warning (`RSK001`) |
| `heavy_ast_binary` | ~246 | 42 | 120+ async defs | 1 warning (`RSK001`), 262,144 B binary asset |

## End-to-end timings (median milliseconds)

| Scenario | Scan no-cache | Scan warm cache | Cache speedup | CLI check (JSON) | Agent verify | Evidence create | Evidence verify | Peak mem (`tracemalloc`) | Graph build |
|---|---|---|---|---|---|---|---|---|---|
| `small` (53f) | 504.02 | 468.62 (`5` hits) | 7.0% | 681.71 | 680.18 | 1,147.37 | 640.79 | 64.29 MB | 33.82 ms (50n/47e) |
| `medium` (503f) | 997.45 | 765.52 (`50` hits) | 23.3% | 975.70 | 983.57 | 1,756.86 | 1,061.97 | 65.21 MB | 347.17 ms (500n/497e) |
| `large` (1,503f) | 1,744.97 | 1,233.31 (`100` hits) | 29.3% | 1,436.61 | 1,444.96 | 2,817.17 | 1,639.23 | 65.44 MB | 1,024.17 ms (1,500n/1,497e) |
| `heavy_ast_binary` | 746.08 | - | - | - | - | - | - | - | - |

### Renderer timings (median ms) and output sizes (bytes)

| Scenario | text | json | markdown | sarif | html | junit |
|---|---|---|---|---|---|---|
| `small` | 0.03 ms / 537 B | 0.09 ms / 2,266 B | 0.03 ms / 441 B | 0.63 ms / 23,771 B | 0.11 ms / 6,338 B | 0.15 ms / 879 B |
| `medium` | 0.06 ms / 691 B | 0.12 ms / 2,877 B | 0.06 ms / 758 B | 0.58 ms / 24,377 B | 0.12 ms / 6,715 B | 0.18 ms / 1,069 B |
| `large` | 0.07 ms / 692 B | 0.12 ms / 2,881 B | 0.06 ms / 759 B | 0.67 ms / 24,377 B | 0.13 ms / 6,716 B | 0.14 ms / 1,069 B |

SARIF size reflects 22 registered rule descriptors (`SP001`–`DEP002`–`REPO001`).

## Observations & limitations

- Out-of-repo content-addressed Python AST caching (`--no-cache` to bypass) saved
  **23.3%** on the 50-changed-module `medium` scan and **29.3%** on the
  100-changed-module `large` scan by avoiding repeated `ast.parse`/`ast.walk` passes.
- Peak traced heap memory stayed nearly constant (`64.29 MB`–`65.44 MB`) across 53 to
  1,503 tracked files due to bounded file reads (`2 MiB`) and 1 MiB chunked worktree
  streaming.
- Measurements reflect a single Windows workstation; Linux, macOS, network drives, and
  repositories with large binary trees will differ.

## Reproduce

```bash
python scripts/benchmark.py --json-out benchmark-results.json
```
