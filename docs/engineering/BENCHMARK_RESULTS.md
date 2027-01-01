# Benchmark Results - ctxproof 2.0.0

Recorded: 2027-01-01T07:41:23Z (single recorded run).

These are local, machine-dependent measurements from `scripts/benchmark.py`. They
exist to give an honest baseline for relative cost and scaling, not to claim
performance superiority over other tools. No synthetic result is reported; every
number below comes from the JSON output of the recorded run.

## Environment

| Item | Value |
|---|---|
| Tool | ctxproof 2.0.0 |
| Python | CPython 3.11.1 |
| Operating system | Windows 10 (build 26300), AMD64 |
| Processor | AMD64 Family 25 Model 33 Stepping 0 (AuthenticAMD), 16 logical CPUs |
| Git | git version 2.56.1.windows.1 |
| Command | `python scripts/benchmark.py --json-out <temp>/ctxproof-benchmark-run1.json` |

## Method

`scripts/benchmark.py` creates disposable git repositories in a temporary
directory, commits a baseline, then applies deterministic working-tree edits:

| Scenario | Tracked files | Changed files | Changed lines | Findings | Notes |
|---|---|---|---|---|---|
| small | 53 | 6 | 21 | 0 | 24 Python modules + 24 matching tests + README + docs guide + contract |
| medium | 503 | 51 | 201 | 1 warning (`RSK001`) | 249 modules + 249 tests + docs; 51 files exceeds default 15-file limit |
| large | 1,503 | 101 | 401 | 1 warning (`RSK001`) | 749 modules + 749 tests + docs; exceeds both default file and line limits |

Each scenario measures:

- **Core scan** (`scan_core`): in-process `ctxproof.scanner.scan` over the working
  tree, median of 3 runs.
- **CLI check** (`check_cli_json`): subprocess `python -m ctxproof -C <repo> check
  --format json --fail-on never --color never`, median of 3 runs. Includes Python
  process startup and git subprocesses.
- **Agent verify** (`agent_verify`): subprocess `agent verify --contract
  .ctxproof-contract.toml --format json` without `--run-checks`, median of 3 runs.
  The contract has four claims (`file_exists`, `docs_updated`, `file_changed`,
  `symbol_defined`); verdict `verified`, exit `0`.
- **Evidence create / verify** (`evidence_create`, `evidence_verify`): subprocess
  `evidence create --contract .ctxproof-contract.toml --format json` and `evidence
  verify --format json`, median of 3 runs. Result: status `valid`, verdict
  `verified`, exit `0`.
- **Renderers**: in-process `ctxproof.render.render` for each format, median of 5
  runs, plus UTF-8 output size.

## Results

### End-to-end timings (milliseconds)

| Scenario | Tracked | Changed | Core scan | CLI check (JSON) | Agent verify | Evidence create | Evidence verify |
|---|---|---|---|---|---|---|---|
| small | 53 | 6 | 181.57 | 331.69 | 330.35 | 440.07 | 250.30 |
| medium | 503 | 51 | 389.27 | 534.66 | 536.37 | 956.68 | 563.26 |
| large | 1,503 | 101 | 755.07 | 894.95 | 903.43 | 2,025.14 | 1,249.24 |

Min/max spread for each median (from the JSON record):

| Scenario | Core scan (min-max) | CLI check (min-max) | Agent verify (min-max) | Evidence create (min-max) | Evidence verify (min-max) |
|---|---|---|---|---|---|
| small | 180.66-185.53 | 328.98-331.85 | 322.28-333.83 | 436.12-444.81 | 247.65-255.11 |
| medium | 385.34-390.11 | 531.56-536.66 | 526.72-538.64 | 955.51-957.38 | 561.12-564.71 |
| large | 754.57-775.54 | 893.83-895.27 | 899.34-908.91 | 2,010.38-2,026.76 | 1,246.83-1,262.07 |

All CLI invocations in the benchmark exited `0`; check results were `0 errors` and
1 warning (`RSK001`) for medium/large, 0 findings for small.

### Renderer timings (median ms) and output sizes (bytes)

| Scenario | text | json | markdown | sarif | html | junit |
|---|---|---|---|---|---|---|
| small | 0.03 ms / 538 B | 0.07 ms / 1,505 B | 0.03 ms / 441 B | 0.52 ms / 22,486 B | 0.07 ms / 5,971 B | 0.09 ms / 879 B |
| medium | 0.06 ms / 692 B | 0.09 ms / 2,113 B | 0.06 ms / 758 B | 0.55 ms / 23,092 B | 0.12 ms / 6,343 B | 0.15 ms / 1,069 B |
| large | 0.05 ms / 693 B | 0.10 ms / 2,115 B | 0.06 ms / 759 B | 0.55 ms / 23,092 B | 0.12 ms / 6,344 B | 0.14 ms / 1,069 B |

SARIF output is dominated by the fixed rule descriptor table (21 rules) and is
therefore nearly constant across small finding counts.

## Observations

- **Process and git overhead dominate small repositories.** The CLI check adds
  roughly 150 ms over the in-process core scan for the small and medium scenarios
  (Python startup plus several git subprocess calls).
- **Scan cost scales with changed files and repository entries.** Going from 503 to
  1,503 tracked files (3x) with 51 to 101 changed files (2x) increased core scan time
  by about 1.9x and CLI check by about 1.7x in this run.
- **Evidence operations are the heaviest.** `evidence create` runs scan + agent
  verification + full worktree hashing; `evidence verify` re-hashes the worktree.
  For the 1,503-file repository these took about 2.0 s and 1.25 s in this environment.
- **Rendering is negligible** relative to scanning (sub-millisecond for all formats;
  SARIF about 0.55 ms due to descriptor construction).
- **Run-to-run variance** within a scenario was small (largest spread about 2.8%
  around the median), but is not a guarantee across machines, antivirus scanning,
  filesystems or CPU load.

## Limitations of these measurements

- Single host, single operating system (Windows), single Python version, warm file
  cache after the first run; medians hide tail latency.
- Synthetic repositories with small, uniform Python files, no binary assets, no
  large lockfiles and no deep docs trees. Real repositories may scan or hash much
  slower (especially `evidence create`/`verify` with large files, since worktree
  hashing streams every non-ignored file).
- CLI timings include interpreter startup, which varies with Python installation and
  environment variables.
- No memory measurements were taken; only wall-clock time and output size.
- No comparison with other tools is claimed.

## Reproduce

```bash
python scripts/benchmark.py
python scripts/benchmark.py --json-out benchmark-results.json --keep
```

`--keep` leaves the disposable repositories in the temporary directory and prints
their path. Delete them manually afterwards.
