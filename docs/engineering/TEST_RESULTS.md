# CTXPROOF v2.2.0 — Test and Validation Results

Recorded: 2027-01-02 on branch `release/v2.2.0`. All numbers below come directly
from executed commands in this workspace; unexecuted environments are explicitly
marked `NOT TESTED`.

## Environments Tested vs. Not Tested

| Environment | Status | Observed Result |
|---|---|---|
| Windows CPython `3.11.1` (`.venv`, `[signing]` + dev deps) | VERIFIED | **407 tests (`unittest discover`): 404 passed, 3 Windows symlink tests skipped, 0 failed/errors** (`214.557s`) |
| Windows CPython `3.12.16` (standalone, zero third-party deps) | VERIFIED (targeted + wheel) | **78/78 targeted zero-dep tests passed** (`28.614s`) + isolated `--no-deps` wheel CLI smoke test passed (`ctxproof 2.2.0`) |
| Windows CPython `3.13.18` (standalone, zero third-party deps) | VERIFIED (targeted) | **78/78 targeted zero-dep tests passed** (`28.334s`) |
| Linux runners (`ubuntu-latest`, `bwrap`, `firejail`, `podman`, `setrlimit`) | NOT TESTED locally | Covered via `.github/workflows/ci.yml` matrix and command-wrapping unit mocks only |
| macOS runners (`macos-latest`, `sandbox-exec`) | NOT TESTED locally | Covered via `.github/workflows/ci.yml` matrix and command-wrapping unit mocks only |

## Validation Gate Summary

| Gate | Command | Result |
|---|---|---|
| Byte-compilation | `python -m compileall -q ctxproof tests scripts` | Exit `0` |
| Relative Markdown links | `python scripts/check_links.py` | **44 Markdown files checked, 0 broken relative links** |
| Full test suite + branch coverage | `coverage run --branch --source=ctxproof -m unittest discover -s tests -t .` | **407 tests: 404 passed, 3 skipped, 0 failures** (`214.557s`); `7,652/8,638` statements (**88.59%**), `3,116/3,854` branches (**80.85%**), **86% combined** |
| Hypothesis fuzz harness | `python scripts/fuzz_harness.py --iterations 150` | **11 targets x 150 = 1,650 examples, 0 failures** (`archives.py` empty-filename `IndexError` discovered and fixed before re-run) |
| AST mutation testing | `python scripts/mutation_test.py --max-mutants 10` | **60 mutants across 6 modules: 42 killed (70.0%)** (`budgets` 80%, `archives` 80%, `signing` 80%, `policy` 70%, `execsec` 60%, `astpy` 50%) in `678.42s` |
| Package build + metadata | `python -m build --outdir dist` + `twine check --strict dist/*` | Built `.whl` and `.tar.gz`; `twine check --strict`: **PASSED** |
| Supply-chain SBOM & digests | `scripts/generate_sbom.py` + SHA-256 | CycloneDX 1.5 `dist/ctxproof-2.2.0.cdx.json` + `dist/SHA256SUMS` generated |
| Clean wheel smoke test | Fresh CPython `3.12` venv `pip install --no-deps` | `ctxproof 2.2.0`, `rules --json`, `doctor --sandbox --json`: exit `0` |

## Honest Coverage & Mutation Assessment

- Core logic modules achieved `94%–100%` coverage (`__init__`, `assessment`, `languages`, `model`, `profiles`, `rules/hygiene`, `rules/risk`, `textsafe` at `100%`; `budgets` `99%`, `analyzers`/`config` `98%`, `mcp` `97%`, `catalog`/`context`/`security_extra` `95%`, `render`/`scanner` `94%`).
- Combined statement coverage (`88.59%`) and branch coverage (`80.85%`) sit below `90%/85%` targets primarily due to POSIX/macOS branches untested on Windows (`execsec.py` `85%`, `paths.py` `80%`), CLI interactive/error branches (`cli.py` `71%`), and optional `cryptography`-absent paths when `.venv` has `[signing]` installed (`signing.py` `80%`).
