# Test and Validation Results - ctxproof 2.1.0

Recorded: 2027-01-02. All numbers below are direct observations from executed
commands in the workspace. Unexecuted targets are explicitly marked `NOT TESTED`.

## Environments tested vs. not tested

| Environment | Status | Details |
|---|---|---|
| Windows CPython 3.11.1 (`.venv`, optional `[signing]` + dev deps) | VERIFIED | **353 tests: 350 passed, 3 Windows symlink tests skipped, 0 failed/errors** (`192.45s`) |
| Windows CPython 3.12.16 (`python -I`, zero third-party deps) | VERIFIED | **353 tests: 346 passed, 7 skipped** (4 `cryptography` signing + 3 Windows symlink), `0 failed/errors` (`190.81s`) |
| Windows CPython 3.13.18 (`python -I`, zero third-party deps) | VERIFIED | **353 tests: 346 passed, 7 skipped** (4 `cryptography` signing + 3 Windows symlink), `0 failed/errors` (`187.98s`) |
| Linux containers (`python:*-slim`) | NOT TESTED (v2.1.0) | Docker Desktop daemon pipe unavailable in session; v2.0.0 baseline ran in Linux containers (historical only) |
| macOS runner / Hosted GitHub Actions | NOT TESTED | No macOS hardware locally; remote Actions workflows not run during local release prep |

## Summary of validation gates

| Gate | Command / Tool | Observed Result |
|---|---|---|
| Test suite (zero-dep CPython 3.12 `-I`) | `python -I -m unittest discover -s tests -t .` | 353 tests: 346 passed, 7 skipped, 0 failures (`190.81s`) |
| Test suite (zero-dep CPython 3.13 `-I`) | `python -I -m unittest discover -s tests -t .` | 353 tests: 346 passed, 7 skipped, 0 failures (`187.98s`) |
| Test suite + Branch Coverage (3.11.1) | `coverage run --branch --source=ctxproof -m unittest discover -s tests -t .` | 353 tests: 350 passed, 3 skipped; **91.74% statement (`5,719/6,234`), 84.84% branch (`2,172/2,560`), 90% combined** |
| Fuzzing | `python scripts/fuzz_harness.py` (`hypothesis 6.179.0`, derandomized) | **2,100 generated inputs** (`300 x 7` parser/MCP/render targets), **0 failures** (`2.36s`) |
| Mutation testing | `python scripts/mutation_test.py` (AST Compare operator flips) | **48 mutants across `budgets.py`, `execsec.py`, `signing.py`, `policy.py`: 48 killed (100.0%)** in `72.9s` |
| JSON Schema validation | `jsonschema 4.26.0` (Draft 2020-12) | `report-v2.schema.json`, `evidence-v1.schema.json`, `evidence-v2.schema.json` meta-valid and validated live outputs |
| Package build (`2.1.0`) | `python -m build --outdir dist` + `twine check --strict` | `ctxproof-2.1.0-py3-none-any.whl` (`143,798 B`, 44 entries) + `ctxproof-2.1.0.tar.gz` (`326,162 B`, 158 entries); `twine check --strict` `PASSED` |
| SBOM + Checksums | `scripts/generate_sbom.py` + SHA-256 | CycloneDX 1.5 `ctxproof-2.1.0.cdx.json` (`1,906 B`) + `SHA256SUMS` |
| Isolated zero-dep install/uninstall | Fresh CPython 3.12 venv `--no-deps` | `ctxproof 2.1.0` installed cleanly (`22` rules, `signing_available=False`), sdist installed cleanly |
| Markdown links | `python scripts/check_links.py` | **29 Markdown files checked, 0 broken relative links** |

## Coverage note (`84.84%` vs `85.0%` branch target)

Statement coverage reached **91.74%** (above the 90% target). Combined branch coverage
across all 38 source modules reached **84.84%** (`policy.py` 84.7%, `budgets.py` 97.7%,
`config.py` 95.8%, `render.py` 91.9%, `mcp.py` 89.1%, `test_evidence.py` 88.2%,
`signing.py` 80.9%, `evidence.py` 81.2%, `paths.py` 70.3% — several `paths.py` /
`execsec.py` / `gitio.py` POSIX-only symlink/fork/sandbox branches do not execute on a
Windows host).

## Skipped tests on Windows

- 3 Windows symlink privilege tests (`test_paths.py` x2, `test_evidence.py` x1) skip when the
  host lacks Developer Mode symlink privilege.
- 4 `test_signing.py` suites skip cleanly under `-I` zero-dependency interpreters where PyCA
  `cryptography` is intentionally absent (`test_adversarial_v21.py` exercises `unverifiable_no_crypto`
  fail-closed behavior separately).
