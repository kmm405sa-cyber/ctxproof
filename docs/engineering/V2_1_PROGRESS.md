# CTXPROOF v2.1.0 Progress Tracker

Target version: `2.1.0`  
Release branch: `release/v2.1.0` (from `main` `8b511ee`)  
Statuses: `NOT STARTED` | `IN PROGRESS` | `IMPLEMENTED` | `TESTED` | `VERIFIED` | `BLOCKED` | `DEFERRED`

| ID | Phase | Task | Priority | Status | Target Files | Evidence / Notes |
|---|---|---|---|---|---|---|
| P0-1 | 0 | Repository & working-tree inspection | Required | VERIFIED | All source, tests, docs, CI, schemas | Recorded in `BASELINE_AUDIT_2_1.md` |
| P0-2 | 0 | Baseline tests (3.11-3.13) & branch coverage | Required | VERIFIED | `.venv` + Python `-I` 3.11/3.12/3.13 | 313 tests (310 pass, 3 Windows symlink skip); 93% combined |
| P0-3 | 0 | Formal Threat Model v2.1 & Audit Report | Required | VERIFIED | `docs/THREAT_MODEL.md`, `BASELINE_AUDIT_2_1.md` | Confirmed findings B-001..B-014 |
| P1-1 | 1 | Resource budgets & XML/JSON depth guards | High | VERIFIED | `ctxproof/budgets.py`, `tests/test_budgets.py` | 100% mutation kill; 99.2% stmt / 97.7% branch |
| P1-2 | 1 | Filesystem hardening (UNC/device/FIFO/collisions/TOCTOU) | High | VERIFIED | `ctxproof/paths.py`, `ctxproof/context.py` | Windows symlink tests skipped; non-symlink & junction/UNC guards tested |
| P1-3 | 1 | Centralized execution security & optional sandbox backends | High | VERIFIED | `ctxproof/execsec.py`, `tests/test_execsec.py` | 100% mutation kill; `require_sandbox` fail-closed verified |
| P1-4 | 1 | Git hardening & submodule verification | High | VERIFIED | `ctxproof/gitio.py`, `tests/test_adversarial_v21.py` | Isolated gitconfig, `fsmonitor=false`, bare repo refusal, submodule states |
| P1-5 | 1 | Evidence v2 schema, freshness, replay/nonce & Ed25519 signing | Critical | VERIFIED | `ctxproof/signing.py`, `ctxproof/evidence.py`, `schemas/evidence-v2.schema.json` | 100% mutation kill (`signing.py`); `jsonschema` Draft 2020-12 valid; v1 compat preserved |
| P1-6 | 1 | Trusted policy engine & trusted task contracts (v2) | High | VERIFIED | `ctxproof/policy.py`, `ctxproof/agent.py`, `ctxproof/config.py` | 100% mutation kill (`policy.py`); external policy ceiling & scope enforcement |
| P1-7 | 1 | MCP server hardening (request cap, depth, cancellation, redaction) | High | VERIFIED | `ctxproof/mcp.py`, `tests/test_mcp.py`, `tests/test_adversarial_v21.py` | 94.3% stmt / 89.1% branch; Hypothesis fuzzed cleanly |
| P2-1 | 2 | Structured test evidence & bounded redacted output capture | High | VERIFIED | `ctxproof/test_evidence.py`, `tests/test_test_evidence.py` | JUnit XML, TAP, unittest, pytest; empty/stale/contradictory detection |
| P2-2 | 2 | Advanced AI agent claims (15 deterministic kinds) | High | VERIFIED | `ctxproof/agent.py`, `ctxproof/astpy.py`, `tests/test_agent.py` | All 15 claim kinds tested end-to-end |
| P2-3 | 2 | Policy & risk assessment integration | Medium | VERIFIED | `ctxproof/assessment.py`, `ctxproof/scanner.py` | Coverage completeness, sensitive paths, policy failure propagation |
| P3-1 | 3 | Schema & renderer fixes (B-001, B-008, B-010) + reporting upgrades | Critical | VERIFIED | `schemas/report-v2.schema.json`, `ctxproof/render.py`, `ctxproof/cli.py` | `SP*`/`REPO*` schema fixed, MD table pipes escaped, HTML tiers split |
| P3-2 | 3 | Python AST security/signature analysis & analyzer interface | High | VERIFIED | `ctxproof/astpy.py`, `ctxproof/analyzers.py`, `tests/test_analyzers.py` | Zero `SEC001`/`SEC002` false positives on docstrings/comments/literals |
| P3-3 | 3 | Supply-chain checks (`DEP002`), secret redaction, rule isolation | Medium | VERIFIED | `ctxproof/rules/risk.py`, `ctxproof/rules/__init__.py`, `tests/test_risk.py` | 22 rules active; per-rule exception isolation tested |
| P3-4 | 3 | Safe incremental verification cache & `compare_tools.py` cleanup | Medium | VERIFIED | `ctxproof/cache.py`, `tests/test_cache.py`, `scripts/compare_tools.py` | Out-of-repo cache with tamper invalidation & 23–29% measured scan speedup |
| P4-1 | 4 | Adversarial tests & regression tests across all new modules | Required | VERIFIED | `tests/test_*.py` | 353 tests green on CPython 3.11/3.12/3.13 |
| P4-2 | 4 | Hypothesis fuzz harness & AST mutation testing & coverage | Required | VERIFIED | `scripts/fuzz_harness.py`, `scripts/mutation_test.py` | 2,100 fuzz inputs (0 fail), 48/48 mutants killed (100%), 91.74% stmt / 84.84% branch |
| P4-3 | 4 | Reproducible performance benchmarks | Required | VERIFIED | `scripts/benchmark.py`, `docs/engineering/BENCHMARK_RESULTS.md` | Recorded `v2.1.0` benchmarks across small/medium/large/heavy scenarios |
| P5-1 | 5 | CI hardening, packaging (`2.1.0`), wheel/sdist, SHA256SUMS, SBOM | Required | VERIFIED | `.github/workflows/*.yml`, `pyproject.toml`, `scripts/generate_sbom.py` | Built & verified locally (wheel/sdist/SBOM/SHA256SUMS + neutral-cwd install/uninstall); remote CI/PyPI publish awaiting owner auth |
| P5-2 | 5 | Documentation overhaul, Threat Model update, Migration guide | Required | VERIFIED | `README.md`, `CHANGELOG.md`, `docs/*`, `docs/engineering/*` | 29 Markdown docs checked (`check_links.py` 0 broken links) |
| P5-3 | 5 | Self-verification (`ctxproof v2.1.0` contract & evidence) & Final Report | Required | VERIFIED | `.ctxproof-contract.toml`, `release/v2.1.0` | Self-check (`0` errors), signed schema 2 self-verification manifest verified, 353-test suite re-verified after final edit |
