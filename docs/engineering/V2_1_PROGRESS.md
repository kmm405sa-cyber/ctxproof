# CTXPROOF v2.1.0 Progress Tracker

Target version: `2.1.0`  
Release branch: `release/v2.1.0` (from `main` `8b511ee`)  
Statuses: `NOT STARTED` | `IN PROGRESS` | `IMPLEMENTED` | `TESTED` | `VERIFIED` | `BLOCKED` | `DEFERRED`

| ID | Phase | Task | Priority | Status | Target Files | Evidence / Notes |
|---|---|---|---|---|---|---|
| P0-1 | 0 | Repository & working-tree inspection | Required | VERIFIED | All source, tests, docs, CI, schemas | Recorded in `BASELINE_AUDIT_2_1.md` |
| P0-2 | 0 | Baseline tests (3.11-3.13) & branch coverage | Required | VERIFIED | `.venv` + Python `-I` 3.11/3.12/3.13 | 313 tests (310 pass, 3 Windows symlink skip); 93% combined branch/stmt coverage |
| P0-3 | 0 | Formal Threat Model v2.1 & Audit Report | Required | VERIFIED | `docs/THREAT_MODEL.md`, `BASELINE_AUDIT_2_1.md` | Confirmed findings B-001..B-014 |
| P1-1 | 1 | Resource budgets & XML/JSON depth guards | High | NOT STARTED | `ctxproof/budgets.py`, tests | Caps, `coverage_complete`, DTD-free XML check |
| P1-2 | 1 | Filesystem hardening (UNC/device/FIFO/collisions/TOCTOU) | High | NOT STARTED | `ctxproof/paths.py`, `ctxproof/context.py`, tests | `S_ISREG`, `O_NOFOLLOW`, collision detection |
| P1-3 | 1 | Centralized execution security & optional sandbox backends | High | NOT STARTED | `ctxproof/execsec.py`, `tests/test_execsec.py` | Env allowlist, process tree kill, `require_sandbox` fail-closed |
| P1-4 | 1 | Git hardening & submodule verification | High | NOT STARTED | `ctxproof/gitio.py`, `tests/test_gitio.py` | Isolated gitconfig, `fsmonitor=false`, worktrees/bare/shallow/submodules |
| P1-5 | 1 | Evidence v2 schema, freshness, replay/nonce & Ed25519 signing | Critical | NOT STARTED | `ctxproof/signing.py`, `ctxproof/evidence.py`, `schemas/evidence-v2.schema.json` | Optional `cryptography` Ed25519, trust store, rotation/revocation, v1 compat |
| P1-6 | 1 | Trusted policy engine & trusted task contracts (v2) | High | NOT STARTED | `ctxproof/policy.py`, `ctxproof/agent.py`, `ctxproof/config.py` | External `--policy`, repo cannot weaken policy, contract signatures/scopes |
| P1-7 | 1 | MCP server hardening (request cap, depth, cancellation, redaction) | High | NOT STARTED | `ctxproof/mcp.py`, `tests/test_mcp.py` | `MAX_MCP_MESSAGE_BYTES`, nesting limit, policy enforcement |
| P2-1 | 2 | Structured test evidence & bounded redacted output capture | High | NOT STARTED | `ctxproof/test_evidence.py`, `ctxproof/agent.py` | unittest, pytest, JUnit XML, TAP, empty/contradictory detection |
| P2-2 | 2 | Advanced AI agent claims (12+ deterministic kinds) | High | NOT STARTED | `ctxproof/agent.py`, `ctxproof/astpy.py`, `tests/test_agent.py` | `file_removed`, `file_unchanged`, `scope_respected`, `signature_changed`, `api_compatible`, etc. |
| P2-3 | 2 | Policy & risk assessment integration | Medium | NOT STARTED | `ctxproof/assessment.py`, `ctxproof/scanner.py` | Coverage completeness, auth/authz paths, policy violations |
| P3-1 | 3 | Schema & renderer fixes (B-001, B-008, B-010) + reporting upgrades | Critical | NOT STARTED | `schemas/report-v2.schema.json`, `ctxproof/render.py`, `ctxproof/cli.py` | Fix rule pattern, MD table pipes, HTML badges, text alignment, `--quiet`/`--verbose`, completions |
| P3-2 | 3 | Python AST security/signature analysis & analyzer interface | High | NOT STARTED | `ctxproof/astpy.py`, `ctxproof/analyzers.py`, `ctxproof/rules/security_extra.py` | Fix SEC001/SEC002 false positives via AST, capability levels |
| P3-3 | 3 | Supply-chain checks (`DEP002`), secret redaction, rule isolation | Medium | NOT STARTED | `ctxproof/rules/risk.py`, `ctxproof/rules/security.py`, `ctxproof/rules/__init__.py` | Manifest diffing, secret redaction helper, `rules_failed` tracking |
| P3-4 | 3 | Safe incremental verification cache & `compare_tools.py` cleanup | Medium | NOT STARTED | `ctxproof/cache.py`, `ctxproof/evidence.py`, `scripts/compare_tools.py` | Content-addressed cache with `--no-cache`, fragment fake keys |
| P4-1 | 4 | Adversarial tests & regression tests for all bugs | Required | NOT STARTED | `tests/test_*.py` | All 17 adversarial threat scenarios + schema tests |
| P4-2 | 4 | Hypothesis fuzz harness & mutation testing & coverage gate | Required | NOT STARTED | `scripts/fuzz_harness.py`, `scripts/mutation_test.py` | Executed runs with logged corpus, duration, mutation kill score |
| P4-3 | 4 | Reproducible performance benchmarks & Python 3.11-3.13 checks | Required | NOT STARTED | `scripts/benchmark.py`, `docs/engineering/BENCHMARK_RESULTS.md` | Small/medium/large/cache speedup/binary/graph measurements |
| P5-1 | 5 | CI hardening, packaging (`2.1.0`), wheel/sdist, SHA256SUMS, SBOM | Required | NOT STARTED | `.github/workflows/ci.yml`, `pyproject.toml`, `scripts/generate_sbom.py` | Isolated install/uninstall smoke, CycloneDX SBOM, `report-v2`/`evidence-v2` schema validation |
| P5-2 | 5 | Documentation overhaul, Threat Model update, Migration guide | Required | NOT STARTED | `README.md`, `CHANGELOG.md`, `docs/*`, `docs/engineering/*` | Every command verified against live CLI; honest limits |
| P5-3 | 5 | Self-verification (`ctxproof v2.1.0` contract & evidence) & Final Report | Required | NOT STARTED | `.ctxproof-contract.toml`, engineering report | Independently verify all 20 release acceptance criteria |
