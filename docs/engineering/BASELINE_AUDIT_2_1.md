# CTXPROOF v2.1.0 Baseline Audit Report

Audit date: 2027-01-02  
Baseline commit: `8b511ee` (`v2.0.0` release tip on `main`, examined on branch `release/v2.1.0`)  
Auditor: Principal architecture, security, QA, and release audit pass  

## 1. Repository & Working-Tree State

- **Active branch:** `release/v2.1.0` branched cleanly from `main` at `8b511ee`.
- **Untracked local user work preserved:**
  - `scripts/compare_tools.py` (554 lines)
  - `docs/engineering/comparison-results.json` (597 lines)
- **Package layout:**
  - Runtime package `ctxproof/`: 31 files, 6,419 lines total (`ctxproof/rules/`: 7 rule modules + registry).
  - Test suite `tests/`: 33 files (31 test modules + helpers), 5,556 lines total.
  - Schemas `schemas/`: `report-v2.schema.json` (226 lines), `evidence-v1.schema.json` (158 lines).
  - Docs `docs/`: 15 markdown/json files including `REPORT.md`, `THREAT_MODEL.md`, `ARCHITECTURE.md`, `AGENT_WORKFLOW.md`, `EVIDENCE.md`, `MCP.md`, and `docs/engineering/*`.
  - Integrations: `.github/workflows/ci.yml`, `.github/dependabot.yml`, `action.yml`, `.pre-commit-hooks.yaml`, `examples/*`.

## 2. Independent Baseline Test & Coverage Reproduction

Executed in isolated local interpreters with Python `-I` / `.venv` (`coverage==7.18.1`):

| Check | Environment | Command | Actual Result |
|---|---|---|---|
| Unittest suite (direct) | Windows 11, CPython 3.11.1 | `python -m unittest discover -s tests -t . -v` | 313 collected: 310 passed, 3 skipped (Windows symlink privilege), 0 failed, 0 errors (115.04 s) |
| Unittest suite (`-I`) | Windows 11, CPython 3.12.16 | `python -I -m unittest discover -s tests -t .` | 313 collected: 310 passed, 3 skipped, 0 failed, 0 errors (99.10 s) |
| Unittest suite (`-I`) | Windows 11, CPython 3.13.18 | `python -I -m unittest discover -s tests -t .` | 313 collected: 310 passed, 3 skipped, 0 failed, 0 errors (100.90 s) |
| Byte-compilation | Windows 11, CPython 3.11.1 | `python -m compileall -q ctxproof tests scripts` | Exit 0 |
| Link check | Windows 11, CPython 3.11.1 | `python scripts/check_links.py` | Exit 0 (24 Markdown files checked, 0 broken relative links) |
| Baseline branch coverage | `.venv` CPython 3.11.1 | `coverage run --branch --source=ctxproof -m unittest discover -s tests -t .` | 3,829 statements (228 missed), 1,526 branches (152 partial), **93% combined** (104.5 s) |
| Self-scan (dirty worktree) | Windows 11, CPython 3.11.1 | `python -m ctxproof check --fail-on error --color never` | Exit 1 (`17 errors, 3 warnings, 1 info`, Score `0/100 (F)`, Risk `100/100 critical` on untracked `scripts/compare_tools.py`) |
| Hosted GitHub Actions | `github.com/kmm405sa-cyber/ctxproof` | Workflow `.github/workflows/ci.yml` runs `#1`-`#8` | Failed to start runner jobs: *"The job was not started because your account is locked due to a billing issue."* |

Lowest baseline module coverage:
- `ctxproof/__main__.py`: 0% (4/4 stmts missed)
- `ctxproof/diffparse.py`: 84% (25 missed stmts, 22 partial branches)
- `ctxproof/evidence.py`: 86% (35 missed stmts, 12 partial branches)
- `ctxproof/depgraph.py`: 89% (22 missed stmts, 29 partial branches)
- `ctxproof/mdlinks.py`: 89% (5 missed stmts, 5 partial branches)
- `ctxproof/rules/python_ast.py`: 89% (5 missed stmts, 5 partial branches)
- `ctxproof/rules/tests.py`: 89% (15 missed stmts, 7 partial branches)

## 3. Confirmed Baseline Audit Findings

| ID | Severity | Component | Confirmed Finding & Reproduction | Proposed v2.1.0 Remediation |
|---|---|---|---|---|
| B-001 | High | `schemas/report-v2.schema.json:201` | Rule ID pattern `^[A-Z]{3}[0-9]{3}$` rejects 4 of 21 implemented rules (`SP001`, `SP002`, `SP003`, `REPO001`). Repro: run `ctxproof check --format json` on any change triggering `SP001` and validate against `report-v2.schema.json`. | Update pattern to `^[A-Z]{2,4}[0-9]{3}$` and add regression tests validating live JSON output for all rules against `schemas/report-v2.schema.json`. |
| B-002 | High | `ctxproof/evidence.py`, `schemas/evidence-v1.schema.json` | Evidence manifests carry only a canonical SHA-256 `digest` (`sha256:...`). Anyone who modifies a manifest can recompute the digest; there is no cryptographic authenticity, signer identity, key rotation, revocation, detached signature, or challenge/nonce replay binding. | Add optional Ed25519 signing/verification via `[project.optional-dependencies] signing = ["cryptography>=42.0"]`, detached `.sig.json` + trust policy store (rotation/revocation), domain separation, Evidence Manifest v2 (`schemas/evidence-v2.schema.json`) keeping v1 compat, and fail-closed `unverifiable` status when crypto backend is absent. |
| B-003 | High | `ctxproof/agent.py`, `ctxproof/gitio.py` | No centralized execution security layer. `--run-checks` inherits the entire host environment (`os.environ` including secrets/tokens), lacks strict env allowlist, has no child process-tree kill on timeout, captures zero stdout/stderr diagnostics (only `DEVNULL`), and provides no pluggable sandbox capability model or fail-closed sandbox requirement. | Introduce centralized `ctxproof/execsec.py` with env allowlist, secret removal, child process-tree termination, bounded redacted output capture, and pluggable sandbox backend detection (`require_sandbox` fails closed if isolated backend unavailable; never silently degrades). |
| B-004 | High | `ctxproof/agent.py:456-524` | `test_passes` treats exit code `0` alone as `"verified"`. Empty test suites (0 tests run), ignored failures, or no-op commands returning `0` falsely pass. | Add structured test evidence parsers (`unittest`, `pytest`, JUnit XML, TAP) in `ctxproof/test_evidence.py`, detect empty/contradictory/stale reports, enforce `min_tests`/`require_structured`, and record structured counts + sanitized truncated output digest. |
| B-005 | High | `ctxproof/config.py`, `ctxproof/agent.py`, `ctxproof/cli.py` | No trusted operator policy boundary separate from repository-controlled `.ctxproof.toml` and `.ctxproof-contract.toml`. `CTXPROOF_CONFIG` and repo `.ctxproof.toml` can disable rules or apply blanket suppressions; contracts can request arbitrary `test_passes` commands. | Add `ctxproof/policy.py` supporting trusted external policy (`--policy PATH`), mandatory rules, forbidden suppressions, execution authorization (`allow_execution`), allowed command prefixes, path scopes, required signers, and explicit violation reporting that repo inputs cannot weaken. |
| B-006 | High | `ctxproof/evidence.py:124-126`, `ctxproof/gitio.py` | Submodule entries in `worktree_digest` only hash `b"dir\0"` without expected gitlink commit, actual checked-out commit, dirty state, or uninitialized/missing classification. `gitio` strips env vars rather than setting `GIT_CONFIG_GLOBAL=devnull`, `GIT_CONFIG_NOSYSTEM=1`, and `-c core.fsmonitor=false`, and lacks bare/shallow/detached/worktree provenance metadata. | Add hardened `inspect_git_state` and `inspect_submodules` in `ctxproof/gitio.py` with explicit recursive verification option `--include-submodules` (bounded, never fetches remotes), and bind git tree + submodule state into Evidence v2. |
| B-007 | High | `ctxproof/paths.py`, `ctxproof/mcp.py`, `ctxproof/astpy.py`, `ctxproof/depgraph.py` | Resource exhaustion and filesystem gaps: `mcp.serve_stdio` reads unbounded single lines via `for raw in stdin:`; no centralized budget enforcement (`coverage_complete`, JSON depth checks, XML DTD/entity rejection, AST complexity limits, graph node/byte budgets); `paths.py` lacks explicit special-file (`S_ISREG`), Windows device/UNC path, and case/Unicode collision checks. | Add `ctxproof/budgets.py` (centralized caps + `coverage_complete` tracking + safe JSON/XML guards), harden `ctxproof/paths.py` (`S_ISREG`, UNC/device/junction/collision detection, atomic writes), and bound `mcp.serve_stdio` line length, nesting depth, and cancellation. |
| B-008 | Medium | `ctxproof/render.py:201-276`, `ctxproof/agent.py:694-703` | `_md_code` does not escape `|` inside Markdown table cells, allowing repository names or filenames with `|` to break GFM table columns. | Add table-safe code span escaping (`_md_table_code`) and regression tests covering `|` + backticks inside table cells in both `render.py` and `agent.py`. |
| B-009 | Medium | `ctxproof/rules/security_extra.py` | `SEC001` and `SEC002` match regexes line-by-line on Python files, causing false positives inside descriptive string literals and docstrings (reproduced 10x on `scripts/compare_tools.py` dict labels). | Route Python `.py`/`.pyi` inspection for `SEC001`/`SEC002` through Python `ast` (`astpy.py`), matching only actual executable AST nodes touching added lines while retaining pattern rules for non-Python files. |
| B-010 | Medium | `ctxproof/render.py:408-410`, `render.py:153`, `model.py` | HTML `.badge.high` and `.badge.critical` share identical red styling (`--err`) instead of distinguishing warning-amber vs critical-red; `render_text` shifts the `Risk` value column by 1 extra space; `Finding.line = 0` or `file = ""` creates minor JSON Schema (`minimum: 1`) and SARIF empty-URI inconsistencies. | Separate `.badge.high` styling, align `Risk` label spacing, normalize `file=""` / invalid `line<1` boundaries, and enrich reports with explicit coverage-limitation, disabled/failed-rule, policy-violation, and integrity-vs-authenticity sections. |
| B-011 | Medium | `ctxproof/rules/risk.py`, `ctxproof/rules/security.py`, `ctxproof/assessment.py` | Supply-chain checks cover lockfile drift (`DEP001`) only, omitting suspicious/unpinned/direct-URL manifest dependencies; risk model omits auth/authz path changes, coverage completeness, and policy violations; rule engine has no per-rule error isolation or incremental cache (`--no-cache`). | Add manifest supply-chain checks (`DEP002`), security/authz risk signals + coverage/policy integration, per-rule isolation recording `rules_failed`, and safe integrity-verified incremental cache (`ctxproof/cache.py`). |
| B-012 | Low | `scripts/compare_tools.py` | Untracked benchmark comparison script embeds contiguous synthetic credential strings triggering 7 `SP001` errors + 1 `SP003` warning (and potentially GitHub Push Protection if pushed). | Assemble synthetic comparison secrets from fragments in `scripts/compare_tools.py` (matching `tests/` convention) and ensure `ctxproof check` passes cleanly after Phase 3 AST fixes + doc updates. |
| B-013 | Low | `.github/workflows/ci.yml` | No PR untrusted-code isolation review notes, no SBOM generation check, no coverage/sdist parity in CI. Also hosted CI runs are blocked by GitHub account billing lock (external environment constraint). | Harden `.github/workflows/ci.yml`, add `release-artifacts` / SBOM & verification scripts, and validate all CI commands locally. |
| B-014 | Low | `ctxproof/depgraph.py`, `ctxproof/diffparse.py`, `ctxproof/rules/tests.py` | No structured fuzzing or mutation testing baseline existed in 2.0.0; several branches in `diffparse` (84%), `depgraph` (89%), and `tests.py` (89%) lack edge coverage. | Build deterministic Hypothesis property/fuzz harness (`scripts/fuzz_harness.py`), mutation tester (`scripts/mutation_test.py`), and expand adversarial + regression tests. |
