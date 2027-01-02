# Security Review - ctxproof 2.1.0

Review date: 2027-01-02. Scope: complete `ctxproof` v2.1.0 package, new security
modules (`budgets.py`, `execsec.py`, `signing.py`, `policy.py`, `test_evidence.py`,
`cache.py`, `analyzers.py`), hardened existing modules (`paths.py`, `gitio.py`,
`evidence.py`, `mcp.py`, `agent.py`, `astpy.py`, `rules/*`, `render.py`, `cli.py`),
packaging, SBOM, and CI/release workflows.

## Baseline audit findings resolved (`B-001`..`B-014`)

| Baseline ID | Severity | Resolution in v2.1.0 | Verification evidence |
|---|---|---|---|
| `B-001` | High | Fixed `schemas/report-v2.schema.json` regex `^[A-Z]{2,4}[0-9]{3}$` for `SP*`/`REPO*`; added `_md_table_code`; separated `.badge.high` & `.badge.critical` CSS; aligned `Risk` text column | `test_adversarial_v21.py` + `jsonschema 4.26.0` |
| `B-002` | High | Implemented optional Ed25519 signing (`signing.py`), trust store, rotation, revocation, fail-closed `unverifiable_no_crypto` | `test_signing.py` (100% mutation kill rate) |
| `B-003` | High | Added external trusted operator policy engine (`policy.py`), refusing in-repo policy files and blocking config/baseline weakening | `test_policy.py` (100% mutation kill rate) |
| `B-004` | High | Replaced direct unsandboxed execution with `execsec.py` (env allowlist, secret stripping/redaction, process-tree timeout kill, `--require-sandbox` fail-closed) | `test_execsec.py` (100% mutation kill rate) |
| `B-005` | High | Built evidence schema 2 (`repository.identity`, `state.tree`, submodules, `reproducible_digest`, challenge nonces) with replay mismatch status | `test_evidence.py` + `test_adversarial_v21.py` |
| `B-006` | High | Replaced exit-code-only checks with JUnit XML (XXE-blocked), TAP, `unittest`, `pytest` adapters; empty/stale/contradictory detection | `test_test_evidence.py` |
| `B-007` | High | Hardened `paths.py` (`S_ISREG`, `O_NOFOLLOW`, TOCTOU check, DOS device names, UNC, junctions, case/NFC collisions) & `gitio.py` (isolated env, `fsmonitor=false`, bare repo block, submodule states) | `test_adversarial_v21.py` + `test_paths.py` |
| `B-008` | Medium | Eliminated Python `SEC001`/`SEC002` false positives on docstrings/comments/literals via `astpy.python_security_hits` with import alias resolution | `test_analyzers.py` + `test_security_extra.py` |
| `B-009` | Medium | Expanded claim verification to 15 deterministic kinds (`file_removed`, `scope_respected`, `api_compatible`, `signature_changed`, `dependency_changed`, `config_changed`, etc.) | `test_agent.py` + `test_adversarial_v21.py` |
| `B-010` | Medium | Bounded MCP stdio lines (`1 MiB`), JSON depth (`64`), arg bounds, `notifications/cancelled`, secret redaction, optional `--policy` & `--trust-store` | `test_mcp.py` + `test_adversarial_v21.py` + `fuzz_harness.py` |
| `B-011` | Medium | Added centralized `budgets.py`, per-rule error isolation (`rules_failed`), incomplete coverage warnings (`coverage_complete`), `depgraph` caps | `test_budgets.py` (100% mutation kill rate) |
| `B-012` | Medium | Added supply-chain rule `DEP002` for wildcards, HTTP URLs, and unpinned VCS deps in manifests | `test_risk.py` |
| `B-013` | Low | Added out-of-repo content-addressed AST cache (`cache.py`, HMAC/SHA-256 tamper invalidation, `--no-cache`) | `test_cache.py` + `benchmark.py` |
| `B-014` | Low | Added CycloneDX 1.5 SBOM (`generate_sbom.py`), `release.yml` OIDC + provenance workflow template, `[signing]` extra | `ci.yml` / `release.yml` / build smoke |

## Residual risks & honest scope boundaries

1. **OS sandbox unavailable by default on Windows/macOS:** `restricted-direct` does not provide kernel namespace isolation. Operators needing kernel isolation must run on Linux with `bwrap` or `firejail` and pass `--require-sandbox` (which cleanly fails closed otherwise).
2. **Heuristic & language limits:** Non-Python rules remain pattern-based; obfuscated payloads can evade regex/AST matching; no inter-procedural taint engine is included.
3. **TOCTOU outside POSIX `O_NOFOLLOW`/inode checks:** Local processes with write access during verification can still race directory trees or git state (mitigated in `evidence create --run-checks` pre/post comparison).
4. **POSIX & hosted CI runtime:** Linux container (`bwrap`/`firejail`/symlink) and macOS runs were not executed during this Windows validation pass.
