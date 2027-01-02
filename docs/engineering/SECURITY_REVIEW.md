# Security Review - ctxproof 2.1.0 – 2.3.1

Last reviewed: 2027-01-02. Scope: complete `ctxproof` v2.3.1 package, building on v2.1.0 security
modules (`budgets.py`, `execsec.py`, `signing.py`, `policy.py`, `test_evidence.py`,
`cache.py`, `analyzers.py`), v2.2.0 hardening (`lang_parsers.py`, `archives.py`, extended `policy.py` & `test_evidence.py`),
and v2.3.0/v2.3.1 modules (`treesitter_engine.py`, `symbol_map.py`, `token_opt.py` with offline `tiktoken` cache probe and exact UTF-8 byte tracking, `context_rot.py`, `rules/rot.py`,
`instructions.py`, `hooks.py`, `nl_claims.py`, `doc_repair.py`, `diff_format.py`, `packaging/pyinstaller_entry.py`),
14-tool read-only MCP server (`mcp.py`), CycloneDX SBOM, and CI/release workflows.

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

## v2.2.0 & v2.3.0 Security Hardening Extensions

| Component | Hardening Implemented | Verification Evidence |
|---|---|---|
| `lang_parsers.py`, `treesitter_engine.py` | Bounded lexers (`MAX_LEXER_CHARS = 512_000`) strip comments/strings across 15 non-Python languages; optional Tree-sitter (`ctxproof[parsers]`) enforces byte/line/node/depth CST caps with seamless fallback | `test_lang_parsers.py`, `test_treesitter_engine.py`, `fuzz_harness.py` |
| `archives.py` | Offline `.zip` bundles (`ctxproof-bundle-v1`) block zip-slip traversal, embedded symlinks, duplicate entries, and header/stream zip-bombs; never auto-load embedded trust stores | `test_archives.py`, `fuzz_harness.py` |
| `instructions.py`, `context_rot.py` | Passive repo-contained audit (`INS001`–`INS006`) flags leaked tokens & piped-shell bypasses without executing files; `ROT001`–`ROT004` avoid symlink escapes & regex backtracking | `test_instructions.py`, `test_context_rot.py` |
| `hooks.py` | Claude Code `Stop` hook evaluates stdin passively, tracks consecutive blocks outside repo by session ID (`--max-blocks`), and redacts secrets from messages | `test_hooks.py` |
| `nl_claims.py` | Offline prose claim extractor rejects traversal/DOS device paths & shell metacharacters, classifying subjective/unexecuted claims strictly as `UNVERIFIABLE` | `test_nl_claims.py` |
| `doc_repair.py`, `diff_format.py` | Default strictly to `--dry-run` / `--check` preview; `--apply` enforces containment/no-symlink writes; external formatters gated by `--allow-tools` + active execution policy | `test_doc_repair.py`, `test_diff_format.py` |
| `mcp.py` | 14 read-only tools (`readOnlyHint: true`) with 1 MiB message bounds, JSON depth caps, cancellation, and error secret redaction | `test_mcp.py` (`fuzz_harness.py`) |
| `token_opt.py` | Offline-safe tokenizer resolution (`chars-per-4`, `code-aware`, local `tiktoken` cache probe under `--tokenizer auto`), exact UTF-8 byte tracking, and cross-model variance reporting | `test_token_opt.py`, `test_benchmark_independent.py` |

## Residual risks & honest scope boundaries

1. **OS sandbox unavailable by default on Windows/macOS:** `restricted-direct` does not provide kernel namespace isolation. Operators needing kernel isolation must run on Linux with `bwrap` or `firejail` and pass `--require-sandbox` (which cleanly fails closed otherwise).
2. **Heuristic & language limits:** Non-Python rules remain pattern-based; obfuscated payloads can evade regex/AST matching; no inter-procedural taint engine is included.
3. **TOCTOU outside POSIX `O_NOFOLLOW`/inode checks:** Local processes with write access during verification can still race directory trees or git state (mitigated in `evidence create --run-checks` pre/post comparison).
4. **POSIX & hosted CI runtime:** Linux container (`bwrap`/`firejail`/symlink), native `tree_sitter` grammar wheels, and macOS runs were not executed during this Windows validation pass.
