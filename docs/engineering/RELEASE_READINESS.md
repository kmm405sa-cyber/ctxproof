# Release Readiness — CTXPROOF v2.3.0

Assessment date: 2027-01-02 on branch `release/v2.3.0` (derived from `main` `d3c8d90`).

## Status

**Release Candidate Ready locally on Windows** (`dependencies = []`, offline-first, read-only defaults preserved; full Python unit & integration suite, clean wheel build/install, `twine check --strict`, Markdown link verification, `ctxproof check --base main`, and Windows PyInstaller standalone binary build/smoke-test verified locally). **Linux and macOS native binary builds and remote CI runs remain `NOT TESTED locally`.**

## Acceptance Criteria Audit

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | 100% free, MIT licensed, offline-first, no telemetry/paywalls/accounts | PASS | `LICENSE`, `pyproject.toml`, zero runtime network calls across all v2.3.0 engines |
| 2 | Zero mandatory runtime dependencies (`dependencies = []`) | PASS | Clean `--no-deps` wheel install & execution verified locally |
| 3 | Optional extras isolated (`[signing]`, `[parsers]`, `[all]`) | PASS | Dynamic optional `tree_sitter` discovery & mock CST protocol suite cleanly pass when bindings are absent |
| 4 | Backward-compatible configs, contracts, schemas, CLI, and APIs | PASS | All prior v2.0–v2.2 suites remain green alongside v2.3.0 CLI/MCP integration tests |
| 5 | Multi-Language Tree-sitter Engine (`treesitter_engine.py`) | PASS | Bounded CST adapters + `python-stdlib-ast` / `ctxproof-lexer-v1` fallback (`tests/test_treesitter_engine.py`) |
| 6 | Repository Symbol Map (`symbol_map.py`, `ctxproof map`) | PASS | Multi-language index, qualified `Parent.method` names, cache hits/invalidation, budget guards (`tests/test_symbol_map.py`) |
| 7 | Token Optimization Engine (`token_opt.py`, `ctxproof context` / `pack`) | PASS | Deterministic priority packing, redacted diffs, explicit `omitted` inventory (`tests/test_token_opt.py`) |
| 8 | Context Rot Detection (`context_rot.py`, `ROT001`–`ROT004`, `ctxproof rot`) | PASS | `29` catalog rules total, profile isolation preserved (`tests/test_context_rot.py`, `tests/test_catalog.py`) |
| 9 | Agent Instructions Validator (`instructions.py`, `ctxproof instructions`) | PASS | `INS001`–`INS006`, secret redaction, symlink/junction containment, cross-file contradiction checks (`tests/test_instructions.py`) |
| 10 | Claude Code Stop Hook (`hooks.py`, `ctxproof hook claude-stop` / `install-claude`) | PASS | Loop-guarded blocking JSON protocol & safe preview-first settings merge (`tests/test_hooks.py`) |
| 11 | Natural Language Claim Verification (`nl_claims.py`, `agent verify --text`, `extract-contract`) | PASS | Offline extraction + honest `UNVERIFIABLE` classification (`tests/test_nl_claims.py`) |
| 12 | Automatic Documentation Repair (`doc_repair.py`, `ctxproof docs repair`) & Diff-Scoped Formatting (`diff_format.py`, `ctxproof format`) | PASS | Strict `--dry-run` / `--check` default, explicit `--apply` containment, allowlisted tool policy gate (`tests/test_doc_repair.py`, `tests/test_diff_format.py`) |
| 13 | Hardened 14-tool Read-Only MCP Server (`mcp.py`) | PASS | All 14 tools marked `readOnlyHint: true`, bounded schemas verified (`tests/test_mcp.py`) |
| 14 | Native Binary Distribution (`scripts/build_binary.py`, `.github/workflows/release-binaries.yml`, `docs/NATIVE_BINARIES.md`) | PARTIAL (Windows verified) | Standalone Windows `ctxproof.exe` built and smoke-tested cleanly outside venv; Linux & macOS CI workflows unverified locally |
| 15 | Documentation, visual assets, links & sdist/wheel/SBOM/`SHA256SUMS` packaging | PASS | `assets/*.png`, `README.md`, `CHANGELOG.md`, `docs/*`, `examples/*`, `check_links.py`, `twine check --strict`, branch coverage (`87.35%`/`84.16%`), Hypothesis fuzz (`1,650`, `0` fail), AST mutation (`40/48`), benchmarks (`benchmark-v2.3.0.json`) verified locally; authorized for `main` merge, tag, GitHub Release, and PyPI release steps |
