# Release Readiness — CTXPROOF v2.3.1

Assessment date: 2027-01-02 on branch `main` (`v2.3.1`).

## Status

**Release Candidate Ready locally on Windows** (`dependencies = []`, offline-first, read-only defaults preserved; `560`-test `.venv` unit & integration suite, `58`-test `tiktoken` suite, `87.40%` statement / `77.59%` branch coverage, Hypothesis fuzz `1,650` / `0` fail, AST mutation `31/48`, independent 5-repo external OSS benchmark suite, Markdown link check, clean wheel build/install, `twine check --strict`, and Windows PyInstaller standalone binary smoke-test). **Linux and macOS native binary builds and remote CI runs remain `NOT TESTED locally`.**

## Acceptance Criteria Audit

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | 100% free, MIT licensed, offline-first, no telemetry/paywalls/accounts | PASS | `LICENSE`, `pyproject.toml`, zero runtime network calls across all v2.3.0 engines |
| 2 | Zero mandatory runtime dependencies (`dependencies = []`) | PASS | Clean `--no-deps` wheel install & execution verified locally |
| 3 | Optional extras isolated (`[signing]`, `[parsers]`, `[tokens]`, `[all]`) | PASS | Dynamic optional `tree_sitter` and offline `tiktoken` cache discovery cleanly pass and fall back deterministically when absent |
| 4 | Backward-compatible configs, contracts, schemas, CLI, and APIs | PASS | All prior v2.0–v2.2 suites remain green alongside v2.3.0 CLI/MCP integration tests |
| 5 | Multi-Language Tree-sitter Engine (`treesitter_engine.py`) | PASS | Bounded CST adapters + `python-stdlib-ast` / `ctxproof-lexer-v1` fallback (`tests/test_treesitter_engine.py`) |
| 6 | Repository Symbol Map (`symbol_map.py`, `ctxproof map`) | PASS | Multi-language index, qualified `Parent.method` names, cache hits/invalidation, budget guards (`tests/test_symbol_map.py`) |
| 7 | Token Optimization Engine (`token_opt.py`, `ctxproof context` / `pack`) | PASS | Deterministic priority packing with exact UTF-8 byte counters, `chars-per-4`/`code-aware` heuristics, optional `tiktoken` (`o200k_base`/`cl100k_base`/`p50k_base`), cross-model variance disclaimers, redacted diffs, explicit `omitted` inventory (`tests/test_token_opt.py`) |
| 8 | Context Rot Detection (`context_rot.py`, `ROT001`–`ROT004`, `ctxproof rot`) | PASS | `29` catalog rules total, profile isolation preserved (`tests/test_context_rot.py`, `tests/test_catalog.py`) |
| 9 | Agent Instructions Validator (`instructions.py`, `ctxproof instructions`) | PASS | `INS001`–`INS006`, secret redaction, symlink/junction containment, cross-file contradiction checks (`tests/test_instructions.py`) |
| 10 | Claude Code Stop Hook (`hooks.py`, `ctxproof hook claude-stop` / `install-claude`) | PASS | Loop-guarded blocking JSON protocol & safe preview-first settings merge (`tests/test_hooks.py`) |
| 11 | Natural Language Claim Verification (`nl_claims.py`, `agent verify --text`, `extract-contract`) | PASS | Offline extraction + honest `UNVERIFIABLE` classification (`tests/test_nl_claims.py`) |
| 12 | Automatic Documentation Repair (`doc_repair.py`, `ctxproof docs repair`) & Diff-Scoped Formatting (`diff_format.py`, `ctxproof format`) | PASS | Strict `--dry-run` / `--check` default, explicit `--apply` containment, allowlisted tool policy gate (`tests/test_doc_repair.py`, `tests/test_diff_format.py`) |
| 13 | Hardened 14-tool Read-Only MCP Server (`mcp.py`) | PASS | All 14 tools marked `readOnlyHint: true`, bounded schemas verified (`tests/test_mcp.py`) |
| 14 | Native Binary Distribution (`scripts/build_binary.py`, `.github/workflows/release-binaries.yml`, `docs/NATIVE_BINARIES.md`) | PARTIAL (Windows verified) | Standalone Windows `ctxproof.exe` built and smoke-tested cleanly outside venv; Linux & macOS CI workflows unverified locally |
| 15 | Documentation, independent benchmarks, visual assets, links & packaging | PASS | `assets/*.png`, `README.md`, `CHANGELOG.md`, `INDEPENDENT_BENCHMARKS.md` (`benchmark-independent-v2.3.1.json`), `check_links.py`, `560` `.venv` + `58` `tiktoken` tests, branch coverage (`87.40%`/`77.59%`), Hypothesis fuzz (`1,650`, `0` fail), AST mutation (`31/48`) verified locally |
