# CTXPROOF v2.3.0 Development Progress

Branch: `release/v2.3.0` (derived from `main` `d3c8d90`).

| ID | Feature / Milestone | Priority | Status | Target Files | Notes |
|---|---|---|---|---|---|
| V23-01 | Multi-Language Tree-sitter Engine | Critical | VERIFIED | `ctxproof/treesitter_engine.py`, `lang_parsers.py`, `analyzers.py`, `languages.py` | Optional `tree_sitter >= 0.22` + 14 language discovery, bounded CST cursor traversal, clean `ctxproof-lexer-v1` fallback |
| V23-02 | Repository Symbol Map | Critical | VERIFIED | `ctxproof/symbol_map.py`, `cli.py`, `mcp.py` | Cached multi-language definitions, qualified `Parent.method` names, signatures, imports, reverse dependents (`ctxproof map`, `ctxproof_symbol_map`) |
| V23-03 | Token Optimization Engine | Critical | VERIFIED | `ctxproof/token_opt.py`, `cli.py`, `mcp.py` | Deterministic `chars-per-4` budget packing (`ctxproof context` / `pack`, `ctxproof_optimize_context`), redacted diffs, explicit `omitted` inventory |
| V23-04 | Context Rot Detection (`ROT001`–`ROT004`) | Critical | VERIFIED | `ctxproof/context_rot.py`, `rules/rot.py`, `catalog.py`, `profiles.py`, `cli.py`, `mcp.py` | 4 new deterministic rules (`29` total), `ctxproof rot`, `ctxproof_context_rot` |
| V23-05 | Claude Code Stop Hook | Very High | VERIFIED | `ctxproof/hooks.py`, `examples/agents/claude-hooks.json`, `cli.py` | Passive stdio JSON hook with bounded session loop guard (`--max-blocks`), secret redaction, `install-claude` preview/apply |
| V23-06 | Agent Instructions Validator | Very High | VERIFIED | `ctxproof/instructions.py`, `cli.py`, `mcp.py` | Audits `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursor/rules/*.mdc`, `.claude/settings*.json` (`INS001`–`INS006`), `ctxproof_validate_instructions` |
| V23-07 | Automatic Documentation Repair | High | VERIFIED | `ctxproof/doc_repair.py`, `cli.py` | Preview-first (`--dry-run`) Markdown link & 1-to-1 symbol rename repair, opt-in containment-checked `--apply` (`ctxproof docs repair`) |
| V23-08 | Natural Language Claim Verification | High | VERIFIED | `ctxproof/nl_claims.py`, `cli.py`, `mcp.py` | Deterministic offline prose claim extractor + `agent verify --text`, `agent extract-contract`, `ctxproof_verify_nl_claims` (`UNVERIFIABLE` for subjective claims) |
| V23-09 | Diff-Scoped Formatting | High | VERIFIED | `ctxproof/diff_format.py`, `cli.py` | Strict added-line scope (`--check` / `--dry-run` default, opt-in `--apply`, allowlisted `--allow-tools` policy gate via `ctxproof format`) |
| V23-10 | Native Binary Distribution | Medium | VERIFIED (Windows) | `packaging/pyinstaller_entry.py`, `scripts/build_binary.py`, `.github/workflows/release-binaries.yml`, `docs/NATIVE_BINARIES.md` | Windows `ctxproof.exe` built and smoke-tested locally; Linux/macOS CI workflows prepared (`NOT TESTED locally`) |
| V23-11 | Full Release Candidate Validation & Packaging | Final Gate | VERIFIED | `ctxproof/__init__.py` (`2.3.0`), `README.md`, `CHANGELOG.md`, `docs/*`, `assets/*.png`, `dist/*` | Final post-edit verification executed cleanly on `release/v2.3.0` |
