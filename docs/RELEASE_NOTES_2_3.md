# CTXPROOF v2.3.0 Release Notes

**Release Date:** 2027-01-02  
**Tag:** `v2.3.0`  
**Product:** *CTXPROOF — The Independent Verification Layer for AI-Generated Code*

---

## Highlights

CTXPROOF v2.3.0 focuses on repository-wide intelligence, token-bounded agent workflows, context-rot detection, instruction hygiene, and native binary distribution — while keeping core verification 100% free, MIT-licensed, offline-first, and zero-dependency (`dependencies = []`).

### 1. Optional Multi-Language Tree-sitter Engine (`ctxproof/treesitter_engine.py`)
- Dynamically discovers `tree_sitter >= 0.22` and optional per-language packages (`tree_sitter_python`, `tree_sitter_javascript`, `tree_sitter_typescript`, `tree_sitter_go`, `tree_sitter_rust`, `tree_sitter_java`, `tree_sitter_c`, `tree_sitter_cpp`, `tree_sitter_c_sharp`, `tree_sitter_ruby`, `tree_sitter_php`, `tree_sitter_bash`, `tree_sitter_lua`, `tree_sitter_sql`) plus optional language packs.
- Uses bounded iterative CST/AST traversal (`ResourceBudget` caps) to extract declarations, qualified parent/member names, imports, silent exception handlers, weak test assertions, and security sinks while seamlessly falling back to `python-stdlib-ast` or `ctxproof-lexer-v1` when grammars are absent.
- Exposes live parser status in `ctxproof doctor --json`.

### 2. Repository Symbol Map (`ctxproof map`, `ctxproof/symbol_map.py`)
- Indexes repository code files with qualified names (`Class.method` / `Engine.new`), parameter signatures, visibility (`exported`), imports, and reverse-import dependents.
- Reuses the out-of-repo integrity-checked SHA-256 cache (`--no-cache` to bypass) and enforces `BudgetTracker` limits.

### 3. Token Optimization Engine (`ctxproof context` / `pack`, `ctxproof/token_opt.py`)
- Ranks and packs active findings, compact diff hunks, affected symbol signatures, reverse dependents/tests, related docs, and optional contract summaries under an explicit `--budget` (deterministic offline `chars-per-4` estimate).
- Tracks `baseline_tokens`, `optimized_tokens`, `saved_tokens`, `reduction_percent`, and an explicit `omitted` inventory with secret redaction.

### 4. Context Rot Detection (`ctxproof rot`, `ROT001`–`ROT004`, `ctxproof/context_rot.py`)
- Expands the catalog from `25` to **29 deterministic rules** by adding category `rot`:
  - `ROT001` (`warning`): stale file path references in docs and agent instructions
  - `ROT002` (`warning`): stale removed/renamed symbol mentions or signature arity mismatches
  - `ROT003` (`info`): script reference drift (`package.json` / `Makefile`) or explicit version pin drift
  - `ROT004` (`warning`): contradictory tool/runner/workflow directives across context files
- Supports both diff-scoped evaluation during `ctxproof check` and repository-wide scans via `ctxproof rot --repo`.

### 5. Agent Instructions Validator (`ctxproof instructions`, `ctxproof/instructions.py`)
- Discovers `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.clinerules`, `.roorules`, `.claude/settings*.json`, and `.aider.conf.yml` within containment bounds (`repo_path`).
- Flags embedded secrets (`INS001`), dangerous shell/bypass directives (`INS002`), stale repo paths (`INS003`), unknown `ctxproof` flags or missing manifest scripts (`INS004`), cross-file contradictions (`INS005`), and token bloat (`INS006`).

### 6. Claude Code Stop Hook (`ctxproof hook claude-stop` / `install-claude`, `ctxproof/hooks.py`)
- Implements Claude Code's `Stop` hook JSON stdio protocol passively without modifying files or executing tests automatically.
- Includes consecutive-block loop protection (`--max-blocks`, keyed outside the repo by session ID), secret redaction, optional `.ctxproof-contract.toml` / `ROT*` / natural-language claim checks, and starter snippet installation (`examples/agents/claude-hooks.json`).

### 7. Natural Language Claim Verification (`ctxproof agent verify --text`, `agent extract-contract`, `ctxproof/nl_claims.py`)
- Deterministically extracts verifiable claims from prose/Markdown summaries into structured checks without network calls or external models.
- Classifies subjective claims and unexecuted runtime test claims honestly as `UNVERIFIABLE` rather than falsely passing them.

### 8. Automatic Documentation Repair (`ctxproof docs repair`, `ctxproof/doc_repair.py`)
- Repairs moved/renamed Markdown links (preserving `#anchor` / `?query`) and unambiguous 1-to-1 symbol renames while routing deleted or ambiguous targets to manual review.
- Strictly read-only `--dry-run` preview by default; writes contained Markdown files only with `--apply`.

### 9. Diff-Scoped Formatting (`ctxproof format`, `ctxproof/diff_format.py`)
- Checks and normalizes formatting strictly on changed diff lines (trailing spaces, mixed tabs on space-indented added lines, missing final newline) without touching legacy code lines.
- Defaults to `--check` / `--dry-run`; requires `--apply` to write and requires explicit `--allow-tools` + active execution policy before running external formatters.

### 10. Native Binary Distribution (`scripts/build_binary.py`, `.github/workflows/release-binaries.yml`, `docs/NATIVE_BINARIES.md`)
- Adds single-file PyInstaller packaging, SHA-256 checksum verification, smoke tests, and cross-platform CI binary build workflows alongside full documentation.
