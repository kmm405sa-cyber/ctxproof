# Starter Issues & Contributor Specifications — `ctxproof`

Curated contributor-friendly work items aligned with [CONTRIBUTING.md](../../CONTRIBUTING.md). All core contributions must preserve **zero mandatory runtime dependencies** (Python 3.11+ standard library + local `git`), **offline execution**, **deterministic outputs**, and **secret safety**.

Before opening a PR, run:

```bash
python -m compileall -q ctxproof tests scripts
python -m unittest discover -s tests -t . -v
python -m ctxproof check --fail-on error --color never
```

---

## 1. Language Parsers (`ctxproof-lexer-v1` Extensions)

### Issue S1: Add syntax-aware lexer support for Kotlin (`.kt`, `.kts`) and Swift (`.swift`)
- **Area:** Multi-language lexers (`ctxproof/lang_parsers.py`, `ctxproof/languages.py`)
- **Difficulty:** Good First Issue / Medium
- **Background:** Kotlin and Swift are currently registered at `line-pattern` level in `ctxproof/languages.py`, using regex line patterns in `ctxproof/rules/documentation.py` for symbol extraction. Upgrading them to `ctxproof-lexer-v1` brings comment/string masking, import extraction, and empty-`catch` detection.
- **Scope:**
  1. Add `.kt`, `.kts` (`kotlin`) and `.swift` (`swift`) to `EXT_TO_LANGUAGE` and `_LANG_LIMITATIONS` in `ctxproof/lang_parsers.py`.
  2. Handle nested `/* /* */ */` block comments (both Kotlin and Swift support nested block comments), raw/multiline `"""..."""` strings, and `//` line comments in `lex_source()`.
  3. Extract `import` declarations and `fun`/`class`/`interface`/`object`/`struct`/`protocol`/`enum` symbols in `_extract_imports()` and `_extract_symbols()`.
  4. Update `ctxproof/languages.py` capability metadata and `tests/test_lang_parsers.py` with positive and comment-masked negative cases.
- **Acceptance Criteria:**
  - `analyze_syntax("App.kt", ...)` and `analyze_syntax("App.swift", ...)` strip nested comments without altering line counts (`len(src.splitlines()) == len(res.code_only_text.splitlines())`).
  - `SEC001`/`SEC002` stay silent on calls inside Kotlin/Swift comments or raw strings.
  - All existing `unittest` tests continue passing under `python -I`.

### Issue S2: Extract `<script>` / `<script setup>` blocks in Vue (`.vue`) and Svelte (`.svelte`)
- **Area:** Multi-language lexers & import graph (`ctxproof/lang_parsers.py`, `ctxproof/depgraph.py`)
- **Difficulty:** Medium
- **Background:** `.vue` and `.svelte` currently fall under `line-pattern` only. Delegating their `<script>` block contents (respecting `lang="ts"` when present) to the existing `javascript` / `typescript` lexer preserves accurate line numbers while eliminating HTML-comment false positives.
- **Scope:**
  1. Parse `<script ...>...</script>` spans cleanly with exact line-offset preservation.
  2. Route extracted script tokens through JS/TS symbol, import, and empty-`catch` checks.
  3. Add fixture tests in `tests/test_lang_parsers.py` and `tests/test_analyzers.py`.
- **Acceptance Criteria:**
  - Line numbers in `SyntaxAnalysisResult` match the original `.vue`/`.svelte` file lines.
  - No regex backtracking or external HTML parser dependencies added.

### Issue S3: Add Scala (`.scala`) and Dart (`.dart`) `ctxproof-lexer-v1` tokenizers
- **Area:** Multi-language lexers (`ctxproof/lang_parsers.py`, `ctxproof/languages.py`)
- **Difficulty:** Good First Issue / Medium
- **Scope:** Add lexer rules for Scala nested `/* /* */ */` comments, triple-quoted strings, `import`/`def`/`class`/`trait`/`object`, and Dart `import`/`class`/`mixin`/`enum` plus raw strings (`r'...'`, `r"..."`). Document explicit limitations in `_LANG_LIMITATIONS`.
- **Acceptance Criteria:**
  - Both languages appear in `parser_capability_matrix()` with accurate limitations.
  - Positive declaration/import tests and negative comment-immune tests pass.

---

## 2. SARIF 2.1.0 Enrichments

### Issue S4: Add per-rule `helpUri` links and rule tags in SARIF 2.1.0 descriptors
- **Area:** Reporting (`ctxproof/render.py`, `tests/test_render.py`, `tests/test_render_v2.py`)
- **Difficulty:** Good First Issue
- **Background:** `_sarif_rules()` in `ctxproof/render.py` emits all 29 rule descriptors sorted by ID. Adding deterministic `helpUri` anchors and `properties.tags` improves integration with GitHub Code Scanning and IDE SARIF viewers.
- **Scope:**
  1. Add deterministic `helpUri` pointing to the rule anchor in repository docs (`docs/REPORT.md#...` under `_INFORMATION_URI`).
  2. Add structured `properties.tags` derived from `rule.category` and `rule.confidence` (for example `["security", "ctxproof", "confidence/high"]`).
  3. Verify SARIF output validates cleanly against SARIF 2.1.0 and keeps secret-safety invariants intact.
- **Acceptance Criteria:**
  - Every descriptor in `runs[0].tool.driver.rules` has a valid `helpUri` and deterministic tag list.
  - `tests/test_render.py` and `tests/test_render_v2.py` verify deterministic byte output.

### Issue S5: Emit SARIF `relatedLocations` for cross-file drift findings (`DOC002`, `DOC005`, `DEP001`)
- **Area:** Reporting & data model (`ctxproof/model.py`, `ctxproof/render.py`)
- **Difficulty:** Medium
- **Background:** Cross-file findings like `DOC005` (doc linking to deleted file) and `DEP001` (lockfile changed without manifest) reference a primary location plus a related repository artifact. Surfacing optional `relatedLocations` in SARIF helps reviewers jump directly between the doc/lockfile and the changed target.
- **Scope:**
  1. Add an optional, backward-compatible metadata field on `Finding` (defaulting cleanly so existing `to_dict()` and `report-v2.schema.json` remain additive/valid).
  2. Populate `relatedLocations` in `render_sarif()` using `quote(clean_inline(path), safe="/")` — never emitting empty URIs or absolute host paths.
  3. Verify `schemas/report-v2.schema.json` compatibility and add tests in `tests/test_render_v2.py`.
- **Acceptance Criteria:**
  - Findings without related paths omit `relatedLocations` cleanly.
  - No `report-v2.schema.json` schema breakage occurs.

---

## 3. IDE & Workflow Snippets

### Issue S6: Add reusable VS Code `tasks.json` and MCP client configuration examples
- **Area:** Examples & editor ergonomics (`examples/`, `docs/MCP.md`)
- **Difficulty:** Good First Issue
- **Background:** Teams adopting `ctxproof` locally often configure editor problem matchers and stdio MCP clients repeatedly.
- **Scope:**
  1. Add `examples/vscode-tasks.json` running `ctxproof check --color never` (read-only) with a `problemMatcher` for `ERROR`/`WARN`/`INFO` output.
  2. Add `examples/mcp-client.json` demonstrating `-C ${workspaceFolder}` before `mcp` with optional `--policy` and `--trust-store` flags.
  3. Keep `scripts/check_links.py` passing with zero broken relative links.
- **Acceptance Criteria:**
  - JSON files parse strictly with `json.loads`.
  - No commands in the example task trigger `--run-checks` implicitly.

### Issue S7: Expand `ctxproof completions` subcommand and flag coverage
- **Area:** CLI completions (`ctxproof/cli.py`, `tests/test_cli_v2.py`)
- **Difficulty:** Good First Issue / Medium
- **Background:** `_cmd_completions` in `ctxproof/cli.py` currently generates top-level subcommand completions for `bash`, `zsh`, and `powershell`. Adding subcommand-aware completions for `evidence`, `policy`, `agent`, and common flags (`--profile`, `--format`, `--fail-on`, `--policy`, `--trust-store`) improves CLI ergonomics while keeping completions static and offline.
- **Scope:**
  1. Generate static completion blocks for subcommands and documented flags in `bash`, `zsh`, and `powershell`.
  2. Keep completion generation pure string output (zero subprocess or dynamic repo calls).
  3. Add assertions in `tests/test_cli_v2.py` verifying every documented subcommand and completion shell output.
- **Acceptance Criteria:**
  - `ctxproof completions bash|zsh|powershell` exits `0` and produces syntactically clean completion scripts.

---

## 4. Benchmark & Regression Suites

### Issue S8: Add polyglot lexer and budget-cap scenarios to `scripts/benchmark.py`
- **Area:** Benchmarking (`scripts/benchmark.py`, `tests/test_benchmark.py`)
- **Difficulty:** Good First Issue / Medium
- **Background:** `scripts/benchmark.py` currently creates Python-heavy disposable repos (`small`, `medium`, `large`, `heavy_ast_binary`). Adding a polyglot scenario across the 16-language parser matrix and a budget-cap scenario verifies `ctxproof-lexer-v1` scaling and `coverage_complete: false` handling under resource caps.
- **Scope:**
  1. Add a `polyglot_lexers` scenario generating representative files across JS, TS, Go, Rust, Java, C++, C#, Lua, Luau, and SQL.
  2. Add a `budget_cap` scenario verifying clean `limit_events` tracking without unbounded memory spikes.
  3. Keep `tests/test_benchmark.py` passing with deterministic, reproducible temporary repos.
- **Acceptance Criteria:**
  - `python scripts/benchmark.py --json-out <tmp>` completes cleanly and records `coverage_complete` accurately.

### Issue S9: Add adversarial false-positive regression fixtures for `AST003`, `AST004`, and `TST004`
- **Area:** Rule precision tests (`tests/test_analyzers.py`, `tests/test_python_ast.py`)
- **Difficulty:** Good First Issue
- **Background:** Rule precision depends as much on negative tests (safe patterns that must stay silent) as positive detections.
- **Scope:**
  1. Add test cases verifying `AST003` does not trigger on logged/re-raised exceptions, specific exception types (`except ValueError: pass`), or commented `catch` blocks.
  2. Add test cases verifying `AST004` handles `if/else` branches and `try/finally` blocks accurately without false dead-code alerts.
  3. Add test cases verifying `TST004` allows parameterized helper tests, `pytest.raises`, and non-trivial `assert` helpers while catching tautologies.
- **Acceptance Criteria:**
  - All new positive and negative subtests pass under `python -I -m unittest discover -s tests -t .`.
