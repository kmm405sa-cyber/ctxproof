# Architecture

This document describes the `ctxproof` v2.3.1 architecture on `main` (`v2.3.1`). It documents implemented modules, bounded pipelines, opt-in write guards, and honest capability reporting across the codebase.

![ctxproof architecture: git diff inputs, bounded context and rules pipeline, trusted policies, agent claims, signed evidence manifests, risk assessment, and report outputs](../assets/architecture.png)

## Design principles

1. **Offline and local-first.** No module calls the network. Core analysis depends only on the Python 3.11+ standard library and a local `git` executable (`cryptography>=42.0` is strictly optional for `[signing]`, and optional `tree_sitter` bindings are probed safely without altering offline behavior).
2. **Deterministic evidence.** Findings, ordering, fingerprints, risk scores, agent verification states, and reproducible evidence digests are functions of repository, policy, and contract state. No timestamps enter deterministic comparisons unless supplied explicitly by the caller (marked `timestamp_trusted: false`).
3. **Read-only by default, fail-closed execution.** Verification observes the repository. Contract command execution runs only with `--run-checks` (permitted by active `--policy`), using allowlisted environments, secret stripping, process-tree timeouts, redacted capture, and optional OS isolation (`--require-sandbox` fails closed when unavailable).
4. **Untrusted input and archives are bounded data.** Paths, diffs, docs, Markdown, HTML, XML, JSON, `.ctxproof.toml`, contracts, and `.zip` verification bundles are bounded by [budgets.py](../ctxproof/budgets.py) and [archives.py](../ctxproof/archives.py), parsed safely (XXE-blocked XML and depth-limited JSON), and sanitized at render boundaries.
5. **Additive compatibility.** Existing v1/v2.0/v2.1 commands, rule IDs, config keys, evidence verification, and exit codes remain valid. Evidence schema `2` adds normalized `verification_state`, syntax-aware capability metadata, and portable `ctxproof-bundle-v1` offline archives while preserving schema `1` verification compatibility.
6. **Honest capability reporting.** [languages.py](../ctxproof/languages.py), [analyzers.py](../ctxproof/analyzers.py), and [lang_parsers.py](../ctxproof/lang_parsers.py) record the actual analysis level (`ast-aware`, `syntax-aware`, `text-based`, `documentation-links`, or `unsupported`) and documented per-language limitations; unsupported checks fail closed or report `UNVERIFIABLE` / `INCONCLUSIVE`.

## Package map

| Module | Responsibility & v2.3.1 Status |
|---|---|
| `ctxproof/__init__.py` | Package version metadata (`2.3.1`) |
| [ctxproof/cli.py](../ctxproof/cli.py) | Argument parser, command dispatch (`check`, `map`, `context`, `rot`, `instructions`, `docs`, `format`, `hook`, `policy`, `agent`, `evidence`, `mcp`, `completions`), exit codes `0`/`1`/`2` |
| [ctxproof/config.py](../ctxproof/config.py) | Strict schema 1/2 TOML config, profiles, suppressions, digest, and environment precedence |
| [ctxproof/profiles.py](../ctxproof/profiles.py) | Named rule subsets (`default`, `strict`, `security`, `lightweight`) and threshold resolution |
| [ctxproof/policy.py](../ctxproof/policy.py) | External trusted operator policy engine (`--policy PATH`), `extends` inheritance with non-weakening conflict rejection (`_merge_policies`), package/source allowlists/blocklists, and detached Ed25519 policy signature verification |
| [ctxproof/catalog.py](../ctxproof/catalog.py) | Single source of truth for all **29 rules** (`SP001`–`REPO001`, adding `ROT001`–`ROT004`), severity, category, confidence, summary, and fix |
| [ctxproof/budgets.py](../ctxproof/budgets.py) | Centralized `ResourceBudget`, iterative JSON depth / XXE-blocked XML parsers, `coverage_complete` tracking |
| [ctxproof/paths.py](../ctxproof/paths.py) | Traversal guards, `O_NOFOLLOW`/`S_ISREG` TOCTOU checks, UNC/DOS device/junction guards, case/Unicode NFC collision checks |
| [ctxproof/textsafe.py](../ctxproof/textsafe.py) | Terminal/markup-safe single-line normalization (`clean_inline`) |
| [ctxproof/gitio.py](../ctxproof/gitio.py) | Isolated Git wrapper (`GIT_CONFIG_GLOBAL=devnull`, `core.fsmonitor=false`, `protocol.file.allow=never`), bare-repo & submodule inspection |
| [ctxproof/diffparse.py](../ctxproof/diffparse.py) | Unified diff parser (`--unified=0`, renames, binary markers, quoted paths) |
| [ctxproof/context.py](../ctxproof/context.py) | Shared lazy repository snapshot, bounded reads, and cached Python AST summary |
| [ctxproof/cache.py](../ctxproof/cache.py) | Out-of-repo content-addressed incremental cache with SHA-256 integrity verification (`--no-cache`) |
| [ctxproof/model.py](../ctxproof/model.py) | Immutable findings, change sets, reports, fingerprints, scoring, and JSON schema 2 |
| [ctxproof/assessment.py](../ctxproof/assessment.py) | Multi-dimension risk methodology (`ctxproof-risk-v1`) |
| [ctxproof/scanner.py](../ctxproof/scanner.py) | Scan orchestration, baseline exclusion, per-rule error isolation (`rules_failed`), sensitive-path flagging, policy & suppressions |
| [ctxproof/suppressions.py](../ctxproof/suppressions.py) | Baseline load/write and config/baseline suppression application |
| [ctxproof/rules/](../ctxproof/rules/__init__.py) | 29 deterministic rules across 8 modules (`security`, `security_extra`, `documentation`, `rot`, `tests`, `python_ast`, `hygiene`, `risk`) |
| [ctxproof/astpy.py](../ctxproof/astpy.py) | Python `ast` engine: security hits with alias resolution, signatures, API compatibility, imports, mutable defaults, intraprocedural taint (`python_dataflow_hits`), silent exception handlers, unreachable statements, weak test assertions |
| [ctxproof/treesitter_engine.py](../ctxproof/treesitter_engine.py) | Optional multi-language Tree-sitter CST discovery & bounded traversal adapters (`ctxproof[parsers]`) across 14 language packages with deterministic fallback |
| [ctxproof/symbol_map.py](../ctxproof/symbol_map.py) | Cached multi-language Repository Symbol Map (`ctxproof map`), qualified names, signatures, imports, reverse dependents, and token-bounded queries |
| [ctxproof/token_opt.py](../ctxproof/token_opt.py) | Deterministic Token Optimization Engine (`ctxproof context` / `pack`) ranking findings, hunks, symbols, impact, docs, and contract status under budget with exact UTF-8 byte tracking, `chars-per-4` / `code-aware` heuristics, and optional `ctxproof[tokens]` (`tiktoken` BPE) counting |
| [ctxproof/context_rot.py](../ctxproof/context_rot.py) | Context rot engine (`ctxproof rot` & `ROT001`–`ROT004`) flagging stale paths, removed symbols, arity mismatches, script/version drift, and contradictory directives |
| [ctxproof/instructions.py](../ctxproof/instructions.py) | Agent Instructions Validator (`ctxproof instructions`) scanning `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, and `.claude/settings*.json` (`INS001`–`INS006`) |
| [ctxproof/hooks.py](../ctxproof/hooks.py) | Loop-safe passive Claude Code `Stop` hook evaluator and snippet installer (`ctxproof hook claude-stop` / `install-claude`) |
| [ctxproof/nl_claims.py](../ctxproof/nl_claims.py) | Offline deterministic natural-language claim extractor & verifier (`agent verify --text`, `agent extract-contract`) marking subjective claims `UNVERIFIABLE` |
| [ctxproof/doc_repair.py](../ctxproof/doc_repair.py) | Preview-first (`--dry-run` / opt-in `--apply`) Markdown broken-link and 1-to-1 symbol rename repair (`ctxproof docs repair`) |
| [ctxproof/diff_format.py](../ctxproof/diff_format.py) | Diff-scoped formatting engine (`ctxproof format`) normalizing changed lines only (`builtin` offline mode + policy-gated `--allow-tools`) |
| [ctxproof/lang_parsers.py](../ctxproof/lang_parsers.py) | Zero-dependency lexical tokenizers (`MAX_LEXER_CHARS = 512_000`) for 16 language identifiers, comment/string masking preserving line numbers, declaration/import/API extraction, empty catch & tautological assertion detection, optional `tree_sitter` probe |
| [ctxproof/analyzers.py](../ctxproof/analyzers.py), [ctxproof/languages.py](../ctxproof/languages.py) | Language capability registry and multi-tier analyzer dispatch (`ast-aware`, `syntax-aware`, `text-based`, `documentation-links`, `unsupported`) |
| [ctxproof/depgraph.py](../ctxproof/depgraph.py) | Bounded deterministic import graph, reverse-import impact analysis, and DOT/JSON export |
| [ctxproof/execsec.py](../ctxproof/execsec.py) | Execution security (`shell=False`, env allowlist, secret redaction, process-tree kill, Linux `bwrap`/`firejail`, `restricted-direct`; Stage C target adds Windows Job Objects `resource-bounded`, POSIX `setrlimit`, optional `podman`/`sandbox-exec`) |
| [ctxproof/test_evidence.py](../ctxproof/test_evidence.py) | Structured test evidence collectors (`JUnit XML`, `TAP`, `unittest`, `pytest`) with duplicate/conflicting case detection, attribute/arithmetic mismatch checks, empty/stale/contradictory detection |
| [ctxproof/agent.py](../ctxproof/agent.py) | Schema 1/2 contracts, 15 deterministic claim kinds, `[scope]`, 7 normalized `VERIFICATION_STATES`, provenance/limitations/remediation fields |
| [ctxproof/signing.py](../ctxproof/signing.py) | Optional Ed25519 keygen, manifest & policy signing/verification, strict canonical JSON (`allow_nan=False`), full SPKI key fingerprints, trust stores, rotation, revocation |
| [ctxproof/archives.py](../ctxproof/archives.py) | Safe `.zip` archive validation/extraction (zip-slip, symlinks, duplicates, streaming size & ratio bomb guards) and `ctxproof-bundle-v1` offline verification bundles |
| [ctxproof/evidence.py](../ctxproof/evidence.py) | Evidence schema 2 state binding (`tree`, `submodules`, `reproducible_digest`, nonces), contradictory block checks, v1/v2 verification, bundle export/verify wrappers |
| [ctxproof/mcp.py](../ctxproof/mcp.py) | Hardened read-only MCP stdio server serving **14 read-only tools** |
| [ctxproof/render.py](../ctxproof/render.py) | Text, JSON, Markdown, SARIF 2.1.0, HTML, and JUnit XML renderers |
| [ctxproof/mdlinks.py](../ctxproof/mdlinks.py) | Markdown link extraction outside code fences/spans and relative resolution |

## Change verification pipeline

```text
   config + env + CLI/profile + external --policy PATH (with extends & Ed25519 sig)
                      |
                      v
  git diff (isolated env) --> diffparse + budgets --> ChangeSet
  ls-files / submodules   -->                        |
                                                     v
                                      Context (lazy, S_ISREG, cache)
                                                     |
                     +-------------------------------+-------------------------------+
                     |                               |                               |
                     v                               v                               v
           29 isolated rules               lang_parsers + astpy              bounded import
        (AST + lexer + patterns)           & coverage budget                 graph / impact
                     |                               |                               |
                     +---------------+---------------+-------------------------------+
                                     v
                        suppressions + baseline + policy + risk
                                     |
                                     v
                              Report (model.py, schema 2)
                                     |
             +-----------------------+-----------------------+
             |                       |                       |
             v                       v                       v
         renderers          agent + execsec +          evidence v2 +
     (text/json/md/sarif    test_evidence (7 states,   Ed25519 signing +
      html/junit)           15 claims, dup/conflict)   ctxproof-bundle-v1
                                    |                       |
                                    +-----------+-----------+
                                                |
                                                v
                                      CLI exit code 0/1/2
```

### Multi-language lexical analysis & Python AST / dataflow

- **Lexical tokenizers ([lang_parsers.py](../ctxproof/lang_parsers.py)):** Deterministic standard-library tokenizers (`lex_source`, `strip_comments`, `analyze_syntax`) cover `python`, `javascript`, `typescript`, `go`, `rust`, `java`, `c`, `cpp`, `csharp`, `ruby`, `php`, `bash`, `powershell`, `lua`, `luau`, and `sql` up to `MAX_LEXER_CHARS = 512_000`. Comment and string spans are masked to spaces while preserving exact 1-based line numbers, handling JS/TS regex-literal vs division disambiguation, Rust nested `/* /* */ */` comments and lifetimes/raw strings, Lua/Luau long brackets (`[=[...]=]`), PowerShell `<# ... #>`, and SQL comments.
- **Rule integration:** [security_extra.py](../ctxproof/rules/security_extra.py) strips comments on supported non-Python files before matching `SEC001`/`SEC002` patterns; [tests.py](../ctxproof/rules/tests.py) (`TST004`) and [python_ast.py](../ctxproof/rules/python_ast.py) (`AST003`) inspect lexed tokens for tautological assertions and empty catch handlers outside Python.
- **Python AST & intraprocedural dataflow ([astpy.py](../ctxproof/astpy.py)):** Adds `silent_exception_handlers` (`AST003`), `unreachable_statements` (`AST004`), `weak_test_assertions` (`TST004`), and `python_dataflow_hits` (intraprocedural taint tracking from function parameters, `input`, `os.getenv`, `os.environ`, `sys.argv`, and `request.*` into `eval`/`exec`/`os.system`/`os.popen`/`subprocess(..., shell=True)` and SQL `.execute(...)` f-strings/concatenations; explicitly documented as an intraprocedural heuristic).
- **Optional `tree_sitter` hook:** `tree_sitter_available()` checks runtime presence via `importlib.util.find_spec("tree_sitter")` without importing or adding runtime dependencies. `analyzers.py` reports actual capability levels (`ast-aware`, `syntax-aware`, `text-based`, `documentation-links`, `unsupported`).

### Agent verification states & structured test integrity

- **Verification states ([agent.py](../ctxproof/agent.py)):** Adds `VERIFICATION_STATES = ("VERIFIED", "PARTIALLY_VERIFIED", "FAILED", "INCONCLUSIVE", "UNVERIFIABLE", "POLICY_VIOLATION", "NOT_APPLICABLE")` alongside backward-compatible `verdict` (`verified` / `failed` / `unverified`) and `ClaimResult` fields (`state`, `evidence_source`, `confidence_limitations`, `remediation`). `VerificationResult.effective_state` preserves `FAILED` for refuted required claims, distinguishes `UNVERIFIABLE` (missing extractor/tooling) from `INCONCLUSIVE` on required unverified claims, and surfaces `PARTIALLY_VERIFIED` when optional claims fail or remain unverified.
- **Duplicate, conflicting & fabricated test report detection ([test_evidence.py](../ctxproof/test_evidence.py)):** `parse_junit_xml_report` and `parse_tap_report` track `duplicate_cases`, `conflicting_cases` (same test name with divergent outcomes), and `attribute_mismatch` (`<testsuite>` attribute totals vs `<testcase>` elements or TAP `1..N` plan vs case lines). `run_and_collect_test_evidence` marks `count_mismatch` when `passed + failed + errors + skipped > discovered` or `passed + failed + errors != executed`, plus `empty_suite`, `stale_report`, `malformed_report`, and exit-0 `contradictory` flags.

### Policy inheritance (`extends`) & Ed25519 policy signatures

- **Inheritance ([policy.py](../ctxproof/policy.py)):** Policies may declare `extends = "parent.toml"` up to `_MAX_INHERITANCE_DEPTH = 4` with cycle detection (`_seen`) and outside-repo containment (`ensure_policy_outside_repo`). `_merge_policies` enforces monotonic non-weakening inheritance: child policies fail closed (`PolicyError`) if they relax `fail_on` or `min_confidence`, disable inherited boolean protections (`require_sandbox`, `require_signature`, `require_policy_signature`, `require_complete_coverage`, `require_fresh_evidence`, `require_structured_tests`, `block_config_weakening`), enable `allow_execution` when locked false by a parent, raise `max_files`/`max_lines`/`max_risk_score`, lower `min_tests`, or widen `allowed_paths`, `allowed_commands`, or `allowed_package_sources`.
- **Supply-chain & claim rules:** Policies also support `blocked_packages`, `allowed_package_sources`, and `required_claims`.
- **Policy signatures ([signing.py](../ctxproof/signing.py)):** Detached `.sig.json` envelopes sign SHA-256 policy bytes under `POLICY_SIGNATURE_DOMAIN = b"ctxproof-policy-signature-v1\0"`. `load_policy(..., require_signature=...)` or `require_policy_signature = true` enforces trusted verification against an operator `--trust-store` or `--public-key`.

### Safe archives & offline `ctxproof-bundle-v1` bundles

- **Archive guards ([archives.py](../ctxproof/archives.py)):** `validate_zip_archive` and `safe_extract_zip` guard against zip-slip (`has_unsafe_path_shape`, `\`, leading `/`, `..`, realpath `os.path.commonpath` checks), embedded symlinks (`stat.S_IFLNK`), duplicate member paths, entry limits (`256`), header and streaming decompressed byte caps (`8 MiB` per entry, `32 MiB` total—protecting against spoofed headers), and compression-ratio bombs (`> 100.0x` above `65_536` bytes).
- **Offline verification bundles:** `create_verification_bundle` and `export_evidence_bundle` write deterministic `ctxproof-bundle-v1` `.zip` archives (`_REPRODUCIBLE_ZIP_DT = (2020, 1, 1, 0, 0, 0)`) containing `bundle.json` (SHA-256 index), `manifest.json`, and optional `manifest.json.sig.json`, `report.json`, `contract.toml`, and `policy.toml`. `verify_verification_bundle` checks archive structure, SHA-256 checksums, `manifest.json` integrity and `reproducible_digest`, and optional Ed25519 signatures using **only** caller-supplied `trust_store` or `public_key_pem`—never auto-loading trust stores from inside untrusted bundles.

### Cross-platform execution isolation (`execsec.py`)

- **Implemented in [execsec.py](../ctxproof/execsec.py):** All `--run-checks` executions enforce `shell=False`, `DEFAULT_ENV_ALLOWLIST` + `_SECRET_ENV_KEY_RE` stripping, `redact_secrets` over 512 KiB temp-spooled output, process-tree termination on timeout, Linux `bwrap` and `firejail` namespace probes (`isolated`), optional rootless `podman` and macOS `sandbox-exec` probes (`isolated`), Windows Job Objects (`windows-job-object`, explicitly labeled `resource-bounded`, never advertised as an OS filesystem/network sandbox), optional POSIX `resource.setrlimit` CPU/memory bounds, `restricted-direct` fallback, and fail-closed `--require-sandbox`.

### Read-only MCP server boundary (`mcp.py`)

- **Implemented in [mcp.py](../ctxproof/mcp.py):** Bounded newline-delimited JSON-RPC 2.0 over stdio (`1 MiB` line limit, JSON depth `64`, string length/control-char bounds, `notifications/cancelled`, secret redaction across tool/JSON-RPC errors, optional `--policy` / `--trust-store`), serving **14 read-only tools** (`ctxproof_check`, `ctxproof_verify_contract`, `ctxproof_symbol_map`, `ctxproof_optimize_context`, `ctxproof_context_rot`, `ctxproof_validate_instructions`, `ctxproof_verify_nl_claims`, `ctxproof_impact`, `ctxproof_evidence_status`, `ctxproof_policy_status`, `ctxproof_sandbox_status`, `ctxproof_list_rules`, `ctxproof_explain_rule`, `ctxproof_languages`), all marking `readOnlyHint: true`, `destructiveHint: false`, `additionalProperties: false`, zero file writes, and zero command execution.

## Output invariants & determinism

- Every renderer consumes the same `Report`; none recomputes rule logic.
- `clean_inline` strips C0/C1, format (`Cf`), and surrogate (`Cs`) characters; Markdown escapes HTML/table pipes (`_md_table_code`); HTML escapes all dynamic values with no scripts/external resources; JUnit uses `ElementTree` with XML-invalid characters stripped; SARIF quotes artifact URIs and embeds all 29 catalog descriptors.
- Ordering is deterministic across rules, findings, graph nodes/edges, canonical JSON (`allow_nan=False`), baselines, and `ctxproof-bundle-v1` zip timestamps.

## Extension points & roadmap references

- **Rules:** Register `RuleDef` in [catalog.py](../ctxproof/catalog.py), implement under `ctxproof/rules/`, register in `_registry()`, and update tests/docs.
- **Languages:** Update [lang_parsers.py](../ctxproof/lang_parsers.py) and [languages.py](../ctxproof/languages.py) without overstating capability level.
- **VS Code integration:** Specified as a standalone roadmap in [VSCODE_ROADMAP.md](VSCODE_ROADMAP.md) rather than shipping an untested stub.
- **Remaining non-goals / deferred:** Interprocedural whole-program taint/pointer analysis, online CVE databases, cloud sync, telemetry, and implicit execution of repository code.
