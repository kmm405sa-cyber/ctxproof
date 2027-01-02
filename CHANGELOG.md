# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.3.1] - 2027-01-02

Model-agnostic exact UTF-8 byte accounting, optional exact `tiktoken` BPE
tokenization (`ctxproof[tokens]`), calibrated `code-aware` heuristic, and
reproducible independent benchmarks across five pinned external open-source
repositories.

### Added

- **Multi-tokenizer & exact byte tracking in `ctxproof/token_opt.py`, `ctxproof/cli.py`, and `ctxproof/mcp.py`:**
  - Every `optimize_context` / `ctxproof context` (`pack`) / `ctxproof_optimize_context`
    run now reports exact UTF-8 byte and character metrics (`baseline_bytes`,
    `optimized_bytes`, `saved_bytes`, `byte_reduction_percent`, `baseline_chars`,
    `optimized_chars`, `saved_chars`) plus a clear cross-model variance notice
    (`estimator_note`).
  - Added `--tokenizer` (`auto`, `chars-per-4`, `code-aware`, `o200k_base`,
    `cl100k_base`, `p50k_base`) on CLI and MCP schemas, plus `doctor --json`
    tokenizer capability discovery (`available_tokenizers()`).
  - Added optional `ctxproof[tokens]` extra (`tiktoken>=0.7`) in `pyproject.toml`
    while keeping core `dependencies = []` unchanged. `--tokenizer auto` checks
    for local `tiktoken` + cached vocabularies without making network requests.
- **Independent external OSS benchmark harness (`scripts/benchmark_independent.py`, `docs/engineering/INDEPENDENT_BENCHMARKS.md`):**
  - Benchmarked `scan` (cold vs warm cache + `tracemalloc` peak heap),
    `build_symbol_map`, `detect_context_rot`, `validate_instructions`, and
    `optimize_context` against five pinned external repositories (`pallets/click`,
    `psf/requests`, `go-chi/chi`, `sindresorhus/ky`, and `BurntSushi/ripgrep` —
    `824` tracked files, `207` changed files, `5,361` indexed symbols), recording
    `92.97%`–`98.59%` byte reduction (`96.64%` mean) and `92.55%`–`98.34%` exact
    `o200k_base` BPE reduction (`95.98%` mean), plus `1.43x`–`7.39x` scan cache
    speedups and empirical cross-model tokenizer divergence (`1.597x` on
    multilingual UTF-8 text).

### Fixed

- Refined `SP001`/`SP003` credential identifier matching (`ctxproof/rules/security.py`)
  to split camelCase/snake_case sub-words cleanly so tokenizer metadata variables
  (`tokenizer`, `default_tokenizer`, `tokens`, `token_mode`) no longer trigger false
  positives while preserving credential detections (`authToken`, `api_token`, etc.).
- Updated CycloneDX 1.5 SBOM generation (`scripts/generate_sbom.py`) to record
  optional `[parsers]`/`[treesitter]` and `[tokens]` components cleanly alongside
  `[signing]` while preserving `"ctxproof:runtime_dependencies": "0"`.
- Synchronized repository description and release documentation references (`29` rules
  including `ROT001`–`ROT004`).

---

## [2.3.0] - 2027-01-02

Repository symbol indexing, token-budget context optimization, context rot
detection (`ROT001`–`ROT004`), optional multi-language Tree-sitter adapters,
agent instruction auditing, Claude Code Stop hook integration, offline
natural-language claim verification, dry-run-first documentation repair and
diff-scoped formatting, expanded MCP read-only tools (`14` total), and
standalone native binary build tooling.

### Added

- **Optional multi-language Tree-sitter engine (`ctxproof/treesitter_engine.py`):**
  Added dynamic runtime discovery and bounded iterative CST traversal for optional
  `tree_sitter >= 0.22` grammar packages across 14 languages while keeping core
  `dependencies = []` and falling back cleanly to `python-stdlib-ast` and
  `ctxproof-lexer-v1`. Fixed Python `analyze_syntax` mapping and Rust keyword
  method name extraction (`pub fn new`) in `ctxproof/lang_parsers.py`.
- **Repository symbol map (`ctxproof/symbol_map.py`, `ctxproof map`):**
  Builds a deterministically ordered, budget-bounded, out-of-repo cached index of
  definitions, qualified names (`Parent.method`), signatures, visibility, imports,
  and reverse dependents (`depgraph.py`), filterable by `--symbol`, `--path`,
  `--limit`, and `--budget`.
- **Token optimization engine (`ctxproof/token_opt.py`, `ctxproof context` / `pack`):**
  Packs active findings, compact diff hunks, affected symbol signatures, impact
  dependents, docs, and contract status within a strict deterministic `--budget`
  (`chars-per-4` offline estimate), tracking savings and omitted items with secret
  redaction.
- **Context rot detection (`ctxproof/context_rot.py`, `ctxproof/rules/rot.py`, `ctxproof rot`):**
  Added 4 deterministic rules (`ROT001`–`ROT004`, expanding catalog to `29` rules)
  detecting stale repository path references, removed/renamed symbols and signature
  arity mismatches, removed manifest script / version pin drift, and contradictory
  tool directives across docs and instructions.
- **Agent instructions validator (`ctxproof/instructions.py`, `ctxproof instructions`):**
  Audits discovered agent instruction and settings files (`AGENTS.md`, `CLAUDE.md`,
  `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`,
  `.claude/settings*.json`) for leaked secrets (`INS001`), dangerous/bypass shell
  directives (`INS002`), stale file paths (`INS003`), unknown `ctxproof` flags or
  scripts (`INS004`), cross-file contradictions (`INS005`), and token bloat (`INS006`).
- **Claude Code Stop hook (`ctxproof/hooks.py`, `ctxproof hook claude-stop` / `install-claude`):**
  Added passive, secret-redacted Claude Code `Stop` hook evaluation with
  session-scoped infinite-loop protection (`--max-blocks`), plus preview-by-default
  hook config installation (`examples/agents/claude-hooks.json`).
- **Natural-language claim verification (`ctxproof/nl_claims.py`, `ctxproof agent verify --text`, `agent extract-contract`):**
  Deterministically extracts verifiable claims from prose/Markdown task summaries
  without network calls or external models, marking subjective or unexecuted test
  claims explicitly as `UNVERIFIABLE`.
- **Automatic documentation repair (`ctxproof/doc_repair.py`, `ctxproof docs repair`):**
  Preview-by-default (`--dry-run`) Markdown link repair (renamed targets, anchors,
  queries, unique basename matches) and 1-to-1 symbol rename repair, with explicit
  `--apply` containment checks and CRLF/LF preservation.
- **Diff-scoped formatting (`ctxproof/diff_format.py`, `ctxproof format`):**
  Read-only `--check` / `--dry-run` formatter strictly scoped to added/changed lines
  (with explicit `--apply` opt-in and gated `--allow-tools` policy checks for
  allowlisted external formatters).
- **Expanded MCP server (`ctxproof/mcp.py`):**
  Added 5 read-only MCP tools (`ctxproof_symbol_map`, `ctxproof_optimize_context`,
  `ctxproof_context_rot`, `ctxproof_validate_instructions`, `ctxproof_verify_nl_claims`)
  bringing the server to `14` read-only tools.
- **Native binary packaging (`packaging/pyinstaller_entry.py`, `scripts/build_binary.py`, `.github/workflows/release-binaries.yml`, `docs/NATIVE_BINARIES.md`):**
  Added PyInstaller build automation, SHA-256 verification, smoke tests, and
  cross-OS workflow templates.

## [2.2.0] - 2027-01-02

Multi-language syntax-aware analysis, expanded Python AST quality/flow rules,
7-state verification reporting, verifiable offline `.zip` evidence bundles,
inheritable and signable operator policies, cross-platform execution bounds, and
broadened CI/agent documentation — preserving zero mandatory runtime dependencies
(`dependencies = []`), offline defaults, and MIT licensing.

### Added

- **Lexical syntax-aware analyzers (`ctxproof/lang_parsers.py`, `ctxproof/analyzers.py`):**
  Added zero-dependency deterministic tokenizers (`ctxproof-lexer-v1`) covering 15
  non-Python languages (`javascript`, `typescript`, `go`, `rust`, `java`, `c`,
  `cpp`, `csharp`, `ruby`, `php`, `bash`, `powershell`, `lua`, `luau`, `sql`)
  alongside Python stdlib AST (`16` syntax/AST-analyzed languages total). Extracts
  declarations, signatures, imports, empty catch handlers, and weak assertions from
  code tokens without matching comments or string literals. Added `.luau` and
  `.sql` support in `ctxproof/paths.py` and `ctxproof/languages.py`, plus optional
  `ctxproof[parsers]` (`tree-sitter>=0.22`) runtime detection (`tree_sitter_available`).
- **Three new deterministic rules (`25` rules total, up from `22`):**
  - `AST003` (`warning`, `syntax`): silent bare `except:` or broad
    `except Exception:`/`except BaseException:` pass-only handlers in Python AST,
    and empty JS/TS/Java/C#/C++/PHP `catch {}` blocks.
  - `AST004` (`warning`, `syntax`): unreachable Python statements placed directly
    after `return`, `raise`, `break`, or `continue` in the same block.
  - `TST004` (`warning`, `tests`): tautological constant/self-comparison test
    assertions (`assert True`, `assert x == x`, `assertTrue(True)`, `assertEqual(a, a)`,
    `expect(true).toBe(true)`) and empty `pass`-only `test_*` functions.
- **Extended Python AST analysis (`ctxproof/astpy.py`):** Added intraprocedural
  taint-flow signal helper (`python_dataflow_hits`) and structural diffing helper
  (`diff_python_structures`).
- **7-state verification model & fabrication detection (`ctxproof/agent.py`, `ctxproof/test_evidence.py`, `schemas/evidence-v2.schema.json`):**
  Added normalized `VERIFICATION_STATES` (`VERIFIED`, `PARTIALLY_VERIFIED`, `FAILED`,
  `INCONCLUSIVE`, `UNVERIFIABLE`, `POLICY_VIOLATION`, `NOT_APPLICABLE`) and
  per-claim `state`, `evidence_source`, `confidence_limitations`, and `remediation`
  while preserving top-level `verdict` and claim `status` compatibility.
  Extended `test_evidence.py` to detect duplicate cases, conflicting outcomes for
  the same case name, and attribute/count mismatches in JUnit XML and TAP reports.
- **Safe archives & offline verification bundles (`ctxproof/archives.py`, `ctxproof/evidence.py`):**
  Added `ctxproof-bundle-v1` deterministic `.zip` bundle creation and offline
  verification (`export_evidence_bundle`, `verify_bundle`, `ctxproof evidence bundle`,
  `ctxproof evidence verify-bundle`) with zip-slip path traversal rejection, embedded
  symlink entry rejection, duplicate entry rejection, header/stream decompression
  size caps, and compression-ratio zip-bomb limits.
- **Policy inheritance, dependency controls & signed policies (`ctxproof/policy.py`, `ctxproof/signing.py`, `examples/policies/`):**
  Added external policy inheritance (`extends` with cycle/depth guards and
  non-weakening conflict detection), `blocked_packages`, `allowed_package_sources`,
  `max_risk_score`, `required_claims`, `require_policy_signature`,
  `block_config_weakening`, detached Ed25519 policy signatures (`POLICY_SIGNATURE_DOMAIN`,
  `ctxproof policy sign`), and six domain policy templates under `examples/policies/`.
- **Cross-platform execution isolation, CLI DX, CI & MCP tools (`ctxproof/execsec.py`, `ctxproof/render.py`, `ctxproof/mcp.py`, `ctxproof/cli.py`):**
  Added cross-platform resource limits/sandbox probes (Windows Job Objects, POSIX
  `rlimit`, rootless `podman` & macOS `sandbox-exec` probes, `doctor --sandbox`), `--annotations github`
  workflow annotations, `--debug` and `--non-interactive` CLI options, and three
  new read-only MCP tools (`ctxproof_verify_contract`, `ctxproof_sandbox_status`,
  `ctxproof_policy_status` — `9` read-only MCP tools total).
- **Documentation, integrations & PyPI packaging (`README.md`, `pyproject.toml`, `docs/`):**
  Fixed PyPI README visual rendering with absolute GitHub raw URLs, added
  `parsers` and `all` optional dependency groups, updated `docs/MIGRATION.md`, and
  added `docs/AGENT_INTEGRATIONS.md`, `docs/COMPARISON.md`, `docs/VSCODE_ROADMAP.md`,
  `docs/site/index.html`, and `examples/ci/` templates.

### Security & Fixed

- **Strict canonical JSON (`ctxproof/signing.py`, `ctxproof/evidence.py`):** Enabled
  `allow_nan=False` in `canonical_json_bytes` and `_canonical_json` so non-finite
  floats (`NaN`, `Infinity`, `-Infinity`) fail closed with `SigningError` /
  `ValueError` rather than producing invalid canonical digests or signatures.
- **Full SPKI key fingerprints (`ctxproof/signing.py`):** Added `compute_key_fingerprint`
  returning full `sha256:<64-hex>` SPKI DER digests alongside 16-hex `key_id`.
- **Comment-immune non-Python `SEC001`/`SEC002` checks (`ctxproof/rules/security_extra.py`):**
  Routed non-Python files supported by `lang_parsers` through comment-masked line
  views (`strip_comments`), eliminating false positives inside block comments and
  string literals across JavaScript, TypeScript, Go, Rust, Luau, and sibling languages.
- **Manifest claim/verdict consistency (`ctxproof/evidence.py`):** `_validate_v2_blocks`
  now rejects duplicate claim IDs and contradictory manifests where `verdict` is
  `"verified"` while a required claim status is not `"verified"`.
- **CLI/MCP secret redaction:** Hardened error formatting paths to scrub known
  environment secret literals and credential patterns before emission.

### Compatibility

- Existing v2.0/v2.1 CLI subcommands, `.ctxproof.toml` schema 1/2, `.ctxproof-contract.toml`
  schema 1/2, report JSON schema 2, evidence schema 1/2, and exit codes `0`/`1`/`2`
  remain compatible.
- Behavior updates to note when upgrading from v2.1.0 (detailed in [docs/MIGRATION.md](docs/MIGRATION.md)):
  `extract_symbols_for_path` now returns `capability_level = "syntax-aware"` for
  languages covered by `lang_parsers.py`; new `warning` rules `AST003`, `AST004`,
  and `TST004` run by default (`--profile strict` fails on warnings); and canonical
  JSON helpers reject non-finite floats (`NaN`/`Infinity`).

## [2.1.0] - 2027-01-02

Security, trust, reliability, and global open-source readiness release. Preserves
v2.0.0 CLI compatibility, zero mandatory runtime dependencies (`dependencies = []`),
offline operation, and MIT licensing while adding cryptographic signing (`[signing]`),
external operator policy enforcement, hardened subprocess/filesystem/git/MCP
boundaries, structured test evidence, and expanded AST & supply-chain checks.

### Added

- **Optional Ed25519 evidence signing (`ctxproof[signing]`):** New `ctxproof/signing.py`
  powered by optional PyCA `cryptography>=42.0` (zero custom cryptographic primitives).
  Supports `ctxproof evidence keygen`, `evidence create --sign-key [--detached-sig]`,
  `evidence sign`, `--trust-store`, `--public-key`, `--require-signature`, key IDs,
  key expiration (`not_after`), key rotation (`predecessor_key_id`), key revocation
  (`revoked_keys`), and domain-separated canonical JSON signing (`ctxproof-sig-v1`).
  Fails closed as `unverifiable_no_crypto` when crypto verification is requested
  without the optional extra installed.
- **Evidence Manifest Schema 2 (`schemas/evidence-v2.schema.json`):** Adds repository
  identity hash, git `HEAD^{tree}`, submodule state, active policy & rule digests,
  analyzer versions, resource-budget coverage summary, structured test evidence,
  optional `--nonce` challenge replay binding, caller `--timestamp` (explicitly marked
  `timestamp_trusted: false`), and separated deterministic `reproducible_digest`.
  Preserves schema 1 verification compatibility (`legacy_schema: true`).
- **Trusted operator policy engine (`ctxproof/policy.py`, `ctxproof policy check`):**
  External `--policy PATH` (refused if placed inside the inspected repository) enforces
  required rules, forbidden suppressions/findings, severity/confidence floors, path
  scopes, complete coverage, structured test minimums, fresh evidence, and trusted
  signatures without letting `.ctxproof.toml` or `.ctxproof-contract.toml` weaken them.
- **Centralized execution security & optional sandboxing (`ctxproof/execsec.py`):**
  Env allowlists stripping secret variables, bounded stdout/stderr spooling with
  ANSI/secret redaction and SHA-256 digests, full process-tree termination on timeout,
  prefix allowlists, Linux `bwrap`/`firejail` probes, and fail-closed `--require-sandbox`
  (never falling back silently to `restricted-direct`).
- **Structured test evidence (`ctxproof/test_evidence.py`):** Parses JUnit XML (DTD/XXE
  protected), TAP v12–14, Python `unittest`, and `pytest` output; detects empty test
  suites, stale unchanged reports, missing/malformed reports, and exit-0 commands
  whose structured results contain failures or errors.
- **Expanded agent claims (15 kinds) & schema 2 contracts:** Added `file_removed`,
  `file_unchanged`, `scope_respected` (plus `[scope]` section), `content_changed`,
  `symbol_removed`, `signature_changed`, `api_compatible`, `dependency_changed`, and
  `config_changed`.
- **Resource budgets (`ctxproof/budgets.py`) & incremental cache (`ctxproof/cache.py`):**
  Enforces per-file, total bytes, file count, JSON nesting depth, XML DTD/element/depth,
  AST line/node, dependency-graph, and MCP message limits (`--no-cache` flag; cache
  stored out-of-repo with integrity verification).
- **Supply-chain rule `DEP002` (22 rules total):** Detects newly added unpinned wildcards
  (`"*"` / `"latest"`), plain HTTP index/package URLs, and unpinned `git+https://` /
  `git+ssh://` dependencies in manifests.
- **CLI & reporting additions:** Added `--quiet`/`-q`, `--verbose`/`-v`, `--no-cache`,
  `--include-submodules`, `ctxproof policy check`, `ctxproof completions <bash|zsh|powershell>`,
  and CycloneDX 1.5 SBOM generator (`scripts/generate_sbom.py`).
- **Documentation & release engineering:** Added [docs/SIGNING.md](docs/SIGNING.md),
  [docs/POLICY.md](docs/POLICY.md), [docs/MIGRATION.md](docs/MIGRATION.md),
  hardened [.github/workflows/release.yml](.github/workflows/release.yml), and updated
  [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

### Security & Fixed

- **Python AST `SEC001`/`SEC002` precision:** Routed Python files through `astpy.python_security_hits`
  with import alias resolution, eliminating false positives inside docstrings, comments,
  and string literals while catching aliased builtins (`from builtins import eval as ...`).
- **Schema & renderer bugfixes:** Fixed `schemas/report-v2.schema.json` rule pattern to
  allow `SP*` and `REPO*` (`^[A-Z]{2,4}[0-9]{3}$`); escaped `|` inside Markdown table
  code spans (`_md_table_code`); separated HTML `.badge.high` and `.badge.critical` CSS
  colors and risk progress bar tiers; aligned terminal `Risk` padding; omitted empty
  SARIF/JUnit file URIs; isolated per-rule exceptions (`rules_failed`).
- **Git & filesystem hardening:** Added `GIT_CONFIG_GLOBAL=os.devnull`,
  `GIT_CONFIG_NOSYSTEM=1`, `core.fsmonitor=false`, `diff.external=`,
  `protocol.file.allow=never`, bare repository rejection, submodule inspection (clean/dirty/
  commit mismatch/uninitialized/missing/recursive without remote fetches), Windows DOS
  device/UNC path guards, `O_NOFOLLOW` + regular-file `fstat` TOCTOU checks, and
  case/Unicode NFC path collision detection.
- **MCP hardening:** Enforced bounded line reads (`1 MiB`), JSON depth limit (`64`),
  argument length/control-character bounds, `notifications/cancelled` tracking, error
  redaction, and optional `--policy`/`--trust-store` enforcement.

## [2.0.0] - 2027-01-01

The independent verification layer for AI-generated code. Version 2.0.0 is a
backward-compatible feature release: existing v1 commands, rule IDs, config keys,
exit codes and JSON schema 1 fields remain valid. JSON output moves to schema 2 with
additive fields.

### Added

- **Agent verification:** `ctxproof agent verify` and `ctxproof agent template`.
  TOML task contracts with deterministic claim kinds `file_changed`, `file_exists`,
  `symbol_defined`, `test_passes`, `docs_updated` and `no_findings`; statuses
  `verified`, `refuted` and `unverified`; verdicts `verified`, `failed` and
  `unverified`. Text, JSON and Markdown output.
- **Evidence manifests:** `ctxproof evidence create` and `ctxproof evidence verify`
  produce and validate state-bound `.ctxproof/evidence.json` manifests with SHA-256
  canonical digests, repository `HEAD`, worktree digest, diff digest, contract digest
  and claim results. `verify` classifies manifests as valid, stale or invalid with
  exits `0`, `1` or `2`.
- **Opt-in check execution:** contract `test_passes` commands run only with
  `--run-checks`; `shell=False`, timeouts, discarded output, relative executable
  containment. `evidence create --run-checks` rejects repository mutations that occur
  while checks run.
- **New rules (21 total, up from 16):** `SEC001` dangerous dynamic execution and
  unsafe deserialization; `SEC002` disabled TLS verification; `TST003` added
  skip/disable test markers (multiple languages); `AST001` Python syntax errors that
  touch added lines; `AST002` mutable Python default arguments. Rule catalog now
  carries a confidence level per rule.
- **Python AST analysis:** `ctxproof/astpy.py` parses Python via the standard
  `ast` module for syntax classification, top-level symbols, imports and mutable
  defaults.
- **Language capability registry:** `ctxproof/languages.py` reports the actual
  analysis level (AST, line patterns, or unsupported) per language in
  `check --format json` (`analysis`), `doctor` and MCP `ctxproof_languages`.
- **Dependency graph and impact analysis:** `ctxproof graph` (JSON and DOT import
  graph) and `ctxproof impact` (dependents, related tests and related documentation
  for the current change) backed by `ctxproof/depgraph.py`.
- **Configuration schema 2:** profiles (`default`, `strict`, `security`,
  `lightweight`), `fail_on`, `baseline`, and `[[ctxproof.suppress]]` entries with
  rule, optional path glob/fingerprint, required reason and optional expiry date.
  Environment overrides `CTXPROOF_CONFIG`, `CTXPROOF_PROFILE`, `CTXPROOF_FAIL_ON`
  with precedence CLI flags > environment > config file > profile defaults.
- **Baselines and suppressions:** `ctxproof baseline` records finding fingerprints
  in `.ctxproof-baseline.json`; `ctxproof doctor [--json]` reports environment,
  repository, configuration and language status; `ctxproof init` now creates a
  schema 2 file.
- **Risk assessment (`ctxproof-risk-v1`):** six dimensions (`security`,
  `correctness`, `tests`, `documentation`, `hygiene`, `supply_chain`), per-dimension
  scores, overall score and level, and weighted drivers. The legacy 0-100 score is
  preserved.
- **Report schema 2:** additive fields on JSON output (`assessment`, `analysis`,
  `suppressed`, summary `profile`/`suppressed`/`risk_score`/`risk_level`, finding
  `confidence`/`fingerprint`), plus JSON Schema files in `schemas/`.
- **New output formats:** `html` (self-contained, script-free, escaped) and `junit`
  XML, alongside existing `text`, `json`, `markdown` and `sarif`. SARIF now lists
  all 21 rule descriptors and confidence/fingerprint properties.
- **Extracted secret formats:** `SP001` now also detects credentials embedded in
  URLs and Slack/Discord webhook URLs; `SP003` flags high-entropy literals assigned
  to secret-like names outside docs and tests.
- **Read-only MCP server:** `ctxproof mcp` serves newline-delimited JSON-RPC 2.0 over
  stdio (protocol versions `2024-11-05`, `2025-03-26`, `2025-06-18`) with six
  read-only tools: `ctxproof_check`, `ctxproof_list_rules`, `ctxproof_explain_rule`,
  `ctxproof_impact`, `ctxproof_evidence_status` and `ctxproof_languages`.
- **Integrations and templates:** composite GitHub Action (`action.yml`),
  pre-commit hook (`.pre-commit-hooks.yaml`), example GitHub Actions, GitLab CI and
  pre-commit configurations, example contracts and agent instruction template in
  `examples/`.
- **Community and engineering files:** `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`,
  `SUPPORT.md`, issue forms, pull request template, Dependabot configuration, and
  engineering records under `docs/engineering/` (ADRs, security review, test results,
  benchmark results, release readiness, audit findings).
- **Documentation:** new `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`,
  `docs/AGENT_WORKFLOW.md`, `docs/EVIDENCE.md` and `docs/MCP.md`; rewritten README
  and `docs/REPORT.md`.
- **Benchmarks and validation scripts:** `scripts/benchmark.py` measures scan and
  digest performance on a disposable repository; results are recorded in
  `docs/engineering/BENCHMARK_RESULTS.md`.
- **Distribution validation:** test suite executed on Windows CPython
  3.11.1/3.12.16/3.13.18 and Linux containers CPython 3.11.18/3.12.16/3.13.18;
  JSON report and evidence schemas validated with `jsonschema` 4.26.0
  (Draft 2020-12); wheel and source distribution built, installed and smoke-tested
  in isolated virtual environments.

### Changed

- **HTML and JUnit outputs** are now part of the format choices; text output adds a
  risk line and counts suppressed findings.
- **Markdown output** escapes untrusted text and adds suppressed-findings and risk
  sections.
- **Config validation** rejects unknown top-level keys (only `schema` and `ctxproof`
  are allowed) and oversized config files (over 1 MiB). Schema 1 files remain valid.
- **Git usage** now uses a sanitized environment, a 60-second timeout, bounded output
  capture, `--end-of-options` for revision resolution and rejects revision arguments
  that begin with `-` or contain NUL/newlines.
- **Test suite** expanded from 113 to 313 tests and reorganized
  security/documentation/git tests into `tests/test_security.py`,
  `tests/test_documentation.py` and `tests/test_gitio.py`. On Windows 310 pass and
  3 symlink tests skip without symlink privilege; in Linux containers all 313 pass.
- **Packaging metadata** updated for 2.0.0: description, keywords, classifiers,
  project URLs, `MANIFEST.in`, Python 3.11-3.13 classifiers, zero runtime
  dependencies.
- **CI workflow** pins `actions/checkout` and `actions/setup-python` to commit SHAs,
  adds a 5-entry OS/Python matrix, byte-compilation, self-check of pull requests and
  a wheel build/install smoke job.

### Fixed

- **Symlink/junction containment:** repository reads (`Context.read_text`), untracked
  file collection and state hashing no longer follow links outside the repository
  root; escaping links are skipped or recorded as escapes in evidence state.
- **Terminal and markup injection:** repository-controlled strings (paths, labels,
  messages, contract statements, reasons) are sanitized before terminal output;
  Markdown/HTML/XML/SARIF renderers escape untrusted content; HTML contains no scripts
  or external resources.
- **Git option injection:** `--base`, `--range` and internal revision arguments are
  validated and passed after `--end-of-options`.
- **Evidence manifest handling:** manifests are written via unpredictable temporary
  files and atomic replacement; a tampered verdict or reason is never echoed; contract
  paths must resolve inside the repository.
- **Baseline exclusion:** active baseline paths are excluded from the change set and
  evidence state so baseline updates do not affect their own scan.
- **Config file size:** configs over 1 MiB are rejected with a clear error.

### Security

- Symlink containment for reads, hashing and writes; hardened git environment and
  revision validation; bounded subprocess and file sizes; terminal/Markdown/HTML/XML
  sanitization; secret-safe messages for URL credentials and webhooks; evidence
  mutation guard for `--run-checks`; read-only MCP tool allowlist.
- See [docs/engineering/SECURITY_REVIEW.md](docs/engineering/SECURITY_REVIEW.md) and
  [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full model and residual risks.

### Not included in 2.0.0

Deferred and not advertised as available: local web dashboard, VS Code extension,
GitHub App, full taint/data-flow analysis, Tree-sitter or multi-language ASTs, online
vulnerability database, automatic SBOM/license analysis, in-toto/SLSA signing, and a
sandboxed plugin ecosystem. See [docs/REPORT.md](docs/REPORT.md) for the roadmap.

## [1.0.0] - 2027-01-01

First stable release.

### Added

- `ctxproof check` with four diff modes: working tree vs `HEAD` (default, including untracked files), `--staged`, `--base REF` (merge-base to working tree), and `--range SPEC`.
- Sixteen deterministic rules across seven families: secrets (`SP001`-`SP003`), documentation drift (`DOC001`-`DOC005`), tests (`TST001`-`TST002`), code hygiene (`QLT001`-`QLT003`), change risk (`RSK001`), dependency drift (`DEP001`), and repository hygiene (`REPO001`).
- Four output formats: `text`, `json` (schema version 1), `markdown`, and `sarif` (SARIF 2.1.0).
- Deterministic 0-100 score with letter grades and `--fail-on error|warning|info|never` exit thresholds.
- Configuration through `.ctxproof.toml` with strict validation, rule ignores, path excludes, and configurable change-size limits.
- `ctxproof rules [--json]`, `ctxproof explain RULE_ID`, and `ctxproof init [--force]` commands.
- Secret-safe findings: `SP001` and `SP003` never echo matched values in any output format.
- Offline, read-only design with zero runtime dependencies and no repository code execution.
- `unittest` test suite (113 tests) with real temporary git repositories, plus a GitHub Actions CI workflow covering Linux, Windows, and macOS.
- Documentation: README, engineering report, changelog, contributing guide, security policy, and generated banner, architecture, and terminal demo images.

[Unreleased]: https://github.com/kmm405sa-cyber/ctxproof/compare/v2.2.0...HEAD
[2.2.0]: https://github.com/kmm405sa-cyber/ctxproof/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/kmm405sa-cyber/ctxproof/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/kmm405sa-cyber/ctxproof/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/kmm405sa-cyber/ctxproof/releases/tag/v1.0.0
