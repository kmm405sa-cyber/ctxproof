# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[Unreleased]: https://github.com/kmm405sa-cyber/ctxproof/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/kmm405sa-cyber/ctxproof/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/kmm405sa-cyber/ctxproof/releases/tag/v1.0.0
