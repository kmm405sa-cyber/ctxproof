# `ctxproof` Roadmap (`v2.4+`)

This roadmap outlines planned engineering directions beyond `ctxproof` v2.3.1. Items listed here are transparent plans and design priorities — not guaranteed release dates or feature promises.

For the current `v2.3.1` baseline (29 deterministic rules including `ROT001`–`ROT004`, Python stdlib AST + optional multi-language Tree-sitter CST engine + 16-language lexical parser matrix, Repository Symbol Map, Token Optimization Engine with exact UTF-8 byte tracking & optional `ctxproof[tokens]` `tiktoken` support, independent benchmarks across 5 pinned external OSS repos, Agent Instructions Validator, Claude Code Stop Hook, offline NL Claim Verification, preview-first Documentation Repair & Diff-Scoped Formatting, PyInstaller native binary packaging, 14 read-only MCP tools, and signed evidence bundles), see [the Architecture Guide](../ARCHITECTURE.md), [the Independent Benchmarks Report](../engineering/INDEPENDENT_BENCHMARKS.md), and [the Engineering Report](../REPORT.md).

---

## Core Invariants (Non-Negotiable Across 2.x)

Every planned feature must preserve the core constraints documented in [GOVERNANCE.md](../../GOVERNANCE.md):

1. **Zero mandatory runtime dependencies:** Core `ctxproof` stays pure Python 3.11+ standard library + local `git`. Heavier parsers or signing libraries remain strictly optional extras.
2. **Offline-first & zero telemetry:** No network requests, accounts, external API keys, or update checks.
3. **Read-only by default:** Repository code and contract commands never execute without explicit `--run-checks` and active policy permission.
4. **Deterministic & honest:** Reproducible outputs and explicit capability reporting — never claim semantic certainty where an analyzer uses lexical or line-pattern heuristics.

---

## v2.3+ Planned Tracks

### 1. Optional Tree-sitter Grammar Packs (`ctxproof[parsers]`)

`ctxproof/lang_parsers.py` already probes `tree_sitter_available()` safely at runtime while running its zero-dependency `ctxproof-lexer-v1` tokenizers by default.

- **Goal:** Expand optional `ctxproof[parsers]` (`tree-sitter>=0.22`) grammar adapters for TypeScript, JavaScript, Go, Rust, Java, C, and C++ to upgrade eligible languages from `syntax-aware` (`ctxproof-lexer-v1`) to `ast-aware` query adapters without changing core `dependencies = []`.
- **Design requirements:**
  - Deterministic fallback to `ctxproof-lexer-v1` when optional bindings or a language grammar are absent.
  - Same `ResourceBudget` bounds (byte/line/node/depth limits) and `coverage_complete` tracking on large or malformed files.
  - Capability metadata in `ctxproof doctor --json`, `ctxproof_languages`, and evidence `analyzers` blocks accurately reflects whether `tree-sitter` or `ctxproof-lexer-v1` executed.

### 2. VS Code Extension MVP (Read-Only Local Integration)

Provide immediate editor feedback without introducing background cloud services or implicit code execution.

- **Goal:** Ship a lightweight VS Code extension consuming `ctxproof check --format json` and `ctxproof mcp` over local stdio.
- **Planned MVP scope:**
  - Diagnostics panel mapping active findings (`SP*`, `SEC*`, `AST*`, `TST*`, `DOC*`, `QLT*`, `DEP*`) to editor squiggles, quick explanations (`ctxproof explain`), and fingerprint suppression helpers.
  - Task Contract & Evidence status bar showing current `.ctxproof/evidence.json` status (`valid`, `stale`, `invalid`, `unsigned` vs. `valid_trusted`) and policy compliance (`ctxproof policy check`).
  - Strict read-only default: never invoke `--run-checks` without an explicit user action.

### 3. SLSA / in-toto Statement Export

Bridge `ctxproof`'s offline evidence manifests and bundles with standard supply-chain attestation tooling.

- **Goal:** Export schema 2 verification results (`reproducible_digest`, `HEAD`, `state.tree`, policy digest, claim verdict, and scan summary) as standard in-toto Statement v1 (`https://in-toto.io/Statement/v1`) JSON payloads with a versioned `ctxproof` verification predicate and optional DSSE envelope signing alongside existing `ctxproof-sig-v1` Ed25519 signatures.
- **Design requirements:**
  - Canonical, deterministic JSON serialization preserving `reproducible_digest` separation from non-deterministic execution timestamps (`timestamp_trusted: false`).
  - Offline verification in `ctxproof evidence verify` / `verify-bundle` using the same `--trust-store` key rotation and revocation semantics.

### 4. Analyzer Breadth, Structured Test Adapters & Cross-OS CI Verification

- **Graduating `line-pattern` languages:** Move Kotlin, Swift, Scala, Dart, Vue, and Svelte into `ctxproof-lexer-v1` (tracked in [STARTER_ISSUES.md](STARTER_ISSUES.md)).
- **Richer structured test adapters:** Extend `ctxproof/test_evidence.py` beyond JUnit XML, TAP v12–14, `unittest`, and `pytest` to parse Go `go test -json` and Rust `cargo test` JSON/libtest output with the same empty/stale/contradictory guards.
- **SARIF 2.1.0 & policy ergonomics:** Add `helpUri` anchors, `relatedLocations` for cross-file findings, and reusable starter policy presets under `examples/policies/`.
- **Multi-OS CI confirmation:** Confirm native Linux (`bwrap`/`firejail`), macOS, and Windows GitHub Actions workflow runs for every release tag alongside CycloneDX SBOM and build provenance attestations.

---

## Explicit Non-Goals (Deferred / Out of Scope for Core)

- Hosted dashboards, telemetry pipelines, user accounts, or remote scanning services.
- Implicit execution of repository tests, build scripts, or git hooks during `ctxproof check` or `ctxproof mcp`.
- Network-dependent vulnerability/CVE lookups inside core scans (`DEP002` remains an offline manifest-hygiene signal, not a CVE database).
- Untrusted third-party rule plugins executing without OS sandbox isolation.

---

## How to Propose Changes

Open an issue on [GitHub Issues](https://github.com/kmm405sa-cyber/ctxproof/issues) describing the verification problem, false-positive boundaries, and compatibility impact before writing large patches. See [CONTRIBUTING.md](../../CONTRIBUTING.md) and [GOVERNANCE.md](../../GOVERNANCE.md).
