# Contributing to ctxproof

Thanks for taking the time to improve `ctxproof`. This document explains how the
project is organized, how to run checks locally, and what a good change looks like.

## Ground rules

- **Zero mandatory runtime dependencies.** Core verification must work with the Python
  3.11+ standard library and a local `git` executable (`dependencies = []`). Optional
  capabilities (`[signing]` via `cryptography>=42.0` and `[parsers]` via
  `tree-sitter>=0.22`) must stay strictly isolated under `[project.optional-dependencies]`
  and fail closed or degrade cleanly when absent. Pull requests that add third-party
  mandatory runtime imports will not be merged.
- **Offline and read-only by default.** No network calls, no telemetry, no implicit
  repository code execution. The only allowed execution path is the explicit,
  contract-declared `--run-checks` flow, which must route through `ctxproof/execsec.py`
  with `shell=False`, allowlisted environment variables, secret redaction, timeouts,
  process-tree termination, resource bounds, and repository containment for relative
  executables. `git` must be invoked through the hardened helpers in `ctxproof/gitio.py`.
- **Deterministic output.** The same repository state, configuration, policy, contract,
  and date must always produce the same findings, order, score, verdict, and rendered
  bytes. Do not introduce timestamps, random identifiers, or unordered iteration into
  deterministic outputs. Canonical JSON serialization must reject `NaN`/`Infinity`.
- **Secrets stay hidden.** Any rule or error handler that touches a credential or
  environment secret must never echo the matched value in a finding, log line, CLI
  error, MCP response, or baseline.
- **Untrusted input is data.** Paths, diffs, archives, Markdown, HTML, XML, TOML, and
  JSON from the repository are bounded, parsed safely, and sanitized at render boundaries.
- **English only** in code, comments, documentation, commit messages, and release notes.

## Getting started

Requirements: Python 3.11 or newer and Git.

```bash
git clone https://github.com/kmm405sa-cyber/ctxproof.git
cd ctxproof

# Run the test suite (no installation required)
python -m unittest discover -s tests -t . -v

# Run the tool from source
python -m ctxproof check --fail-on error --color never
python -m ctxproof rules
python -m ctxproof explain AST003
python -m ctxproof doctor --json --sandbox
```

To verify the packaged entry point in isolation:

```bash
python -m build --outdir dist
python -m venv .venv-smoke
.venv-smoke/Scripts/python -m pip install --no-deps dist/ctxproof-*.whl
.venv-smoke/Scripts/ctxproof --version
```

(On Linux or macOS use `.venv-smoke/bin/python` and `.venv-smoke/bin/ctxproof`.)

## Project layout

| Path | Purpose |
|---|---|
| `ctxproof/catalog.py` | Single source of truth for the 29 rules: ID, severity, category, confidence, summary, and fix |
| `ctxproof/budgets.py`, `ctxproof/execsec.py` | Resource budgets, bounded JSON/XML parsers, env allowlists, secret redaction, cross-platform resource bounds & sandbox probes |
| `ctxproof/policy.py`, `ctxproof/signing.py` | External trusted policies (`extends`, package/risk/claim rules) and optional Ed25519 manifest & policy signing/trust-store verification |
| `ctxproof/archives.py` | Zip-slip/symlink/zip-bomb-safe archive inspection and deterministic `ctxproof-bundle-v1` offline verification bundles |
| `ctxproof/gitio.py`, `ctxproof/diffparse.py` | Hardened read-only Git wrapper, submodule inspection, unified diff parser |
| `ctxproof/context.py`, `ctxproof/cache.py` | Lazy bounded repository snapshot and integrity-checked out-of-repo incremental cache |
| `ctxproof/rules/` | Rule implementations (`security`, `documentation`, `tests`, `python_ast`, `rot`, `hygiene`, `risk`) with per-rule isolation (`rules_failed`) |
| `ctxproof/astpy.py`, `ctxproof/lang_parsers.py`, `ctxproof/treesitter_engine.py`, `ctxproof/analyzers.py`, `ctxproof/languages.py` | Python AST semantic/dataflow/CFG/security checks, 15 lexical `syntax-aware` language tokenizers, optional bounded Tree-sitter CST engine (`ctxproof[parsers]`), and honest capability reporting |
| `ctxproof/symbol_map.py`, `ctxproof/token_opt.py`, `ctxproof/context_rot.py`, `ctxproof/instructions.py` | Repository symbol index (`ctxproof map`), deterministic token-budget context packer (`ctxproof context`), context rot detector (`ROT001`–`ROT004`), and agent instruction auditor (`INS001`–`INS006`) |
| `ctxproof/doc_repair.py`, `ctxproof/diff_format.py`, `ctxproof/hooks.py`, `ctxproof/nl_claims.py` | Dry-run-first Markdown repair (`docs repair`), diff-scoped formatting (`format`), Claude Code `Stop` hook integration (`hook`), and offline natural-language claim extraction/verification (`nl_claims`) |
| `ctxproof/model.py`, `ctxproof/assessment.py` | Data model, fingerprints, scoring, report schema 2, `ctxproof-risk-v1` |
| `ctxproof/config.py`, `profiles.py`, `suppressions.py` | Strict schema 1/2 config, profiles, env precedence, suppressions, and baselines |
| `ctxproof/scanner.py`, `ctxproof/depgraph.py` | Scan orchestration, path collisions, import graph, and impact analysis |
| `ctxproof/agent.py`, `ctxproof/test_evidence.py`, `ctxproof/evidence.py` | Schema 1/2 task contracts, 15 claim kinds, 7 verification states, JUnit/TAP/unittest/pytest collectors + fabrication checks, evidence v2 & bundles |
| `ctxproof/mcp.py`, `ctxproof/render.py`, `ctxproof/cli.py` | Bounded 14-tool read-only MCP stdio server, renderers (`text`, `json`, `markdown`, `sarif`, `html`, `junit`, `github`), CLI commands & completions |
| `ctxproof/textsafe.py`, `paths.py`, `mdlinks.py` | Output sanitization, containment-safe paths, Markdown link extraction |
| `tests/` | `unittest` suite with real temporary Git repositories |
| `schemas/` | JSON Schema definitions for report v2 and evidence v1 / v2 |
| `examples/` | Configuration, contracts, CI provider workflows (`examples/ci/`), policies (`examples/policies/`), pre-commit, and agent templates |
| `docs/` | User guides, migration guide, comparison, roadmap, static docs site (`docs/site/`), and engineering records |
| `packaging/`, `scripts/` | PyInstaller native binary entry point (`packaging/pyinstaller_entry.py`), release binary builder (`scripts/build_binary.py`), local validation, fuzzing, mutation, SBOM, link-check, and benchmark utilities (no runtime dependency) |

## Making a change

1. Open an issue for anything larger than a small fix so the design can be discussed first.
2. Keep the change focused. `ctxproof` checks its own pull requests with a 15-file /
   400-line review budget (`RSK001`) for a reason.
3. Add or update tests. Rule changes need both positive tests (the rule fires) and
   negative tests (the rule stays silent for known safe patterns, including comments
   and string literals). Security fixes need an adversarial test showing the previous
   behavior was unsafe.
4. Update documentation in the same change: `README.md`, `ctxproof explain` output
   (through `catalog.py`), `docs/REPORT.md`, `docs/MIGRATION.md`, JSON schemas when
   a contract changes, and `CHANGELOG.md`.
5. Run the full validation before opening a pull request:

```bash
python -m compileall -q ctxproof tests scripts
python -m unittest discover -s tests -t . -v
python scripts/check_links.py
python -m ctxproof check --fail-on error --color never
```

## Adding a rule

1. Add a `RuleDef` entry to `catalog.py` with a unique ID, severity, category,
   confidence, title, summary, and remediation. Use an existing prefix (`SP`, `SEC`,
   `DOC`, `TST`, `AST`, `QLT`, `RSK`, `DEP`, `REPO`) or add a new family consistently.
2. Implement the check in the appropriate module under `ctxproof/rules/`, returning
   findings created with `make(...)`.
3. Register the rule ID and function in `_registry()` in `ctxproof/rules/__init__.py`.
4. Add tests in `tests/` covering severity, confidence, message, location, and the main
   false-positive cases. Update `tests/test_catalog.py` and any counts (for example
   SARIF descriptors) asserted elsewhere.
5. Update the rule table in `README.md`, the rule reference in `docs/REPORT.md`, and
   profile membership in `ctxproof/profiles.py` if applicable.

Rules must derive their findings from the diff plus repository state. Commit messages,
author identity, network lookups, wall-clock time, and agent statements are not valid
inputs. Never include matched secret values in a finding.

## Contracts and schemas

- Report JSON schema `2` is documented in
  [schemas/report-v2.schema.json](schemas/report-v2.schema.json). Additive changes are
  allowed within 2.x where consumers tolerate unknown keys; breaking changes require a
  new schema version.
- Evidence manifest schema `2` and legacy schema `1` are documented in
  [schemas/evidence-v2.schema.json](schemas/evidence-v2.schema.json) and
  [schemas/evidence-v1.schema.json](schemas/evidence-v1.schema.json).
- Agent contracts (schema `1` and `2`, 15 claim kinds, 7 verification states) are
  documented in [docs/AGENT_WORKFLOW.md](docs/AGENT_WORKFLOW.md).
- MCP protocol behavior and tool schemas are documented in [docs/MCP.md](docs/MCP.md).

## Code style

- Follow PEP 8 and the existing module conventions (type hints,
  `from __future__ import annotations`, small focused functions).
- Public functions and classes have short docstrings.
- Prefer plain standard-library constructs over clever abstractions.
- Keep messages actionable and deterministic: state what was found and, where
  applicable, how to fix it.
- Preserve LF (`\n`) line endings across source, test, and documentation files.
- Do not add mandatory third-party imports, `eval`/`exec`, `shell=True`, unsafe
  deserialization, or disabled TLS verification to the codebase; `ctxproof` scans
  itself for those patterns.

## Review and release process

- See [GOVERNANCE.md](GOVERNANCE.md) for decision-making and release policy.
- Pull requests use the repository template and must describe compatibility and
  security impact.
- Releases require passing local tests, a self-scan at `--fail-on error`, wheel and
  source distribution builds with installed-entry-point smoke tests, `twine check --strict`,
  JSON Schema validation, relative link verification (`scripts/check_links.py`),
  CycloneDX SBOM + `SHA256SUMS`, and updated release notes; evidence is recorded in
  `docs/engineering/`.

## Reporting issues

- Use GitHub Issues for bugs and feature requests:
  <https://github.com/kmm405sa-cyber/ctxproof/issues>.
- Report security problems privately as described in [SECURITY.md](SECURITY.md).
- Include `ctxproof --version`, Python version, operating system, and the command you
  ran. Reduce the reproduction to a tiny repository whenever possible. Never include
  real secrets.

## License

By contributing, you agree that your contributions are licensed under the MIT License
in [LICENSE](LICENSE).
