# Contributing to ctxproof

Thanks for taking the time to improve `ctxproof`. This document explains how the
project is organized, how to run the checks locally, and what a good change looks like.

## Ground rules

- **Zero runtime dependencies.** Everything must work with the Python 3.11+ standard
  library and a local `git` executable. Pull requests that add third-party runtime
  imports will not be merged.
- **Offline and read-only by default.** No network calls, no telemetry, no implicit
  repository code execution. The only allowed execution path is the explicit,
  contract-declared `--run-checks` flow, which must keep `shell=False`, timeouts,
  discarded output and repository containment for relative executables. `git` must be
  invoked through the hardened helpers in `ctxproof/gitio.py`.
- **Deterministic output.** The same repository state, configuration, contract and
  date must always produce the same findings, order, score, verdict and rendered bytes.
  Do not introduce timestamps, random identifiers, or unordered iteration into output.
- **Secrets stay hidden.** Any rule that matches a credential must never echo the
  matched value in a finding, log line, error message or baseline.
- **Untrusted input is data.** Paths, diffs, Markdown, HTML, XML and JSON from the
  repository are bounded, parsed as data and sanitized at render boundaries.
- **English only** in code, comments, documentation, commit messages, and release notes.

## Getting started

Requirements: Python 3.11 or newer and Git.

```bash
git clone https://github.com/kmm405sa-cyber/ctxproof.git
cd ctxproof

# Run the test suite (no installation required; about 90 seconds)
python -m unittest discover -s tests -t . -v

# Run the tool from source
python -m ctxproof check --fail-on error --color never
python -m ctxproof rules
python -m ctxproof explain SEC001
python -m ctxproof doctor --json
```

To verify the packaged entry point in isolation:

```bash
python -m pip wheel . --no-deps -w dist
python -m venv .venv-smoke
.venv-smoke/Scripts/python -m pip install --no-deps dist/ctxproof-2.1.0-py3-none-any.whl
.venv-smoke/Scripts/ctxproof --version
```

(On Linux or macOS use `.venv-smoke/bin/python` and `.venv-smoke/bin/ctxproof`.)

## Project layout

| Path | Purpose |
|---|---|
| `ctxproof/catalog.py` | Single source of truth for the 22 rules: ID, severity, category, confidence, summary and fix |
| `ctxproof/budgets.py`, `ctxproof/execsec.py` | Resource budgets, bounded JSON/XML parsers, env allowlists, secret redaction, sandbox backends |
| `ctxproof/policy.py`, `ctxproof/signing.py` | Trusted external policies and optional Ed25519 signing/trust-store verification |
| `ctxproof/gitio.py`, `ctxproof/diffparse.py` | Hardened read-only Git wrapper, submodule inspection, unified diff parser |
| `ctxproof/context.py`, `ctxproof/cache.py` | Lazy bounded repository snapshot and integrity-checked incremental cache |
| `ctxproof/rules/` | Rule implementations with per-rule error isolation (`rules_failed`) |
| `ctxproof/astpy.py`, `ctxproof/analyzers.py`, `ctxproof/languages.py` | Python AST semantic/security/signature analysis & honest analyzer capability registry |
| `ctxproof/model.py`, `ctxproof/assessment.py` | Data model, fingerprints, scoring, report schema 2, `ctxproof-risk-v1` |
| `ctxproof/config.py`, `profiles.py`, `suppressions.py` | Strict schema 1/2 config, profiles, env precedence, suppressions and baselines |
| `ctxproof/scanner.py`, `ctxproof/depgraph.py` | Scan orchestration, path collisions, import graph and impact analysis |
| `ctxproof/agent.py`, `ctxproof/test_evidence.py`, `ctxproof/evidence.py` | Schema 1/2 task contracts, 15 claim kinds, JUnit/TAP/unittest/pytest collectors, evidence v2 |
| `ctxproof/mcp.py`, `ctxproof/render.py`, `ctxproof/cli.py` | Bounded MCP stdio server, 6 renderers, CLI commands and completions |
| `ctxproof/textsafe.py`, `paths.py`, `mdlinks.py` | Output sanitization, containment-safe paths, link extraction |
| `tests/` | `unittest` suite (353 tests) with real temporary git repositories |
| `schemas/` | JSON Schema for report v2 and evidence v1 / v2 |
| `examples/` | Configuration, contracts, CI, pre-commit and agent templates |
| `docs/` | User and engineering documentation |
| `scripts/` | Local validation and benchmark utilities (no runtime dependency) |

## Making a change

1. Open an issue for anything larger than a small fix, so the design can be discussed first.
2. Keep the change focused. `ctxproof` checks its own pull requests with a 15-file /
   400-line review budget for a reason.
3. Add or update tests. Rule changes need both positive tests (the rule fires) and
   negative tests (the rule stays silent for known safe patterns). Security fixes need
   an adversarial test showing the previous behavior was unsafe.
4. Update documentation in the same change: `README.md`, `ctxproof explain` output
   (through `catalog.py`), `docs/REPORT.md`, JSON schemas when a contract changes, and
   `CHANGELOG.md` under `Unreleased` when appropriate.
5. Run the full validation before opening a pull request:

```bash
python -m compileall -q ctxproof tests scripts
python -m unittest discover -s tests -t . -v
python -m ctxproof check --fail-on error --color never
```

## Adding a rule

1. Add a `RuleDef` entry to `catalog.py` with a unique ID, severity, category,
   confidence, title, summary and remediation. Use an existing prefix (`SP`, `SEC`,
   `DOC`, `TST`, `AST`, `QLT`, `RSK`, `DEP`, `REPO`) or add a new family consistently.
2. Implement the check in the appropriate module under `ctxproof/rules/`, returning
   findings created with `make(...)`, `line_finding(...)` or `repo_finding(...)`.
3. Register the rule ID and function in `_registry()` in `ctxproof/rules/__init__.py`.
4. Add tests in `tests/` covering severity, confidence, message, location, and the main
   false-positive cases. Update `tests/test_catalog.py` and any counts (for example
   SARIF descriptors) asserted elsewhere.
5. Update the rule table in `README.md`, the rule reference in `docs/REPORT.md`, and
   profile membership in `ctxproof/profiles.py` if applicable.

Rules must derive their findings from the diff plus repository state. Commit messages,
author identity, network lookups, wall-clock time and agent statements are not valid
inputs. Never include matched secret values in a finding.

## Contracts and schemas

- Report JSON schema `2` is documented in
  [schemas/report-v2.schema.json](schemas/report-v2.schema.json). Additive changes are
  allowed within 2.x where consumers tolerate unknown keys; breaking changes require a
  new schema version.
- Evidence manifest schema `1` is documented in
  [schemas/evidence-v1.schema.json](schemas/evidence-v1.schema.json). The digest covers
  the whole manifest; any new field must be included in digest computation and schema.
- Agent contract schema `1` is documented in
  [docs/AGENT_WORKFLOW.md](docs/AGENT_WORKFLOW.md).
- MCP protocol behavior and tool schemas are documented in [docs/MCP.md](docs/MCP.md).

## Code style

- Follow PEP 8 and the existing module conventions (type hints,
  `from __future__ import annotations`, small focused functions).
- Public functions and classes have short docstrings.
- Prefer plain standard-library constructs over clever abstractions.
- Keep messages actionable and deterministic: state what was found and, where
  applicable, how to fix it.
- Do not add runtime third-party imports, `eval`/`exec`, `shell=True`, unsafe
  deserialization or disabled TLS verification to the codebase; `ctxproof` scans
  itself for those patterns.

## Review and release process

- See [GOVERNANCE.md](GOVERNANCE.md) for decision making and release policy.
- Pull requests use the repository template and must describe compatibility and
  security impact.
- Releases require local tests, a self-scan at `--fail-on error`, wheel and source
  distribution builds with installed-entry-point smoke tests, JSON Schema validation
  and updated release notes; evidence is recorded in `docs/engineering/`.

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
