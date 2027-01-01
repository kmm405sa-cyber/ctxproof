# Release Readiness - ctxproof 2.0.0

Assessment date: 2027-01-01. Target version: `2.0.0`. This document records what
was verified, what was not, and what remains for the maintainer before publishing a
tag or GitHub release.

## Decision

**Locally release-ready; not tagged or published.** All implementable scope for
2.0.0 is complete and validated locally, and the commit set has been pushed to
`main`. No git tag, GitHub Release, or PyPI publication was created because those
actions require explicit maintainer authorization. Hosted GitHub Actions execution
remains unverified due to the owner account's Actions billing lock.

## Release checklist

| Item | Status | Evidence |
|---|---|---|
| Version `2.0.0` in package and build metadata | Done | `ctxproof/__init__.py` (`__version__ = "2.0.0"`), `pyproject.toml` dynamic version, `ctxproof --version` smoke |
| Zero runtime dependencies | Done | `dependencies = []`; stdlib-only imports reviewed |
| Test suite | Pass locally | 313 collected, 310 passing, 3 skipped (symlink privilege on Windows), 0 failures/errors; see [TEST_RESULTS.md](TEST_RESULTS.md) |
| Self-scan (`--fail-on error`) | Pass | 0 errors, 1 warning `RSK001` (size of the 2.0 change itself), exit 0; see [TEST_RESULTS.md](TEST_RESULTS.md) |
| Byte-compilation | Pass | `python -m compileall -q ctxproof tests scripts` exit 0 |
| Markdown links | Pass | `python scripts/check_links.py`: 24 Markdown files, 0 broken relative links |
| `git diff --check` | Pass | Exit 0 (only LF/CRLF informational warnings from git) |
| JSON schemas | Present and valid JSON | `schemas/report-v2.schema.json`, `schemas/evidence-v1.schema.json`; full external schema-engine validation not run |
| YAML files | Parse cleanly | Workflow, action, pre-commit, Dependabot, issue templates and examples parsed with PyYAML (validation only) |
| Wheel build and installed CLI/MCP/evidence smoke | Pass | Isolated `venv`, `ctxproof-2.0.0-py3-none-any.whl`, installed entry point; details in [TEST_RESULTS.md](TEST_RESULTS.md) |
| Benchmark | Recorded | [BENCHMARK_RESULTS.md](BENCHMARK_RESULTS.md) from `scripts/benchmark.py` |
| README, report, changelog, security, contributing | Updated | `README.md`, `docs/REPORT.md`, `CHANGELOG.md` (`[Unreleased] - 2.0.0`), `SECURITY.md`, `CONTRIBUTING.md` |
| Architecture, threat model, agent, evidence, MCP docs | Updated/added | `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/AGENT_WORKFLOW.md`, `docs/EVIDENCE.md`, `docs/MCP.md` |
| Engineering records | Complete | `ENGINEERING_PLAN.md`, `IMPLEMENTATION_STATUS.md`, `ARCHITECTURE_DECISIONS.md` (ADR-001..ADR-013), `AUDIT_FINDINGS.md` (F-001..F-025), `SECURITY_REVIEW.md`, `TEST_RESULTS.md`, `BENCHMARK_RESULTS.md`, this file |
| Governance/community files | Present | `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`, `SUPPORT.md`, issue forms, PR template, Dependabot config |
| Examples and integration assets | Present | `examples/*`, `action.yml`, `.pre-commit-hooks.yaml` |
| Workflow actions pinned | Done in repo | `actions/checkout` v4.2.2 `11bd71901bbe5b1630ceea73d27597364c9af683`; `actions/setup-python` v5.6.0 `a26af69be951a213d495a4c3e4e4022e16d87065` (verified via `git ls-remote`) |
| Hosted CI workflow executed | **Not verified** | GitHub Actions jobs blocked before start by owner account billing lock |
| Commits pushed to `main` | Yes (final step) | Fast-forward push without force; see `git log` after `eb8458a` |
| Git tag `v2.0.0` | Not created | Requires maintainer decision/authorization |
| GitHub Release / release notes artifact | Not created | Requires maintainer decision/authorization; `CHANGELOG.md` prepared |
| PyPI publication | Not attempted | Requires maintainer credentials/authorization |
| Checksums / SBOM / signing | Deferred (F-013, F-024) | Not advertised as available |

## Compatibility review

- **1.x commands and aliases:** `check` (`scan`), `rules`, `explain`, `init` kept.
  Output flag `--format` adds `html` and `junit`; existing formats remain.
- **1.x config:** schema 1 files remain accepted. New top-level keys besides
  `schema`/`ctxproof` are rejected (there were none valid in 1.x). Unknown
  `[ctxproof]` keys are still rejected.
- **1.x JSON consumers:** schema version changes from `1` to `2`; all 1.x fields
  keep their names and meanings; additions are documented in `docs/REPORT.md` and
  `schemas/report-v2.schema.json`. Consumers asserting `schema == 1` must update.
- **Exit codes:** `0` pass/verified/success, `1` findings/verdict failed or
  unverified, `2` usage/git/config/contract/evidence error. `evidence create`
  returns `0` when a manifest is written even if the verdict is not verified.
- **Rule counts:** 16 -> 21. SARIF now emits 21 rule descriptors; SARIF consumers
  should not assume a fixed count.
- **Secrets:** `SP001`, `SP003` messages remain value-free; `SP002` does not read
  file contents.

## Known limitations and unverified items carried into release notes

1. Hosted CI did not execute (billing lock); workflow and commands validated locally.
2. Python 3.12/3.13 and Linux/macOS execution were not available locally.
3. Three symlink-creation tests skipped on Windows; POSIX CI will run them.
4. `--run-checks` executes trusted contract commands unsandboxed.
5. Evidence digests provide integrity and state binding, not authenticity/signature.
6. Rules are deterministic heuristics; a clean run is not a proof of safety.
7. Deferred features (dashboard, VS Code extension, GitHub App, taint analysis,
   Tree-sitter/multi-language AST, online vulnerability data, SBOM/license analysis,
   in-toto/SLSA signing, sandboxed plugins) are not present in 2.0.0.
8. No external JSON Schema engine validation, sdist build/install, or third-party
   security audit was performed.

## Maintainer steps to publish (optional, not yet done)

1. Confirm GitHub Actions billing is resolved and let the `CI` workflow run on
   `main` (push/PR) for an independent multi-OS/Python confirmation.
2. Optionally run the workflow commands locally on Python 3.12/3.13 if available.
3. Review the commit range `v1.0.0..HEAD` and `CHANGELOG.md`.
4. Create an annotated tag `v2.0.0` on the release commit (`git tag -a v2.0.0 -m
   "ctxproof 2.0.0"` and `git push origin v2.0.0`) only when satisfied.
5. Create the GitHub Release from the tag using the `2.0.0` changelog section as
   notes; attach the wheel built with `python -m pip wheel . --no-deps -w dist`
   and optionally its SHA-256 checksum.
6. Publish to PyPI with the maintainer's preferred tooling if desired (not done by
   this work).

## Verification commands for reviewers

```bash
python -m compileall -q ctxproof tests scripts
python -m unittest discover -s tests -t . -v
python -m ctxproof check --fail-on error --color never
python scripts/check_links.py
python scripts/benchmark.py
python -m pip wheel . --no-deps -w dist
```

Run from the repository root with Python 3.11+ and Git installed. `scripts/benchmark.py`
and `scripts/check_links.py` are maintenance tools and are not installed as console
entry points.
