# CTXPROOF Implementation Status

Last updated: 2027-01-01 (completion of 2.0.0 implementation, extended validation
and release publication).

## Current Milestone

**2.0.0 implemented, validated and released as git tag `v2.0.0` and GitHub Release.**
All phases P0-P13 are done. The release is available from the
[GitHub Release](https://github.com/kmm405sa-cyber/ctxproof/releases/tag/v2.0.0)
with wheel, source distribution and `SHA256SUMS` assets; it is not published to
PyPI. Release details are tracked in [RELEASE_READINESS.md](RELEASE_READINESS.md).

- Version: `2.0.0` (`ctxproof/__init__.py`, `pyproject.toml`).
- Tests: **313 collected on six local configurations**: Windows 11 /
  CPython 3.11.1, 3.12.16 and 3.13.18 (310 passed, 3 symlink tests skipped, 0
  failures/errors each) and Linux containers / CPython 3.11.18, 3.12.16 and 3.13.18
  (313 passed, 0 skipped, 0 failures/errors each).
- Rules: **21** across 8 categories, each with confidence metadata.
- Runtime dependencies: **0** (Python 3.11+ standard library + local `git`).
- Self-scan: **0 errors**, 1 warning (`RSK001`, the original 2.0 change size itself),
  exit `0` at `--fail-on error`; clean worktree after commits: 0 findings.
- Packaging: isolated wheel and sdist builds, isolated installs and installed-entry
  smoke tests passed; JSON Schemas validated with `jsonschema` 4.26.0 (Draft
  2020-12), negative controls rejected.
- Hosted CI: not executable on the owner account (GitHub Actions billing lock);
  workflow pinned, reviewed and every command executed locally. macOS was not
  executed locally.

## Task Board

| ID | Task | Priority | Depends on | Status | Modified / added files | Tests | Evidence |
|---|---|---|---|---|---|---|---|
| P0 | Baseline tests and audit | Required | - | done | `docs/engineering/*` | 113 baseline tests passed | `AUDIT_FINDINGS.md` F-001..F-014 |
| P1 | Git/subprocess hardening and symlink containment | High | P0 | done | `gitio.py`, `context.py`, `paths.py`, `evidence.py` | `test_gitio.py`, `test_paths.py`, `test_context.py`, `test_evidence.py` | F-001, F-002, F-017 |
| P2 | Config v2: profiles, suppressions, baseline, env precedence | High | P0 | done | `config.py`, `profiles.py`, `suppressions.py`, `scanner.py`, `cli.py` | `test_config.py`, `test_config_v2.py`, `test_profiles.py`, `test_suppressions.py`, `test_scanner.py` | F-005, F-015, F-022 |
| P3 | Risk/confidence model and schema v2 | High | P0 | done | `catalog.py`, `assessment.py`, `model.py`, `render.py` | `test_catalog.py`, `test_assessment.py`, `test_model.py` | F-006 |
| P4 | Injection-safe text/Markdown output; HTML/JUnit renderers | High | P3 | done | `textsafe.py`, `render.py` | `test_textsafe.py`, `test_render.py`, `test_render_v2.py` | F-003, F-010 |
| P5 | Python AST + language capability registry + new rules | High | P3 | done | `astpy.py`, `languages.py`, `rules/python_ast.py`, `rules/security_extra.py`, `rules/security.py`, `rules/tests.py` | `test_astpy.py`, `test_python_ast.py`, `test_languages.py`, `test_security.py`, `test_security_extra.py`, `test_tests.py` | F-007, F-008 |
| P6 | Dependency graph and impact analysis | Medium | P0 | done | `depgraph.py`, `cli.py` | `test_depgraph.py`, `test_cli_v2.py` | F-009 |
| P7 | Agent verification engine | High | P2, P3 | done | `agent.py`, `cli.py` | `test_agent.py` (18) | F-004, F-016, F-020, F-023 |
| P8 | Evidence manifest create/verify | High | P3, P7 | done | `evidence.py`, `cli.py` | `test_evidence.py` (15) | F-004, F-018, F-019, F-024, F-025 |
| P9 | MCP stdio server (read-only) | Medium | P0 | done | `mcp.py`, `cli.py` | `test_mcp.py` (9) + stdio smoke | F-011, F-021 |
| P10 | CLI commands: doctor, baseline, impact, graph, evidence, agent, mcp, scan | High | P1-P9 | done | `cli.py` | `test_cli_v2.py` (13) + v1 `test_cli.py` (28) | all |
| P11 | Documentation, examples, governance, ADRs, schemas, integrations | High | P10 | done | `README.md`, `docs/*`, `docs/engineering/*`, `examples/*`, `schemas/*`, governance files, `action.yml`, `.pre-commit-hooks.yaml`, `.github/*` | `scripts/check_links.py`, self-scan | F-011, F-012, F-014 |
| P12 | Validation, benchmark, packaging, readiness record | Required | P10, P11 | done | `scripts/benchmark.py`, `scripts/check_links.py`, `TEST_RESULTS.md`, `BENCHMARK_RESULTS.md`, `RELEASE_READINESS.md` | full suite on Windows CPython 3.11.1/3.12.16/3.13.18 and Linux containers CPython 3.11.18/3.12.16/3.13.18, wheel and sdist smoke, JSON Schema validation, benchmark | all |
| P13 | Push commits, tag `v2.0.0`, publish GitHub Release | Required | P12 | done: commits pushed to `main` without force, annotated tag `v2.0.0` pushed, GitHub Release published with wheel, sdist and `SHA256SUMS`; PyPI not attempted (no credentials) | git history and GitHub Release | - | `RELEASE_READINESS.md` |

## Delivered CLI surface

`check` (alias `scan`), `rules`, `explain`, `init`, `doctor`, `baseline`, `graph`,
`impact`, `agent verify`, `agent template`, `evidence create`, `evidence verify`,
`mcp`. Global `-C/--directory` must appear before the subcommand.

## Deferred / Not Implemented in 2.0.0

| Item | Reason | Tracking |
|---|---|---|
| Local web dashboard | Scope control; no web UI in lightweight core | roadmap, ADR-011 |
| VS Code extension | Requires separate Node packaging and marketplace authorization | roadmap, ADR-011 |
| GitHub App | Requires external app registration and credentials | roadmap, ADR-011 |
| Tree-sitter / multi-language AST | Optional third-party parsers conflict with zero-dependency core | roadmap, ADR-009, ADR-011 |
| Data-flow/taint analysis | Requires deeper language semantics; risk of unsound claims | roadmap, ADR-011 |
| Online vulnerability DB / SBOM / license analysis | Network-dependent optional feature | roadmap, ADR-011 |
| in-toto/SLSA signing | Requires optional crypto/signing tooling and trust distribution | roadmap, ADR-005, ADR-011, F-024 |
| Sandboxed plugin ecosystem | Execution security cannot be guaranteed in-process | roadmap, ADR-011 |
| SBOM and signing artifacts | Deferred packaging/trust hardening; release artifact SHA-256 checksums are generated as `SHA256SUMS` on the GitHub Release | F-013, F-024, `RELEASE_READINESS.md` |

## External blockers and unverified items

| Item | Status | Impact |
|---|---|---|
| GitHub Actions hosted runs | Blocked: owner account locked for Actions billing (left aside at maintainer direction) | Workflows not executed remotely. Pinned/reviewed locally; every workflow command was executed locally and the test matrix was reproduced on Windows CPython 3.11.1/3.12.16/3.13.18 and Linux containers CPython 3.11.18/3.12.16/3.13.18. |
| macOS runtime | Not available locally | macOS-specific behavior and the macOS 3.12 CI job are unexecuted; POSIX behavior and symlink tests were exercised in Linux containers. |
| PyPI publishing | Not attempted | No PyPI credentials were configured; release artifacts are available from the GitHub Release instead. |
| Independent third-party security audit | Not commissioned | Security evidence is an internal self-review plus adversarial tests (`SECURITY_REVIEW.md`, `AUDIT_FINDINGS.md`). |
