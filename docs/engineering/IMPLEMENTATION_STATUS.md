# CTXPROOF Implementation Status

Last updated: 2027-01-01 (completion of 2.0.0 implementation, before release tagging).

## Current Milestone

**2.0.0 implementation complete and locally validated.** All phases P0-P11 are done.
P12 (local validation, benchmark, packaging and documentation) is done; pushing
commits and any tag/release are maintainer actions tracked in
[RELEASE_READINESS.md](RELEASE_READINESS.md).

- Version: `2.0.0` (`ctxproof/__init__.py`, `pyproject.toml`).
- Tests: **313 collected, 310 passed, 3 skipped, 0 failures, 0 errors** on Windows
  11 / Python 3.11.1 (symlink tests skipped without symlink privilege).
- Rules: **21** across 8 categories, each with confidence metadata.
- Runtime dependencies: **0** (Python 3.11+ standard library + local `git`).
- Self-scan: **0 errors**, 1 warning (`RSK001`, the change size itself), exit `0` at
  `--fail-on error`.
- Packaging: isolated wheel build and installed-entry-point smoke test passed.
- Hosted CI: not executable on the owner account (GitHub Actions billing lock);
  workflow pinned, reviewed and its commands executed locally.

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
| P12 | Validation, benchmark, packaging, readiness record | Required | P10, P11 | done (local) | `scripts/benchmark.py`, `scripts/check_links.py`, `TEST_RESULTS.md`, `BENCHMARK_RESULTS.md`, `RELEASE_READINESS.md` | full suite, wheel smoke, benchmark | all |
| P13 | Push commits to `main`; optional tag/release | Required | P12 | ready to push as final step; no tag/release created | git history | - | `RELEASE_READINESS.md` |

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
| Release checksums / SBOM artifacts | Deferred packaging hardening | F-013, `RELEASE_READINESS.md` |

## External blockers and unverified items

| Item | Status | Impact |
|---|---|---|
| GitHub Actions hosted runs | Blocked: owner account locked for Actions billing | Workflows not executed remotely. Pinned/reviewed locally; every command run locally. |
| Python 3.12 / 3.13 runtime | Not installed locally | Classifiers declare support; tests ran on 3.11.1 only. |
| Linux / macOS runtime | Not available locally | Tests target cross-platform behavior (temporary repos, `os.symlink` where permitted); not executed here. |
| Release tag / GitHub release / PyPI publishing | Not created (requires explicit maintainer authorization) | Repository content is release-ready pending those steps. |
