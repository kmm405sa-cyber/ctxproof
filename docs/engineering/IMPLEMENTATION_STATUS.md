# CTXPROOF Implementation Status

Last updated: 2027-01-02 (`ctxproof` v2.3.1 release preparation on `main`; full milestone ledger in [V2_3_PROGRESS.md](V2_3_PROGRESS.md)).

## Current Milestone

**`ctxproof` v2.3.1 implemented and validated locally on Windows (`main`); packaging build, release tag `v2.3.1`, and GitHub Release prepared.**
See [RELEASE_READINESS.md](RELEASE_READINESS.md), [INDEPENDENT_BENCHMARKS.md](INDEPENDENT_BENCHMARKS.md), and [CHANGELOG.md](../../CHANGELOG.md) for v2.1.0–v2.3.1 evolution.

- Version: `2.3.1` (`ctxproof/__init__.py`, `pyproject.toml`).
- Tests: **560 collected locally on Windows 11 (`CPython 3.11.1`, `.venv` without `tiktoken`)** (`556 passed, 4 Windows symlink skips, 0 failures/errors`), **58 passed** (`tests.test_security`, `tests.test_token_opt`, `tests.test_mcp`, `tests.test_v23_integration`, `tests.test_benchmark_independent` with `tiktoken 0.14.0`), plus Hypothesis fuzzing (`1,650` examples across `11` targets, `0` failures).
- Rules: **29** across **9** categories (`SP*`, `SEC*`, `DOC*`, `ROT*`, `TST*`, `AST*`, `QLT*`, `RSK*`, `DEP*`, `REPO*`), plus `INS001`–`INS006` instruction audits (`ctxproof instructions`).
- Runtime dependencies: **0** (Python 3.11+ standard library + local `git`; optional extras `[signing]`, `[parsers]`, `[tokens]`).
- Delivered v2.3.0–v2.3.1 milestones (`V23-01`–`V23-12`): Tree-sitter engine (`ctxproof/treesitter_engine.py`), Repository Symbol Map (`ctxproof map`), Token Optimization Engine (`ctxproof context` / `pack` with exact UTF-8 byte metrics, `code-aware`, offline-safe `auto`, and optional `ctxproof[tokens]` `tiktoken` BPE encodings), independent external OSS benchmark suite (`scripts/benchmark_independent.py` + `INDEPENDENT_BENCHMARKS.md`), Context Rot Detection (`ROT001`–`ROT004`, `ctxproof rot`), Agent Instructions Validator (`ctxproof instructions`), Claude Code Stop Hook (`ctxproof hook claude-stop`), Natural Language Claim Verification (`agent verify --text`, `extract-contract`), Dry-Run Docs Repair (`ctxproof docs repair`), Diff-Scoped Formatting (`ctxproof format`), 14-tool read-only MCP server, and PyInstaller native binary automation (`scripts/build_binary.py`).

---

## Historical v2.0.0 Foundation (Archived Reference)

**2.0.0 implemented, validated and released as git tag `v2.0.0` (2027-01-01).**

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

## Delivered CLI surface (v2.3.1)

`check` (alias `scan`), `rules`, `explain`, `init`, `doctor`, `baseline`, `graph`,
`impact`, `map`, `context` (alias `pack`), `rot`, `instructions` (`check`), `docs repair`,
`format`, `hook claude-stop`, `hook install-claude`, `agent verify` (`--contract` or `--text`),
`agent template`, `agent extract-contract`, `evidence create`, `evidence verify`,
`evidence keygen`, `evidence sign`, `evidence bundle`, `evidence verify-bundle`,
`policy check`, `policy sign`, `policy verify`, `completions`, and `mcp` (14 read-only tools).
Global `-C/--directory` appears before or cleanly scoped to subcommands.

## Deferred beyond v2.3.0 / Not Implemented

| Item | Reason | Tracking |
|---|---|---|
| Local web dashboard | Scope control; no web UI in lightweight core | roadmap, ADR-011 |
| VS Code extension | Requires separate Node packaging and marketplace authorization | roadmap, ADR-011 |
| GitHub App | Requires external app registration and credentials | roadmap, ADR-011 |
| Tree-sitter / multi-language AST | Core remains zero-dependency stdlib AST + 15 lexical tokenizers; optional `tree-sitter` CST grammars (`[parsers]`) supported in `v2.3.0` (`ctxproof/treesitter_engine.py`) | `treesitter_engine.py`, ADR-009 |
| Data-flow/taint analysis | Intraprocedural Python AST flow heuristic added in `v2.2.0`; whole-program interprocedural taint remains deferred | `astpy.py`, `THREAT_MODEL.md` |
| Online vulnerability DB / license analysis | Network-dependent optional feature (`DEP002` + `blocked_packages` cover offline signals) | `THREAT_MODEL.md`, ADR-011 |
| in-toto/SLSA signing | Optional Ed25519 manifest/policy signing, trust stores, revocation, and `.zip` verification bundles shipped in `v2.1.0`–`v2.2.0`; transparency-log integration deferred | `SIGNING.md`, `archives.py` |
| Sandboxed plugin ecosystem | Execution security cannot be guaranteed in-process | roadmap, ADR-011 |
| Native binary distribution | Standalone Windows `ctxproof.exe` built and smoke-tested locally in `v2.3.0`; Linux/macOS CI workflows defined but unverified locally | `NATIVE_BINARIES.md`, `release-binaries.yml` |

## Unverified items and limitations

| Item | Status | Impact |
|---|---|---|
| GitHub Actions hosted runs | Not verified in this validation pass | Workflows not executed remotely. Pinned/reviewed locally; every workflow command was executed locally and the test matrix was reproduced on Windows CPython 3.11.1/3.12.16/3.13.18 and Linux containers CPython 3.11.18/3.12.16/3.13.18. |
| macOS runtime | Not available locally | macOS-specific behavior and the macOS 3.12 CI job are unexecuted; POSIX behavior and symlink tests were exercised in Linux containers. |
| PyPI publishing | Not attempted | No PyPI credentials were configured; release artifacts are available from the GitHub Release instead. |
| Independent third-party security audit | Not commissioned | Security evidence is an internal self-review plus adversarial tests (`SECURITY_REVIEW.md`, `AUDIT_FINDINGS.md`). |
