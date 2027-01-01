# CTXPROOF 2.0 Engineering Plan

This plan records the scope, sequencing, and explicit non-goals for the 2.0 upgrade.
It is an internal engineering record; user-facing documentation lives in the README
and `docs/REPORT.md`. Final status is tracked in `IMPLEMENTATION_STATUS.md`.

## Baseline (1.0.0)

- Version: 1.0.0, 40 tracked files, 16 rules across 7 categories.
- Tests: 113 `unittest` tests, all passing on Windows 11 with Python 3.11.1.
- Architecture: `gitio` -> `diffparse` -> `context` -> `rules` -> `render`,
  single-process CLI.
- Runtime dependencies: none (standard library and local `git` only).
- Known baseline weaknesses are recorded in `AUDIT_FINDINGS.md` (F-001..F-014).

## 2.0 Objectives

1. **Reposition** CTXPROOF as the independent verification layer for AI-generated code
   ("Trust the evidence, not the agent") without breaking 1.x workflows.
2. **Agent verification engine**: task contracts, claim manifests, deterministic
   verdicts, explicit unsupported-claim handling, and opt-in execution of contract
   checks.
3. **Evidence manifests**: state-bound, content-addressed verification records with
   stale-state and integrity detection.
4. **Deeper deterministic analysis**: Python AST analysis, additional high-precision
   security/test rules, language capability registry, change-impact and dependency
   graph.
5. **Policy and configuration**: versioned config schema, profiles, suppression with
   reasons and expiry dates, baselines, environment overrides with explicit precedence.
6. **Reporting**: confidence and risk assessment, HTML and JUnit XML formats,
   injection-safe rendering, JSON schema v2.
7. **Hardening**: symlink containment, sanitized git subprocess environment, timeouts,
   terminal/Markdown/HTML injection defenses, secret-safe diagnostics.
8. **Integrations**: read-only MCP stdio server, GitHub Actions composite action and
   examples, GitLab/pre-commit snippets, agent instruction templates.
9. **Documentation and governance**: updated README/report, ADRs, security review,
   contribution/governance/support documents, issue and PR templates.

## Phases and Deliverables

| Phase | Scope | Status gate | Outcome |
|---|---|---|---|
| 0 | Baseline audit, plan, persistent status files | Existing tests pass | Done: 113 tests passed; F-001..F-014 recorded |
| 1 | Config v2, profiles, suppressions, baseline, hardening, git safety | Regression tests pass | Done: `test_config_v2`, `test_profiles`, `test_suppressions`, `test_gitio`, `test_paths`, `test_context` |
| 2 | AST/language registry, new rules, risk/confidence, report schemas | Rule tests pass | Done: 21 rules, `AST001`/`AST002`/`SEC001`/`SEC002`/`TST003`, `test_assessment`, `test_catalog`, `test_python_ast`, `test_astpy`, `test_languages` |
| 3 | Dependency graph and impact analysis commands | Graph/impact tests pass | Done: `depgraph.py`, `graph`, `impact`, `test_depgraph` |
| 4 | Agent contract and claim verification engine | Agent tests pass | Done: `agent.py`, `test_agent` (18 tests) |
| 5 | Evidence manifest create/verify | Evidence tests pass | Done: `evidence.py`, `test_evidence` (15 tests) |
| 6 | HTML/JUnit renderers, CLI commands, MCP stdio server | Renderer/CLI/MCP tests pass | Done: `test_render_v2`, `test_cli_v2`, `test_mcp` |
| 7 | Documentation, examples, benchmark, release preparation | Self-scan, packaging smoke test | Done locally: docs/examples/schemas/governance written; self-scan 0 errors; wheel and sdist build/install smoke tests passed; JSON Schema validation passed; benchmark recorded |
| 8 | Independent audit pass and final report | No open critical/high findings | Done: F-001..F-025 adjudicated; 0 open high/critical; residual risks documented; hosted CI and macOS remain unverified; tag `v2.0.0` and GitHub Release published |

## Explicit Non-Goals for 2.0.0

The following items from the broader product brief are intentionally not shipped in
2.0.0. They are documented as deferred rather than advertised as working (see
ADR-011 in `ARCHITECTURE_DECISIONS.md`):

- Local web dashboard and hosted services.
- VS Code extension and marketplace publication.
- GitHub App.
- Full data-flow/taint analysis and multi-language AST parsers (Tree-sitter or others).
- Automatic execution of arbitrary repository commands outside explicit,
  contract-defined checks with `--run-checks`.
- External/remote attestation signing (in-toto/SLSA signing flows) and online
  vulnerability database integrations.
- SBOM generation and license analysis.
- Automatic network-backed plugin loading or a sandboxed plugin ecosystem.

These are tracked in `IMPLEMENTATION_STATUS.md` and the roadmap section of the report.

## Engineering Constraints

- Python 3.11+ standard library only at runtime; no third-party dependencies in the
  wheel.
- Deterministic, locale-independent output for repository-derived data.
- No network calls in the core or CLI; MCP uses stdio only.
- Secrets and raw matched values are never echoed.
- Backward compatibility: existing `check` flags, rule IDs, config keys, and exit
  codes remain valid. JSON output stays additive under a new schema version.
- No force pushes, no public history rewrites, no fabricated metrics.
- Commit authorship uses the project identity only; no AI attribution is added to
  repository content or history.

## Final Outcome Summary

- 21 rules, 6 output formats, 13 CLI command groups, read-only MCP server with 6 tools.
- 313 tests across 31 test modules, validated on Windows CPython 3.11.1/3.12.16/3.13.18
  (310 passed, 3 symlink tests skipped each) and Linux containers CPython
  3.11.18/3.12.16/3.13.18 (313 passed, 0 skipped each), with 0 failures/errors.
- Local validation, isolated wheel and sdist build/install smoke tests, JSON Schema
  validation with `jsonschema` 4.26.0, and benchmark executed; records in
  `TEST_RESULTS.md`, `BENCHMARK_RESULTS.md` and `RELEASE_READINESS.md`.
- Release `v2.0.0`: annotated tag pushed and GitHub Release published with wheel,
  sdist and `SHA256SUMS`; not published to PyPI (no credentials configured).
- GitHub-hosted CI execution could not be verified due to an account billing lock;
  macOS was not executed locally. Both limits are stated in the README and release
  records.
