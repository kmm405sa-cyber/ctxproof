# Test and Validation Results - ctxproof 2.0.0

Recorded: 2027-01-01. All results below are from commands executed locally in the
repository working tree. Nothing in this file is projected or assumed; unexecuted
checks are listed as unverified.

Environments used:

- **Windows host:** Windows 11 (NT 10.0.26300.0), Git 2.56.1, with CPython 3.11.1,
  3.12.16 and 3.13.18 (the 3.12 and 3.13 runtimes were provisioned locally with `uv`).
- **Linux containers:** `python:3.11-slim`, `python:3.12-slim` and `python:3.13-slim`
  run through Docker Desktop 29.10.2 on the same Windows host, each with Git 2.47.3
  installed in the container and the repository mounted at `/src`:
  CPython 3.11.18, 3.12.16 and 3.13.18.

Hosted GitHub Actions execution is not included: jobs cannot start on the owner
account because of an Actions billing lock, and no macOS host was available. Those
items are listed under "Not verified locally".

## Summary

| Check | Command | Result |
|---|---|---|
| Byte-compilation | `python -m compileall -q ctxproof tests scripts` | Pass (exit 0) |
| Tests, Windows CPython 3.11.1 | `python -m unittest discover -s tests -t .` | **313 tests: 310 passed, 3 skipped, 0 failures, 0 errors** in 89.8 s |
| Tests, Windows CPython 3.12.16 | same | **313 tests: 310 passed, 3 skipped, 0 failures, 0 errors** in 93.0 s |
| Tests, Windows CPython 3.13.18 | same | **313 tests: 310 passed, 3 skipped, 0 failures, 0 errors** in 91.3 s |
| Tests, Linux container CPython 3.11.18 | same (in `python:3.11-slim`) | **313 tests: 313 passed, 0 skipped, 0 failures, 0 errors** in 9.4 s |
| Tests, Linux container CPython 3.12.16 | same (in `python:3.12-slim`) | **313 tests: 313 passed, 0 skipped, 0 failures, 0 errors** in 9.7 s |
| Tests, Linux container CPython 3.13.18 | same (in `python:3.13-slim`) | **313 tests: 313 passed, 0 skipped, 0 failures, 0 errors** in 9.7 s |
| Self-scan, 2.0.0 change set | `python -m ctxproof check --fail-on error --color never` (before committing) | Pass (exit 0): 0 errors, 1 warning (`RSK001` change size), legacy score 95/100 (A), risk 15/100 (moderate) |
| Self-scan, clean worktree | `python -m ctxproof check --fail-on error --color never` (after committing) | Pass (exit 0): 0 findings, score 100/100 (A) |
| Markdown link check | `python scripts/check_links.py` | Pass: 24 Markdown files checked, 0 broken relative links |
| Whitespace check | `git diff --check` (tracked changes) | Exit 0 (git reported only LF-to-CRLF informational warnings) |
| YAML parse | PyYAML `safe_load` on 10 workflow/action/template/example files | All parsed (validation only; PyYAML is not a runtime dependency) |
| JSON schema parse | `json.loads` on `schemas/report-v2.schema.json`, `schemas/evidence-v1.schema.json` | Both parse as JSON |
| JSON Schema validation | `jsonschema` 4.26.0 (Draft 2020-12) in a throwaway venv | Both schemas meta-valid; real report and manifest outputs valid; malformed negative controls rejected (details below) |
| Encoding scan | Script over text files | All UTF-8; no U+FFFD replacement characters |
| Wheel build and install | `pip wheel . --no-deps`, and `python -m build --wheel` in a temporary `venv` | Pass: `ctxproof-2.0.0-py3-none-any.whl`, 37 archive entries (96,029 bytes with `pip wheel`; 96,113 bytes with `build`) |
| Source distribution build and install | `python -m build --sdist`, fresh `venv`, `pip install --no-deps <sdist>` | Pass: `ctxproof-2.0.0.tar.gz`, 128 entries; installed into `site-packages`; CLI/rules/check smoke pass |
| Installed CLI smoke | `ctxproof --version`, `rules`, `explain SP001`, `--help`, `doctor --json`, `check` | Pass (exit 0); `rules` lists 21 rules; `doctor --json` valid JSON |
| Installed MCP smoke | stdio `initialize` + `notifications/initialized` + `tools/list` + `tools/call` | Pass: protocol `2025-06-18`, 6 tools, `ctxproof_check` JSON returned |
| Evidence round-trip (installed wheel) | `evidence create` then `evidence verify` in temporary repository | Pass: `valid` / `verified`, exit 0 |
| Benchmark | `python scripts/benchmark.py --json-out ...` | Completed; numbers in [BENCHMARK_RESULTS.md](BENCHMARK_RESULTS.md) |

Run order note: the 2.0.0 code and test suite were unchanged during the extended
validation runs (Windows CPython 3.12.16/3.13.18, Linux containers, sdist build and
JSON Schema validation). The self-scan of the uncommitted 2.0.0 change set produced
the 1 `RSK001` warning shown above; after committing, a clean worktree has no diff
and therefore no findings.

## Test suite breakdown

Run with `python -m unittest discover -s tests -t . -v`. Modules and test counts
were collected with `unittest.TestLoader`; the same 313 tests were collected and
reported as passing (or skipped on Windows) on all six configurations.

| Module | Tests | Focus |
|---|---|---|
| `test_cli` | 28 | 1.x CLI commands, exit codes, formats, output contracts |
| `test_structure_rules` | 22 | 1.x structure/hygiene/risk/dependency/repository rules |
| `test_agent` | 18 | Contract parsing, claim kinds, verdicts, `--run-checks`, rendering, path containment |
| `test_documentation` | 15 | DOC001-DOC005, link extraction, moved/deleted docs |
| `test_diffparse` | 15 | Unified diff parsing, renames, binary, quoted paths |
| `test_evidence` | 15 | Manifest build/digest/state/verify, staleness, tampering, mutation guard (1 symlink test skipped on Windows) |
| `test_cli_v2` | 13 | doctor, baseline, graph, impact, evidence, agent, mcp CLI, init/explain |
| `test_config` | 10 | 1.x config strictness and loading |
| `test_config_v2` | 12 | Schema 2, suppressions, env precedence, size cap |
| `test_security` | 12 | SP001-SP003, sensitive files, secret non-disclosure |
| `test_suppressions` | 12 | Baseline write/load, config/baseline suppression, expiry, fingerprints |
| `test_render_v2` | 12 | HTML, JUnit, suppressed sections, risk in all formats, injection safety |
| `test_render` | 11 | Text, JSON, Markdown, SARIF contracts |
| `test_depgraph` | 11 | Python/JS import graph, cycles, impact, DOT/JSON export |
| `test_model` | 9 | Finding fingerprints, scoring, schema 2 serialization |
| `test_python_ast` | 9 | AST001/AST002 rule behavior and false-positive cases |
| `test_security_extra` | 9 | SEC001/SEC002 and URL/webhook credential formats |
| `test_mcp` | 9 | Protocol lifecycle, tool schemas, read-only guarantees, errors |
| `test_assessment` | 8 | Risk dimensions, caps, levels, drivers, determinism |
| `test_gitio` | 8 | Env sanitization, timeout, output cap, missing git, ref validation, helpers |
| `test_paths` | 8 | Path normalization, excludes, symlink containment (2 symlink tests skipped on Windows) |
| `test_scanner` | 8 | Orchestration, baseline exclusion, profile/ignore resolution, analysis metadata |
| `test_astpy` | 6 | Parse status, symbols, imports, mutable defaults |
| `test_textsafe` | 6 | Control/bidi/separator stripping |
| `test_context` | 5 | Lazy reads, size/binary limits, escaping symlink skip |
| `test_profiles` | 5 | Profile rule sets and fail-on defaults |
| `test_tests` | 5 | TST003 skip/disable markers across frameworks |
| `test_benchmark` | 2 | Disposable benchmark repository generation and environment record |
| `test_check_links` | 3 | Link checker valid/missing/escaping/placeholder behavior |
| `test_languages` | 3 | Capability registry and coverage analysis |
| `test_catalog` | 4 | Catalog size (21), metadata consistency, confidence |
| **Total** | **313** | 31 test modules plus helpers |

### Skipped tests

On Windows, three tests were skipped on each of the three Python versions because
creating symlinks requires privileges not available to the test process:

- `tests.test_paths.RepoPathTests.test_accepts_symlink_pointing_inside_repository`
- `tests.test_paths.RepoPathTests.test_rejects_symlink_pointer_outside_repository`
- `tests.test_evidence.DigestTests.test_worktree_digest_does_not_follow_escaping_symlinks`

All three ran and passed in the Linux containers (where the suite reported 313
passed, 0 skipped). Windows coverage of the non-symlink containment logic is
provided by separate passing tests (`..` traversal, absolute paths, drive-qualified
paths, `repo_path` checks).

## What was tested in depth

- **Real git repositories:** helper `tests/helpers.py` creates temporary git
  repositories with commits, staged/unstaged/untracked files, branches and remotes
  as needed. No mocked git output for end-to-end paths.
- **Adversarial inputs:** path traversal, absolute/drive paths, escaping symlinks,
  config/contract oversize, malformed TOML/JSON, git refs starting with `-`,
  NUL/newline refs, redirecting git env variables, ANSI/BEL/bidi characters in
  paths/messages/contract statements, Markdown table pipes and backtick fences, HTML
  tags in fields, XML-invalid control characters, tampered manifest verdict and
  reasons, stale HEAD/worktree/contract, MCP unknown tools/arguments/escape/early
  requests.
- **Secret safety:** SP001/SP003 messages asserted not to contain the synthetic
  secret values across text/JSON/Markdown/SARIF/HTML/JUnit, baselines and evidence.
  Fixtures are assembled from string fragments so the repository self-scan does not
  contain credential-looking literals.
- **Determinism:** repeated rendering, manifest creation (identical bytes), risk
  calculation, fingerprint stability, graph ordering.

## Packaging smoke test details

### Wheel

```
python -m pip wheel . --no-deps -w <tmp>/dist          # isolated build env, exit 0
python -m venv <tmp>/venv                              # exit 0
<venv>/Scripts/python -m pip install --no-deps --no-index <tmp>/dist/ctxproof-2.0.0-py3-none-any.whl
```

The `pip wheel` build produced `ctxproof-2.0.0-py3-none-any.whl` (96,029 bytes, 37
archive entries; SHA-256 of that recorded build
`d25551df861d60a353bb9fb79abd3f95a3e040fc7d3c08f0e8da2c0a5208202b`). A second build
using `python -m build --sdist --wheel` (temporary venv with `build`, isolated build
backend) produced a 96,113-byte wheel with the same 37-entry layout: 31 `ctxproof/`
package entries plus 6 `.dist-info` metadata entries, with no runtime dependencies.
Wheel bytes and hashes vary with build tooling and archive timestamps; the package
contents did not change.

Smoke results with the installed console script in a temporary git repository:

- `ctxproof --version` -> `ctxproof 2.0.0`
- `ctxproof rules` -> 21-row table (22 lines with header); `rules --json` returns 21
  objects; `ctxproof explain SP001` -> exit 0
- `ctxproof doctor --json` -> exit 0, JSON keys `config, git, languages, network,
  platform, python, repository, schema, tool, version`
- `ctxproof check --fail-on error --color never` -> exit 0, expected summary and
  info finding for an undocumented code change; `python -m ctxproof check ...` from
  the same environment also exits 0
- MCP stdio handshake -> 3 responses (initialize, tools/list, check call) for a
  4-message session including `notifications/initialized`; protocol `2025-06-18`,
  server `ctxproof 2.0.0`, six tools, check summary `files=1, infos=1,
  result=pass`. Separate smoke calls returned 23 language entries from
  `ctxproof_languages`; invalid `staged`+`base` arguments and unknown tools returned
  JSON-RPC `-32602`; a traversal evidence path returned `isError: true`
- `evidence create` + `evidence verify` -> `status=valid`, `verdict=verified`, exit 0
- From a neutral working directory, `import ctxproof` and
  `importlib.metadata.version("ctxproof")` resolved to the isolated venv's
  `site-packages` and reported version `2.0.0`

### Source distribution

`python -m build --sdist` (in a temporary venv with `build`) produced
`ctxproof-2.0.0.tar.gz`: 128 archive entries.

- Directory entry counts: `.github` 8, `ctxproof` 32, `ctxproof.egg-info` 5,
  `docs` 15, `examples` 8, `schemas` 2, `scripts` 2, `tests` 33, plus top-level
  files including `README.md`, `LICENSE`, `CHANGELOG.md`, `SECURITY.md`,
  `CONTRIBUTING.md`, `GOVERNANCE.md`, `SUPPORT.md`, `CODE_OF_CONDUCT.md`,
  `MANIFEST.in`, `action.yml`, `.pre-commit-hooks.yaml`, `pyproject.toml`,
  `PKG-INFO` and generated `setup.cfg`.
- Required-content check confirmed `docs/REPORT.md`,
  `docs/engineering/TEST_RESULTS.md`, both schemas, `examples/.ctxproof.toml`,
  example contracts, both scripts, `.github/workflows/ci.yml`, `tests/helpers.py`
  and the governance files are present.
- `PKG-INFO`: `Name: ctxproof`, `Version: 2.0.0`, `License-Expression: MIT`,
  `Requires-Python: >=3.11`, and no `Requires-Dist` entries.
- Installed with `pip install --no-deps <sdist>` in a fresh venv (exit 0). From a
  neutral working directory, `import ctxproof` resolved to the venv's
  `site-packages`, distribution version was `2.0.0`, `ctxproof --version` printed
  `ctxproof 2.0.0`, `ctxproof rules --json` returned 21 objects, and
  `ctxproof check --fail-on error --color never` in a temporary git repository
  exited 0 with `PASS`.
- Exact sdist bytes and hash are not recorded because editing documentation changes
  the archive.

The `python -m build` runs leave locally ignored `build/` and `ctxproof.egg-info/`
directories; they are not tracked by git.

## JSON Schema validation details

`jsonschema` 4.26.0 was installed only in a temporary virtual environment (it is not
a project or test dependency). Both schema files passed
`Draft202012Validator.check_schema`.

Validated real CLI outputs with `Draft202012Validator` and `FormatChecker`:

- `report-v2.schema.json`: a JSON report with findings (5 findings, risk `critical`
  100) validated with 0 errors; a second run with a config suppression for `SEC001`
  (3 active findings, 2 suppressed, risk `moderate` 31) validated with 0 errors.
- `evidence-v1.schema.json`: manifests from `evidence create` for all three verdicts
  validated with 0 errors - `verified` (claim status `verified`), `failed` (claim
  status `refuted`) and `unverified` (claim status `unverified`).
- Negative controls: a report with an invalid finding `confidence` and missing
  `assessment.score` was rejected with 2 errors; a manifest with `digest: "md5:abc"`
  and `verdict: "maybe"` was rejected with 2 errors.

## Not verified locally (stated limits)

| Item | Reason | Evidence available |
|---|---|---|
| GitHub-hosted CI workflow execution | Owner account locked for GitHub Actions billing; jobs fail before start. Left aside during this validation pass. | Workflow actions pinned to commit SHAs verified with `git ls-remote`; YAML parses; every workflow command executed locally on Windows and Linux containers |
| macOS execution | No macOS host was available; local hosts were Windows 11 and Linux containers | Tests use cross-platform Python and real git; POSIX behavior was exercised on Linux. The macOS 3.12 CI job is defined but unexecuted |
| Benchmark on other hardware/OS | Single host (Windows 11, CPython 3.11.1) | [BENCHMARK_RESULTS.md](BENCHMARK_RESULTS.md) explicitly single-host |
| Independent third-party security audit | Not commissioned | Self-review in [SECURITY_REVIEW.md](SECURITY_REVIEW.md) and [AUDIT_FINDINGS.md](AUDIT_FINDINGS.md) |
| PyPI publication | No PyPI credentials configured in the environment; publishing was not attempted | Release artifacts are attached to the GitHub Release; see [RELEASE_READINESS.md](RELEASE_READINESS.md) |

## Notes for reproducibility

- Suppression-expiry tests inject explicit dates (`today=...`) or use dates far in
  the past (`2020-01-01`); the suite does not depend on the wall-clock date at the
  recorded run time (2027-01-01). Future runs remain valid while those fixture dates
  stay in the past.
- Tests create temporary repositories under the system temp directory and remove
  them afterwards; a killed test process may leave stray `ctxproof-*` temp folders.
- `scripts/check_links.py` skips `.git`, build outputs, virtual environments and
  `*.egg-info` directories.
- Linux runs used the official slim Python images with `git` installed via `apt-get`
  inside the container; the mounted source tree was read-only from the tests'
  perspective (all test repositories are created under `/tmp` in the container):
  `docker run --rm -v "<repo>:/src" -w /src python:3.12-slim sh -c "apt-get update -qq && apt-get install -y --no-install-recommends git && python -m unittest discover -s tests -t ."`.
- CPython 3.12.16 and 3.13.18 on Windows were provisioned with `uv python install`
  and invoked directly; `uv` is not a project dependency.
