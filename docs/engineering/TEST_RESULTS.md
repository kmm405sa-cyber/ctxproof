# Test and Validation Results - ctxproof 2.0.0

Recorded: 2027-01-01. Host: Windows 11, CPython 3.11.1, Git 2.56.1. All results
below are from commands executed locally in the repository working tree. Nothing
in this file is projected or assumed; unexecuted checks are listed as unverified.

## Summary

| Check | Command | Result |
|---|---|---|
| Byte-compilation | `python -m compileall -q ctxproof tests scripts` | Pass (exit 0) |
| Unit/integration tests | `python -m unittest discover -s tests -t .` | **313 tests collected: 310 passed, 3 skipped, 0 failures, 0 errors** in 89.8 s |
| Self-scan | `python -m ctxproof check --fail-on error --color never` | Pass (exit 0): 0 errors, 1 warning (`RSK001` change size), legacy score 95/100 (A), risk 15/100 (moderate) |
| Markdown link check | `python scripts/check_links.py` | Pass: 24 Markdown files checked, 0 broken relative links |
| Whitespace check | `git diff --check` (tracked changes) | Exit 0 (git reported only LF-to-CRLF informational warnings) |
| YAML parse | PyYAML `safe_load` on 10 workflow/action/template/example files | All parsed (validation only; PyYAML is not a runtime dependency) |
| JSON schema parse | `json.loads` on `schemas/report-v2.schema.json`, `schemas/evidence-v1.schema.json` | Valid JSON; full meta-schema validation not run (`jsonschema` not installed) |
| Encoding scan | Script over text files | All UTF-8; no U+FFFD replacement characters |
| Wheel build and install | `pip wheel . --no-deps`, `venv`, `pip install --no-deps --no-index <wheel>` | Pass: `ctxproof-2.0.0-py3-none-any.whl`, 96,029 bytes, 37 archive entries |
| Installed CLI smoke | `ctxproof --version`, `rules`, `explain SP001`, `--help`, `doctor --json`, `check` | Pass (exit 0); `rules` lists 21 rules; `doctor --json` valid JSON |
| Installed MCP smoke | stdio `initialize` + `notifications/initialized` + `tools/list` + `tools/call` | Pass: protocol `2025-06-18`, 6 tools, `ctxproof_check` JSON returned |
| Evidence round-trip (installed wheel) | `evidence create` then `evidence verify` in temporary repository | Pass: `valid` / `verified`, exit 0 |
| Benchmark | `python scripts/benchmark.py --json-out ...` | Completed; numbers in [BENCHMARK_RESULTS.md](BENCHMARK_RESULTS.md) |

Run order note: the full suite was run after the final code, script, test and
documentation edits. The self-scan was run on the uncommitted 2.0.0 change set; a
clean worktree after committing has no diff and therefore no findings except
repository-level checks (none expected).

## Test suite breakdown

Run with `python -m unittest discover -s tests -t . -v`. Modules and test counts
were collected with `unittest.TestLoader`:

| Module | Tests | Focus |
|---|---|---|
| `test_cli` | 28 | 1.x CLI commands, exit codes, formats, output contracts |
| `test_structure_rules` | 22 | 1.x structure/hygiene/risk/dependency/repository rules |
| `test_agent` | 18 | Contract parsing, claim kinds, verdicts, `--run-checks`, rendering, path containment |
| `test_documentation` | 15 | DOC001-DOC005, link extraction, moved/deleted docs |
| `test_diffparse` | 15 | Unified diff parsing, renames, binary, quoted paths |
| `test_evidence` | 15 | Manifest build/digest/state/verify, staleness, tampering, mutation guard |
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
| `test_paths` | 8 | Path normalization, excludes, symlink containment (1 skipped on Windows) |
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

Collected total: 313. Outcome: `OK (skipped=3)`.

### Skipped tests

Three tests were skipped because creating symlinks on this Windows host requires
privileges not available to the test process:

- `tests/test_evidence.py`: symlink target recorded without following (worktree
  digest).
- `tests/test_paths.py`: two symlink containment/escape tests.

These are written to run on hosts where symlink creation succeeds (for example
Linux/macOS CI runners or Windows with Developer Mode). They were **not** executed
on this host; the non-symlink containment logic is covered by separate tests
(`..` traversal, absolute paths, drive-qualified paths, `repo_path` checks).

## What was tested in depth

- **Real git repositories:** helper `tests/helpers.py` creates temporary git
  repositories with commits, staged/unstaged/untracked files, branches and remotes
  as needed. No mocked git output for end-to-end paths.
- **Adversarial inputs:** path traversal, absolute/drive paths, escaping symlinks
  (where permitted), config/contract oversize, malformed TOML/JSON, git refs starting
  with `-`, NUL/newline refs, redirecting git env variables, ANSI/BEL/bidi characters
  in paths/messages/contract statements, Markdown table pipes and backtick fences,
  HTML tags in fields, XML-invalid control characters, tampered manifest verdict and
  reasons, stale HEAD/worktree/contract, MCP unknown tools/arguments/escape/early
  requests.
- **Secret safety:** SP001/SP003 messages asserted not to contain the synthetic
  secret values across text/JSON/Markdown/SARIF/HTML/JUnit, baselines and evidence.
  Fixtures are assembled from string fragments so the repository self-scan does not
  contain credential-looking literals.
- **Determinism:** repeated rendering, manifest creation (identical bytes), risk
  calculation, fingerprint stability, graph ordering.

## Packaging smoke test details

```
python -m pip wheel . --no-deps -w <tmp>/dist          # isolated build env, exit 0
python -m venv <tmp>/venv                              # exit 0
<venv>/Scripts/python -m pip install --no-deps --no-index <tmp>/dist/ctxproof-2.0.0-py3-none-any.whl
```

Wheel: `ctxproof-2.0.0-py3-none-any.whl` (96,029 bytes, 37 archive entries; SHA-256
`d25551df861d60a353bb9fb79abd3f95a3e040fc7d3c08f0e8da2c0a5208202b`). The wheel
contains only the `ctxproof` package modules and `.dist-info` metadata, with no
runtime dependencies. `docs/`, `schemas/`, `examples/`, `scripts/` and `tests/` are
listed in `MANIFEST.in` for source distributions and remain in the repository; they
are **not** installed by the wheel.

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

## Not verified locally (stated limits)

| Item | Reason | Evidence available |
|---|---|---|
| GitHub-hosted CI workflow execution | Owner account locked for GitHub Actions billing; jobs fail before start | Workflow actions pinned to commit SHAs verified with `git ls-remote`; YAML parses; every workflow command executed locally |
| Python 3.12 and 3.13 | Only Python 3.11.1 installed on host | Classifiers declare 3.11-3.13; code uses standard-library APIs available in 3.11+; not executed |
| Linux and macOS execution | Host is Windows only | Tests use `os.symlink`/`tempfile`/POSIX path normalization cross-platform; POSIX-only symlink tests skipped here; not executed |
| Full JSON Schema meta-validation | `jsonschema` package not installed | Schemas parse as JSON; actual outputs are structurally asserted by `test_model`, `test_render_v2`, `test_evidence`; not validated by an external schema engine |
| Source distribution build | Only wheel build was exercised with `pip wheel` | `MANIFEST.in` included; no `python -m build` sdist was produced or installed |
| Benchmark on other hardware/OS | Single host | [BENCHMARK_RESULTS.md](BENCHMARK_RESULTS.md) explicitly single-host |
| Independent third-party security audit | Not commissioned | Self-review in [SECURITY_REVIEW.md](SECURITY_REVIEW.md) and [AUDIT_FINDINGS.md](AUDIT_FINDINGS.md) |

## Notes for reproducibility

- Suppression-expiry tests inject explicit dates (`today=...`) or use dates far in
  the past (`2020-01-01`); the suite does not depend on the wall-clock date at the
  recorded run time (2027-01-01). Future runs remain valid while those fixture dates
  stay in the past.
- Tests create temporary repositories under the system temp directory and remove
  them afterwards; a killed test process may leave stray `ctxproof-*` temp folders.
- `scripts/check_links.py` skips `.git`, build outputs, virtual environments and
  `*.egg-info` directories.
