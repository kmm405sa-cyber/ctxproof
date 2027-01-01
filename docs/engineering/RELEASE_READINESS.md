# Release Readiness - ctxproof 2.0.0

Assessment date: 2027-01-01. Target version: `2.0.0`.

## Decision

**Released as git tag `v2.0.0` and GitHub Release; not published to PyPI.**
All implementable scope for 2.0.0 is complete and was validated locally across
Windows CPython 3.11.1/3.12.16/3.13.18 and Linux containers CPython
3.11.18/3.12.16/3.13.18, including JSON Schema validation and wheel/sdist
build-and-install smoke tests. Hosted GitHub Actions execution remains unverified
due to the owner account's Actions billing lock (left aside at maintainer
direction), and macOS execution was not available locally. No PyPI credentials were
configured, so PyPI publication was not attempted.

Release page: <https://github.com/kmm405sa-cyber/ctxproof/releases/tag/v2.0.0>

## Release checklist

| Item | Status | Evidence |
|---|---|---|
| Version `2.0.0` in package and build metadata | Done | `ctxproof/__init__.py` (`__version__ = "2.0.0"`), `pyproject.toml` dynamic version, `ctxproof --version` smoke |
| Zero runtime dependencies | Done | `dependencies = []`; stdlib-only imports reviewed; wheel has no `Requires-Dist` |
| Test suite | Pass locally on 6 configurations | Windows CPython 3.11.1/3.12.16/3.13.18: 310 passed, 3 symlink tests skipped each; Linux containers CPython 3.11.18/3.12.16/3.13.18: 313 passed, 0 skipped each; 0 failures/errors; see [TEST_RESULTS.md](TEST_RESULTS.md) |
| Self-scan (`--fail-on error`) | Pass | 0 errors, 1 warning `RSK001` (size of the 2.0 change itself), exit 0; clean worktree after commit: 0 findings; see [TEST_RESULTS.md](TEST_RESULTS.md) |
| Byte-compilation | Pass | `python -m compileall -q ctxproof tests scripts` exit 0 |
| Markdown links | Pass | `python scripts/check_links.py`: 24 Markdown files, 0 broken relative links |
| `git diff --check` | Pass | Exit 0 (only LF/CRLF informational warnings from git) |
| JSON schemas | Validated externally | `jsonschema` 4.26.0 (Draft 2020-12) meta-validated both schemas; real `report-v2` outputs (with findings and with suppressions) and `evidence-v1` manifests (verified/failed/unverified) valid; malformed negative controls rejected |
| YAML files | Parse cleanly | Workflow, action, pre-commit, Dependabot, issue templates and examples parsed with PyYAML (validation only) |
| Wheel build and installed CLI/MCP/evidence smoke | Pass | Isolated wheel via `pip wheel` and `python -m build`; installed entry point and MCP/evidence smoke; details in [TEST_RESULTS.md](TEST_RESULTS.md) |
| Source distribution build and install | Pass | `python -m build --sdist` -> 128-entry `ctxproof-2.0.0.tar.gz` including docs, schemas, examples, scripts, tests, `.github` and governance files; installed in a fresh venv from `site-packages`; CLI/rules/check smoke passed |
| Benchmark | Recorded | [BENCHMARK_RESULTS.md](BENCHMARK_RESULTS.md) from `scripts/benchmark.py` |
| README, report, changelog, security, contributing | Updated | `README.md`, `docs/REPORT.md`, `CHANGELOG.md` (`[2.0.0] - 2027-01-01`), `SECURITY.md`, `CONTRIBUTING.md` |
| Architecture, threat model, agent, evidence, MCP docs | Updated/added | `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/AGENT_WORKFLOW.md`, `docs/EVIDENCE.md`, `docs/MCP.md` |
| Engineering records | Complete | `ENGINEERING_PLAN.md`, `IMPLEMENTATION_STATUS.md`, `ARCHITECTURE_DECISIONS.md` (ADR-001..ADR-013), `AUDIT_FINDINGS.md` (F-001..F-025), `SECURITY_REVIEW.md`, `TEST_RESULTS.md`, `BENCHMARK_RESULTS.md`, this file |
| Governance/community files | Present | `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`, `SUPPORT.md`, issue forms, PR template, Dependabot config |
| Examples and integration assets | Present | `examples/*`, `action.yml`, `.pre-commit-hooks.yaml` |
| Workflow actions pinned | Done in repo | `actions/checkout` v4.2.2 `11bd71901bbe5b1630ceea73d27597364c9af683`; `actions/setup-python` v5.6.0 `a26af69be951a213d495a4c3e4e4022e16d87065` (verified via `git ls-remote`) |
| Hosted CI workflow executed | **Not verified** | GitHub Actions jobs blocked before start by owner account billing lock; left aside at maintainer direction |
| macOS runner execution | **Not verified** | No macOS host available locally; POSIX behavior exercised in Linux containers; macOS 3.12 job is defined but unexecuted |
| Commits pushed to `main` | Yes | Fast-forward push without force; release commit is the tip of `main` |
| Git tag `v2.0.0` | Created and pushed | Annotated tag on the release commit (`git show v2.0.0`) |
| GitHub Release | Published | Built from tag `v2.0.0` with release notes from `CHANGELOG.md` and assets `ctxproof-2.0.0-py3-none-any.whl`, `ctxproof-2.0.0.tar.gz`, `SHA256SUMS` |
| Release artifact checksums | Generated | `SHA256SUMS` attached to the GitHub Release for wheel and sdist |
| PyPI publication | Not attempted | No PyPI credentials configured in the release environment |
| SBOM / signing | Deferred (F-013, F-024) | Not advertised as available |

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

1. Hosted CI did not execute (billing lock); workflow and every workflow command
   were executed locally instead.
2. macOS execution was not available locally; Windows 11 and Linux containers were
   executed. macOS-specific behavior remains unverified until hosted CI runs.
3. Three symlink-creation tests are skipped on Windows without symlink privilege;
   all three ran and passed in the Linux containers.
4. `--run-checks` executes trusted contract commands unsandboxed.
5. Evidence digests provide integrity and state binding, not authenticity/signature.
6. Rules are deterministic heuristics; a clean run is not a proof of safety.
7. Deferred features (dashboard, VS Code extension, GitHub App, taint analysis,
   Tree-sitter/multi-language AST, online vulnerability data, SBOM/license analysis,
   in-toto/SLSA signing, sandboxed plugins) are not present in 2.0.0.
8. No independent third-party security audit was performed.
9. PyPI package was not published; the release is available from GitHub Release
   assets (wheel and sdist) and source.

## Remaining optional maintainer steps

1. Resolve the GitHub Actions billing lock so the `CI` workflow can run on `main`
   and tag pushes for independent multi-OS/Python confirmation, including macOS.
2. If PyPI distribution is desired, configure PyPI trusted publishing or an API
   token and upload the released wheel and sdist; compare against the release
   `SHA256SUMS`.
3. For future releases: update the version and `CHANGELOG.md`, run the validation
   commands below, build with `python -m build`, create an annotated tag, and
   publish a GitHub Release with artifacts and checksums.

## Verification commands for reviewers

```bash
python -m compileall -q ctxproof tests scripts
python -m unittest discover -s tests -t . -v
python -m ctxproof check --fail-on error --color never
python scripts/check_links.py
python scripts/benchmark.py
python -m pip wheel . --no-deps -w dist
```

Additional checks recorded in [TEST_RESULTS.md](TEST_RESULTS.md): sdist/wheel build
with `python -m build` (requires the `build` package in a dev environment), JSON
Schema validation with `jsonschema` 4.26.0 (dev-only), and Linux container test runs
for CPython 3.11, 3.12 and 3.13.

Run from the repository root with Python 3.11+ and Git installed.
`scripts/benchmark.py` and `scripts/check_links.py` are maintenance tools and are
not installed as console entry points.
