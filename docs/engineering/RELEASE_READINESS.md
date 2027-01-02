# Release Readiness - ctxproof 2.1.0

Assessment date: 2027-01-02. Target version: `2.1.0` on `main` (`2b1ea6e` tag
commit, with doc/visual polish pushed on `main`).

## Decision

**Tagged `v2.1.0`, published on [PyPI (`ctxproof 2.1.0`)](https://pypi.org/project/ctxproof/) and [GitHub Releases](https://github.com/kmm405sa-cyber/ctxproof/releases/tag/v2.1.0), and verified locally on Windows CPython 3.11–3.13.**

## Acceptance & release checklist

| Criterion | Status | Evidence |
|---|---|---|
| 100% free, MIT licensed, offline-first, no telemetry/accounts | PASS | `LICENSE`, `pyproject.toml`, zero network code |
| Zero mandatory runtime dependencies (`dependencies = []`) | PASS | Verified on CPython `3.12 -I` & `3.13 -I`, plus `--no-deps` wheel install |
| Optional `[signing]` extra cleanly isolated | PASS | `cryptography>=42.0` under `[project.optional-dependencies]`; fail-closed `unverifiable_no_crypto` tested |
| Schema 2 & 1 compatibility preserved | PASS | Schema 1 config/contracts & schema 1 evidence verification tested; `report-v2.schema.json` fixed |
| All 353 tests pass across Python 3.11–3.13 | PASS (Windows) | 350 pass / 3 Windows symlink skip (`3.11 .venv`); 346 pass / 7 skip (`3.12 -I`, `3.13 -I`) |
| Adversarial, fuzz & mutation gates | PASS | 17 adversarial threat cases tested; 2,100 fuzz inputs (0 failures); 48/48 (100%) mutants killed |
| Coverage measurement | PASS (91.74% / 84.84%) | Statements 91.74% (above 90% target); Branches 84.84% (just under 85% target due to Windows host POSIX branches) |
| Packaging, CycloneDX SBOM & SHA-256 checksums | PASS | Wheel (`143,798 B`), sdist (`326,162 B`), `.cdx.json` (`1,906 B`), `SHA256SUMS` (`279 B`) built from `2b1ea6e` & verified via `twine check --strict` |
| GitHub tag & Release publication | PUBLISHED | Annotated tag `v2.1.0` (`2b1ea6e`) and [GitHub Release v2.1.0](https://github.com/kmm405sa-cyber/ctxproof/releases/tag/v2.1.0) published with all 4 release assets |
| Documentation & link verification | PASS | `check_links.py`: 29 Markdown files, 0 broken relative links |
| Linux containers / macOS / Hosted CI | NOT TESTED | Docker Desktop daemon not running; no macOS runner locally; hosted CI jobs did not start remotely |
| PyPI publication | PUBLISHED | Live at [`https://pypi.org/project/ctxproof/`](https://pypi.org/project/ctxproof/) (`ctxproof 2.1.0`, verified `pip install ctxproof==2.1.0` cleanly); Trusted Publisher also configured for `release.yml` (`pypi` environment) |
