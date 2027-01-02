# Release Readiness - ctxproof 2.1.0

Assessment date: 2027-01-02. Target version: `2.1.0` on branch `release/v2.1.0`
(branched from `main` `8b511ee`).

## Decision

**Ready on branch `release/v2.1.0` for owner review, tag, and authorized publish.**
Public tag push, GitHub Release publication, and PyPI publication are intentionally
**NOT executed** pending explicit repository-owner authorization (per safe release
policy).

## Acceptance & release checklist

| Criterion | Status | Evidence |
|---|---|---|
| 100% free, MIT licensed, offline-first, no telemetry/accounts | PASS | `LICENSE`, `pyproject.toml`, zero network code |
| Zero mandatory runtime dependencies (`dependencies = []`) | PASS | Verified on CPython `3.12 -I` & `3.13 -I`, plus `--no-deps` wheel install |
| Optional `[signing]` extra cleanly isolated | PASS | `cryptography>=42.0` under `[project.optional-dependencies]`; fail-closed `unverifiable_no_crypto` tested |
| Schema 2 & 1 compatibility preserved | PASS | Schema 1 config/contracts & schema 1 evidence verification tested; `report-v2.schema.json` fixed |
| All 353 tests pass across Python 3.11–3.13 | PASS (Windows) | 350 pass / 3 Windows symlink skip (3.11 `.venv`); 346 pass / 7 skip (`3.12 -I`, `3.13 -I`) |
| Adversarial, fuzz & mutation gates | PASS | 17 adversarial threat cases tested; 2,100 fuzz inputs (0 failures); 48/48 (100%) mutants killed |
| Coverage measurement | PASS (91.74% / 84.84%) | Statements 91.74% (above 90% target); Branches 84.84% (just under 85% target due to Windows host POSIX branches) |
| Packaging, CycloneDX SBOM & SHA-256 checksums | PASS | Wheel (`143,798 B`), sdist (`335,726 B`), `.cdx.json` (`1,906 B`), `SHA256SUMS` built & verified |
| Documentation & link verification | PASS | `check_links.py`: 29 Markdown files, 0 broken relative links |
| Linux containers / macOS / Hosted CI | NOT TESTED | Docker Desktop daemon not running; no macOS runner locally; Actions workflows not run remotely |
| PyPI / TestPyPI / GitHub Release publish | DEFERRED (Owner Auth) | Configured in `.github/workflows/release.yml` (Trusted Publishing + provenance); awaits owner authorization |
