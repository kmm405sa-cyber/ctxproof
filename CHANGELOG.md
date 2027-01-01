# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2027-01-01

First stable release.

### Added

- `ctxproof check` with four diff modes: working tree vs `HEAD` (default, including untracked files), `--staged`, `--base REF` (merge-base to working tree), and `--range SPEC`.
- Sixteen deterministic rules across seven families: secrets (`SP001`–`SP003`), documentation drift (`DOC001`–`DOC005`), tests (`TST001`–`TST002`), code hygiene (`QLT001`–`QLT003`), change risk (`RSK001`), dependency drift (`DEP001`), and repository hygiene (`REPO001`).
- Four output formats: `text`, `json` (schema version 1), `markdown`, and `sarif` (SARIF 2.1.0).
- Deterministic 0–100 score with letter grades and `--fail-on error|warning|info|never` exit thresholds.
- Configuration through `.ctxproof.toml` with strict validation, rule ignores, path excludes, and configurable change-size limits.
- `ctxproof rules [--json]`, `ctxproof explain RULE_ID`, and `ctxproof init [--force]` commands.
- Secret-safe findings: `SP001` and `SP003` never echo matched values in any output format.
- Offline, read-only design with zero runtime dependencies and no repository code execution.
- `unittest` test suite (113 tests) with real temporary git repositories, plus a GitHub Actions CI workflow covering Linux, Windows, and macOS.
- Documentation: README, engineering report, changelog, contributing guide, security policy, and generated banner, architecture, and terminal demo images.

[1.0.0]: https://github.com/kmm405sa-cyber/ctxproof/releases/tag/v1.0.0
