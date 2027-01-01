# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.x | Yes |
| < 1.0 | No |

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub's private vulnerability reporting on this repository: open the **Security** tab and choose **Report a vulnerability**. Include:

- a description of the problem and its impact,
- the `ctxproof` version, Python version, and operating system,
- minimal reproduction steps or a proof of concept,
- any suggested remediation.

You can expect an initial acknowledgement within a few days. Fixes are released as a patch version with a note in [CHANGELOG.md](CHANGELOG.md).

## Security model

`ctxproof` is designed to inspect untrusted repositories safely:

- **No code execution.** Repository files are read as data. Python, JavaScript, build scripts, hooks, and configuration files in the inspected repository are never imported or executed.
- **No network access.** The tool makes no HTTP requests and sends no telemetry.
- **Read-only git usage.** Only read-only git plumbing and diff commands are used (`rev-parse`, `merge-base`, `hash-object`, `ls-files`, `diff`). Diffs run with `--no-ext-diff`, `--no-textconv`, and `--no-color`, so repository-configured external diff drivers and textconv filters cannot run.
- **No secret disclosure.** Findings for hardcoded secrets never include the matched value in text, JSON, Markdown, or SARIF output.
- **Bounded file reads.** Repository files larger than 2 MiB and binary files are skipped for text analysis. Untracked files larger than 2 MiB are recorded as binary changes without being read.
- **Repository-contained links.** Relative documentation links that resolve outside the repository root are reported as broken instead of being followed.
- **Strict configuration.** `.ctxproof.toml` is parsed with `tomllib`; unknown keys, unknown rule IDs, wrong types, and malformed files are rejected with exit code `2`.

The only files `ctxproof` ever writes are the path passed to `--output` and `.ctxproof.toml` created by `ctxproof init`.

## Out of scope

- `ctxproof` is a heuristic review gate, not a formal verifier. A clean run does not prove the absence of secrets, defects, or vulnerabilities. Use it alongside full-history secret scanning, dependency auditing, static analysis, and human review.
- Findings that depend on how a project is deployed or configured outside the repository are out of scope.
- Vulnerabilities in `git` itself should be reported to the git project.
- The accuracy of rules on deliberately malformed diffs produced by non-git tools is not guaranteed; `ctxproof` targets standard `git diff` output.
