# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 2.x | Yes |
| 1.x | No (upgrade to 2.x) |
| < 1.0 | No |

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub's private vulnerability reporting on this repository: open the **Security**
tab and choose **Report a vulnerability**. Include:

- a description of the problem and its impact,
- the `ctxproof` version, Python version, and operating system,
- minimal reproduction steps or a proof of concept,
- any suggested remediation.

You can expect an initial acknowledgement within a few days. Fixes are released as a
patch version with a note in [CHANGELOG.md](CHANGELOG.md). Please give the maintainer
a reasonable opportunity to fix the issue before public disclosure.

## Security model

`ctxproof` is designed to inspect untrusted repositories safely. The full trust
model, threat table and residual risks are in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). The main properties are:

- **No network access.** The core, CLI, renderers and MCP server make no HTTP or
  socket connections, and send no telemetry. No account or API key is required.
- **Read-only by default.** `check`, `baseline`, `graph`, `impact`, `doctor`,
  `rules`, `explain`, `agent verify`, `evidence verify` and `mcp` only read the
  repository. Writes happen only for explicit outputs: `ctxproof init` (refuses to
  overwrite without `--force`), `ctxproof baseline`, `check -o`, `evidence create -o`,
  `agent template -o` and the default evidence manifest. `ctxproof mcp` never writes.
- **No implicit code execution.** Repository files - including Python modules,
  JavaScript, build scripts, git hooks, configuration and contract files - are parsed
  as data, never imported or executed as part of a normal scan. The single exception
  is explicit: `test_passes` claims in an agent contract execute declared commands
  **only** when the operator passes `--run-checks`. Those commands run unsandboxed
  with the operator's privileges (see below).
- **Opt-in command execution is not sandboxed.** With `--run-checks`, commands from
  a trusted contract run with `shell=False`, a timeout, and stdin/stdout/stderr
  discarded, but with the operator's full filesystem and network access. Never pass
  `--run-checks` for an untrusted contract, such as one supplied by a pull request
  from a fork. `evidence create --run-checks` compares repository state before and
  after execution and refuses to write a manifest if commands mutated the repository.
- **Read-only, hardened git usage.** Git commands use a sanitized environment
  (removing `GIT_DIR`, `GIT_WORK_TREE`, external-diff, textconv, pager and prompt
  variables), a 60-second timeout, bounded output capture, `--no-ext-diff`,
  `--no-textconv`, `--no-color`, and validated revision arguments that reject option
  injection. Git hooks are not run.
- **No secret disclosure.** Findings for hardcoded secrets never include the matched
  value in text, JSON, Markdown, SARIF, HTML or JUnit output. Baselines store finding
  fingerprints and messages without source lines. Sensitive files flagged by `SP002`
  are not read for content.
- **Untrusted content is bounded and escaped.** Repository files are read only up to
  2 MiB; config and contract files are capped at 1 MiB, evidence manifests at 4 MiB
  and baselines at 8 MiB. Diffs and git output are capped. Terminal output strips
  ANSI/control/bidi characters; Markdown, HTML, XML and SARIF escape
  repository-controlled text. HTML reports contain no scripts or external resources.
- **Repository-contained paths.** File reads resolve real paths and reject symlinks
  or junctions escaping the repository root. Config, baseline, contract and manifest
  paths are normalized and containment-checked. Escaping symlinks are never followed.
- **Strict configuration.** `.ctxproof.toml` is parsed with `tomllib`; unknown
  top-level keys or `[ctxproof]` keys, unknown rule IDs, wrong types, invalid profiles
  or dates and malformed files are rejected with exit code `2`.
- **Evidence integrity is not authenticity.** Evidence manifests carry a SHA-256
  self-digest that detects corruption or edits, and state digests that detect drift.
  The digest is not a cryptographic signature and does not prove who created the
  manifest. Anyone able to rewrite the manifest can recompute its digest; signing and
  remote attestation are deferred.

## Known limitations relevant to security

- Rules are heuristics. A clean run does not prove the absence of secrets,
  vulnerabilities, license issues or logic defects. `ctxproof` is a review gate to be
  used alongside full-history secret scanning, dependency auditing, static analysis
  and human review.
- `SP001`/`SP003` can miss obfuscated or split credentials and can flag generated
  synthetic values. Their messages never echo the matched value.
- Output files (reports, HTML, evidence) may contain repository paths, file names and
  messages. Treat reports with the same care as the repository metadata they describe.
- Local denial of service (large repositories, 64 MiB diff cap, worktree hashing) and
  TOCTOU races with concurrent local writers are not fully preventable in a local CLI.
- Dependencies and build tooling: there are no runtime dependencies; the build backend
  (`setuptools>=77`) and the installed Python and `git` are trusted.

## Out of scope

- `ctxproof` is a deterministic review gate, not a formal verifier.
- Findings that depend on deployment or configuration outside the repository.
- Vulnerabilities in `git`, Python, GitHub Actions, GitLab runners, MCP clients or
  other host software; report those to their maintainers.
- Accuracy of rules on hand-crafted or non-standard diffs that `git diff` would not
  produce.

## Security review records

The audit of the 1.0.0 baseline, the 2.0 hardening changes, and residual risks are
documented in [docs/engineering/SECURITY_REVIEW.md](docs/engineering/SECURITY_REVIEW.md)
and [docs/engineering/AUDIT_FINDINGS.md](docs/engineering/AUDIT_FINDINGS.md).
