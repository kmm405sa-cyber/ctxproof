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
  **only** when the operator passes `--run-checks` (and when any active `--policy`
  sets `allow_execution = true`). Repository `.ctxproof-contract.toml` files cannot
  self-authorize execution.
- **Execution security & fail-closed sandboxing.** With `--run-checks`, commands run via
  `ctxproof/execsec.py` with `shell=False`, allowlisted environment variables only
  (secret env keys stripped), timeout + full process-tree termination, and bounded
  secret-redacted output capture (spooled via temp files, capped at 512 KiB). Direct
  execution (`restricted-direct`) does not provide kernel filesystem/network isolation;
  use `--require-sandbox` to fail closed unless Linux `bwrap` or `firejail` is available.
- **Trusted operator policies.** External `--policy PATH` files live outside the
  inspected repository root (`PolicyError` if placed in-repo) and enforce floor/ceiling
  guarantees that `.ctxproof.toml` and baselines cannot weaken (`required_rules`,
  `forbidden_suppressions`, `fail_on`, `max_files`, `max_lines`, path scope, and
  required signatures/coverage/structured tests).
- **Read-only, hardened git usage.** Git commands run with an isolated configuration
  environment (`GIT_CONFIG_GLOBAL=os.devnull`, `GIT_CONFIG_NOSYSTEM=1`), stripping
  redirect/helper vars (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_EXTERNAL_DIFF`, etc.), plus
  `-c core.fsmonitor=false -c diff.external= -c protocol.file.allow=never`, 60-second
  timeouts, bounded output capture, `--no-ext-diff`, `--no-textconv`, and bare-repo
  rejection. Submodules are inspected locally without remote fetches.
- **Resource exhaustion protection.** `ctxproof/budgets.py` caps files scanned, per-file
  size (2 MiB), total bytes (64 MiB), diff bytes (64 MiB), JSON depth (64), XML size
  & element counts (rejecting `<!DOCTYPE>` / `<!ENTITY>` XXE), Python AST complexity,
  and dependency graph size. When a limit triggers, `coverage_complete` becomes `false`
  and reports flag incomplete coverage explicitly.
- **No secret disclosure.** Findings for hardcoded secrets never include the matched
  value in text, JSON, Markdown, SARIF, HTML or JUnit output. Test output capture
  redacts known token prefixes, URL credentials, PEM private keys, and secret env values.
  Sensitive files flagged by `SP002` are not read for content.
- **Untrusted content is bounded and escaped.** Terminal output strips ANSI CSI/OSC,
  control, format and bidi characters; Markdown (including GFM table code spans), HTML,
  XML and SARIF escape repository-controlled text. HTML reports contain no scripts or
  external resources.
- **Repository-contained paths.** File reads reject UNC/device prefixes, Windows reserved
  device names (`CON`, `NUL`, etc.), `..` segments, symlinks/junctions escaping root, and
  use `O_NOFOLLOW` + regular-file `fstat` TOCTOU checks. Path case & Unicode NFC
  collisions are flagged in scan metadata.
- **Integrity vs. cryptographic authenticity.** Evidence schema 2 binds repository
  identity, HEAD, tree, submodules, worktree digest, diff, contract, policy digest,
  optional challenge nonces, and structured test evidence. Optional Ed25519 signing
  (via optional `ctxproof[signing]` / PyCA `cryptography`) provides domain-separated
  signatures, trust stores, key rotation, and key revocation, failing closed as
  `unverifiable` if verification is requested without `cryptography`. See
  [docs/SIGNING.md](docs/SIGNING.md).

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
