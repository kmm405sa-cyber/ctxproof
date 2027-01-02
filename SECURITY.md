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
model, threat table, and residual risks are in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). The main properties are:

- **No network access.** The core, CLI, renderers, bundle verifier, and MCP server
  make no HTTP or socket connections, and send no telemetry. No account or API key
  is required.
  - `ctxproof check`, `baseline`, `graph`, `impact`, `doctor`, `map`, `context`,
    `pack`, `rot`, `instructions`, `rules`, `explain`, `agent verify`,
    `evidence verify`, `evidence verify-bundle`, `policy check`, and `mcp` only
    read repository inputs.
  - `docs repair` and `format` default strictly to read-only `--dry-run` / `--check`
    previews; writing inside the repository requires explicit `--apply` and
    containment checks, and external formatters require explicit `--allow-tools` plus
    active execution policy approval.
  - `hook claude-stop` reads Claude Code hook payloads passively on stdin without
    executing tests or editing repository files, enforces a session loop guard
    (`--max-blocks`), and redacts secret values before emitting stderr/JSON reasons.
  - Explicit writes happen only for `ctxproof init` (refuses to overwrite without
    `--force`), `ctxproof baseline`, `check -o`, `evidence create -o`,
    `evidence bundle -o`, `agent template -o`, `agent extract-contract -o`,
    `docs repair --apply`, `format --apply`, `hook install-claude --apply`, signing
    commands, and the default evidence manifest. `ctxproof mcp` never writes.
- **No implicit code execution.** Repository files — including Python modules,
  JavaScript/TypeScript, Luau, SQL, build scripts, git hooks, configuration, and
  contract files — are parsed as data, never imported or executed during a normal
  scan. The single exception is explicit: `test_passes` claims in an agent contract
  execute declared commands **only** when the operator passes `--run-checks` (and
  when any active `--policy` sets `allow_execution = true`). Repository
  `.ctxproof-contract.toml` files cannot self-authorize execution.
- **Execution security, resource containment & fail-closed sandboxing.** With
  `--run-checks`, commands run via `ctxproof/execsec.py` with `shell=False`,
  allowlisted environment variables only (secret env keys stripped), timeout + full
  process-tree termination, bounded secret-redacted output capture (spooled via temp
  files, capped at 512 KiB), and cross-platform resource bounds/sandbox probes
  (Linux `bwrap`/`firejail`, rootless containers, macOS `sandbox-exec`, POSIX `rlimit`,
  and Windows Job Objects; inspect via `ctxproof doctor --sandbox`). Direct or
  resource-bounded execution does not provide kernel namespace filesystem/network
  isolation; use `--require-sandbox` to fail closed unless an isolated sandbox
  backend is available.
- **Trusted operator policies & policy inheritance.** External `--policy PATH` files
  live outside the inspected repository root (`PolicyError` if placed in-repo) and
  enforce floor/ceiling guarantees that `.ctxproof.toml` and baselines cannot weaken
  (`required_rules`, `forbidden_suppressions`, `fail_on`, `max_files`, `max_lines`,
  `max_risk_score`, `required_claims`, `blocked_packages`, `allowed_package_sources`,
  and required signatures/coverage/structured tests). Policy inheritance (`extends`)
  rejects cycles, excessive depth, and child rules that weaken parent policies, and
  supports detached Ed25519 policy signatures (`require_policy_signature`,
  `ctxproof policy sign`).
- **Archive & offline bundle safety.** `ctxproof/archives.py` validates
  `ctxproof-bundle-v1` `.zip` archives against zip-slip traversal, backslash/absolute/
  reserved paths, embedded symlink archive entries, duplicate member names, header/stream
  uncompressed byte limits, and compression-ratio zip bombs before verifying bundle
  checksums, manifest digests, and Ed25519 signatures.
- **Read-only, hardened git usage.** Git commands run with an isolated configuration
  environment (`GIT_CONFIG_GLOBAL=os.devnull`, `GIT_CONFIG_NOSYSTEM=1`), stripping
  redirect/helper vars (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_EXTERNAL_DIFF`, etc.), plus
  `-c core.fsmonitor=false -c diff.external= -c protocol.file.allow=never`, 60-second
  timeouts, bounded output capture, `--no-ext-diff`, `--no-textconv`, and bare-repo
  rejection. Submodules are inspected locally without remote fetches.
- **Resource exhaustion protection.** `ctxproof/budgets.py` caps files scanned, per-file
  size (2 MiB), total bytes (64 MiB), diff bytes (64 MiB), JSON depth (64), XML size
  & element counts (rejecting `<!DOCTYPE>` / `<!ENTITY>` XXE), Python AST complexity,
  lexer char limits (512 KiB), and dependency graph size. When a limit triggers,
  `coverage_complete` becomes `false` and reports flag incomplete coverage explicitly.
- **No secret disclosure.** Findings for hardcoded secrets never include the matched
  value in text, JSON, Markdown, SARIF, HTML, JUnit, or GitHub annotation output.
  Test output capture, CLI errors, and MCP errors redact known token prefixes, URL
  credentials, PEM private keys, and secret environment variable values. Sensitive files
  flagged by `SP002` are not read for content.
- **Untrusted content is bounded and escaped.** Terminal output strips ANSI CSI/OSC,
  control, format, and bidi characters; Markdown (including GFM table code spans), HTML,
  XML, GitHub annotations, and SARIF escape repository-controlled text. HTML reports
  contain no scripts or external resources.
- **Repository-contained paths.** File reads reject UNC/device prefixes, Windows reserved
  device names (`CON`, `NUL`, etc.), `..` segments, symlinks/junctions escaping root, and
  use `O_NOFOLLOW` + regular-file `fstat` TOCTOU checks. Path case & Unicode NFC
  collisions are flagged in scan metadata.
- **Comment-safe syntax parsing & strict canonical JSON.** Non-Python `SEC001`/`SEC002`/
  `AST003`/`TST004` checks run over comment-stripped lexical tokens (`lang_parsers.py`)
  rather than matching comments or strings. Canonical JSON serialization in `signing.py`
  and `evidence.py` sets `allow_nan=False`, rejecting `NaN`/`Infinity` floats.
- **Integrity vs. cryptographic authenticity.** Evidence schema 2 binds repository
  identity, HEAD, tree, submodules, worktree digest, diff, contract, policy digest,
  optional challenge nonces, and structured test evidence, while rejecting contradictory
  claim/verdict combinations. Optional Ed25519 signing (via `ctxproof[signing]` / PyCA
  `cryptography`) provides domain-separated signatures, full SHA-256 SPKI fingerprints,
  trust stores, key rotation, and key revocation, failing closed as `unverifiable` if
  verification is requested without `cryptography`. See [docs/SIGNING.md](docs/SIGNING.md).

## Known limitations relevant to security

- Rules and intraprocedural Python taint tracking are deterministic heuristics. A clean
  run does not prove the absence of secrets, vulnerabilities, license issues, or logic
  defects. `ctxproof` is a review gate to be used alongside full-history secret scanning,
  dependency auditing, static analysis, and human review.
- `SP001`/`SP003` can miss obfuscated or split credentials and can flag generated
  synthetic values. Their messages never echo the matched value.
- Output files (reports, HTML, evidence, bundles) may contain repository paths, file
  names, and messages. Treat reports with the same care as the repository metadata they
  describe.
- Local denial of service (large repositories, 64 MiB diff cap, worktree hashing) and
  TOCTOU races with concurrent local writers are not fully preventable in a local CLI.
- Dependencies and build tooling: core runtime has zero third-party dependencies; optional
  `[signing]` (`cryptography>=42.0`) and `[parsers]` (`tree-sitter>=0.22`), the build
  backend (`setuptools>=77`), and the installed Python and `git` are trusted.

## Out of scope

- `ctxproof` is a deterministic review gate, not a formal verifier.
- Findings that depend on deployment or configuration outside the repository.
- Vulnerabilities in `git`, Python, GitHub Actions, GitLab runners, MCP clients, or
  other host software; report those to their maintainers.
- Accuracy of rules on hand-crafted or non-standard diffs that `git diff` would not
  produce.

## Security review records

The audit of the 1.0.0 baseline, the 2.0/2.1 hardening changes, the v2.2.0 baseline
audit, and residual risks are documented in
[docs/engineering/SECURITY_REVIEW.md](docs/engineering/SECURITY_REVIEW.md),
[docs/engineering/AUDIT_FINDINGS.md](docs/engineering/AUDIT_FINDINGS.md), and
[docs/engineering/BASELINE_AUDIT_2_2.md](docs/engineering/BASELINE_AUDIT_2_2.md).
