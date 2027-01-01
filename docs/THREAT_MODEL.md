# Threat Model

Scope: `ctxproof` 2.0.0 CLI, rule engine, agent verification, evidence manifests
and the read-only MCP server. This model covers the tool when run locally or in CI
against an untrusted repository. It does not model GitHub, GitLab, Git itself,
Python or the operating system as untrusted; those are dependencies the operator
installs and trusts.

## Assets and security goals

| Asset | Goal |
|---|---|
| Operator workstation and CI runner | Repository-controlled content must not execute code, escape the repository or inject terminal/markup/XML content |
| Credentials in repository content | Matched secret values must not be echoed in findings, baselines, evidence or reports |
| Verification result integrity | Findings, claim verdicts and evidence are derived from repository and contract state, not untrusted statements |
| Evidence binding | Edits to repository content, contract or manifest body are detected as stale or invalid unless explicitly regenerated |
| Project availability | Untrusted input cannot exhaust memory or hang Git/diff processing without bounds |
| Privacy | No network calls, telemetry, accounts or external services in the core |

## Trust boundaries

1. **Untrusted repository → ctxproof.** Diffs, paths, file contents, Markdown, JSON
   manifests, baselines and Git metadata are untrusted data. Config and contract
   files in the repository are parsed as data but are policy inputs: an attacker who
   can change `.ctxproof.toml` or a contract can weaken that repository's checks or
   execute commands if an operator runs `--run-checks` on it.
2. **Trusted operator/CLI → ctxproof.** The operator chooses flags, paths outside the
   repository for output/config, and whether to trust a contract enough to pass
   `--run-checks`.
3. **Untrusted repository → `--run-checks` commands.** Contract commands run as the
   operator, unsandboxed. This is an explicit trust decision, not a security
   boundary provided by ctxproof.
4. **MCP client → ctxproof MCP server.** The client is local and trusted to read
   responses. Repository content returned by tools may contain sensitive paths or
   findings; the server does not redact repository paths or findings beyond secret
   value suppression in rules.
5. **Evidence consumer → evidence manifest.** Verifiers consume the manifest as
   untrusted JSON and re-check digest, structure and current repository state. The
   manifest proves consistency of recorded data with this repository state, not
   authorship.

## Threats and mitigations

| ID | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T1 | Malicious `git` environment variables redirect inspection or invoke helpers | Sanitize child environment (remove `GIT_DIR`, `GIT_WORK_TREE`, index/object vars, config injection vars, ext-diff, textconv/SSH/askpass/pager vars), set `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0` | Inherited `PATH` and installed `git` are trusted; hostile local `.git/config` is not fully sandboxed beyond disabled ext-diff/textconv |
| T2 | Diff options / external diff or textconv execution | Use `--no-ext-diff --no-textconv --no-color`; no shell; validated revision arguments that reject leading `-`, NUL and line breaks; `--end-of-options` for ref resolution | Git itself and repository attributes for built-in diff behavior are trusted |
| T3 | Huge Git output or hanging Git process | 60s timeout, stdout cap 64 MiB (`run_git` rejects larger), stderr cap 64 KiB, output streamed to temp files | Temp disk space can still be consumed up to caps; 64 MiB may be large for constrained runners |
| T4 | Symlink/junction reads outside repository | `repo_path` resolves real paths and requires containment under root; untracked escaping symlinks are skipped; worktree digest records symlink target without following; manifest/baseline writes resolve containment | TOCTOU races with a concurrent local attacker are not eliminated; symlink tests are skipped on Windows hosts without create-symlink privilege |
| T5 | Path traversal in config, baseline, evidence, contract or output paths | Reject absolute, drive-qualified and `..` paths; normalize separators; containment-check resolved targets | `--config` and `-o` are operator-chosen and may intentionally point outside the repository |
| T6 | Terminal escape / bidi / newline injection into reports | `clean_inline` strips `Cc`, `Cf`, `Cs`, maps separators/whitespace to single spaces; all text renderers use it; JSON is data, not terminal text | Some terminals may render Unicode confusables; text is not ASCII-only |
| T7 | Markdown/HTML/XML injection from paths, labels or findings | Markdown prose escaping and dynamic code fences; HTML escaped with no scripts/external resources; JUnit built via ElementTree with invalid XML characters removed; SARIF JSON-encoded and URI-quoted | Consumers of HTML should still apply their own CSP if embedding untrusted reports |
| T8 | Secret disclosure in findings, baselines, evidence or logs | `SP001`/`SP003` messages contain rule/identifier/entropy only, never the matched value; synthetic fixtures use fragments; baseline stores messages/fingerprints, not source lines; secret values suppressed in error messages | A secret can still be present in the inspected repository and in operator-supplied contract statements or paths; ctxproof does not scan its output targets for pre-existing secret data |
| T9 | Resource exhaustion from large files/config/contracts/manifests/baselines | File reads capped at 2 MiB for analysis, config 1 MiB, contract 1 MiB, manifest 4 MiB, baseline 8 MiB, git output 64 MiB; AST parser catches recursion/memory limits | Worktree digest streams every entry without a per-file cap and can take time on very large repositories; deeply nested TOML/JSON/diffs can consume CPU within size caps |
| T10 | Malformed TOML/JSON/diff causes crash or ambiguous success | Strict parsers, validation with exit code `2` on config/contract/baseline/manifest/evidence errors; analysis failures never converted into pass | Best-effort diff parser targets standard `git diff` output; unusual hand-crafted diffs are not guaranteed |
| T11 | Untrusted repository tricks agent/evidence into false success | Claims are verified against deterministic state; evidence verify rechecks digest, structure, contract digest and worktree/HEAD state; `--run-checks` output discarded; mutation during `evidence create --run-checks` rejects manifest | Contract itself is trusted policy. A contract can contain weak or meaningless claims (for example only `file_exists`). Review contracts like code. |
| T12 | Forged or modified evidence manifest | Canonical SHA-256 digest compared in constant time (`hmac.compare_digest`); invalid manifests exit `2`; invalid verdict is not echoed | Digest is not a signature. Anyone who can edit the manifest can recompute it; only current-state recheck constrains forgery. Signing is deferred. |
| T13 | Contract command execution via `--run-checks` | Opt-in flag only; `shell=False`; timeout 1-300s; relative executable paths must stay in repository; stdout/stderr discarded; repository mutation detection during evidence creation | Commands are **unsandboxed** with full user privileges, inherited environment and network access; child processes can outlive timeouts; only run trusted contracts |
| T14 | MCP tool abuse (writes, command execution, argument injection) | Read-only tool allowlist, strict argument validation and `additionalProperties: false`, no contract execution, no shell, contained evidence paths, protocol errors before tool calls | Local MCP client can request scans on the operator's repository; scan cost scales with repository size; stdio has no authentication boundary beyond process access |
| T15 | Privacy leakage or unwanted network access | Core has no networking code, no telemetry/update checks; tests verify offline behavior indirectly; MCP uses stdio only | Repository content can cause network access only through explicitly trusted `test_passes` commands; external CI systems may upload reports by operator configuration |
| T16 | Supply-chain compromise of dependencies or actions | Zero runtime dependencies; CI workflows pin actions to commit SHAs; Python standard library only; packaging metadata minimal | Build backend (`setuptools>=77`) is fetched by pip when building from source if unavailable; GitHub Actions and pip infrastructure are trusted |

## `--run-checks` safety statement

`test_passes` commands are arbitrary programs declared in a TOML file. When
`--run-checks` is passed, ctxproof executes them with the invoking user's
privileges. There is no container, seccomp, network isolation, filesystem jail or
environment scrubbing. Output is sent to the null device, but a command can still
write files, exfiltrate data, spawn background processes or modify the repository.
Never pass `--run-checks` for an untrusted contract, for example a contract supplied
in a pull request from a fork. Run such contracts without `--run-checks`; executable
claims will be reported `unverified`. For `evidence create --run-checks`, ctxproof
compares repository state before and after command execution and refuses to write
a manifest if the state changed.

## Out of scope

- Proving absence of vulnerabilities, secrets, license issues or logic defects.
- Defending against a compromised Python interpreter, `git` binary or OS.
- Privacy of files outside the repository that the operator explicitly asks
  ctxproof to read (`--config`, `--contract` library use, output paths).
- Network-level threats, since the core makes no network connections.
- Multi-user sandboxing, remote MCP transport, authentication or authorization.
- Cryptographically proving who created an evidence manifest.

## Security review and verification

Baseline audit findings F-001 through F-014 are tracked in
[AUDIT_FINDINGS.md](engineering/AUDIT_FINDINGS.md) and reviewed in
[SECURITY_REVIEW.md](engineering/SECURITY_REVIEW.md). Automated tests cover path
containment, output sanitization, Markdown/HTML/XML escaping, Git environment
sanitization and option injection rejection, manifest tampering/staleness,
tampered-verdict handling, config limits and MCP protocol errors. Local validation
results are recorded in [TEST_RESULTS.md](engineering/TEST_RESULTS.md).
