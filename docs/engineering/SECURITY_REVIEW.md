# Security Review - ctxproof 2.0.0

Review date: 2027-01-01. Scope: the complete `ctxproof` package (31 Python files),
CLI, renderers, agent verification, evidence manifests, MCP server, packaging and
CI workflow. Reviewer: maintainer self-review with adversarial tests; this is **not**
an independent third-party penetration test or formal audit.

## Method

1. Read every runtime module and compared behavior against the baseline audit
   findings F-001 to F-014.
2. Traced trust boundaries and data flows for repository content, configuration,
   contracts, evidence manifests, baselines, git output and MCP requests.
3. Ran targeted adversarial tests for each fixed finding (path traversal, symlink
   containment, git environment and option injection, output injection, manifest
   tampering/staleness, mutation during checks, config/contract limits, MCP errors).
4. Ran a hardening pass after the first full test run, which identified F-015 to
   F-025; fixed items received tests.
5. Ran the repository self-scan, byte-compilation, Markdown link check, isolated
   wheel and sdist install smoke tests, JSON Schema validation (jsonschema 4.26.0)
   and MCP stdio smoke test; the test suite was executed on Windows CPython
   3.11.1/3.12.16/3.13.18 and Linux containers CPython 3.11.18/3.12.16/3.13.18.

## Trust boundaries reviewed

| Boundary | Untrusted side | Trusted side | Primary controls |
|---|---|---|---|
| Repository -> scanner | Files, diffs, paths, docs, config, contracts, baselines | ctxproof process | Containment-checked reads, bounded sizes, strict parsers, no execution, sanitized rendering |
| Git subprocess | Repository `.git` config/attributes/env | ctxproof + installed git | Sanitized env, `--no-ext-diff`, `--no-textconv`, validated refs, `--end-of-options`, timeout, output caps |
| Contract -> OS (opt-in) | Contract commands | Operator privileges | Explicit `--run-checks`, `shell=False`, timeout, discarded output, contained relative executable, mutation guard in evidence create |
| Manifest -> verifier | Manifest JSON, contract file, repository state | `evidence verify` user | Digest first (constant-time), structure/verdict validation, recomputed HEAD/worktree/contract digests, sanitized reasons |
| MCP client -> server | JSON-RPC messages and tool arguments | Local stdio process | Message shape validation, tool allowlist, `additionalProperties: false`, argument types, containment, read-only tools |
| Build/CI -> supply chain | PyPI build backend, GitHub Actions | Maintainer | Zero runtime dependencies, pinned action SHAs, minimal metadata, Dependabot for actions |

## Baseline findings outcome

| ID | Severity | Outcome | Residual risk |
|---|---|---|---|
| F-001 | High | Fixed: repository-contained real-path checks for reads, untracked collection, evidence worktree digest and writes; escaping symlinks skipped/recorded | Symlink tests skip on Windows without symlink privilege but ran and passed in Linux containers; TOCTOU races with a concurrent local attacker are not fully eliminated |
| F-002 | High | Fixed: sanitized git env, timeout, bounded capture, ref validation, `--end-of-options` | Installed `git`, `PATH` and non-diff `.git/config` behavior are trusted |
| F-003 | High | Fixed: `clean_inline` for terminal/agent/evidence text; Markdown/HTML/XML/SARIF escaping; tests with ANSI, bidi, pipes, backticks, tags, XML controls | Unicode confusables remain; HTML embedders should apply their own CSP |
| F-004 | High | Fixed: agent contracts and evidence manifests implemented and tested | Contract quality is author-controlled; evidence is not signed |
| F-005 | Medium | Fixed: strict schema 2 config, profiles, suppressions with reasons/expiry, baselines, env precedence | Repository config is policy input: an attacker who can edit it can weaken that repository's checks (review config like code) |
| F-006 | Medium | Fixed: confidence, fingerprints, risk dimensions, analysis metadata, schema v2 | Risk weights are heuristic |
| F-007 | Medium | Fixed: Python AST rules `AST001`/`AST002`, `TST003`, language registry | Python AST follows running interpreter grammar; other languages are line patterns |
| F-008 | Medium | Fixed: `SEC001`, `SEC002`, URL/webhook credentials in `SP001` | Regex/pattern heuristics can miss obfuscated code and produce false positives |
| F-009 | Medium | Fixed: import graph and impact analysis | JS/TS edges are relative-specifier line patterns only; no call graph or taint |
| F-010 | Medium | Fixed: HTML and JUnit formats; suppressed findings visible | HTML has inline CSS only; JUnit maps findings to test cases (a reporting convention, not real tests) |
| F-011 | Medium | Fixed: read-only MCP server, composite action, pre-commit, examples | MCP has no authentication or rate limiting (local stdio); hosted CI unverified |
| F-012 | Low | Fixed in repository: actions pinned to commit SHAs; workflow reviewed and commands run locally | Hosted GitHub Actions execution not verified in this validation |
| F-013 | Low | Partially addressed: release wheel/sdist `SHA256SUMS` published on the GitHub Release; SBOM and signing deferred | SBOM/signing not advertised as available |
| F-014 | Medium | Fixed: documentation rewritten; link check and self-scan pass | Documentation claims limited to locally executed validation |

## Hardening findings added during this review

| ID | Severity | Finding | Resolution | Status |
|---|---|---|---|---|
| F-015 | Low | Config size unbounded | 1 MiB cap with error + test | Fixed |
| F-016 | High | `--contract` path could escape repository | Resolve and require containment as a file + tests for relative and absolute escape | Fixed |
| F-017 | High | Git ref option injection via `--base`/`--range` | Reject leading `-`, NUL/newline, empty; `--end-of-options` + tests | Fixed |
| F-018 | Low | Predictable evidence temp file path | `mkstemp` + `os.replace` + cleanup | Fixed |
| F-019 | Medium | Tampered manifest verdict returned/rendered; unsanitized reasons | Digest checked first; verdict only returned when valid; `clean_inline` reasons + test | Fixed |
| F-020 | Medium | `--run-checks` mutation between scan and manifest | Pre/post state comparison; refuse manifest on change + test | Fixed (`evidence create`); documented residual for `agent verify --run-checks` |
| F-021 | Low | MCP evidence path `./` normalization inconsistency | Normalize before verify + test | Fixed |
| F-022 | Low | `baseline` scan did not exclude configured baseline path | Exclude both new and configured baseline paths | Fixed |
| F-023 | Medium | `--run-checks` executes arbitrary trusted commands unsandboxed | Accepted design constraint for trusted contracts only; opt-in flag, `shell=False`, timeout, null stdio, executable containment. Clearly documented. | Accepted |
| F-024 | Medium | Evidence digest is integrity, not authenticity | Accepted and disclosed in all relevant docs; signing deferred | Accepted |
| F-025 | Low | Worktree hashing has no per-file size cap | Streaming 1 MiB chunks (bounded memory); cost measured in benchmarks; documented | Accepted |

## Positive controls verified

- **No network code in the package.** Imports across `ctxproof/` contain no `socket`,
  `http`, `urllib.request`, `requests`, `ftplib`, `smtplib` or `ssl` modules.
  `urllib.parse` is used only for URL quoting/unquoting (`quote`, `unquote`), not for
  network access. MCP uses stdio.
- **No implicit execution.** The only `subprocess` calls are hardened Git helpers and
  the explicit `test_passes` path gated on `--run-checks`; no `os.system`, `eval`,
  `exec` or `shell=True` exists in the package (the self-scan `SEC001` reports none).
- **Secret-safe findings.** `SP001`/`SP003` messages contain labels, identifier names
  and entropy only; `SP002` inspects paths/diff metadata without reading file
  content; baselines omit source lines; tests assemble secret fixtures from
  fragments and assert values never appear in renderer, baseline or evidence output.
- **Strict parsing.** Config, contracts, baselines and manifests are size-capped and
  validated with `tomllib`/`json`; unknown keys are rejected. Malformed analysis
  inputs raise domain errors mapped to exit code `2` - they are never treated as a
  pass.
- **Write containment.** Repository-relative writes reject absolute paths, drive
  prefixes, `..` and symlink escapes; evidence manifests use unpredictable temp files
  and atomic replace. `mcp` never writes.
- **Determinism.** No timestamps, random IDs or unordered collection iteration reach
  output; canonical JSON with sorted keys is used for digests.

## Residual risks and accepted limitations

1. **Unsandboxed `--run-checks`** (F-023): arbitrary code execution with user
   privileges is inherent to running contract checks. Operators must not pass
   `--run-checks` for untrusted contracts. `agent verify --run-checks` scans before
   checks run and does not detect mutation; `evidence create --run-checks` does.
2. **No manifest authenticity** (F-024): SHA-256 self-digest detects uncoordinated
   edits only. An attacker able to rewrite `.ctxproof/evidence.json` can recompute
   the digest, though `evidence verify` still checks state and contract against the
   current repository.
3. **Heuristic detection limits**: secrets, dangerous calls and TLS bypasses can be
   obfuscated or computed dynamically; false positives and false negatives are
   expected. A clean run is not a proof of safety.
4. **Policy bypass by config edit**: `.ctxproof.toml` can ignore rules, suppress
   findings with reasons, or raise `fail_on`. In an untrusted pull request, config
   changes should be reviewed or the pipeline should use a trusted config path
   (`--config` pointing outside the contribution).
5. **Local resource use**: large repositories require full worktree hashing for
   evidence (F-025); Git output is capped at 64 MiB; deeply nested JSON/TOML/diffs
   can consume CPU within size caps.
6. **Concurrency**: state is sampled during verification; concurrent local writes
   cause stale results (fail closed) but TOCTOU windows are not eliminated.
7. **Platform coverage**: local validation ran on Windows with CPython 3.11.1,
   3.12.16 and 3.13.18 and in Linux containers with CPython 3.11.18, 3.12.16 and
   3.13.18. The 3 symlink tests skipped on Windows ran and passed on Linux. macOS
   was not executed locally and remains unverified.
8. **Hosted CI**: the GitHub Actions workflow was not executed remotely during this
   validation. Workflow files are pinned and reviewed locally; remote execution
   remains unverified.

## Conclusion

All baseline high-severity findings and all high/medium findings found during the
2.0 hardening pass are fixed and covered by tests, with two accepted/documented
medium residual risks (`--run-checks` trust requirement and non-signature evidence
digests) and two unexecuted verification targets (hosted CI and macOS, neither
executed in the local validation environment). The project does not claim third-party
audit, formal verification, sandbox isolation or cryptographic authenticity.
Re-review is recommended whenever a new claim kind, output format, execution path or
configuration key is added.
