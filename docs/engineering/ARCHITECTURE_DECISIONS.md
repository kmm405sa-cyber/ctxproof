# Architecture Decisions

This file records the significant decisions made for `ctxproof` 2.0.0. Each entry
states the context, the decision, and its consequences (including costs and what
remains unresolved). Entries describe the implemented system; deferred items are
listed in ADR-011 and in the roadmap.

---

## ADR-001: Position 2.0 as an independent verification layer with an evidence model

**Status:** Accepted and implemented.

**Context.** Version 1.0.0 was an offline change-level lint gate: diff plus
repository context, findings, score, four output formats. It had no way to verify
claims about a change or bind verification results to repository state, which left
the central problem of AI-agent work unaddressed: confident statements are not
evidence.

**Decision.** Position `ctxproof` 2.0 as "The Independent Verification Layer for
AI-Generated Code" with the principle "Trust the evidence, not the agent." Add two
new layers on top of the existing scanner: (1) declarative agent task contracts
whose claims are checked deterministically, and (2) state-bound evidence manifests
that record contract, claim results, scan summary, HEAD and worktree digests. Keep
the 1.x scanner, rules, commands, config keys and exit codes working.

**Consequences.**

- Positive: one tool covers change rules, claim verification and tamper-evident
  handoff; existing 1.x users can upgrade without changing workflows; evidence is
  deterministic and local.
- Negative: more surface area to document and secure; contracts and manifests add
  concepts users must learn; the tool can only verify claims expressible in the six
  built-in claim kinds.
- Unresolved: claim expressiveness (no general expression language), authenticity of
  manifests (see ADR-005), quality of individual contracts.

---

## ADR-002: Keep the core offline, dependency-free and deterministic

**Status:** Accepted and implemented.

**Context.** The tool runs in air-gapped and restricted environments, must be
auditable, and is itself a supply-chain dependency of adopting projects. Network
calls, accounts, API keys and third-party runtime packages conflict with those
constraints.

**Decision.** Runtime code uses only the Python 3.11+ standard library plus a local
`git` executable. No module performs network I/O, telemetry, update checks or
account operations. All user-visible output is a deterministic function of
repository state, configuration, contract, CLI inputs and (for suppression expiry)
the current date. Features that need network, extra runtimes or external services
are deferred rather than added as optional core dependencies.

**Consequences.**

- Positive: trivial installation and auditing; works offline; no package churn.
- Negative: no rich HTML templating beyond hand-written inline CSS; no
  Tree-sitter/multi-language ASTs; no online vulnerability data; no cryptographic
  signing library in core; rules for non-Python languages stay line-oriented.
- Guardrail: CI and review must reject runtime third-party imports and network use.

---

## ADR-003: JSON report schema 2 is additive; legacy score is preserved next to risk

**Status:** Accepted and implemented.

**Context.** 1.x consumers parse `schema: 1` reports with the fields `tool`,
`version`, `schema`, `repository`, `diff`, `summary` and `findings`, plus a single
0-100 score. The new assessment needs confidence, fingerprints, risk dimensions,
analysis metadata and suppressed findings. Changing the meaning of existing fields
would break scripts.

**Decision.** Bump `schema` to `2` and add fields only:

- `summary`: `profile`, `suppressed`, `risk_score`, `risk_level`.
- top-level: `assessment`, `analysis`, `suppressed`.
- each finding: `confidence` and `fingerprint`.

The legacy `score`/`grade` formula is unchanged and computed independently from the
new `ctxproof-risk-v1` assessment. JSON Schema is published at
`schemas/report-v2.schema.json`.

**Consequences.**

- Positive: 1.x consumers continue to work; dashboards can migrate incrementally;
  score changes are explainable by one formula each.
- Negative: two numeric measures coexist and must be documented clearly; `analysis`
  is intentionally extensible (`additionalProperties: true`) so exact-shape
  validation is weaker for that block.
- Unresolved: schema 1 output is no longer emitted; consumers pinned to schema 1
  must update their schema check (fields they read remain).

---

## ADR-004: Agent contracts are TOML with six deterministic claim kinds and
three-state claims

**Status:** Accepted and implemented.

**Context.** Agent claims are natural-language statements. Verifying arbitrary text
would require an LLM or formal language, both incompatible with offline,
deterministic, zero-dependency verification. Unsupported claims must not be silently
converted into success.

**Decision.** Contracts are strict TOML files (schema 1, 1 MiB cap, repository-
contained path for CLI use) with task metadata and one or more claims. Supported
kinds: `file_changed`, `file_exists`, `symbol_defined`, `test_passes`,
`docs_updated`, `no_findings`. Each claim evaluates to `verified`, `refuted` or
`unverified`. At least one claim and one required claim are mandatory. Verdict:
`failed` if any required claim is refuted; else `unverified` if any required claim
is unverified; else `verified` (refuted takes precedence). Optional claims are
displayed but do not decide the verdict.

`test_passes` executes declared commands only with explicit `--run-checks`, using
`subprocess.run` with `shell=False`, repository cwd, null stdio, a 1-300 second
timeout, and repository containment for relative executable paths. Output is
discarded and only exit status is recorded.

**Consequences.**

- Positive: claims are reproducible; unsupported claims visibly produce `unverified`;
  refuted claims cannot be masked by unverifiable ones; the contract digest binds
  results to exact contract text.
- Negative: agents must express claims in six fixed kinds; `file_exists` or
  `file_changed` claims are weak evidence and contract review remains necessary.
- Security: `--run-checks` runs trusted code unsandboxed with user privileges; output
  discarding avoids leaking command output into reports but is not isolation. For
  untrusted contracts, operators must omit `--run-checks`.

---

## ADR-005: Evidence manifests use a canonical SHA-256 digest and state binding;
authenticity is explicitly not claimed

**Status:** Accepted and implemented.

**Context.** A verification result is only useful if a reviewer can tell whether the
code being reviewed is the code that was verified. Full signing (in-toto/SLSA, PKI,
transparency logs) requires key management and trust distribution outside a
zero-dependency offline CLI.

**Decision.** `evidence create` writes a deterministic JSON manifest (schema 1) with
a canonical-JSON SHA-256 `digest` over the manifest body and a `state` block binding
`head`, a `worktree_digest` over all tracked and untracked non-ignored entries,
`diff_sha256` over the parsed change set, `contract.sha256` over raw contract bytes,
the full verification result and scan summary. The manifest's own path is excluded
from state and scan. `evidence verify` recomputes digest (constant-time compare),
validates structure, then recomputes HEAD, worktree and contract digests to classify
the manifest as `valid`, `stale` or `invalid`. Writes use an unpredictable temp file
in the destination directory plus atomic `os.replace`.

**Consequences.**

- Positive: accidental or uncoordinated edits to code, contract or manifest are
  detected; creating evidence twice over the same state yields identical bytes;
  `evidence verify` is cheap and local.
- Negative: any edit or commit after creation makes evidence stale by design (agent
  handoff typically precedes commit); `.gitignore`d files and `.git` internals are not
  hashed; verification re-hashes the worktree; the scan block stores counts and
  score, not the full finding list.
- Security boundary: the digest is an integrity checksum, **not** a signature.
  Anyone able to rewrite the manifest can recompute it. External signing and remote
  attestation are deferred and explicitly not advertised.
- Mutation guard: with `--run-checks`, `evidence create` compares repository state
  before and after claim commands and refuses to write a manifest when state changed.
  Changes to ignored files or outside the repository are still possible.

---

## ADR-006: Config schema 2 is strict with explicit precedence; suppressions are
visible and expiring

**Status:** Accepted and implemented.

**Context.** 1.x config had four keys and no policy for legacy debt. Ignoring rules
silently hides findings. Long-lived projects need a way to record known findings
and documented exceptions without losing auditability.

**Decision.** Accept schema 1 and 2 TOML files, reject unknown top-level keys
(only `schema` and `ctxproof`) and unknown `[ctxproof]` keys, cap file size at
1 MiB. Add `profile`, `fail_on`, `baseline` and `[[ctxproof.suppress]]` entries with
required `rule` and `reason` (<= 240 chars), optional `path` glob, `fingerprint`
(16 hex chars) and `expires` (ISO date); unknown suppression keys are rejected.
Precedence: CLI flags > environment (`CTXPROOF_CONFIG`, `CTXPROOF_PROFILE`,
`CTXPROOF_FAIL_ON`) > config file > profile defaults. Baseline files store
fingerprints plus rule/file/message metadata (no source lines) and are validated on
load; missing or malformed baselines are errors. Expired suppressions stop applying
and are counted in `analysis.expired_suppressions`. Active baseline paths are
excluded from the scanned diff. Suppressed findings remain visible in JSON,
Markdown, HTML and summary counts. Profiles: `default`, `strict`, `security`,
`lightweight`.

**Consequences.**

- Positive: no silent ignores; reasons and expiry dates are mandatory; baseline
  updates do not invalidate their own scan; old configs still parse.
- Negative: config changes are more likely to fail loudly (intended); baseline
  fingerprints exclude line numbers deliberately, so two identical issues in
  different places can share a fingerprint; suppressions apply repository-wide by
  rule/path unless narrowed by fingerprint.
- Unresolved: no per-path rule configuration and no owner field (not in schema).

---

## ADR-007: Harden every git subprocess

**Status:** Accepted and implemented.

**Context.** The baseline audit (F-001, F-002) found that git subprocesses inherited
environment variables that can redirect repository paths or inject external diff
commands, had no timeout or output bounds, and that revision arguments were passed
without option-injection guards.

**Decision.** `gitio.py` runs all git commands through helpers that:

- build a sanitized environment: remove `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`,
  index/object/namespace/prefix variables, external diff options, config-injection
  variables, SSH/askpass variables and pager; set `GIT_TERMINAL_PROMPT=0`,
  `GIT_OPTIONAL_LOCKS=0`, `GIT_PAGER=cat`;
- pass `--no-ext-diff`, `--no-textconv`, `--no-color` for diffs;
- enforce a 60-second timeout;
- capture stdout into temporary files capped at 64 MiB (`run_git` raises
  `GitError` on oversize) and stderr capped at 64 KiB;
- reject revision values that are empty, start with `-`, or contain NUL/newline,
  and pass refs after `--end-of-options` for `rev-parse` and `merge-base`;
- never invoke a shell.

**Consequences.**

- Positive: repository environment tricks and option injection fail closed;
  runaway git processes cannot hang forever or exhaust memory through captured
  output.
- Negative: very large diffs beyond 64 MiB fail with an error; hostile
  `.git/config` beyond ext-diff/textconv (for example custom filters for other
  commands) is not fully sandboxed; temp files may briefly consume disk up to the
  cap.
- Accepted risk: the installed `git` binary and `PATH` are trusted.

---

## ADR-008: MCP server is read-only, stdio-only, allowlisted and stateless

**Status:** Accepted and implemented.

**Context.** Coding agents increasingly consume tools through the Model Context
Protocol. An MCP server that can write files or execute commands would turn a
read-only verifier into an attack surface and blur the trust boundary.

**Decision.** `ctxproof mcp` implements newline-delimited JSON-RPC 2.0 over stdio
with six read-only tools wrapping existing library functions: check, list rules,
explain rule, impact, evidence status and language capabilities. Tool input schemas
use `additionalProperties: false`; arguments are type- and value-checked; evidence
paths are normalized and containment-checked; no tool writes, executes contract
commands, opens sockets or installs anything. Supported protocol revisions are
`2024-11-05`, `2025-03-26` and `2025-06-18`; requests before `initialize` other than
`initialize`/`ping` return `-32002`. Unknown tools/arguments return `-32602`;
tool-level failures return `isError: true` with sanitized text.

**Consequences.**

- Positive: safe default for assistant integration; reuses tested code paths.
- Negative: no HTTP/SSE transport, no authentication, no rate limiting; scan cost
  is controlled only by the repository size and client behavior; no write tools
  (by design).

---

## ADR-009: Language capabilities are reported honestly; Python is the only AST

**Status:** Accepted and implemented.

**Context.** AI-generated changes span many languages, but reliable parsing in a
zero-dependency package is only available for Python via `ast`. Line patterns
produce false positives and cannot prove absence.

**Decision.** Maintain an explicit registry (`languages.py`) with an analysis level
per extension, expose it in `analysis` output, `doctor --json` and MCP
`ctxproof_languages`. Implement Python AST checks (`AST001`, `AST002`, symbol
extraction, imports, mutable defaults) and line-pattern support elsewhere.
`symbol_defined` returns `unverified` for extensions without an extractor and
`refuted` when a Python file fails to parse. JavaScript/TypeScript imports in the
graph are relative-specifier line patterns only. No taint/data-flow or
Tree-sitter integration is claimed.

**Consequences.**

- Positive: users can see what is actually analyzed; unsupported claims fail
  visibly instead of guessing.
- Negative: non-Python coverage is shallower; Python syntax support follows the
  running interpreter version; AST001 may report newer syntax on older runtimes.

---

## ADR-010: Risk assessment uses a transparent six-dimension heuristic

**Status:** Accepted and implemented.

**Context.** A single score hides which dimension drives risk and cannot distinguish
many low-severity hygiene issues from one critical security finding for review
triage.

**Decision.** Implement `ctxproof-risk-v1`: map categories to six dimensions
(`security`, `correctness`, `tests`, `documentation`, `hygiene`, `supply_chain`),
score each as `min(100, 40*errors + 15*warnings + 4*infos)`, and combine as
`min(100, highest_dimension + 8*(affected_dimensions - 1))`. Levels: low < 10,
moderate 10-34, high 35-64, critical >= 65. Publish methodology, dimensions and
drivers in every report. Preserve the legacy score.

**Consequences.**

- Positive: deterministic, hand-checkable, visible drivers; no opaque ML.
- Negative: weights are judgment calls, not empirically calibrated; findings from
  heuristic rules propagate into risk; risk is explicitly not a probability of
  exploitation or failure.

---

## ADR-011: Scope of 2.0.0 rules and explicit deferral of larger features

**Status:** Accepted and implemented.

**Context.** The product brief described a broad platform. Implementing every
direction at production quality would be infeasible in one release and would
violate the zero-dependency and no-fake-claims constraints.

**Decision.** Ship five new rules with high signal and clear semantics: `SEC001`,
`SEC002`, `TST003`, `AST001`, `AST002` (21 total), plus per-rule confidence. Defer
and explicitly document as not available in 2.0.0: local web dashboard, VS Code
extension, GitHub App, full taint/data-flow analysis, Tree-sitter or multi-language
ASTs, online vulnerability database, automatic SBOM/license analysis, in-toto/SLSA
signing, and a sandboxed plugin ecosystem. Provide integration wrappers that can be
maintained with the CLI: composite GitHub Action, pre-commit hook, GitLab CI and
agent templates.

**Consequences.**

- Positive: every advertised feature is implemented and tested; no dead UI or
  placeholder services; smaller audit surface.
- Negative: users expecting dashboard/IDE/App features must wait; line-pattern
  limits remain for non-Python code; hosted CI execution is unverified on the owner
  account due to an external billing lock.

---

## ADR-012: Output sanitization is centralized and tested across formats

**Status:** Accepted and implemented.

**Context.** Baseline audit F-003 found repository-controlled text rendered raw in
terminal/Markdown output, enabling ANSI/bidi injection, code-span breakout and
future HTML injection.

**Decision.** Add `textsafe.clean_inline` (strips C0/C1, format/bidi and surrogate
characters, collapses line separators and whitespace) and apply it to terminal and
agent/evidence text output. Markdown escapes prose/tables and computes dynamic code
fences. HTML escapes every dynamic value, includes no scripts or external resources.
JUnit is built through `xml.etree.ElementTree` with XML-invalid characters removed.
SARIF is JSON-encoded with quoted URIs. Tests cover each format with adversarial
inputs (ANSI, newlines, pipes, backticks, HTML tags, XML control chars).

**Consequences.**

- Positive: untrusted repository content cannot structure terminal output or
  inject markup; secret values are never included in sanitized strings.
- Negative: control characters are not displayed literally (intended); text is not
  restricted to ASCII, so Unicode confusables remain possible; HTML consumers should
  still apply their own CSP.

---

## ADR-013: Release and verification process records limits honestly

**Status:** Accepted (amended after extended local validation and the authorized
2.0.0 release).

**Context.** The owner's GitHub account was locked for Actions billing during 2.0
development, so the hosted workflow could not execute. Initially only Windows with
CPython 3.11 was available locally. Extended validation later added locally
provisioned CPython 3.12.16 and 3.13.18 on Windows, Linux containers with CPython
3.11.18, 3.12.16 and 3.13.18, source distribution builds/installs and external JSON
Schema validation. Hosted CI and macOS still could not be executed. Claiming hosted
CI success, macOS validation or a signed release would be false.

**Decision.** Validate locally with the full suite across every available Windows and
Linux CPython 3.11-3.13 runtime, byte-compilation, self-scan, Markdown link check,
isolated wheel and source distribution build/install smoke tests, JSON Schema
validation with a temporary dev-only engine, and the benchmark script. Record exact
commands and results in `TEST_RESULTS.md`, `BENCHMARK_RESULTS.md` and
`RELEASE_READINESS.md`. State clearly that hosted CI runs and macOS execution are
unverified. Do not create release tags or GitHub releases without maintainer
authorization; authorization for 2.0.0 was given, so annotated tag `v2.0.0` and a
GitHub Release with wheel, sdist and `SHA256SUMS` were published. PyPI publication
requires credentials and was not attempted.

**Consequences.**

- Positive: release claims trace to executed commands; limitations are visible in
  the README, report and release records.
- Negative: hosted CI and macOS remain unverified until the billing lock is resolved
  and hosted runners execute; the package is available only from the GitHub Release
  and source repository, not from PyPI.
