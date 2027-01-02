# ctxproof - Engineering Report

**The Independent Verification Layer for AI-Generated Code**

**Trust the evidence, not the agent.**

| | |
|---|---|
| Version | 2.3.1 |
| Date | January 2027 |
| License | MIT |
| Runtime | Python 3.11+ and Git; zero mandatory runtime dependencies (optional `[signing]` via `cryptography>=42.0`, optional `[parsers]` via `tree-sitter>=0.22`, optional `[tokens]` via `tiktoken>=0.7`) |
| Validation | 560 tests on Windows 11 CPython 3.11.1 (`.venv`: `556 passed, 4 symlink skips`), plus `58/58` passed with `tiktoken 0.14.0`; `87.40%` statement / `77.59%` branch coverage (`84.27%` combined via `coverage.json`); Hypothesis fuzzing (`1,650` inputs, `0` failures); AST mutation testing (`31/48` killed = `64.6%`); wheel/sdist + Windows PyInstaller binary smoke |
| Release | Prepared on `main` for annotated tag `v2.3.1`, [GitHub Releases](https://github.com/kmm405sa-cyber/ctxproof/releases), and [PyPI (`ctxproof`)](https://pypi.org/project/ctxproof/) with wheel, sdist, CycloneDX SBOM, `SHA256SUMS`, and Windows standalone binary |
| Hosted CI | Workflows pinned and local release matrix verified on Windows; remote GitHub Actions, Linux containers (`bwrap`/`firejail`/native `tree_sitter` bindings), and macOS runners remain `NOT TESTED locally` (see [RELEASE_READINESS.md](engineering/RELEASE_READINESS.md)) |

---

## Contents

1. [Executive summary](#1-executive-summary)
2. [Problem analysis](#2-problem-analysis)
3. [System design](#3-system-design)
4. [Rule reference](#4-rule-reference)
5. [Scoring and exit semantics](#5-scoring-and-exit-semantics)
6. [Output contracts](#6-output-contracts)
7. [Security and privacy model](#7-security-and-privacy-model)
8. [Validation](#8-validation)
9. [Benchmarks](#9-benchmarks)
10. [Limitations and non-goals](#10-limitations-and-non-goals)
11. [Relationship to adjacent tooling](#11-relationship-to-adjacent-tooling)
12. [Roadmap](#12-roadmap)
13. [References](#13-references)
- [Appendix A: Rule catalog](#appendix-a-rule-catalog)
- [Appendix B: Exit codes](#appendix-b-exit-codes)

---

## 1. Executive summary

Code review is no longer limited by how fast code can be written. It is limited by
how fast a change can be **verified against its context**: the documentation that
describes it, the tests that should cover it, the secrets that must not ship with
it, the repository conventions it is expected to respect, and - for AI-agent work -
whether the claims made about the change are actually true.

`ctxproof` 2.3.1 builds on the 2.0–2.3.0 foundation as an offline, deterministic
verification CLI, context-intelligence toolkit, and read-only MCP server that turns
a git diff, repository state, external operator policy, agent instructions, and an
optional structured or natural-language task contract into checkable, optionally signed
evidence:

- **Offline and local-first.** No network access, no telemetry, no account, no API
  key. Read-only by default; repository code and contract commands never execute
  unless the operator passes `--run-checks` for a trusted contract and active
  `--policy` permits execution.
- **Zero mandatory runtime dependencies.** Core verification uses only the Python
  3.11+ standard library and a local `git` executable (`cryptography>=42.0` is an
  isolated optional `[signing]` extra for Ed25519 signing/verification).
- **Context-aware.** Rules combine the diff with repository state: existing files,
  docs, defined symbols, test layout, import graph and code references.
- **Deterministic and evidence-based.** The same repository state, configuration,
  contract and date produce the same findings, verdicts, digests and rendered bytes.
  No timestamps or random identifiers appear in tool output.
- **Trust the evidence, not the agent.** Agent contracts declare checkable claims;
  each claim becomes `verified`, `refuted` or `unverified` from repository state.
  Evidence manifests bind contract digest, claim results, scan summary, `HEAD` and
  worktree content; later edits make the manifest stale.

What 2.3.1 ships (cumulatively across 2.1.0–2.3.1):

| Area | Delivered through 2.3.1 |
|---|---|
| Rules | 29 deterministic rules across 9 categories (`DEP002`, `AST003`–`AST004`, `TST004`, and `ROT001`–`ROT004` context rot checks added over 2.0) with per-rule error isolation |
| Context & Parsers | Python AST analysis, 15 `syntax-aware` lexical tokenizers (`ctxproof-lexer-v1`), optional bounded Tree-sitter CST (`ctxproof[parsers]`), cached Repository Symbol Map (`ctxproof map`), Token Optimization Engine (`ctxproof context` with exact UTF-8 byte counters, calibrated `code-aware`, offline-safe `auto`, and optional `ctxproof[tokens]` BPE encoders), and Agent Instructions Validator (`INS001`–`INS006`) |
| Policy | Trusted external operator policy (`--policy PATH`), refused if in-repo, with non-weakening `extends` inheritance, detached Ed25519 policy signatures, and package/execution gates (`ctxproof policy check`) |
| Agent & Hook Verification | Schema 1 & 2 TOML contracts (`[scope]`, 15 claim kinds, 7 verification states), offline natural-language claim extraction (`agent verify --text`, `UNVERIFIABLE` guards), passive loop-guarded Claude Code `Stop` hook, dry-run-first `docs repair` & diff-scoped `format`, structured test evidence (`JUnit XML`, TAP, `unittest`, `pytest`), centralized `execsec`, and fail-closed `--require-sandbox` |
| Evidence & signing | Evidence schema 2 (`repository.identity`, `state.tree`, submodules, `reproducible_digest`, nonces), legacy v1 verify compat, optional Ed25519 signing via `ctxproof[signing]` (`keygen`, `sign`, trust stores, rotation, revocation), and deterministic `.zip` verification bundles (`evidence bundle` / `verify-bundle`) |
| Resource & path hardening | Centralized `budgets.py`, XXE-safe XML, JSON depth bounds, `O_NOFOLLOW` + regular-file TOCTOU checks, Windows device/UNC/junction/collision checks, isolated git config (`fsmonitor=false`), hardened **14-tool** read-only MCP stdio server |
| Packaging & Binary | Integrity-checked out-of-repo incremental cache (`--no-cache`), `--quiet`/`--verbose`, `completions`, CycloneDX 1.5 SBOM, and standalone native binary automation (`scripts/build_binary.py`, verified on Windows `ctxproof.exe`) |
| Validation | **560 tests** on Windows 11 (`.venv`: `556 passed, 4 Windows symlink skips`), plus **58/58 passed** with `tiktoken 0.14.0`; `87.40%` statement / `77.59%` branch coverage (`84.27%` combined); Hypothesis fuzzing (`1,650` inputs, `0` failures); AST mutation testing (`31/48` killed = `64.6%`); independent 5-repo OSS benchmark (`benchmark-independent-v2.3.1.json`) |

Intentionally **deferred** beyond 2.3.1 (not advertised as available):
local web dashboard, VS Code extension (specification in [VSCODE_ROADMAP.md](VSCODE_ROADMAP.md)), GitHub App, inter-procedural whole-program taint/data-flow analysis, and online vulnerability databases.

---

## 2. Problem analysis

### 2.1 What the evidence says

The case for a change-level verification gate rests on a consistent pattern across
independent industry surveys and platform data:

| Source | Finding | Implication for this project |
|---|---|---|
| [Stack Overflow 2025](https://survey.stackoverflow.co/2025/ai) (49,000+ responses, 177 countries) | **84%** of respondents use or plan to use AI tools in their workflow. **66%** cite solutions that are *"almost right, but not quite"*; **45.2%** say debugging AI-generated code is more time-consuming. **46%** distrust the accuracy of AI output versus **33%** who trust it. | Output is plentiful but needs verification. Review attention should go to concrete, checkable facts first. |
| [Stack Overflow 2026](https://survey.stackoverflow.co/2026/ai) (30,903 responses, 169 countries) | **73%** of respondents use coding assistants or agents daily. **48%** trust AI when they can easily validate the answers; only **16%** extend that trust to most tasks beyond important work decisions. | Trust is conditional on *easy validation*. Fast, local, legible checks lower the cost of validating. |
| [Stack Overflow 2026 - Knowledge](https://survey.stackoverflow.co/2026/knowledge) | **93%** say the source of an answer is at least somewhat important when deciding whether to trust it. The context ranked most important is project goals (**85%**), followed by code and technical documentation (**73%**). | Context is the scarce input. Documentation that drifts from code silently poisons reasoning. |
| [DORA 2025](https://dora.dev/research/2025/dora-report/) | AI's primary role is as an **amplifier**, magnifying an organization's existing strengths and weaknesses. | More code generation without more verification capacity magnifies existing process gaps. |
| [GitHub Octoverse 2025](https://github.blog/news-insights/octoverse/octoverse-a-new-developer-joins-github-every-second-as-ai-leads-typescript-to-1/) | **180M+** developers; **36M** joined in a year. Pull requests created rose **20.4%** (47.5M vs 39.5M) while comments on commits fell **27%**. Dependabot alerts run at **3-4M per month** against roughly **1M** merges. **151k+** repositories were flagged for broken access control (**+172%** year over year). About **63%** of public repositories include a README. | Review bandwidth is not growing with change volume. Hygiene gaps are measurable at platform scale. |
| [GitGuardian 2026](https://www.gitguardian.com/state-of-secrets-sprawl-report-2026) | **28,649,024** new secrets were detected in public GitHub commits in 2025, up **34%** year over year. Commits co-authored by Claude Code leaked secrets at roughly **2x** the baseline. | Secret exposure is growing alongside code volume and needs a check at the earliest, cheapest point: before merge. |

These are observational industry signals, not a controlled study of `ctxproof`'s
impact. They justify the problem shape, not a promised outcome.

### 2.2 The verification gap in concrete terms

Most defects `ctxproof` targets are **consistency failures between a change and its
surroundings**, plus unverified claims about the change:

1. **A credential enters the diff.** A key is pasted into a config module, a URL
   carries embedded credentials, a webhook URL is committed, a secret-like
   high-entropy literal is assigned to a key-like variable, or an `.env` file changes.
2. **Dangerous code patterns arrive.** Added `eval`/`exec`, unsafe YAML/pickle
   loading, `shell=True`, or disabled TLS verification.
3. **Documentation stops being true.** A renamed symbol still appears in docs, a
   removed CLI flag is still advertised, a deleted file is still linked, a guide
   links to a missing path, or a source change ships without a docs update.
4. **Tests do not follow the code.** A changed module has no matching test, a test
   is deleted or renamed away, or a skip marker disables tests.
5. **Syntax or correctness regressions slip in.** A Python edit that does not parse,
   or a mutable default argument, reaches review.
6. **Review hygiene slips.** Conflict markers, TODO/FIXME stubs, debugger
   statements, or oversized diffs.
7. **Dependency updates lose their paper trail.** A lockfile changes without its
   manifest.
8. **The repository lacks a baseline.** No root README.
9. **Agent claims are accepted without proof.** "Tests pass", "docs updated",
   "no blocking findings" are statements, not evidence. Even when evidence exists,
   it may not be bound to the code the reviewer is looking at.

Each of these is mechanically checkable from local inputs: the diff, the repository
tree, and an optional declarative contract.

### 2.3 Requirements derived from the problem

| Requirement | Design consequence |
|---|---|
| Verification must be cheap enough to run on every change | Runs directly on a git diff; no build, service or mandatory test execution |
| It must work in restricted and air-gapped environments | Offline; zero runtime dependencies; no account or token |
| It must be trustworthy in CI | Deterministic output and ordering; explicit exit codes; strict config validation; machine-readable schemas |
| It must not become its own attack surface | Hardened git usage; repository-contained reads; sanitized rendering; bounded inputs; opt-in only for command execution |
| It must respect secret sensitivity | Matched credential values are never echoed; baselines store messages and fingerprints, not lines |
| It must check agent claims, not agent prose | Declarative contracts evaluated against repository state and scan results, with explicit `unverified` |
| Evidence must be bound to the code | State-bound manifests with digests over contract, claims, scan summary, `HEAD` and worktree content |
| It must be honest about heuristics and limits | Every rule documented; analysis levels reported per language; unsupported checks return `unverified`; findings never converted into success on error |

---

## 3. System design

Full module map, invariants and extension points are in
[ARCHITECTURE.md](ARCHITECTURE.md). This section summarizes the layers.

### 3.1 Pipeline

```text
config + env + CLI/profile flags
        |
git diff (sanitized env) -> diffparse -> ChangeSet
ls-files (untracked)                  |
                                      v
                            Context (lazy, bounded)
                                      |
        +-----------------------------+-----------------------------+
        |                             |                             |
        v                             v                             v
  deterministic rules          language coverage            import graph & symbol map
  (29 rules, profile)          (AST / Tree-sitter opt. /    (graph / impact / map /
                                lexical 16 langs)            token-budget context)
        |                             |                             |
        +-----------------------------+-----------------------------+
                                      v
                      baseline + suppressions + risk
                                      |
                                      v
                         Report (schema 2, fingerprints)
                                      |
        +-----------------------------+-----------------------------+
        |                             |                             |
        v                             v                             v
   six renderers               agent verification            evidence manifest
 (text/json/md/sarif/         (claims -> verdict)           (state-bound digest)
     html/junit)                      |                             |
        |                             +---------------+-------------+
        v                                             v
   CLI output / exit 0/1                  CLI exit 0/1/2
```

### 3.2 Change collection and diff modes

| Mode | Flag | Reference point | Untracked files | Typical use |
|---|---|---|---|---|
| Worktree (default) | - | `HEAD` -> working tree | Included | Local self-check |
| Staged | `--staged` | `HEAD` -> index | Excluded | Pre-commit hook |
| Base | `--base REF` | merge-base(`REF`, `HEAD`) -> working tree | Included | Feature branch / PR check |
| Range | `--range SPEC` | Direct `git diff` range | Excluded | Release ranges |

- Unborn repositories (no `HEAD`) are supported using git's empty tree.
- Git runs through `gitio.py` with a sanitized environment, a 60-second timeout,
  bounded output capture (64 MiB stdout via temporary files; 64 KiB stderr),
  `--no-ext-diff`, `--no-textconv`, `--no-color`, `GIT_TERMINAL_PROMPT=0`,
  `GIT_OPTIONAL_LOCKS=0`, and validated revision arguments (`--end-of-options`,
  rejecting leading `-`, NUL and line breaks).
- Deleted, renamed and binary files are represented; rename detection is Git's.
- Excluded paths come from config, profile and internal tool artifacts (baseline
  and evidence manifest paths when suppressions/evidence are active).

### 3.3 Context and rule engine

`ctxproof/context.py` lists repository entries with
`git ls-files -z --cached --others --exclude-standard`, builds a case-exact file
index, checks path collisions (`path_collisions`), and reads regular files on demand.
Reads are capped at 2 MiB (under centralized `budgets.py` caps), reject binary
content (NUL byte) and special files (`S_ISREG` / `O_NOFOLLOW`), and require the
resolved target to stay inside the repository root; escaping symlinks and
DOS/UNC paths are rejected. `run_rules` executes enabled rules with per-rule error
isolation (`rules_failed`) and sorts findings deterministically (severity descending,
rule ID, file, line, message). Rules are pure functions over `Context` backed by an
integrity-checked out-of-repo AST cache (`--no-cache` to bypass); catalog metadata
supplies titles, severity, category, confidence, fix, and deterministic fingerprints.

### 3.4 Configuration, profiles, policy and suppressions

Config is TOML at `.ctxproof.toml` (or `--config PATH`, or `CTXPROOF_CONFIG`).
Schema `1` and `2` are accepted; unknown keys, unknown rule IDs, wrong types,
invalid profiles, invalid dates, escaping baseline paths and files over 1 MiB are
rejected with exit code `2`. External trusted operator policies (`--policy PATH`,
refused if located inside the inspected repository and validated by `ctxproof policy check`)
set mandatory rules, forbidden suppressions, execution permission (`allow_execution`),
required evidence/test thresholds, and trusted signer rules that repository files
cannot weaken.

| Concept | Behavior |
|---|---|
| Profiles | `default` (all rules, threshold `error`), `strict` (all rules, threshold `warning`), `security` (10 rules: `SP001`, `SP002`, `SP003`, `SEC001`, `SEC002`, `DEP001`, `TST002`, `TST003`, `QLT001`, `AST001`), `lightweight` (8 rules: `SP001`, `SP002`, `SEC001`, `SEC002`, `QLT001`, `AST001`, `DOC001`, `REPO001`; disables `ROT001`–`ROT004` via profile ignores) |
| Precedence | CLI flags > environment (`CTXPROOF_PROFILE`, `CTXPROOF_FAIL_ON`, `CTXPROOF_CONFIG`) > config file > profile defaults |
| Suppressions | `[[ctxproof.suppress]]` needs `rule` and non-empty `reason` (<= 240 chars); optional `path` glob, `fingerprint`, `expires` (`YYYY-MM-DD`). Unknown keys are rejected. Expired entries stop applying and are counted in `analysis.expired_suppressions` |
| Baseline | `.ctxproof-baseline.json` stores finding fingerprints plus rule/file/message metadata (no source lines or secret values). `ctxproof baseline` writes it. A configured or requested baseline that is missing or malformed is an error (exit `2`) |
| Visibility | Suppressed findings stay in JSON (`suppressed`), Markdown and HTML, and in the `suppressed` summary count |
| Baseline exclusion | An active baseline path is excluded from the scanned change set and worktree state so updating it does not affect its own run |

### 3.5 Language capability registry, Python AST & optional Tree-sitter

`ctxproof/languages.py` publishes the actual analysis level per language. Python
uses the standard `ast` module (parse, top-level symbols, imports, mutable defaults,
silent `except:` handlers, unreachable statements, intraprocedural flow signals).
Fifteen additional languages use deterministic `ctxproof-lexer-v1` tokenizers that
strip comments and strings accurately; optional `ctxproof[parsers]` (`tree-sitter`)
upgrades supported grammars via bounded iterative CST traversal (`treesitter_engine.py`),
while remaining registered languages report `line-pattern`. `analysis` in JSON
output lists language levels and changed file counts, unregistered files, enabled rules,
and expired suppressions. `ctxproof doctor --json` exposes the capability matrix, and
MCP exposes `ctxproof_languages`.

### 3.6 Dependency graph, symbol map, context optimizer & impact

`ctxproof/depgraph.py` builds a deterministic graph of recognized code files.
Python imports come from `ast` (absolute module index and relative imports resolved
against the filesystem); JavaScript/TypeScript import/export/require/dynamic-import
specifiers and additional lexed imports extract accurately and resolve within bounds.
`ctxproof graph --format json|dot` exports the graph, `ctxproof impact` lists
dependents, related tests, and docs, `ctxproof map` indexes repository definitions,
qualified names (`Parent.method`), signatures, and imports, and `ctxproof context`
(`pack`) packs priority context strictly within `--budget`. Unparseable Python files
are reported under `unparsed` rather than guessed.

### 3.7 Agent verification, natural-language claims, Stop hook & execution security

`ctxproof/agent.py` parses schema 1 and 2 TOML contracts (max 1 MiB, strict keys,
optional `[scope]`), loads them cleanly, and evaluates **15 deterministic claim kinds**
alongside normalized 7-state `VERIFICATION_STATES` (`VERIFIED`, `PARTIALLY_VERIFIED`,
`FAILED`, `INCONCLUSIVE`, `UNVERIFIABLE`, `POLICY_VIOLATION`, `NOT_APPLICABLE`):
`file_changed`, `file_exists`, `file_removed`, `file_unchanged`, `scope_respected`,
`content_changed`, `symbol_defined`, `symbol_removed`, `signature_changed`,
`api_compatible`, `dependency_changed`, `config_changed`, `test_passes`, `docs_updated`,
and `no_findings`. `ctxproof/nl_claims.py` (`agent verify --text`, `agent extract-contract`)
deterministically extracts structured claims from prose/Markdown summaries and marks
subjective or unexecuted runtime claims `UNVERIFIABLE`. `ctxproof/hooks.py` (`hook claude-stop`)
evaluates Claude Code `Stop` payloads passively with session loop protection (`--max-blocks`).

Verdicts use required claims: any refuted required claim -> `failed`; otherwise any
unverified required claim -> `unverified`; otherwise `verified`. `test_passes` commands
run only with `--run-checks` (and active policy `allow_execution`) through centralized
`ctxproof/execsec.py`: `shell=False`, allowlisted env variables (secrets stripped),
process-tree termination on timeout, bounded redacted output capture, structured test
evidence collection (`JUnit XML`, TAP, `unittest`, `pytest`; detecting empty, stale, or
failing reports even on exit `0`), and cross-platform resource/sandbox isolation
(`bwrap`/`firejail`, rootless `podman`, `sandbox-exec`, Windows Job Objects, POSIX `rlimit`;
`--require-sandbox` fails closed if OS isolation is unavailable).

### 3.8 Evidence manifests & optional Ed25519 signing

`ctxproof/evidence.py` builds schema 2 `.ctxproof/evidence.json` manifests
([evidence-v2.schema.json](../schemas/evidence-v2.schema.json)) binding repository
identity, `HEAD`, git tree hash, submodule state, contract digest, active policy &
rule digests, analyzer versions, coverage completeness, structured test evidence,
optional replay challenge `--nonce`, verdict, worktree/diff digests, and separated
deterministic `reproducible_digest`. Optional Ed25519 signatures (`ctxproof[signing]` /
`ctxproof/signing.py`) add `--sign-key`, `--detached-sig`, `--trust-store`, key
rotation, and key revocation while leaving unsigned SHA-256 digests explicitly
marked as integrity-only (`authenticity: "unsigned"`). Legacy v1 manifests verify cleanly
with `legacy_schema: true`.

### 3.9 MCP server

`ctxproof mcp` (with optional global `-C PATH` before `mcp`, `--policy`, and
`--trust-store`) starts a hardened read-only MCP stdio server with `1 MiB` bounded
line reads, JSON nesting cap `64`, `notifications/cancelled` tracking, error
redaction, protocol revisions `2024-11-05`, `2025-03-26`, and `2025-06-18`, and **14**
`readOnlyHint: true` tools: `ctxproof_check`, `ctxproof_verify_contract`,
`ctxproof_symbol_map`, `ctxproof_optimize_context`, `ctxproof_context_rot`,
`ctxproof_validate_instructions`, `ctxproof_verify_nl_claims`, `ctxproof_impact`,
`ctxproof_evidence_status`, `ctxproof_policy_status`, `ctxproof_sandbox_status`,
`ctxproof_list_rules`, `ctxproof_explain_rule`, and `ctxproof_languages`. See [MCP.md](MCP.md).

---

## 4. Rule reference

Twenty-nine rules across nine categories. Confidence is recorded in the catalog and
shown by `ctxproof rules`, `ctxproof explain` and JSON/SARIF outputs. The catalog is
the single source of truth in `ctxproof/catalog.py`; tests assert the catalog size
and metadata.

### 4.1 Security and secrets

| Rule | Severity | Confidence | What it catches |
|---|---|---|---|
| `SP001` | error | high | Credential formats in added non-deletion lines (cloud keys, provider tokens, JWTs, private-key headers, Slack/Discord webhook URLs, URL-embedded credentials) and secret-like assignments. Matched values and surrounding line text are never echoed. Safe placeholder detection avoids common examples. |
| `SP002` | error | high | Non-deletion changes to `.env*` files, private key files, keystores and credential stores. File content is not read. |
| `SP003` | warning | medium | High-entropy quoted literals assigned to secret-like names outside docs and tests, excluding common placeholders and low-entropy examples. Value is not echoed. |
| `SEC001` | error | high | Added dangerous execution or unsafe deserialization in non-test code: Python AST inspection (`eval`/`exec`, `os.system`/`os.popen`, `subprocess shell=True`, `yaml.load`, `pickle`/`marshal` with import alias tracking, eliminating docstring/literal false positives) plus line patterns for non-Python code (`child_process.exec`, `new Function`). |
| `SEC002` | error | high | Added TLS verification bypasses in non-test code (Python AST inspection plus cross-language line patterns): `verify=False`, unverified SSL contexts, `CERT_NONE`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `sslVerify=false`, `check_hostname=False`. |

### 4.2 Documentation and context

| Rule | Severity | Confidence | What it catches |
|---|---|---|---|
| `DOC001` | error | high | Broken relative links and images in changed Markdown (outside code fences/spans). Escaping links are reported; external schemes are ignored. |
| `DOC002` | warning | medium | Docs that still mention a symbol removed by the change and not defined in remaining non-test code. |
| `DOC003` | info | low | Source changed without a documentation update. |
| `DOC004` | warning | medium | Docs that still advertise a CLI flag removed from code. |
| `DOC005` | warning | high | Unchanged docs linking to files deleted or moved by the change. |

### 4.3 Tests

| Rule | Severity | Confidence | What it catches |
|---|---|---|---|
| `TST001` | warning | medium | Changed source module with no conventionally named matching test file. |
| `TST002` | warning | high | Deleted test files, or test files renamed to non-test paths. |
| `TST003` | warning | high | Added skip/disable markers in tests: Python unittest/pytest, Jest/Mocha/Vitest, JUnit, xUnit, NUnit, Go, Rust, RSpec, PHP. |
| `TST004` | warning | high | Constant tautological assertions (`assert True`, `assert x == x`, `expect(true).toBe(true)`) or empty `pass`-only test functions. |

### 4.4 Python AST and syntax

| Rule | Severity | Confidence | What it catches |
|---|---|---|---|
| `AST001` | error | high | Python files that fail to parse when the parse error touches an added line (uses the running Python's `ast` parser). |
| `AST002` | warning | high | Mutable Python default arguments (list/dict/set literals, comprehensions, empty `list()`/`dict()`/`set()` factories) in touched code. |
| `AST003` | warning | high | Bare `except:` or broad `except Exception:` with `pass`-only bodies in Python AST, and empty JS/TS/Java/C#/C++/PHP `catch {}` blocks. |
| `AST004` | warning | high | Unreachable Python statements placed directly after `return`, `raise`, `break`, or `continue` in the same block. |

### 4.5 Hygiene, risk, dependencies and repository

| Rule | Severity | Confidence | What it catches |
|---|---|---|---|
| `QLT001` | error | high | Added merge conflict markers. |
| `QLT002` | warning | high | Added TODO/FIXME/HACK/XXX markers and unimplemented stubs. |
| `QLT003` | warning | high | Added debugger statements and breakpoints. |
| `RSK001` | warning | medium | Change above configured file or line limits (defaults: 15 files, 400 lines). |
| `DEP001` | info | medium | Lockfile changed without its manifest. |
| `DEP002` | warning | medium | Unpinned wildcards (`*`, `latest`), plain HTTP package/index URLs, or direct non-HTTPS URL dependencies added in manifests (signal only, not CVE data). |
| `REPO001` | warning | high | Repository without a root README. |

### 4.6 Context rot and stale references

| Rule | Severity | Confidence | What it catches |
|---|---|---|---|
| `ROT001` | warning | high | Backticked or quoted repository-relative file paths in documentation or agent instructions that do not exist in the repository. |
| `ROT002` | warning | high | Removed/renamed symbol mentions and function call/signature arity mismatches in documentation or instructions. |
| `ROT003` | info | medium | Stale script references relative to `package.json`/`Makefile` or stale explicit version pins relative to `pyproject.toml`/`__version__`. |
| `ROT004` | warning | medium | Conflicting tool, package manager, test runner, or workflow directives across documentation and agent instructions. |

### 4.7 Language coverage (honest matrix)

- **Python:** Stdlib `ast`-backed syntax, mutable defaults, silent `except:`, unreachable statements, symbol/signature compatibility, imports, and intraprocedural flow helpers.
- **Python stubs (`.pyi`):** AST symbol extraction.
- **15 lexed languages (JavaScript, TypeScript, Go, Rust, Java, C, C++, C#, Ruby, PHP, Bash, PowerShell, Lua, Luau, SQL):** Zero-dependency `ctxproof-lexer-v1` tokenizers strip comments and strings accurately; optional `ctxproof[parsers]` (`tree-sitter`) upgrades supported grammars to CST extraction (`treesitter_engine.py`).
- **Remaining registered languages (Kotlin, Swift, Scala, Dart, Vue, Svelte):** Explicitly labeled `line-pattern` in `ctxproof doctor --json`.
- **Markdown / MDX, reStructuredText:** Documentation link, instruction (`INS001`–`INS006`), and context rot (`ROT001`–`ROT004`) rules.
- **Other files:** Counted as unregistered in analysis metadata; generic rules (secrets, sensitive files, size limits, lockfiles) still apply.

Line-oriented rules are not semantic analyzers and can miss obfuscated problems or
flag unusual safe code. Use reviewed suppressions with reasons and expiry dates.

---

## 5. Scoring and exit semantics

### 5.1 Legacy score (preserved from 1.x)

`score = max(0, 100 - 15*errors - 5*warnings - 1*infos)` with grades `A` (90-100),
`B` (80-89), `C` (70-79), `D` (60-69), `F` (0-59). Pass/fail is decided only by the
`--fail-on` threshold, not by the score.

### 5.2 Risk assessment (`ctxproof-risk-v1`)

Six dimensions receive finding-category mappings:

| Dimension | Categories |
|---|---|
| `security` | `security` |
| `correctness` | `syntax` |
| `tests` | `tests` |
| `documentation` | `documentation`, `repository` |
| `hygiene` | `hygiene`, `risk` (plus fallback categories such as `rot`) |
| `supply_chain` | `dependencies` |

Per-dimension risk is `min(100, 40*errors + 15*warnings + 4*infos)`. Overall risk is
`min(100, highest_dimension + 8*(affected_dimensions - 1))`. Levels: `low` < 10,
`moderate` 10-34, `high` 35-64, `critical` >= 65. Output includes `methodology`,
`score`, `level`, `highest_dimension`, `affected_dimensions`, `dimensions` and
sorted `drivers` with counts so a reviewer can recompute the result by hand. Risk is
a prioritization heuristic, not a probability of exploitation or failure.

### 5.3 Thresholds and exit codes

`--fail-on error|warning|info|never` (or config/env value). `error` is the default
for `default` profile and for unconfigured runs; `strict` profile defaults to
`warning`. Findings at or above the threshold make the scan exit `1`.

| Command | `0` | `1` | `2` |
|---|---|---|---|
| `check` / `scan` | No finding at/above threshold | Finding at/above threshold | Usage, git, config, baseline error |
| `agent verify` | Verdict `verified` | Verdict `failed` or `unverified` | Usage, git, config, contract error |
| `evidence create` | Manifest written (any verdict) | - | Error; no manifest written |
| `evidence verify` | Valid, current, verdict `verified` | Valid, current, verdict `failed`/`unverified` | Stale, invalid, missing, contract mismatch, usage error |
| Other read-only commands | Success | - | Error |

---

## 6. Output contracts

| Format | Consumer | Notes |
|---|---|---|
| `text` | Terminal | Sanitized single-line fields, aligned findings, risk line, optional ANSI color (`NO_COLOR` respected) |
| `json` | Automation | Schema 2; [schemas/report-v2.schema.json](../schemas/report-v2.schema.json) |
| `markdown` | PR comments, job summaries | Escaped prose/tables/code spans, findings, suppressed table, risk summary |
| `sarif` | Code scanning | SARIF 2.1.0, 29 rule descriptors, confidence, fingerprints and risk properties |
| `html` | Shareable local report | Self-contained, no scripts, no external resources, all dynamic text escaped |
| `junit` | Test dashboards | One test case per finding; failures at/above threshold, otherwise passed with output |

### 6.1 JSON schema 2

Schema 2 is additive over schema 1. Existing fields (`tool`, `version`, `schema`,
`repository`, `diff`, `summary`, `findings`) remain with the same meaning; `schema`
is now `2`.

Added fields:

- `summary.profile`, `summary.suppressed`, `summary.risk_score`,
  `summary.risk_level`.
- top-level `assessment` (risk methodology output), `analysis` (language coverage,
  unregistered files, enabled rules, expired suppressions) and `suppressed`
  (findings with source `config`/`baseline` and reason).
- each finding: `confidence` (`low`/`medium`/`high`) and `fingerprint` (16 hex chars
  derived from rule, file and message, not line number).

Repository-level findings use `"file": null` and `"line": null`. Findings are sorted
in output order. Output uses UTF-8 (`ensure_ascii=False`).

### 6.2 SARIF, HTML and JUnit details

- **SARIF 2.1.0:** schema URI, driver `ctxproof` with all 29 rules ordered by ID,
  result `ruleIndex`, `ruleId`, message, properties (severity, category, fix,
  confidence, fingerprint, risk score/level), percent-encoded relative artifact
  URIs and `startLine` regions. Repository-level findings have no `locations`.
- **HTML:** single document with inline CSS only, an escaped summary, risk chart
  bars, findings, and suppressed findings. Dynamic values pass through HTML escaping.
  It contains no scripts, network references or external resources; consumers that
  embed it should apply their own Content Security Policy.
- **JUnit XML:** generated with `xml.etree.ElementTree`; XML-invalid control
  characters are removed. Findings at or above the configured threshold become
  `<failure>` elements; others become passing test cases whose system-out carries
  the finding text.

### 6.3 Sanitization and determinism

`clean_inline` strips C0/C1 control characters (including ESC), Unicode format
characters (including bidi overrides), surrogate code points and collapses
line/paragraph separators. Text renderers apply it to untrusted values; Markdown
escapes tables, HTML and dynamic code fences; HTML/XML/SARIF encode at the boundary.
No renderer emits timestamps, random IDs, hostnames, absolute repository paths or
environment details. Secret findings contain only labels/identifiers and generic
messages; tests assert matched values never appear in any of the six formats.

---

## 7. Security and privacy model

The full threat table (T1-T16) with mitigations and residual risks is in
[THREAT_MODEL.md](THREAT_MODEL.md); the review record is in
[SECURITY_REVIEW.md](engineering/SECURITY_REVIEW.md).

| Concern | Control |
|---|---|
| Untrusted repository data | Parsed as data only. No Python/JS/build scripts, hooks or config are imported or executed. The sole exception is explicit `--run-checks` on a trusted contract. |
| Command execution | `test_passes` runs only with `--run-checks` (when active `--policy` sets `allow_execution = true`), `shell=False`, allowlisted env (secrets stripped), process-tree timeout termination, bounded secret-redacted capture, structured test verification, and fail-closed `--require-sandbox` on Linux `bwrap`/`firejail` hosts (`restricted-direct` when no OS sandbox is available). |
| Hostile git configuration | Isolated env (`GIT_CONFIG_GLOBAL=os.devnull`, `GIT_CONFIG_NOSYSTEM=1`), `core.fsmonitor=false`, `--no-ext-diff`, `--no-textconv`, `--no-color`, `--end-of-options`, validated refs, timeout, bounded capture, bare-repo rejection, bounded submodule inspection without remote fetches. |
| Symlink, special files & traversal | `O_NOFOLLOW`, `stat.S_ISREG` checks, Windows UNC/DOS device/junction guards, real-path containment inside root, case/NFC collision warnings; digest records symlink targets without following. |
| Terminal / markup injection | `clean_inline` for text and agent/evidence renderers; HTML/Markdown/table-pipe/XML escaping; JSON encoding; SARIF URI quoting. |
| Secret disclosure | Matched values never echoed; `SP002` files not read; execsec output redacted; baselines/evidence store no raw secret strings or private keys. |
| Resource limits | Centralized `budgets.py`: file reads 2 MiB; config/contract 1 MiB; evidence 4 MiB; baseline 8 MiB; MCP line 1 MiB; JSON depth 64; XXE-blocked XML; AST lines 25k / nodes 150k; git stdout 64 MiB; execution timeout 1-300 s; sets `coverage_complete=False` on cap. |
| Network | No network code in the package; MCP uses stdio only. |
| Policy precedence | External `--policy PATH` (refused if inside the inspected repository) overrides/blocks weakening in `.ctxproof.toml`, `.ctxproof-contract.toml`, and baselines. |
| Evidence integrity vs. authenticity | Canonical SHA-256 digest (`hmac.compare_digest`) proves state-bound integrity (`HEAD`, tree, submodules, diff, contract, policy, rules, nonce); optional Ed25519 signing (`ctxproof[signing]`, `--trust-store`, `--require-signature`) authenticates signer identity with rotation and revocation. |
| Configuration | Strict TOML validation, size cap, unknown keys/rule IDs rejected, explicit precedence. |
| Writes | Only explicit outputs: `init`, `baseline`, `check -o`, `agent template -o`, `evidence create` (atomic unpredictable temp file), and MCP never writes. |

**Trust boundary.** `ctxproof` assumes the local Python interpreter, the `git`
binary and the operator's choice of trusted contracts are trusted. The inspected
repository, its diffs, configuration, contracts and manifests are untrusted data and
policy inputs. A repository's own config can weaken that repository's checks - review
config changes like code.

---

## 8. Validation

Validation for `2.3.1` ran locally on Windows 11 (`AMD64`, CPython `3.11.1` `.venv` with optional `[signing]` and dev tools, plus `Python 3.11.1` with `tiktoken 0.14.0`, `git version 2.56.1.windows.1`). Standalone `-I` multi-interpreter sweeps, native Linux containers (`bwrap`/`firejail`/symlink), macOS hardware, native `tree_sitter` grammar wheels, and hosted GitHub Actions runners were **not verified locally** during this pass and are recorded transparently as `NOT TESTED locally` in [TEST_RESULTS.md](engineering/TEST_RESULTS.md)
and [RELEASE_READINESS.md](engineering/RELEASE_READINESS.md).

### 8.1 Test suite, coverage, fuzzing & mutation testing

```bash
python -m unittest discover -s tests -t . -v
```

**560 tests across unit, integration, security, benchmark, and packaging test suites**:

- Windows 11 CPython `3.11.1` (`.venv`, without `tiktoken`): **556 passed, 4 skipped (Windows symlink privilege), 0 failed, 0 errors** (`260.760s` under branch coverage).
- Windows 11 CPython `3.11.1` (with `tiktoken 0.14.0` installed): **58 passed, 0 failed** across `tests.test_security`, `tests.test_token_opt`, `tests.test_mcp`, `tests.test_v23_integration`, and `tests.test_benchmark_independent` (`37.348s`).
- Branch coverage (`coverage run --branch --source=ctxproof`): **`87.40%` statements (`12,897 / 14,756`), `77.59%` branches (`5,371 / 6,922` full + `1,093` partial), `84.27%` combined** (`coverage report` totals row `84%`).
- Hypothesis fuzzing (`scripts/fuzz_harness.py --iterations 150`, `hypothesis 6.179.0`): **`1,650` generated inputs across `11` parser/archive/MCP/render targets, `0` failures**.
- AST mutation testing (`scripts/mutation_test.py --max-mutants 8`): **`31 / 48` sampled mutants killed (`64.6%`)** across `budgets.py` (`7/8`), `archives.py` (`6/8`), `signing.py` (`5/8`), `policy.py` (`5/8`), `execsec.py` (`4/8`), and `astpy.py` (`4/8`). See [TEST_RESULTS.md](engineering/TEST_RESULTS.md) for surviving-site tables.

### 8.2 Self-scan & static checks

```bash
python -m compileall -q ctxproof tests scripts
python -m ctxproof check --base main --fail-on error --color never
python scripts/check_links.py
```

- Self-scan against `main`: exits `0`, `0` errors.
- Relative Markdown link integrity (`scripts/check_links.py`): exits `0` across all repository Markdown docs.

### 8.3 Packaging, SBOM, checksums & standalone binary

Built cleanly via `python -m build --outdir dist`, checked with `twine check --strict`, and smoke-tested in a fresh `--no-deps` virtualenv alongside PyInstaller standalone binary packaging (`scripts/build_binary.py --distpath dist-binary --smoke-test`):

- `ctxproof-2.3.1-py3-none-any.whl` and `ctxproof-2.3.1.tar.gz`: `twine check --strict` **`PASSED`**, zero-dependency entry points (`ctxproof --version` -> `ctxproof 2.3.1`, `ctxproof rules --json`, `ctxproof doctor --json`) verified cleanly.
- CycloneDX 1.5 SBOM (`dist/ctxproof.cdx.json`) and GNU `SHA256SUMS` generated alongside standalone Windows binary artifacts (`ctxproof-2.3.1-windows-amd64.exe`).

### 8.4 Validation not executed locally

- **Hosted CI, Linux containers, macOS & optional `tree_sitter` bindings:** Workflows `.github/workflows/ci.yml`, `.github/workflows/release.yml`, and `.github/workflows/release-binaries.yml` define multi-OS Python & native-binary builds. Remote runner execution, native Linux container testing (including `bwrap`/`firejail`), native `tree_sitter` grammar wheels, and macOS binaries remain unverified locally.
- **Third-party security audit:** Security review and adversarial suites are internal engineering verification rather than an external commissioned audit.

---

## 9. Benchmarks

### 9.1 Synthetic Local Scale Fixtures

`scripts/benchmark.py` creates disposable repositories (50, 500 and 1,500 tracked
files), applies deterministic working-tree changes (6, 51 and 101 files), and times
`ctxproof 2.3.0` end-to-end (cold scan vs warm out-of-repo AST cache, CLI, agent/evidence,
graph construction, peak traced allocation via `tracemalloc`, and complex AST/binary handling).
Results below were recorded on Windows 11 (`AMD64`), CPython 3.11.1, Git 2.56.1 (`16` logical CPUs).
Full details are in [BENCHMARK_RESULTS.md](engineering/BENCHMARK_RESULTS.md).

| Scenario | Tracked files | Changed files / lines | Scan no-cache (ms) | Scan warm cache (ms) | CLI `check` (ms) | `agent verify` (ms) | `evidence create` (ms) | `evidence verify` (ms) | Peak mem |
|---|---|---|---|---|---|---|---|---|---|
| small | 53 | 6 / 21 | 1,420.56 | 1,353.52 (`4.7%`) | 3,365.75 | 2,052.45 | 5,816.08 | 1,907.18 | 64.53 MB |
| medium | 503 | 51 / 201 | 2,351.20 | 1,895.97 (`19.4%`) | 3,829.26 | 2,610.28 | 6,653.87 | 2,229.38 | 65.32 MB |
| large | 1,503 | 101 / 401 | 4,323.96 | 3,027.48 (`30.0%`) | 4,951.77 | 3,610.83 | 8,380.24 | 2,903.47 | 65.79 MB |

Renderer median timings and output sizes at the medium scenario (`29` SARIF rule
descriptors): text `0.06 ms / 691 B`; JSON `0.41 ms / 18,100 B`; Markdown `0.66 ms / 4,686 B`;
SARIF `0.74 ms / 33,102 B`; HTML `0.56 ms / 14,174 B`; JUnit `0.16 ms / 1,069 B`.
Out-of-repo content-addressed AST caching saved **19.4%** (`medium`) and **30.0%** (`large`),
while peak traced heap stayed within `64.53 MB`–`65.79 MB`.

### 9.2 Independent External OSS Benchmarks (`v2.3.1`)

To verify performance and context compression outside synthetic generators,
`scripts/benchmark_independent.py` measured `ctxproof 2.3.1` against **5 pinned third-party
open-source repositories** (`824` tracked files, `207` changed files, `5,361` indexed
symbols) on Windows 11 (`AMD64`, CPython `3.11.1`, `tiktoken 0.14.0`):

| Repository | Language | Scan Cold -> Warm (ms) | Map Cold -> Warm (ms) | Candidate Byte Reduction | Strict Raw `o200k_base` -> Packed (`--tokenizer o200k_base`) | Exact BPE Reduction |
|---|---|---:|---:|---:|---|---|
| `pallets/click` | Python | `11,643.57` -> `3,333.70` (`3.49x`) | `1,073.59` -> `747.15` (`1.44x`) | **`98.59%`** | `227,779` -> `3,995` | **`98.25%`** |
| `psf/requests` | Python | `1,969.84` -> `1,377.61` (`1.43x`) | `457.72` -> `338.19` (`1.35x`) | **`96.46%`** | `28,423` -> `1,720` | **`93.95%`** |
| `go-chi/chi` | Go | `3,847.30` -> `1,435.89` (`2.68x`) | `865.42` -> `254.71` (`3.40x`) | **`92.97%`** | `53,613` -> `3,994` | **`92.55%`** |
| `sindresorhus/ky` | TS | `15,565.12` -> `2,106.93` (`7.39x`) | `1,612.21` -> `423.98` (`3.80x`) | **`96.73%`** | `124,952` -> `3,995` | **`96.80%`** |
| `BurntSushi/ripgrep` | Rust | `7,940.10` -> `1,959.40` (`4.05x`) | `1,937.67` -> `381.85` (`5.07x`) | **`98.45%`** | `241,608` -> `4,020` | **`98.34%`** |

- **Aggregate across 5 external repos:** `96.64%` mean candidate UTF-8 byte reduction (`92.97%`–`98.59%`), `95.98%` mean exact `o200k_base` token reduction vs. strict raw changed files (`92.55%`–`98.34%`), and `64.43 MB`–`68.79 MB` peak heap.
- **Cross-model tokenizer caveat:** On multilingual UTF-8 prose, `cl100k_base` (`99` tokens) and `o200k_base` (`62` tokens) differ by `1.597x`, while `chars-per-4` underestimates Rust packed payloads by `-23.19%`. Use exact UTF-8 byte counters or optional `ctxproof[tokens]` (`tiktoken`) when exact OpenAI BPE budget enforcement is needed, and consume `items[*].content` JSON output when omitting the verbose Markdown appendix on large diffs. Complete data: [INDEPENDENT_BENCHMARKS.md](engineering/INDEPENDENT_BENCHMARKS.md).

---

## 10. Limitations and non-goals

`ctxproof` is a deterministic review gate, not a formal verifier or a guarantee of
safety. A clean scan does not prove the absence of secrets, defects or
vulnerabilities. Key limits:

- **Heuristic rules.** Line-pattern rules miss obfuscated problems and can produce
  false positives. Reviewed suppressions with reasons and expiry dates are the
  intended mechanism; blanket ignores are visible in configuration.
- **Python-only AST.** AST analysis uses the running Python version's grammar. A
  Python 3.12+ syntax feature on a Python 3.11 runtime can be reported as
  `AST001`; match the interpreter in CI to the project. Other languages have no AST,
  type inference, call graph or data-flow/taint analysis.
- **Symbol claims outside Python** rely on line-pattern extractors and can be
  satisfied by declaration-like text in comments or strings. Unsupported extensions
  return `unverified`.
- **`test_passes` & structured test evidence:** Structured adapters validate reported pass/fail counts and detect empty or stale reports, but cannot detect intentionally fabricated test suites that return exit `0` with passing counts.
- **`--run-checks` & sandboxing:** Trusted contracts only (requiring policy `allow_execution = true`). On Windows/macOS hosts without Linux `bwrap`/`firejail`, execution uses `restricted-direct` (allowlisted env, timeout, redacted capture, no kernel namespace isolation). Use `--require-sandbox` to fail closed where OS isolation is required.
- **Evidence authenticity depends on signing configuration:** Unsigned SHA-256 digests establish integrity only (`authenticity: "unsigned"`). Optional Ed25519 signing via `ctxproof[signing]` (`--trust-store`, `--require-signature`) proves signer identity over an unchanged manifest state until revoked. Working-tree binding marks later edits or commits `stale`.
- **Resource budgets:** Exceeding file count, byte, AST line/node, XML/JSON depth, or graph caps marks `coverage_complete: false` so truncated runs never falsely represent full coverage.
- **Contract quality is the author's responsibility:** Weak claims verify trivially unless reinforced by `[scope]` and external `--policy PATH` floors.
- **Diff parser scope:** Targets standard `git diff --unified=0` output; unusual hand-crafted diffs are not guaranteed.
- **Deferred beyond 2.3.0:** local web dashboard, VS Code extension, GitHub App, inter-procedural whole-program taint/data-flow analysis, and online CVE databases.
- **CI hosting.** The repository includes a GitHub Actions workflow for CI use;
  hosted execution was not part of this local validation, and macOS remains
  unverified. See [RELEASE_READINESS.md](engineering/RELEASE_READINESS.md).
- **Sanitized text is not ASCII-only.** Unicode confusables remain possible in
  terminals; HTML consumers embedding reports should apply their own CSP.

---

## 11. Relationship to adjacent tooling

`ctxproof` overlaps with several categories but is designed to sit beside them
rather than replace them.

| Category | Typical focus | How `ctxproof` differs |
|---|---|---|
| Language linters and formatters | Syntax- and AST-aware correctness and style within a language | Language-agnostic and change-scoped; checks the relationship between a diff and repository context; Python AST adds syntax/mutable-default/symbol checks only |
| Hosted secret scanners | Broad credential detection across full history and many providers | Diff-only, offline check for common formats, URL/webhook credentials and secret-like assignments; no history scanning |
| Documentation link checkers | Whole-site link graphs, anchors and previews | Links in changed Markdown plus links to files deleted/moved by the change, plus symbol and CLI flag drift |
| Coverage and mutation tools | Runtime evidence that tests execute code | Never runs tests implicitly; `test_passes` is an explicit contract check with no coverage claim |
| SAST/taint platforms | Semantic data-flow analysis with rule ecosystems | No inter-procedural whole-program taint by design in 2.3.0; deterministic, Python AST + optional Tree-sitter CST + 16-language lexer + evidence-focused gate |
| AI code review agents | Natural-language review and suggestions | Produces deterministic, reproducible verdicts, policy enforcement, and state-bound evidence |
| Attestation frameworks (in-toto/SLSA) | Signed build provenance and policy | Combines state-bound schema 2 manifests, optional Ed25519 trust stores/revocation, and CycloneDX 1.5 SBOM generation |

The intended workflow is to run `ctxproof` first - in a pre-commit hook or early CI
step - so specialized tools start from a change that is documented, tested in
outline, and free of obvious secrets and hygiene noise, with agent claims checked
against repository state.

---

## 12. Roadmap

Directions, not commitments. Items shipped through `v2.3.0` (optional Ed25519
signing & trust stores, centralized resource budgets, fail-closed sandbox selection,
CycloneDX SBOM, external trusted policies, Python AST security/signature checks,
incremental AST cache, optional multi-language Tree-sitter CST engine, repository
symbol map, token-budget context optimizer, context rot rules `ROT001`–`ROT004`,
agent instruction auditor `INS001`–`INS006`, Claude Code `Stop` hook, offline
natural-language claim verification, dry-run docs repair, diff-scoped formatting,
and PyInstaller native binary automation) have graduated from the prior roadmaps.
Remaining exploratory items:

- Additional lexical/CST analyzers for Kotlin, Swift, Scala, Dart, Vue, and Svelte.
- Per-path rule tuning and richer structured test adapters.
- Inter-procedural Python data-flow checks with documented soundness bounds.
- Hosted multi-OS CI confirmation (including Linux and macOS native binaries) upon workflow run.

**Explicit non-goals for the core**

- Implicit code/test execution or auto-fix.
- Network calls, telemetry, paid feature locks, accounts, or mandatory cloud services.
- Executing untrusted plugins without kernel sandbox isolation.

---

## 13. References

1. Stack Overflow. *2025 Developer Survey - AI.* <https://survey.stackoverflow.co/2025/ai>
2. Stack Overflow. *2025 Developer Survey.* <https://survey.stackoverflow.co/2025/>
3. Stack Overflow. *2026 Developer Survey - AI.* <https://survey.stackoverflow.co/2026/ai>
4. Stack Overflow. *2026 Developer Survey - Knowledge.* <https://survey.stackoverflow.co/2026/knowledge>
5. Stack Overflow. *2026 Developer Survey.* <https://survey.stackoverflow.co/2026/>
6. DORA / Google Cloud. *State of AI-assisted Software Development - 2025 DORA Report.* <https://dora.dev/research/2025/dora-report/>
7. GitHub. *Octoverse 2025: A new developer joins GitHub every second as AI leads TypeScript to #1.* <https://github.blog/news-insights/octoverse/octoverse-a-new-developer-joins-github-every-second-as-ai-leads-typescript-to-1/>
8. GitGuardian. *The State of Secrets Sprawl 2026.* <https://www.gitguardian.com/state-of-secrets-sprawl-report-2026>
9. GitHub Docs. *SARIF support for code scanning.* <https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning>
10. OASIS. *SARIF Version 2.1.0.* <https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html>
11. Model Context Protocol. *Specification.* <https://modelcontextprotocol.io/specification>
12. JSON Schema. *Draft 2020-12.* <https://json-schema.org/draft/2020-12/schema>

Survey figures are reported as published by their sources; see those publications
for methodology, sample definitions, and margin of error.

---

## Appendix A: Rule catalog

| Rule | Severity | Confidence | Category | Title |
|---|---|---|---|---|
| `AST001` | error | high | syntax | Python syntax error |
| `AST002` | warning | high | syntax | Mutable default argument |
| `AST003` | warning | high | syntax | Silent broad or bare exception handler |
| `AST004` | warning | high | syntax | Unreachable statement after control-flow exit |
| `DEP001` | info | medium | dependencies | Lockfile changed without manifest |
| `DEP002` | warning | medium | dependencies | Unpinned or direct-URL dependency added |
| `DOC001` | error | high | documentation | Broken relative Markdown link |
| `DOC002` | warning | medium | documentation | Docs reference removed symbol |
| `DOC003` | info | low | documentation | Code changed without documentation update |
| `DOC004` | warning | medium | documentation | Removed CLI flag still in docs |
| `DOC005` | warning | high | documentation | Deleted file still linked from docs |
| `QLT001` | error | high | hygiene | Merge conflict marker added |
| `QLT002` | warning | high | hygiene | Placeholder or TODO marker added |
| `QLT003` | warning | high | hygiene | Debug statement added |
| `REPO001` | warning | high | repository | README missing |
| `ROT001` | warning | high | rot | Stale file path reference in docs or instructions |
| `ROT002` | warning | high | rot | Stale symbol or signature reference in context |
| `ROT003` | info | medium | rot | Version or script reference drift |
| `ROT004` | warning | medium | rot | Contradictory tool or workflow directives |
| `RSK001` | warning | medium | risk | Large change |
| `SEC001` | error | high | security | Dangerous dynamic execution or unsafe deserialization added |
| `SEC002` | error | high | security | TLS certificate verification disabled |
| `SP001` | error | high | security | Hardcoded secret in added line |
| `SP002` | error | high | security | Sensitive file changed |
| `SP003` | warning | medium | security | High-entropy secret-like value |
| `TST001` | warning | medium | tests | Source changed without matching test |
| `TST002` | warning | high | tests | Test file deleted |
| `TST003` | warning | high | tests | Test skipped or disabled |
| `TST004` | warning | high | tests | Tautological or vacuous test assertion |

The live catalog is available with `ctxproof rules` (or `ctxproof rules --json`),
and each rule's summary and remediation with `ctxproof explain RULE_ID`.

## Appendix B: Exit codes

| Code | Meaning |
|---|---|
| `0` | Success: no finding at or above the `--fail-on` threshold, or agent/evidence verdict `verified`, or manifest written |
| `1` | Findings at or above the threshold, or verdict `failed` / `unverified` |
| `2` | Usage, Git, configuration, profile, baseline, contract or evidence error |

---

*ctxproof is released under the MIT License. See [LICENSE](../LICENSE).*
