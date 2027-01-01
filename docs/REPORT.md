# ctxproof - Engineering Report

**The Independent Verification Layer for AI-Generated Code**

**Trust the evidence, not the agent.**

| | |
|---|---|
| Version | 2.0.0 |
| Date | January 2027 |
| License | MIT |
| Runtime | Python 3.11+ and Git, zero third-party runtime dependencies |
| Validation | 313 tests on 6 local configurations (Windows CPython 3.11.1/3.12.16/3.13.18; Linux containers CPython 3.11.18/3.12.16/3.13.18), self-scan, wheel and sdist smoke tests, JSON Schema validation, local benchmark |
| Release | Git tag `v2.0.0` and GitHub Release with wheel, sdist and `SHA256SUMS`; not published to PyPI |
| Hosted CI | Workflow pinned and validated locally; execution is blocked on the owner account by a GitHub billing lock (see [RELEASE_READINESS.md](engineering/RELEASE_READINESS.md)) |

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

`ctxproof` 2.0 is an offline, deterministic verification CLI that turns a git diff,
repository state and an optional agent task contract into checkable evidence. It is
built around the same five properties as 1.0 plus an explicit evidence model:

- **Offline and local-first.** No network access, no telemetry, no account, no API
  key. Read-only by default; repository code and contract commands never execute
  unless the operator passes `--run-checks` for a trusted contract.
- **Zero runtime dependencies.** The Python 3.11+ standard library plus a local
  `git` executable.
- **Context-aware.** Rules combine the diff with repository state: existing files,
  docs, defined symbols, test layout, import graph and code references.
- **Deterministic and evidence-based.** The same repository state, configuration,
  contract and date produce the same findings, verdicts, digests and rendered bytes.
  No timestamps or random identifiers appear in tool output.
- **Trust the evidence, not the agent.** Agent contracts declare checkable claims;
  each claim becomes `verified`, `refuted` or `unverified` from repository state.
  Evidence manifests bind contract digest, claim results, scan summary, `HEAD` and
  worktree content; later edits make the manifest stale.

What 2.0.0 ships:

| Area | Delivered in 2.0.0 |
|---|---|
| Rules | 21 deterministic rules (16 from 1.0, 5 new: `SEC001`, `SEC002`, `TST003`, `AST001`, `AST002`) with per-rule confidence |
| Analysis | Python AST analysis (syntax, symbols, imports, mutable defaults); language capability registry; line-pattern coverage for 13+ languages |
| Policy | Config schema 2 (schema 1 still valid): profiles, `fail_on`, baseline, suppressions with reasons and expiry; env overrides with documented precedence |
| Agent verification | TOML task contracts, six deterministic claim kinds, three-state verdicts, opt-in `--run-checks` |
| Evidence | State-bound manifests with canonical SHA-256 digest; `evidence create` / `verify`; mutation guard for `--run-checks` |
| Graph and impact | Import graph export (JSON/DOT); dependents, related tests and related docs for the current change |
| Reporting | Six formats: text, JSON (schema 2), Markdown, SARIF 2.1.0, HTML, JUnit XML; multi-dimension risk assessment (`ctxproof-risk-v1`) |
| Integrations | Read-only MCP stdio server (six tools, three protocol revisions), composite GitHub Action, pre-commit hook, GitLab CI and agent templates |
| Quality | 313 tests (up from 113) validated on Windows and Linux with Python 3.11-3.13, externally validated JSON schemas, wheel and sdist smoke tests, examples, governance files, ADRs, threat model, security review, benchmark script |

Intentionally **not** included in 2.0.0 (documented as deferred, not advertised):
local web dashboard, VS Code extension, GitHub App, taint/data-flow analysis,
Tree-sitter or multi-language ASTs, online vulnerability database, automatic
SBOM/license analysis, in-toto/SLSA signing and a sandboxed plugin ecosystem.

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
  deterministic rules          language coverage            import graph
  (21 rules, profile)          (analysis metadata)          (graph / impact)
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
index and reads file text on demand. Reads are capped at 2 MiB, reject binary
content (NUL byte) and require the resolved target to remain inside the repository
root; escaping symlinks are skipped. `run_rules` executes only rules enabled by the
effective profile/ignore set and sorts findings deterministically (severity
descending, rule ID, file, line, message). Rules are pure functions over `Context`
and return immutable `Finding` values; catalog metadata supplies titles, severity,
category, confidence, fix and deterministic fingerprints.

### 3.4 Configuration, profiles and suppressions

Config is TOML at `.ctxproof.toml` (or `--config PATH`, or `CTXPROOF_CONFIG`).
Schema `1` and `2` are accepted; unknown top-level keys (only `schema` and
`ctxproof` are allowed), unknown `[ctxproof]` keys, unknown rule IDs, wrong types,
invalid profiles, invalid dates, escaping baseline paths and files over 1 MiB are
rejected with exit code `2`.

| Concept | Behavior |
|---|---|
| Profiles | `default` (all rules, threshold `error`), `strict` (all rules, threshold `warning`), `security` (10 rules: `SP001`, `SP002`, `SP003`, `SEC001`, `SEC002`, `DEP001`, `TST002`, `TST003`, `QLT001`, `AST001`), `lightweight` (8 rules: `SP001`, `SP002`, `SEC001`, `SEC002`, `QLT001`, `AST001`, `DOC001`, `REPO001`) |
| Precedence | CLI flags > environment (`CTXPROOF_PROFILE`, `CTXPROOF_FAIL_ON`, `CTXPROOF_CONFIG`) > config file > profile defaults |
| Suppressions | `[[ctxproof.suppress]]` needs `rule` and non-empty `reason` (<= 240 chars); optional `path` glob, `fingerprint`, `expires` (`YYYY-MM-DD`). Unknown keys are rejected. Expired entries stop applying and are counted in `analysis.expired_suppressions` |
| Baseline | `.ctxproof-baseline.json` stores finding fingerprints plus rule/file/message metadata (no source lines or secret values). `ctxproof baseline` writes it. A configured or requested baseline that is missing or malformed is an error (exit `2`) |
| Visibility | Suppressed findings stay in JSON (`suppressed`), Markdown and HTML, and in the `suppressed` summary count |
| Baseline exclusion | An active baseline path is excluded from the scanned change set and worktree state so updating it does not affect its own run |

### 3.5 Language capability registry and Python AST

`ctxproof/languages.py` publishes the actual analysis level per language. Python
uses the standard `ast` module (parse, top-level symbols, imports, mutable defaults);
other languages use line patterns or are unregistered. `analysis` in JSON output
lists language levels and changed file counts, unregistered files, enabled rules and
expired suppressions. `ctxproof doctor --json` exposes the capability matrix, and
MCP exposes `ctxproof_languages`.

### 3.6 Dependency graph and impact

`ctxproof/depgraph.py` builds a deterministic graph of recognized code files.
Python imports come from `ast` (absolute module index and relative imports resolved
against the filesystem); JavaScript/TypeScript import/export/require/dynamic-import
specifiers are extracted by line patterns and only relative specifiers resolve to
edges. `ctxproof graph --format json|dot` exports the graph. `ctxproof impact` lists
dependents (shortest reverse-import distance up to a depth limit), naming-convention
related tests and docs mentioning changed paths or stems. Unparseable Python files
are reported under `unparsed` rather than guessed.

### 3.7 Agent verification

`ctxproof/agent.py` parses TOML contracts (schema 1, max 1 MiB, strict keys), loads
them from `.ctxproof-contract.toml` or `--contract PATH` (CLI paths must resolve
inside the repository), and evaluates each claim deterministically:

| Claim kind | Verified when |
|---|---|
| `file_changed` | A changed path (including old rename paths) matches the glob |
| `file_exists` | The literal path exists as a file inside the repository working tree |
| `symbol_defined` | Python `.py`/`.pyi`: top-level symbol exists in the parsed AST; other supported languages: line-pattern extractor; unsupported extensions are `unverified`; parse failures are `refuted` |
| `test_passes` | Only with `--run-checks`: command exits `0`. Without it: `unverified`. Non-zero exit or timeout: `refuted`. Launch failure: `unverified` |
| `docs_updated` | A changed documentation file (`.md`, `.markdown`, `.mdx`, `.rst`) matches the glob |
| `no_findings` | No active finding in the scan report is at or above the requested severity (suppressed findings do not refute) |

Verdicts use required claims: any refuted required claim -> `failed`; otherwise any
unverified required claim -> `unverified`; otherwise `verified`. Optional claims are
evaluated and shown but do not change the verdict. At least one claim and one
required claim are mandatory. Full semantics and output examples are in
[AGENT_WORKFLOW.md](AGENT_WORKFLOW.md).

`test_passes` commands run bytes-free through `subprocess` with `shell=False`, `cwd`
at the repository root, `stdin`/`stdout`/`stderr` at the null device, a timeout
(1-300 seconds) and a contained relative executable path. **They are not sandboxed.**
Output is not captured or stored; only exit status is recorded.

### 3.8 Evidence manifests

`ctxproof/evidence.py` builds `.ctxproof/evidence.json` (schema 1, kind
`ctxproof-evidence`) containing:

- repository name and tool version;
- `state`: full `HEAD` (or `null`), `worktree_digest`, diff mode/label/digest and
  `files_considered`;
- `contract`: id, title, SHA-256 of raw contract bytes and repository-relative path;
- `verdict`, `verification` (full claim results and summary) and `scan` summary;
- `digest`: `sha256:` plus SHA-256 of canonical JSON without the digest field.

`worktree_digest` streams every tracked and untracked non-ignored entry (excluding
the manifest's own path) with type markers for regular files, symlinks (target
recorded, never followed), escaping links, deleted tracked paths, directories and
unreadable entries. `evidence verify` checks digest integrity with
`hmac.compare_digest`, structure and verdict validity, then recomputes `HEAD`,
worktree digest and contract digest, classifying the manifest as `valid` (`0`),
`valid` with non-verified verdict (`1`) or `stale`/`invalid`/missing (`2`). With
`--run-checks`, `evidence create` captures state before running claims and refuses
to write a manifest if commands changed the repository. Details and limits are in
[EVIDENCE.md](EVIDENCE.md).

### 3.9 MCP server

`ctxproof mcp` (with optional global `-C PATH` before `mcp`) starts a read-only
Model Context Protocol server over stdio using newline-delimited JSON-RPC 2.0. It
supports protocol revisions `2024-11-05`, `2025-03-26` and `2025-06-18`, and exposes
six tools with strict input schemas and `readOnlyHint: true`: `ctxproof_check`,
`ctxproof_list_rules`, `ctxproof_explain_rule`, `ctxproof_impact`,
`ctxproof_evidence_status` and `ctxproof_languages`. It never writes files, never
executes commands and opens no sockets. See [MCP.md](MCP.md).

---

## 4. Rule reference

Twenty-one rules across eight categories. Confidence is recorded in the catalog and
shown by `ctxproof rules`, `ctxproof explain` and JSON/SARIF outputs. The catalog is
the single source of truth in `ctxproof/catalog.py`; tests assert the catalog size
and metadata.

### 4.1 Security and secrets

| Rule | Severity | Confidence | What it catches |
|---|---|---|---|
| `SP001` | error | high | Credential formats in added non-deletion lines (cloud keys, provider tokens, JWTs, private-key headers, Slack/Discord webhook URLs, URL-embedded credentials) and secret-like assignments. Matched values and surrounding line text are never echoed. Safe placeholder detection avoids common examples. |
| `SP002` | error | high | Non-deletion changes to `.env*` files, private key files, keystores and credential stores. File content is not read. |
| `SP003` | warning | medium | High-entropy quoted literals assigned to secret-like names outside docs and tests, excluding common placeholders and low-entropy examples. Value is not echoed. |
| `SEC001` | error | high | Added dangerous execution or unsafe deserialization in non-test code: Python `eval`/`exec`, `os.system`/`os.popen`, `subprocess` with `shell=True`, `yaml.load` without a safe loader, `pickle`/`marshal` deserialization, JavaScript `child_process.exec` and `new Function`. |
| `SEC002` | error | high | Added TLS verification bypasses in non-test code: `verify=False`, unverified SSL contexts, `CERT_NONE`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `sslVerify=false`, `check_hostname=False`. |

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

### 4.4 Python AST and syntax

| Rule | Severity | Confidence | What it catches |
|---|---|---|---|
| `AST001` | error | high | Python files that fail to parse when the parse error touches an added line (uses the running Python's `ast` parser). |
| `AST002` | warning | high | Mutable Python default arguments (list/dict/set literals, comprehensions, empty `list()`/`dict()`/`set()` factories) in touched code. |

### 4.5 Hygiene, risk, dependencies and repository

| Rule | Severity | Confidence | What it catches |
|---|---|---|---|
| `QLT001` | error | high | Added merge conflict markers. |
| `QLT002` | warning | high | Added TODO/FIXME/HACK/XXX markers and unimplemented stubs. |
| `QLT003` | warning | high | Added debugger statements and breakpoints. |
| `RSK001` | warning | medium | Change above configured file or line limits (defaults: 15 files, 400 lines). |
| `DEP001` | info | medium | Lockfile changed without its manifest. |
| `REPO001` | warning | high | Repository without a root README. |

### 4.6 Language coverage (honest matrix)

- **Python:** AST-backed syntax, mutable defaults, symbols, imports and parse errors.
- **Python stubs (`.pyi`):** AST symbol extraction.
- **JavaScript / TypeScript, Vue, Svelte:** line-oriented rules and relative import
  patterns; no type inference or call graph.
- **Go, Rust, C, C++, C#, Java, Kotlin, Ruby, PHP, Swift, Scala, Shell, PowerShell,
  Lua, Dart:** line-oriented pattern rules and test conventions; symbol extraction
  for claims is available for a subset (see `ctxproof doctor --json`).
- **Markdown / MDX, reStructuredText:** documentation link and drift rules; links
  are extracted from Markdown only.
- **Other files:** counted as unregistered in analysis metadata; generic rules
  (secrets, sensitive files, size limits, lockfiles) still apply.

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
| `hygiene` | `hygiene`, `risk` |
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
| `sarif` | Code scanning | SARIF 2.1.0, 21 rule descriptors, confidence, fingerprints and risk properties |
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

- **SARIF 2.1.0:** schema URI, driver `ctxproof` with all 21 rules ordered by ID,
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
| Command execution | `test_passes` runs only with `--run-checks`, `shell=False`, timeout, discarded output, contained relative executable. **Not sandboxed**; trust decision belongs to the operator. |
| Hostile git configuration | Sanitized child environment, `--no-ext-diff`, `--no-textconv`, `--no-color`, `--end-of-options`, validated refs, timeout, bounded capture. |
| Symlink and path containment | Real-path resolution under repository root for reads, writes, contract and baseline; escaping links skipped; digest records link targets without following. |
| Terminal / markup injection | `clean_inline` for text and agent/evidence renderers; HTML/Markdown/XML escaping; JSON encoding; SARIF URI quoting. |
| Secret disclosure | Matched values never echoed; `SP002` files not read; baselines/evidence store no source lines; failures sanitized. |
| Resource limits | File reads 2 MiB; config/contract 1 MiB; manifest 4 MiB; baseline 8 MiB; git stdout 64 MiB; git stderr 64 KiB; git timeout 60 s; check command timeout 1-300 s. |
| Network | No network code in the package; MCP uses stdio only. |
| Evidence integrity | Canonical SHA-256 digest compared in constant time; state-bound to `HEAD`, worktree, diff and contract; invalid/tampered verdict not echoed; mutation guard on `--run-checks`. |
| Evidence authenticity | **Not provided.** The digest is an integrity checksum, not a signature; anyone who can rewrite the manifest can recompute it. Signing/attestation is deferred. |
| Configuration | Strict TOML validation, size cap, unknown keys/rule IDs rejected, explicit precedence. |
| Writes | Only explicit outputs: `init`, `baseline`, `check -o`, `agent template -o`, `evidence create` (atomic unpredictable temp file), and MCP never writes. |

**Trust boundary.** `ctxproof` assumes the local Python interpreter, the `git`
binary and the operator's choice of trusted contracts are trusted. The inspected
repository, its diffs, configuration, contracts and manifests are untrusted data and
policy inputs. A repository's own config can weaken that repository's checks - review
config changes like code.

---

## 8. Validation

Validation was run locally on Windows 11 with CPython 3.11.1, 3.12.16 and 3.13.18
(Git 2.56.1) and in Linux containers (`python:3.11-slim`, `3.12-slim`, `3.13-slim`;
CPython 3.11.18, 3.12.16 and 3.13.18; Git 2.47.3) through Docker Desktop 29.10.2.
Hosted GitHub Actions jobs could not start on the owner account because of a billing
lock; the workflow file is pinned and reviewed locally but not executed remotely.
No macOS host was available. Full records are in
[TEST_RESULTS.md](engineering/TEST_RESULTS.md).

### 8.1 Test suite

```bash
python -m unittest discover -s tests -t . -v
```

**313 tests on each of six configurations**:

- Windows CPython 3.11.1, 3.12.16 and 3.13.18: **310 passed, 3 skipped, 0 failures,
  0 errors** (89.8 s, 93.0 s and 91.3 s respectively).
- Linux containers CPython 3.11.18, 3.12.16 and 3.13.18: **313 passed, 0 skipped,
  0 failures, 0 errors** (about 9.4-9.7 s per run).

The 3 tests skipped on Windows create filesystem symlinks, which requires privileges
not available to the test process on that host; the same three tests ran and passed
in the Linux containers. Coverage by area:

| Area | Modules (tests) | Total |
|---|---|---|
| Core 1.x behavior | `test_cli` (28), `test_config` (10), `test_diffparse` (15), `test_model` (9), `test_render` (11), `test_structure_rules` (22) | 95 |
| Rules | `test_security` (12), `test_security_extra` (9), `test_documentation` (15), `test_tests` (5), `test_python_ast` (9), `test_catalog` (4) | 54 |
| Analysis and policy | `test_assessment` (8), `test_astpy` (6), `test_context` (5), `test_depgraph` (11), `test_languages` (3), `test_paths` (8), `test_profiles` (5), `test_scanner` (8), `test_suppressions` (12), `test_config_v2` (12), `test_gitio` (8), `test_textsafe` (6) | 92 |
| Agent, evidence, MCP | `test_agent` (18), `test_evidence` (15), `test_mcp` (9), `test_cli_v2` (13), `test_render_v2` (12) | 67 |
| Maintenance tooling | `test_benchmark` (2), `test_check_links` (3) | 5 |
| **Total** | **31 test modules plus helpers** | **313** |

Test strategy: real temporary Git repositories (`tests/helpers.py`) for every
end-to-end path; adversarial negative cases for path traversal, option injection,
oversized inputs, tampered manifests, ANSI/bidi injection, HTML/XML/Markdown
escaping and MCP protocol errors; secret fixtures are assembled from fragments so the
repository's own self-scan does not flag test data.

### 8.2 Self-scan and static checks

```bash
python -m compileall -q ctxproof tests scripts
python -m ctxproof check --fail-on error --color never
python scripts/check_links.py
```

- Byte-compilation succeeds for `ctxproof`, `tests` and `scripts`.
- The final working-tree self-scan of the 2.0 changes reports **0 errors**, one
  `RSK001` warning (the change itself exceeds the default 15-file/400-line review
  budget), legacy score `95/100 (A)`, risk `15/100 (moderate)`, and exits `0` at
  `--fail-on error`. After committing, a clean worktree scan reports no findings
  (score `100/100 (A)`).
- All 24 Markdown files are checked by `scripts/check_links.py` (uses
  `ctxproof.mdlinks`); no broken relative links were found.

### 8.3 Packaging and installed entry point

An isolated environment was created with `python -m venv`, the wheel built with
`python -m pip wheel . --no-deps -w dist` (isolated build environment), installed
with `python -m pip install --no-deps --no-index`, and smoke-tested:

- `ctxproof --version` -> `ctxproof 2.0.0`; `ctxproof rules` lists 21 rules;
  `ctxproof explain SP001` works; `--help` shows all commands.
- In a temporary repository: `ctxproof doctor --json` returns valid JSON;
  `ctxproof check --fail-on error --color never` exits `0` and prints the expected
  summary; `python -m ctxproof ...` works from the installed wheel.
- MCP stdio handshake (`initialize`, `notifications/initialized`, `tools/list`)
  returns protocol `2025-06-18`, six tools, and a working `ctxproof_check` call.
- `evidence create`/`evidence verify` round-trip in the temporary repository returns
  `valid` / `verified` and exit `0`.
- The wheel (`ctxproof-2.0.0-py3-none-any.whl`, 96,029 bytes from `pip wheel`, 37
  archive entries) is platform-independent (`py3-none-any`), declares no runtime
  dependencies, and contains the `ctxproof` package files plus `.dist-info` metadata.
  Docs, schemas, examples, scripts and tests remain in the source repository and are
  not part of the installed wheel.

A second build with `python -m build --sdist --wheel` in a temporary environment with
`build` produced a 96,113-byte wheel with the same 37-entry layout and
`ctxproof-2.0.0.tar.gz` (128 entries). The sdist contains the package source,
docs (15 files), schemas (2), examples (8), scripts (2), tests (33), `.github` (8),
top-level governance files, `MANIFEST.in`, `action.yml` and `.pre-commit-hooks.yaml`;
`PKG-INFO` reports version `2.0.0`, `Requires-Python: >=3.11`, MIT license and no
runtime requirements. Installing the sdist with `pip install --no-deps` in a fresh
venv resolved `ctxproof` from that venv's `site-packages`; `ctxproof --version`,
`rules --json` (21 rules) and a temporary-repository `check` passed.

### 8.4 JSON Schema validation

Both schema files were meta-validated and real CLI outputs were validated with
`jsonschema` 4.26.0 (Draft 2020-12, `FormatChecker`) in a throwaway environment (not
a project dependency):

- `report-v2.schema.json`: a JSON report with findings (5 findings, risk `critical`
  100) and a second report with a config suppression (3 active findings, 2
  suppressed, risk `moderate` 31) both validated with 0 errors.
- `evidence-v1.schema.json`: manifests for verdicts `verified` (claim status
  `verified`), `failed` (claim status `refuted`) and `unverified` (claim status
  `unverified`) all validated with 0 errors.
- Negative controls were rejected: invalid finding confidence plus missing
  `assessment.score` (2 errors), and `digest: "md5:abc"` plus `verdict: "maybe"`
  (2 errors).

### 8.5 Validation of what could not be run

- **Hosted CI:** the GitHub Actions workflow defines a 5-entry test matrix
  (Ubuntu Python 3.11/3.12/3.13, Windows 3.12, macOS 3.12) plus a packaging job.
  Actions are pinned to commit SHAs (`actions/checkout` v4.2.2
  `11bd71901bbe5b1630ceea73d27597364c9af683`, `actions/setup-python` v5.6.0
  `a26af69be951a213d495a4c3e4e4022e16d87065`, verified via `git ls-remote`).
  Every command in the workflow was run locally; the YAML is validated by parsing.
  Remote execution remains unverified until the account's Actions billing lock is
  resolved.
- **macOS:** local execution covered Windows 11 and Linux containers on CPython
  3.11-3.13. No macOS host was available, so the macOS 3.12 CI job and
  macOS-specific filesystem behavior remain unverified.
- **Independent security audit:** the security review and adversarial tests are an
  internal self-review; no third-party audit was commissioned.
- **PyPI publication:** no PyPI credentials were configured, so publication was not
  attempted. Release artifacts are attached to the GitHub Release (see
  [RELEASE_READINESS.md](engineering/RELEASE_READINESS.md)).

---

## 9. Benchmarks

`scripts/benchmark.py` creates disposable repositories (50, 500 and 1,500 tracked
files), applies deterministic working-tree changes (6, 51 and 101 files), and times
the real CLI and core functions. Results below are from a single recorded run
(median of 3 runs; renderers median of 5) on Windows 11, Python 3.11.1, Git
2.56.1, 16 logical CPUs (AMD64). Full method and caveats are in
[BENCHMARK_RESULTS.md](engineering/BENCHMARK_RESULTS.md).

| Scenario | Tracked files | Changed files / lines | Core scan (ms) | CLI `check --format json` (ms) | `agent verify` (ms) | `evidence create` (ms) | `evidence verify` (ms) |
|---|---|---|---|---|---|---|---|
| small | 53 | 6 / 21 | 182 | 332 | 330 | 440 | 250 |
| medium | 503 | 51 / 201 | 389 | 535 | 536 | 957 | 563 |
| large | 1,503 | 101 / 401 | 755 | 895 | 903 | 2,025 | 1,249 |

Renderer time (ms, median) and output size at the medium scenario (0 errors, 1
warning `RSK001`): text 0.06 ms / 692 B; JSON 0.09 ms / 2,113 B; Markdown 0.06 ms /
758 B; SARIF 0.55 ms / 23,092 B; HTML 0.12 ms / 6,343 B; JUnit 0.15 ms / 1,069 B.

Interpretation: process startup and Git subprocesses dominate small-repository
timings (CLI is roughly 0.2-0.3 s above the core scan). Scan cost grows with changed
files and repository entries; evidence creation is the heaviest operation because
it hashes every non-ignored worktree file, and verification re-hashes the worktree.
These are single-machine numbers, not a performance guarantee; no comparison with
other tools is claimed.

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
- **`test_passes` is a spot check.** It proves a process exited `0` at that moment.
  Output is discarded, test quality/coverage/relevance is not assessed, and a
  command can have side effects outside the repository even when `evidence create`
  detects repository mutations.
- **`--run-checks` is unsandboxed.** Trusted contracts only. `agent verify
  --run-checks` does not detect repository mutation; use `evidence create
  --run-checks` for a mutation-guarded artifact.
- **Evidence authenticity is not provided.** Digests detect corruption/edits when
  the digest is not recomputed; they are not signatures. Working-tree binding makes
  any later edit or commit stale evidence by design. `.gitignore`d files and `.git`
  internals are not hashed. Worktree hashing streams all non-ignored files, so very
  large repositories cost more time per create/verify.
- **Contract quality is the author's responsibility.** A contract with weak claims
  (for example only `file_exists`) can verify trivially. Review contracts like code.
- **Baseline and suppression effects.** `no_findings` evaluates active findings
  after configured suppressions/baselines. Expired suppressions are reported but do
  not fail the run.
- **Diff parser scope.** Targets standard `git diff --unified=0` output; unusual
  hand-crafted diffs are not guaranteed.
- **Deferred from 2.0.0 (not available):** local web dashboard, VS Code extension,
  GitHub App, full taint/data-flow analysis, Tree-sitter or multi-language AST
  parsers, online vulnerability database, automatic SBOM/license analysis,
  in-toto/SLSA signing, remote attestation and a sandboxed plugin ecosystem.
- **CI hosting.** Hosted GitHub Actions runs depend on the account's billing state;
  see [RELEASE_READINESS.md](engineering/RELEASE_READINESS.md).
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
| SAST/taint platforms | Semantic data-flow analysis with rule ecosystems | No taint or multi-language AST by design in 2.0; deterministic, zero-dependency, evidence-focused gate |
| AI code review agents | Natural-language review and suggestions | Produces deterministic, reproducible verdicts and state-bound evidence; does not generate code or suggestions beyond fixed remediation text |
| Attestation frameworks (in-toto/SLSA) | Signed provenance and policy | Records integrity-bound local verification state; signing is deferred and explicitly not claimed |

The intended workflow is to run `ctxproof` first - in a pre-commit hook or early CI
step - so specialized tools start from a change that is documented, tested in
outline, and free of obvious secrets and hygiene noise, with agent claims checked
against repository state.

---

## 12. Roadmap

Directions, not commitments. Items below are **not** implemented in 2.0.0.

**Near term (2.x)**

- Optional external signing/verification hooks for evidence manifests (for example
  detached signatures provided by the operator), keeping the core crypto-free.
- Additional symbol and test extractors guided by real false-positive reports.
- Per-path configuration overrides and richer suppression policy.
- Diff-size guards and streaming for very large repositories.
- Docs-site link extraction beyond Markdown (reStructuredText, AsciiDoc, HTML).
- Hosted CI confirmation on macOS and all matrix jobs once GitHub Actions billing is
  available.

**Medium term (requires explicit design and trust model)**

- Multi-language AST via an optional, separately packaged component (not a core
  dependency).
- Limited data-flow checks with documented soundness limits.
- Local, script-free HTML dashboard (static report browsing).
- GitHub App or richer CI annotations built on the existing JSON/SARIF outputs.

**Explicit non-goals for the core**

- Implicit code/test execution or auto-fix.
- Network calls, telemetry, accounts or hosted services in the core.
- Bundling vulnerability databases, SBOM/license analysis or signing PKI.
- A plugin runtime that executes third-party code without sandboxing.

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
| `DEP001` | info | medium | dependencies | Lockfile changed without manifest |
| `DOC001` | error | high | documentation | Broken relative Markdown link |
| `DOC002` | warning | medium | documentation | Docs reference removed symbol |
| `DOC003` | info | low | documentation | Code changed without documentation update |
| `DOC004` | warning | medium | documentation | Removed CLI flag still in docs |
| `DOC005` | warning | high | documentation | Deleted file still linked from docs |
| `QLT001` | error | high | hygiene | Merge conflict marker added |
| `QLT002` | warning | high | hygiene | Placeholder or TODO marker added |
| `QLT003` | warning | high | hygiene | Debug statement added |
| `REPO001` | warning | high | repository | README missing |
| `RSK001` | warning | medium | risk | Large change |
| `SEC001` | error | high | security | Dangerous dynamic execution or unsafe deserialization added |
| `SEC002` | error | high | security | TLS certificate verification disabled |
| `SP001` | error | high | security | Hardcoded secret in added line |
| `SP002` | error | high | security | Sensitive file changed |
| `SP003` | warning | medium | security | High-entropy secret-like value |
| `TST001` | warning | medium | tests | Source changed without matching test |
| `TST002` | warning | high | tests | Test file deleted |
| `TST003` | warning | high | tests | Test skipped or disabled |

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
