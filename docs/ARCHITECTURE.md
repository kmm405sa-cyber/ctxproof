# Architecture

This document describes the 2.1.0 architecture as implemented. It is intentionally
explicit about capability boundaries: line-pattern analysis, Python AST analysis,
trusted external operator policies, agent claim verification, structured test
evidence, cryptographic Ed25519 signing, and read-only MCP serving are separate
layers that can be composed cleanly.

![ctxproof 2.1.0 architecture: git diff inputs, bounded context and 22 rules pipeline, trusted policies, agent claims, signed evidence manifests, risk assessment, and report outputs](../assets/architecture.png)

## Design principles

1. **Offline and local-first.** No module calls the network. Core analysis depends
   only on the Python 3.11+ standard library and a local `git` executable
   (`cryptography>=42.0` is strictly optional for `[signing]`).
2. **Deterministic evidence.** Findings, ordering, fingerprints, risk scores, agent
   verdicts, and reproducible evidence digests are functions of repository, policy,
   and contract state. No timestamps enter deterministic comparisons unless supplied
   explicitly by the caller (marked `timestamp_trusted: false`).
3. **Read-only by default, fail-closed execution.** Verification observes the
   repository. Contract command execution runs only with `--run-checks` (permitted by
   active `--policy`), using allowlisted environments, secret stripping, process-tree
   timeouts, redacted capture, and optional Linux `bwrap`/`firejail` sandboxing
   (`--require-sandbox` fails closed when unavailable).
4. **Untrusted input is data.** Paths, diffs, docs, Markdown, HTML, XML, JSON,
   `.ctxproof.toml`, and contracts from the repository are bounded by `budgets.py`,
   parsed safely (XXE-blocked XML and depth-limited JSON), and sanitized at render boundaries.
5. **Additive compatibility.** Existing v1/v2.0 commands, rule IDs, config keys,
   evidence verification, and exit codes remain valid. Evidence moves to schema `2`
   with backward compatibility for schema `1`.
6. **Honest capability reporting.** [languages.py](../ctxproof/languages.py) and
   [analyzers.py](../ctxproof/analyzers.py) record the actual analysis capability for
   each language; unsupported checks fail closed or return `unverified`.

## Package map

| Module | Responsibility |
|---|---|
| `ctxproof/__init__.py` | Package version (`2.1.0`) |
| `ctxproof/cli.py` | Argument parser, command dispatch (`policy`, `evidence keygen/sign`, `completions`), and exit codes |
| `ctxproof/config.py` | Strict schema 1/2 TOML config, profiles, suppressions and environment precedence |
| `ctxproof/profiles.py` | Named rule subsets (`default`, `strict`, `security`, `lightweight`) and threshold resolution |
| `ctxproof/policy.py` | External trusted operator policy engine (`--policy PATH`), preventing config/contract weakening |
| `ctxproof/catalog.py` | Single source of truth for the 22 rules: severity, category, confidence, summary and fix |
| `ctxproof/budgets.py` | Centralized resource budgets (`ResourceBudget`), safe JSON/XML parsers, `coverage_complete` tracking |
| `ctxproof/paths.py` | Traversal guards, `O_NOFOLLOW`/`S_ISREG` checks, UNC/DOS device/junction guards, case/NFC collision checks |
| `ctxproof/textsafe.py` | Terminal/markup-safe single-line normalization |
| `ctxproof/gitio.py` | Isolated Git wrapper (`GIT_CONFIG_GLOBAL=devnull`, `core.fsmonitor=false`), bare-repo & submodule inspection |
| `ctxproof/diffparse.py` | Unified diff parser (`--unified=0` output, renames, binary markers, quoted paths) |
| `ctxproof/context.py` | Shared lazy repository snapshot and bounded file reads |
| `ctxproof/cache.py` | Out-of-repo content-addressed AST incremental cache with integrity verification (`--no-cache`) |
| `ctxproof/model.py` | Immutable findings, change sets, reports, fingerprints, scoring and JSON v2 |
| `ctxproof/assessment.py` | Multi-dimension risk methodology (`ctxproof-risk-v1`) integrating coverage and policy status |
| `ctxproof/scanner.py` | Scan orchestration: baseline exclusion, per-rule error isolation (`rules_failed`), policy & suppressions |
| `ctxproof/suppressions.py` | Baseline payload/load/write and config/baseline suppression application |
| `ctxproof/rules/` | Rule implementations across 7 modules (`SP*`, `SEC*`, `DOC*`, `TST*`, `AST*`, `QLT*`, `RSK*`, `DEP*`, `REPO*`) |
| `ctxproof/astpy.py` | Python `ast` semantic analysis: security hits with alias tracking, signatures, API compatibility, imports, mutable defaults |
| `ctxproof/analyzers.py`, `ctxproof/languages.py` | Language capability registry (`ast` vs `line-pattern`), analyzer interfaces and change coverage summary |
| `ctxproof/depgraph.py` | Bounded deterministic import graph, impact analysis and DOT/JSON export |
| `ctxproof/execsec.py` | Centralized execution security, env allowlists, redacted bounded output spooling, sandbox probes |
| `ctxproof/test_evidence.py` | Structured test evidence collectors (JUnit XML, TAP, `unittest`, `pytest`) and empty/stale/failure detection |
| `ctxproof/agent.py` | Schema 1/2 contracts, 15 deterministic claim kinds, `[scope]` enforcement and verdicts |
| `ctxproof/signing.py` | Optional Ed25519 keygen, signing, verification, trust stores, key rotation and revocation |
| `ctxproof/evidence.py` | Evidence schema 2 state binding (git tree, submodules, nonces, digests) & v1/v2 verification |
| `ctxproof/mcp.py` | Bounded read-only MCP stdio server with cancellation, policy/trust-store support and error redaction |
| `ctxproof/render.py` | Text, JSON, Markdown, SARIF 2.1.0, HTML and JUnit XML renderers |
| `ctxproof/mdlinks.py` | Markdown link extraction outside code fences/spans and relative resolution |

## Change verification pipeline

```text
   config + env + CLI/profile + external --policy PATH
                      |
                      v
  git diff (isolated env) --> diffparse + budgets --> ChangeSet
  ls-files / submodules   -->                        |
                                                     v
                                      Context (lazy, S_ISREG, cache)
                                                     |
                     +-------------------------------+-------------------------------+
                     |                               |                               |
                     v                               v                               v
           22 isolated rules               language capabilities              bounded import
           (AST SEC/AST + lines)           & coverage budget                  graph / impact
                     |                               |                               |
                     +---------------+---------------+-------------------------------+
                                     v
                        suppressions + baseline + policy + risk
                                     |
                                     v
                              Report (model.py, schema 2)
                                     |
             +-----------------------+-----------------------+
             |                       |                       |
             v                       v                       v
       six renderers         agent + execsec +         evidence v2 +
     (text/json/md/sarif    test_evidence (15 claims) optional Ed25519
      html/junit)                   |                       |
                                    +-----------+-----------+
                                                |
                                                v
                                      CLI exit code 0/1/2
```

### Change collection

`gitio.collect_changes` supports four modes: `worktree` (HEAD to working tree,
including untracked files), `staged` (HEAD to index), `base` (merge-base with a ref
to working tree) and `range` (direct `git diff` range). Unborn repositories use an
empty tree for worktree and staged modes. Revision arguments are validated and Git
runs with a sanitized environment, a timeout, bounded output capture and
`--no-ext-diff --no-textconv --no-color`.

### Context and rules

`Context` lists repository entries through `git ls-files -z --cached --others
--exclude-standard`, builds a case-exact file/directory lookup and reads file text
on demand (2 MiB limit, NUL check, containment check). `run_rules` calls only
enabled rules in registry order, filters excluded paths again and sorts findings
deterministically by severity descending, rule ID, file, line and message.

Rules are pure functions over `Context`. They return immutable `Finding` values;
titles, severities, categories, confidence, fixes and fingerprints are derived
from the catalog and the finding content.

### Configuration and policy

`load_config` parses TOML with `tomllib` after a size check. It rejects unknown
top-level keys (only `schema` and `ctxproof` are allowed), unknown `[ctxproof]`
keys, unknown rule IDs, invalid profiles, invalid `fail_on`, escaping baseline
paths, malformed suppressions and oversized files. Environment variables
`CTXPROOF_CONFIG`, `CTXPROOF_PROFILE` and `CTXPROOF_FAIL_ON` are applied between
the file and CLI flags. `scan` resolves the effective ignore set as
`config.ignore | profile.ignore_rules`, then resolves the threshold as
`CLI --fail-on > config/env fail_on > profile default > error`.

When suppressions are active, the normalized baseline path is excluded from the
diff before rules run. `apply_suppressions` splits findings into active and
suppressed lists: non-expired config suppressions take precedence over baseline
fingerprint matches. Suppressed findings remain visible in JSON, Markdown, HTML and
summary counts.

### Risk assessment

`assessment.assess_report` maps finding categories to six dimensions:

| Category | Dimension |
|---|---|
| `security` | `security` |
| `syntax` | `correctness` |
| `tests` | `tests` |
| `documentation`, `repository` | `documentation` |
| `hygiene`, `risk` | `hygiene` |
| `dependencies` | `supply_chain` |

Each dimension is capped at 100 using weights error 40, warning 15, info 4. Overall
risk is the highest dimension plus 8 points per additional affected dimension,
capped at 100. Output includes methodology, score, level, highest dimension,
affected dimensions, per-dimension map and sorted drivers. The legacy 1.x score is
computed independently and preserved.

### Dependency graph and impact

`depgraph` includes recognized code files as nodes. Python imports are parsed via
`ast` (absolute imports by module index, relative imports by explicit path
resolution). JavaScript/TypeScript relative imports are extracted by line patterns
for `import`/`export ... from`, `require(...)` and dynamic `import(...)`; bare
package specifiers are ignored. `analyze_impact` computes shortest reverse-import
distances from changed paths, plus naming-convention-related tests and docs that
mention changed paths or stems. Unparseable Python files are reported under
`unparsed`.

### Agent verification layer

`agent.py` loads TOML contracts (schema 1 and 2, max 1 MiB) and validates schema,
task metadata, optional `[scope]`, claim IDs, kinds, parameters and required claims.
Across both schemas, `ctxproof` evaluates **15 deterministic claim kinds**:

- Change & scope claims: `file_changed`, `file_exists`, `file_removed`,
  `file_unchanged`, `scope_respected`, `content_changed`, `docs_updated`.
- Symbol, API & dependency claims: `symbol_defined`, `symbol_removed`,
  `signature_changed`, `api_compatible`, `dependency_changed`, `config_changed`.
- Test & gate claims: `test_passes` (backed by `execsec` and structured test
  evidence in `test_evidence.py`: JUnit XML, TAP, `unittest`, `pytest`) and
  `no_findings`.

Verdict logic and output contracts are documented in [AGENT_WORKFLOW.md](AGENT_WORKFLOW.md).

### Evidence manifests and signing

`evidence.py` builds a schema 2 canonical JSON document (`schemas/evidence-v2.schema.json`)
containing repository identity, `HEAD`, tree hash, submodule states, active policy
and rule digests, analyzer versions, resource coverage metadata, structured test
evidence, optional replay challenge `--nonce`, verdict, claim results, and separated
deterministic `reproducible_digest`. Optional Ed25519 signing via `signing.py`
(`ctxproof[signing]`) separates integrity checks from signer authenticity with trust
stores, rotation (`predecessor_key_id`), and revocation (`revoked_keys`). Both v1 and
v2 manifests are handled safely (`legacy_schema: true` on v1). Details are in
[EVIDENCE.md](EVIDENCE.md) and [SIGNING.md](SIGNING.md).

### MCP server

`mcp.py` serves bounded newline-delimited JSON-RPC 2.0 over stdio (`1 MiB` line limit,
JSON nesting cap `64`, `notifications/cancelled` tracking, error redaction, and optional
`--policy` / `--trust-store` enforcement). Six read-only tools wrap scanner, catalog,
graph and evidence routines. The server never writes files, never executes contract
commands and opens no sockets. Protocol details are in [MCP.md](MCP.md).

## Output and rendering invariants

- Every renderer consumes the same `Report`; none recomputes rule logic.
- `clean_inline` removes C0/C1 control characters (including ESC), format
  characters (`Cf`, including bidi overrides), surrogate code points (`Cs`) and
  collapses line/paragraph separators and whitespace to single spaces.
- Text output inserts untrusted values only after `clean_inline`.
- Markdown escapes HTML special characters and table pipes in prose and computes
  safe code-span fences based on the longest backtick run.
- HTML escapes all dynamic values, includes no scripts or external resources and
  carries no timestamps.
- JUnit XML is generated through `xml.etree.ElementTree`, with XML-invalid
  characters removed and attributes escaped by the serializer.
- SARIF uses quoted artifact URIs and includes all catalog rule descriptors.

## Determinism

Sources of order are made explicit: sorted rule registry, sorted findings, sorted
rule catalog, sorted graph nodes/edges, sorted JSON keys for digests, sorted
baseline entries and deterministic serializer settings. No timestamps, random IDs,
locale-dependent formatting or unordered set iteration reach user output. The only
non-deterministic inputs by design are the repository state, the configured date
(for suppression expiry) and `test_passes` command exit status when `--run-checks`
is used.

## Extension points and deferred architecture

- **Rules:** add a `RuleDef` to `catalog.py`, implement a function in
  `ctxproof/rules/`, register it in `_registry()` and update tests/docs.
- **Languages:** update `languages.py` and, where applicable, extractors in
  `depgraph.py` or rules. Do not claim an analysis level higher than implemented.
- **Formats:** add a renderer in `render.py`, extend `FORMAT_CHOICES`, update CLI
  choices and schemas/tests.
- **Deferred beyond 2.1.0:** local web GUI, VS Code extension, GitHub App, inter-procedural taint/data-flow engines, Tree-sitter native grammars, and online CVE databases.
