# Architecture

This document describes the 2.0 architecture as implemented. It is intentionally
explicit about capability boundaries: line-pattern analysis, Python AST analysis,
agent claim verification, evidence binding and read-only MCP serving are separate
layers that can be used independently.

![ctxproof 2.0.0 architecture: inputs, analysis pipeline, verification and outputs](../assets/architecture.png)

## Design principles

1. **Offline and local-first.** No module calls the network. The core depends only on
   the Python 3.11+ standard library and a local `git` executable.
2. **Deterministic evidence.** Findings, ordering, fingerprints, risk scores, agent
   verdicts and evidence digests are functions of repository and contract state.
   Outputs contain no timestamps or random identifiers.
3. **Read-only by default.** Verification observes the repository. Execution of
   contract commands is an explicit opt-in (`--run-checks`) and remains unsandboxed.
4. **Untrusted input is data.** Paths, diffs, docs, Markdown, HTML, XML and JSON from
   the repository are bounded, parsed as data and sanitized at render boundaries.
5. **Additive compatibility.** Existing 1.x commands, rule IDs, config keys and exit
   codes remain valid. JSON report schema moves to `2` with additive fields.
6. **Honest capability reporting.** [languages.py](../ctxproof/languages.py) records
   the actual analysis level for each language; unsupported claims return
   `unverified` instead of guesses.

## Package map

| Module | Responsibility |
|---|---|
| `ctxproof/__init__.py` | Package version (`2.0.0`) |
| `ctxproof/cli.py` | Argument parser, command dispatch, JSON/file emission and exit codes |
| `ctxproof/config.py` | Strict schema 1/2 TOML config, profiles, suppressions and environment precedence |
| `ctxproof/profiles.py` | Named rule subsets (`default`, `strict`, `security`, `lightweight`) and threshold resolution |
| `ctxproof/catalog.py` | Single source of truth for the 21 rules: severity, category, confidence, summary and fix |
| `ctxproof/paths.py` | Path classification, exclude globs, repository-contained path resolution |
| `ctxproof/textsafe.py` | Terminal/markup-safe single-line normalization |
| `ctxproof/gitio.py` | Hardened read-only Git wrapper, diff collection, entry listing and `HEAD` lookup |
| `ctxproof/diffparse.py` | Unified diff parser (`--unified=0` output, renames, binary markers, quoted paths) |
| `ctxproof/context.py` | Shared lazy repository snapshot and bounded file reads |
| `ctxproof/model.py` | Immutable findings, change sets, reports, fingerprints, scoring and JSON v2 |
| `ctxproof/assessment.py` | Multi-dimension risk methodology (`ctxproof-risk-v1`) |
| `ctxproof/scanner.py` | Scan orchestration: baseline exclusion, rule filtering, suppressions, analysis metadata |
| `ctxproof/suppressions.py` | Baseline payload/load/write and config/baseline suppression application |
| `ctxproof/rules/` | Rule implementations and deterministic registry |
| `ctxproof/astpy.py` | Python `ast` helpers: parse classification, top-level symbols, imports, mutable defaults |
| `ctxproof/languages.py` | Language capability registry and change coverage summary |
| `ctxproof/depgraph.py` | Deterministic import graph, impact analysis and DOT/JSON export |
| `ctxproof/agent.py` | Contract parsing, deterministic claim checks, verdicts and agent renderers |
| `ctxproof/evidence.py` | State binding, manifest construction, canonical digest, verification and status rendering |
| `ctxproof/mcp.py` | Read-only MCP stdio server and tool dispatch |
| `ctxproof/render.py` | Text, JSON, Markdown, SARIF 2.1.0, HTML and JUnit XML renderers |
| `ctxproof/mdlinks.py` | Markdown link extraction outside code fences/spans and relative resolution |

## Change verification pipeline

```text
        config + env + CLI/profile flags
                      |
                      v
  git diff (sanitized env) ---> diffparse ---> ChangeSet
  ls-files (untracked)    --->                |
                                               v
                                      Context (lazy, bounded)
                                               |
                     +-------------------------+-------------------------+
                     |                         |                         |
                     v                         v                         v
               deterministic rules      language coverage         import graph
               (enabled profile set)    (analysis metadata)       (graph / impact)
                     |                         |                         |
                     +------------+------------+-------------------------+
                                  v
                    suppressions + baseline + risk
                                  |
                                  v
                     Report (model.py, schema 2)
                                  |
             +--------------------+---------------------+
             |                    |                     |
             v                    v                     v
       six renderers       agent verification     evidence manifest
     (text/json/md/sarif    (claims -> verdict)   (state-bound digest)
      html/junit)                 |                     |
                                  +----------+----------+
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

`agent.py` loads TOML contracts (max 1 MiB) and validates schema, task metadata,
claim IDs, kinds, parameters and the requirement that at least one claim is
required. Each claim is evaluated independently:

- `file_changed` / `docs_updated`: deterministic matching against the current
  `ChangeSet` paths (including old paths of renames).
- `file_exists`: contained existence check in the working tree.
- `symbol_defined`: Python AST top-level symbols; public line-pattern extractors
  for supported non-Python languages; `unverified` when no extractor exists.
- `test_passes`: `unverified` unless `--run-checks`; otherwise execution without a
  shell, output discarded, timeout enforced; exit `0` verified, non-zero/timeout
  refuted, launch failure unverified.
- `no_findings`: checks active findings in the scan report at or above the
  requested severity (suppressed findings do not refute).

Verdict logic and output contracts are documented in [AGENT_WORKFLOW.md](AGENT_WORKFLOW.md).

### Evidence manifests

`evidence.py` builds a canonical JSON document containing repository state, contract
identity/digest, verdict, full claim results and scan summary, then adds a SHA-256
self-digest over canonical JSON excluding the digest field. State includes HEAD,
a worktree digest over all tracked and untracked non-ignored entries (excluding the
manifest itself), and a digest of the parsed change set. Verification classifies a
manifest as `valid`, `stale` or `invalid`; details are in [EVIDENCE.md](EVIDENCE.md).

### MCP server

`mcp.py` serves newline-delimited JSON-RPC 2.0 over stdio. Six read-only tools wrap
existing scanner, catalog, graph and evidence routines. The server never writes
files, never executes contract commands and does not open sockets. Protocol details
are in [MCP.md](MCP.md).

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
- **Deferred:** web dashboard, VS Code extension, GitHub App, taint/data-flow,
  Tree-sitter/multi-language ASTs, online vulnerability data, SBOM/license analysis,
  in-toto/SLSA signing and sandboxed plugins are intentionally outside 2.0.0.
