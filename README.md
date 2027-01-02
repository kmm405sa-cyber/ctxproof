<p align="center">
  <img src="assets/banner.png" alt="ctxproof 2.1.0 - The Independent Verification Layer for AI-Generated Code" width="100%" />
</p>

<p align="center">
  <a href="https://pypi.org/project/ctxproof/"><img src="https://img.shields.io/badge/pypi-v2.1.0-10B981?style=flat-square&amp;labelColor=0B1220&amp;logo=pypi&amp;logoColor=white" alt="PyPI v2.1.0" /></a>
  <a href="https://github.com/kmm405sa-cyber/ctxproof/releases"><img src="https://img.shields.io/badge/release-v2.1.0-2DD4BF?style=flat-square&amp;labelColor=0B1220" alt="Version v2.1.0" /></a>
  <a href="https://github.com/kmm405sa-cyber/ctxproof/blob/main/pyproject.toml"><img src="https://img.shields.io/badge/python-3.11%2B-38BDF8?style=flat-square&amp;labelColor=0B1220&amp;logo=python&amp;logoColor=white" alt="Python 3.11+" /></a>
  <img src="https://img.shields.io/badge/core%20dependencies-0-34D399?style=flat-square&amp;labelColor=0B1220" alt="Zero mandatory runtime dependencies" />
  <a href="#security-and-privacy"><img src="https://img.shields.io/badge/network-offline-2DD4BF?style=flat-square&amp;labelColor=0B1220" alt="Offline by design" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-818CF8?style=flat-square&amp;labelColor=0B1220" alt="MIT License" /></a>
</p>

# The Independent Verification Layer for AI-Generated Code

**Your AI agent says the task is complete. CTXPROOF checks the evidence.**

`ctxproof` is a 100% free, open-source (MIT), offline-first, deterministic verification platform for code changes and AI-agent work. It verifies changes against repository context, evaluates task contracts against observable evidence rather than agent claims, supports trusted operator policies and optional Ed25519 cryptographic evidence signatures (`ctxproof[signing]`), and gates merges with predictable exit codes and reproducible reports.

No account. No paywall. No telemetry. No mandatory API keys or cloud services. Core analysis requires zero third-party runtime packages (`dependencies = []`), and repository code never executes unless you explicitly pass `--run-checks` for a trusted contract and permitted by active policy.

---

## Why ctxproof

AI coding agents make changes quickly and describe them confidently. The description is not proof. `ctxproof` gives reviewers and pipelines a cheap, local way to ask:

- **Is the change safe?** Secrets, sensitive files, dangerous execution, disabled TLS verification and Python syntax errors are checked before review.
- **Is it complete?** Missing tests, skipped tests, stale docs, broken links, removed symbols and dependency drift are reported with file and line evidence.
- **Is the claim true?** A task contract declares checkable claims. Each claim becomes `verified`, `refuted` or `unverified` from deterministic repository state - not from what an agent says it did.
- **Does the evidence still match the code?** Evidence manifests bind the contract digest, claim results, scan summary, HEAD and worktree content. Any later edit makes the manifest stale.

The background evidence on why verification matters is in [docs/REPORT.md](docs/REPORT.md#2-problem-analysis).

<p align="center">
  <img src="assets/architecture.png" alt="ctxproof 2.1.0 architecture: git diff inputs, bounded context and 22 rules pipeline, trusted policies, agent claims, signed evidence manifests, risk assessment, and report outputs" width="100%" />
</p>

---

## Quick start

**Requirements:** Python 3.11 or newer and Git.

```bash
# Install from PyPI (zero mandatory runtime dependencies)
python -m pip install ctxproof

# Optional: include Ed25519 signing/verification support (PyCA cryptography)
python -m pip install 'ctxproof[signing]'

# Or run from a local source checkout without installing
git clone https://github.com/kmm405sa-cyber/ctxproof.git
cd ctxproof
python -m ctxproof check --color never
ctxproof --version
```

`ctxproof 2.1.0` is published on [PyPI](https://pypi.org/project/ctxproof/) and [GitHub Releases](https://github.com/kmm405sa-cyber/ctxproof/releases/tag/v2.1.0) with standard wheels (`ctxproof-2.1.0-py3-none-any.whl`), source archives (`ctxproof-2.1.0.tar.gz`), CycloneDX 1.5 SBOM metadata (`scripts/generate_sbom.py`), and `SHA256SUMS`; see [docs/engineering/RELEASE_READINESS.md](docs/engineering/RELEASE_READINESS.md) for verification details.

Run it inside any git repository:

```bash
ctxproof check
ctxproof doctor
ctxproof rules
```

Example output from a modified Python module with a TODO marker, no matching test, and no documentation change:

```text
ctxproof v2.1.0 · independent verification

  Repository demo
  Diff       working tree vs HEAD
  Changes    1 file, +2 -1

  WARN   QLT002  Placeholder or TODO marker added
    src/orders.py:2  placeholder marker 'TODO' added
    fix  Resolve the marker before merge or track it in an issue.

  WARN   TST001  Source changed without matching test
    src/orders.py    no matching test file found for 'orders.py'
    fix  Add a test file that follows the naming convention for this language.

  INFO   DOC003  Code changed without documentation update
    repository       1 source file(s) changed without a documentation update (src/orders.py)
    fix  Update the README or docs when behavior or interfaces change.

  ────────────────────────────────────────────────────────────────────
  Summary  0 errors · 2 warnings · 1 info
  Risk     moderate 31/100 — moderate risk driven by hygiene (1 warning), tests (1 warning), documentation (1 info)
  Score    89/100 (B)   Result  PASS (fail-on: error)
```

The default threshold is `error`, so this run exits `0`. `--profile strict` or `--fail-on warning` makes it exit `1` without changing the measured findings.

<p align="center">
  <img src="assets/demo.png" alt="ctxproof 2.1.0 terminal output with two errors, two warnings, score 60/100 (D) and FAIL result" width="82%" />
</p>

---

## Verify agent work

### 1. Scan the change

```bash
ctxproof check --base origin/main --format markdown --output ctxproof.md
```

The default `worktree` mode includes staged, unstaged and untracked files. `--staged` checks the index. `--base REF` checks from the merge-base to the working tree. `--range SPEC` passes a range directly to `git diff`.

### 2. Make the agent state checkable claims

A contract is a TOML file, normally `.ctxproof-contract.toml`. Start with `ctxproof agent template -o .ctxproof-contract.toml` and add one or more `[[claims]]` tables:

```toml
schema = 1

[task]
id = "orders-validation"
title = "Add order validation"
description = "Reject non-positive order totals and cover the change with tests."

[[claims]]
id = "C1"
statement = "validate_order is defined in src/orders.py"
kind = "symbol_defined"
path = "src/orders.py"
symbol = "validate_order"

[[claims]]
id = "C2"
statement = "The documentation was updated"
kind = "docs_updated"
path = "docs/*.md"

[[claims]]
id = "C3"
statement = "The test suite passes"
kind = "test_passes"
command = ["python", "-m", "unittest", "discover", "-s", "tests"]
timeout = 120

[[claims]]
id = "C4"
statement = "No blocking findings remain"
kind = "no_findings"
severity = "error"
```

Verify claims without executing any command:

```bash
ctxproof agent verify --contract .ctxproof-contract.toml --format json
```

If a trusted contract declares `test_passes`, permit execution explicitly:

```bash
ctxproof agent verify --contract .ctxproof-contract.toml --run-checks
```

- Claim statuses are `verified`, `refuted` and `unverified`. Required claims determine the verdict: any refuted required claim gives `failed`; otherwise any unverified required claim gives `unverified`; otherwise `verified`.
- `test_passes` commands never run without `--run-checks` (and any active `--policy` must set `allow_execution = true`). They run without a shell (`shell=False`), with allowlisted environment variables only (secret variables stripped), bounded secret-redacted output capture, process-tree termination on timeout, and explicit `--require-sandbox` fail-closed support when Linux `bwrap`/`firejail` is unavailable.
- Structured test evidence parses JUnit XML (XXE-protected), TAP, Python `unittest`, and `pytest` output; detects empty suites, stale reports, and exit-0 runs whose reports record failing tests.
- Exit codes: `0` verified, `1` failed or unverified (or policy violation), `2` invalid usage, git, configuration, contract, policy or evidence error.

Supported claim kinds (15 total across schema `1` and `2` contracts): `file_changed`, `file_exists`, `file_removed`, `file_unchanged`, `scope_respected`, `content_changed`, `symbol_defined`, `symbol_removed`, `signature_changed`, `api_compatible`, `dependency_changed`, `config_changed`, `test_passes`, `docs_updated`, `no_findings`. Details are in [docs/AGENT_WORKFLOW.md](docs/AGENT_WORKFLOW.md).

### 3. Create and verify evidence (with optional Ed25519 signing)

```bash
ctxproof evidence create --run-checks --nonce ci-run-42
ctxproof evidence verify --expect-nonce ci-run-42
```

Schema `2` manifests bind repository identity, `HEAD`, tree hash, submodule state, contract digest, active policy digest, rule digest, coverage completeness, structured test evidence, and worktree/diff digests. Optional Ed25519 signatures (via `ctxproof[signing]` / PyCA `cryptography`) separate **integrity** from **authenticity**:

| `evidence verify` result | Exit code |
|---|---|
| Manifest integrity & freshness valid, signature trusted (if present/required), verdict `verified` | `0` |
| Manifest valid and current, but verdict `failed`/`unverified` or policy failed | `1` |
| Manifest invalid, tampered, revoked/unverifiable signature, stale, replayed, or usage/contract error | `2` |

SHA-256 digests alone verify integrity and state binding—not signer identity. Use `--sign-key`, `--trust-store`, and `--require-signature` when cryptographic authenticity is needed. See [docs/EVIDENCE.md](docs/EVIDENCE.md) and [docs/SIGNING.md](docs/SIGNING.md).

---

## Command reference

| Command | Purpose |
|---|---|
| `ctxproof check` (alias `scan`) | Verify a change set. Modes: default worktree, `--staged`, `--base REF`, `--range SPEC`. Options: `--profile`, `--policy PATH`, `--no-cache`, `--fail-on error\|warning\|info\|never`, `--baseline PATH`, `--config PATH`, `--include-submodules`, `-q/--quiet`, `-v/--verbose`, `--format`, `-o/--output`, `--color`, `--no-color` |
| `ctxproof policy check --policy PATH` | Validate an external trusted operator policy and detect config weakening |
| `ctxproof baseline` | Record current findings as fingerprints in `.ctxproof-baseline.json` (or `-o PATH`) |
| `ctxproof rules [--json]` | List all 22 rules with severity, category, confidence and title |
| `ctxproof explain RULE_ID` | Show summary, fix guidance and suppression syntax for one rule |
| `ctxproof init [--force]` | Create a starter schema 2 `.ctxproof.toml` |
| `ctxproof doctor [--json]` | Report Python, Git, repository, config, signing backend, sandbox capability, and language status |
| `ctxproof graph [--format json\|dot]` | Export the bounded import graph (Python AST; JS/TS relative imports) |
| `ctxproof impact [--format text\|json] [--depth N]` | Show dependents, related tests and related docs for the current change |
| `ctxproof agent template [-o PATH]` | Write an annotated schema 2 contract template |
| `ctxproof agent verify [--run-checks] [--require-sandbox] [--policy PATH]` | Evaluate contract claims (15 kinds) and render text, JSON or Markdown verdict |
| `ctxproof evidence create [--run-checks] [--sign-key PATH] [--detached-sig] [--nonce VAL]` | Create a state-bound schema 2 evidence manifest (default `.ctxproof/evidence.json`) |
| `ctxproof evidence verify [PATH] [--trust-store PATH] [--require-signature] [--expect-nonce VAL]` | Verify integrity, optional Ed25519 authenticity, state binding, freshness, and verdict |
| `ctxproof evidence keygen --private PATH --public PATH` | Generate an Ed25519 keypair outside source control (`ctxproof[signing]`) |
| `ctxproof evidence sign [PATH] --key PATH [--detached]` | Sign an existing schema 2 manifest with Ed25519 |
| `ctxproof mcp [--config PATH] [--policy PATH] [--trust-store PATH]` | Start the hardened read-only MCP stdio server |
| `ctxproof completions <bash\|zsh\|powershell>` | Print static shell completion script |

Global option `-C PATH` runs as if `ctxproof` started in `PATH`. Use `ctxproof --help` or `ctxproof COMMAND --help` for complete flags.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success: no findings at or above the threshold; or agent/evidence verdict `verified` |
| `1` | Findings met the threshold; or verdict is `failed` / `unverified` |
| `2` | Usage, Git, configuration, profile, contract, baseline or evidence error |

---

## What it checks

Twenty-two deterministic rules across eight categories (`SP001`–`DEP002`–`REPO001`). Confidence is shown per rule; Python AST rules inspect syntax/security/signatures semantically while line-oriented rules are pattern heuristics.

| Rule | Severity | Confidence | Category | What it catches |
|---|---|---|---|---|
| `SP001` | error | high | security | Credential formats (cloud keys, tokens, JWT, private key headers, Slack/Discord webhook URLs, URL embedded credentials) and secret-like assignments in added lines; matched values are never echoed |
| `SP002` | error | high | security | Non-deletion changes to `.env*` files, private key files, keystores and credential stores; content is not read |
| `SP003` | warning | medium | security | High-entropy quoted literals assigned to secret-like names outside docs and tests |
| `SEC001` | error | high | security | Added `eval`/`exec`, `new Function`, unsafe YAML load, unsafe pickle/marshal/dill deserialization, `os.system`/`os.popen`, `child_process.exec` and `subprocess` with `shell=True` in non-test code (Python inspected via AST to avoid docstring/comment false positives) |
| `SEC002` | error | high | security | Added TLS verification bypasses (`verify=False`, unverified SSL contexts, `CERT_NONE`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `sslVerify=false`, `check_hostname=False`) in non-test code (Python inspected via AST) |
| `DOC001` | error | high | documentation | Broken relative links and images in changed Markdown (`DOC001` reports external-looking schemes as ignored; escaping links are reported) |
| `DOC002` | warning | medium | documentation | Docs that still mention a symbol removed by the change and not defined in remaining non-test code |
| `DOC003` | info | low | documentation | Source changed without a documentation update |
| `DOC004` | warning | medium | documentation | Docs that still advertise a CLI flag removed from code |
| `DOC005` | warning | high | documentation | Unchanged docs linking to files deleted or moved by the change |
| `TST001` | warning | medium | tests | Changed source module with no conventionally named matching test file |
| `TST002` | warning | high | tests | Deleted test files, or test files renamed to non-test paths |
| `TST003` | warning | high | tests | Added skip/disable markers in tests (unittest/pytest, Jest/Mocha/Vitest, JUnit, xUnit, NUnit, Go, Rust, RSpec, PHP) |
| `AST001` | error | high | syntax | Python files that fail to parse when the parse error touches an added line (uses the running Python's `ast` parser within line/node budgets) |
| `AST002` | warning | high | syntax | Mutable Python default arguments (list/dict/set literals, comprehensions, empty `list()`/`dict()`/`set()` factories) in touched code |
| `QLT001` | error | high | hygiene | Added merge conflict markers |
| `QLT002` | warning | high | hygiene | Added TODO/FIXME/HACK/XXX markers and unimplemented stubs |
| `QLT003` | warning | high | hygiene | Added debugger statements and breakpoints |
| `RSK001` | warning | medium | risk | Change above configured file or line limits (defaults: 15 files, 400 lines) |
| `DEP001` | info | medium | dependencies | Lockfile changed without its manifest |
| `DEP002` | warning | medium | dependencies | Newly added unpinned wildcards (`*`, `latest`), plain HTTP package/index URLs, or unpinned `git+https://`/`git+ssh://` dependencies in manifests |
| `REPO001` | warning | high | repository | Repository without a root README |

Use `ctxproof explain RULE_ID` for remediation guidance and `ctxproof rules --json` for machine-readable metadata.

**Language coverage is intentionally honest.** Python has AST support for syntax, mutable defaults, symbol lookup and imports. JavaScript/TypeScript import edges use line patterns for relative specifiers. Other registered languages use line-oriented pattern rules; they have no AST, type system or data-flow analysis. Run `ctxproof doctor --json` or inspect [ctxproof/languages.py](ctxproof/languages.py) for the capability matrix.

---

## Scoring and risk

Each report contains two complementary, deterministic measures:

1. **Legacy score (preserved from 1.x):** `max(0, 100 - 15*errors - 5*warnings - 1*infos)` with grade `A` (90-100), `B` (80-89), `C` (70-79), `D` (60-69), `F` (0-59). Pass/fail is decided only by the threshold, not the score.
2. **Risk assessment (`ctxproof-risk-v1`):** six dimensions (`security`, `correctness`, `tests`, `documentation`, `hygiene`, `supply_chain`). A dimension scores `min(100, 40*errors + 15*warnings + 4*infos)`. Overall risk is `min(100, highest_dimension + 8*(affected_dimensions - 1))`. Levels: `low` <10, `moderate` 10-34, `high` 35-64, `critical` >=65.

Every driver is listed with its finding counts so the result can be recalculated by hand. Risk is a prioritization heuristic, not a probability of exploitation or failure.

---

## Configuration

`ctxproof init` creates a schema 2 `.ctxproof.toml`. Schema 1 files remain valid.

```toml
schema = 2

[ctxproof]
ignore = ["DOC003"]                 # rule IDs to skip entirely
exclude = ["dist/*", "vendor/*"]    # glob patterns; * also matches '/'
max_files = 15                      # RSK001 file limit
max_lines = 400                     # RSK001 changed-line limit
profile = "default"                 # default | strict | security | lightweight
fail_on = "error"                   # error | warning | info | never
baseline = ".ctxproof-baseline.json"

[[ctxproof.suppress]]
rule = "TST001"
path = "legacy/*"
reason = "Legacy module is frozen; replacement tracked in issue 123"
expires = "2027-12-31"
```

- **Strict validation:** unknown top-level keys, unknown `[ctxproof]` keys, unknown rule IDs, wrong types, invalid profiles, invalid dates and escaping paths exit with code `2`.
- **Suppressions** require a rule and non-empty reason (max 240 chars). They may target a path glob, a finding fingerprint, or both. Expired suppressions no longer apply and are counted in JSON `analysis.expired_suppressions`.
- **Baselines** store finding fingerprints (rule, file and message - not line number) with no raw secrets. Create one with `ctxproof baseline`. Active suppressions are listed in JSON `suppressed`, Markdown, HTML and summary counts rather than silently dropped.
- **Precedence:** CLI flags > environment (`CTXPROOF_PROFILE`, `CTXPROOF_FAIL_ON`, `CTXPROOF_CONFIG`) > config file > profile defaults.
- **Profiles:** `default` runs all rules with threshold `error`; `strict` runs all rules with threshold `warning`; `security` keeps `SP001`, `SP002`, `SP003`, `SEC001`, `SEC002`, `DEP001`, `TST002`, `TST003`, `QLT001`, `AST001`; `lightweight` keeps `SP001`, `SP002`, `SEC001`, `SEC002`, `QLT001`, `AST001`, `DOC001`, `REPO001`.

A configured or explicitly requested baseline that is missing or malformed is an error (exit `2`), not silently ignored.

---

## Output formats

| Format | Best for | Notes |
|---|---|---|
| `text` | Terminals | Sanitized single-line fields, aligned findings, optional ANSI color (`NO_COLOR` respected) |
| `json` | Scripts and dashboards | Schema `2`; adds assessment, analysis, suppressed findings, confidence and fingerprints; see [schemas/report-v2.schema.json](schemas/report-v2.schema.json) |
| `markdown` | PR comments and job summaries | Escaped tables/code spans, findings, suppressed table, risk summary |
| `sarif` | Code scanning | SARIF 2.1.0 with all 22 rule descriptors, confidence, fingerprints and risk properties |
| `html` | Shareable local reports | Self-contained, script-free, no external resources, all repository text escaped |
| `junit` | Test-report dashboards | Findings at or above the threshold become failures; otherwise recorded as passed test cases with output |

JSON schema `2` is additive over `1`: existing fields remain, `summary` gains `profile`, `suppressed`, `risk_score` and `risk_level`; top level gains `assessment`, `analysis` and `suppressed`; findings gain `confidence` and `fingerprint`.

---

## MCP server

`ctxproof mcp` starts a read-only Model Context Protocol server over stdio (newline-delimited JSON-RPC 2.0). It supports protocol versions `2024-11-05`, `2025-03-26` and `2025-06-18` and exposes six read-only tools:

- `ctxproof_check` - run the deterministic scan and return JSON, Markdown or text
- `ctxproof_list_rules` - rule catalog metadata
- `ctxproof_explain_rule` - one rule's details
- `ctxproof_impact` - dependents, related tests and docs for a change
- `ctxproof_evidence_status` - check an evidence manifest's integrity and current state
- `ctxproof_languages` - language capability matrix

The server never writes files, never executes repository code or contract commands, and makes no network calls. It is not an MCP client and does not install anything. Example client configuration for a desktop/client that supports stdio MCP servers:

```json
{
  "mcpServers": {
    "ctxproof": {
      "command": "ctxproof",
      "args": ["-C", "/absolute/path/to/repository", "mcp"]
    }
  }
}
```

Use `python` with `["-m", "ctxproof", "-C", "/absolute/path/to/repository", "mcp"]` if you run from source. `-C` is a global option and must come before `mcp`. Protocol details, tool schemas and error codes are in [docs/MCP.md](docs/MCP.md).

---

## CI and integrations

- **GitHub Actions composite action:** [action.yml](action.yml) runs `python -m ctxproof` from the action checkout without installing packages or downloading anything. It requires Python 3.11+ on the runner (for example via `actions/setup-python`). Example: [examples/github-actions.yml](examples/github-actions.yml). Reference the action by a pinned commit or release tag; do not rely on a moving branch for supply-chain-sensitive workflows.
- **GitLab CI:** [examples/gitlab-ci.yml](examples/gitlab-ci.yml) uses `GIT_DEPTH: "0"` so merge-base comparison works.
- **pre-commit:** [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml) defines the `ctxproof` hook (`--staged --fail-on warning`). Example config: [examples/pre-commit-config.yaml](examples/pre-commit-config.yaml).
- **Agent guide template:** [examples/AGENTS.md](examples/AGENTS.md) tells coding agents how to produce checkable contracts and honest evidence.
- **Evidence & Signing:** Schema 2 manifests track integrity, state binding, optional replay nonces, coverage completeness, structured test evidence, and optional Ed25519 authenticity (`ctxproof[signing]`). See [docs/SIGNING.md](docs/SIGNING.md) and [docs/POLICY.md](docs/POLICY.md).
- **The repository workflow** [.github/workflows/ci.yml](.github/workflows/ci.yml) pins actions to commit SHAs and defines a 5-entry test matrix (Ubuntu Python 3.11-3.13, Windows 3.12, macOS 3.12) plus a wheel/sdist build, SBOM, checksum, install, and uninstall smoke job. Local v2.1.0 validation executed all 353 tests on Windows CPython 3.11.1 (with optional `signing` and `jsonschema`), 3.12.16 `-I` (zero deps), and 3.13.18 `-I` (zero deps); hosted GitHub Actions and macOS runners remain unverified locally. See [docs/engineering/RELEASE_READINESS.md](docs/engineering/RELEASE_READINESS.md).

Pin third-party actions to immutable commit SHAs in your own workflows. `ctxproof` never uploads reports or contacts external services; publishing to a job summary or artifact store is your workflow's choice.

---

## Security and privacy

- **Offline by design.** Core modules, CLI, renderers and MCP server make no network calls. There is no telemetry, account or update check.
- **Read-only by default.** `check` (without `-o`), `scan`, `graph`, `impact`, `doctor`, `rules`, `explain`, `agent verify`, `evidence verify` and `mcp` only read the repository. Writes are limited to explicit outputs: `init`, `baseline`, `check -o`, `agent template -o`, `evidence create` (default `.ctxproof/evidence.json` or `-o PATH`) and output files. `mcp` never writes.
- **Opt-in execution only.** Commands declared in `test_passes` claims execute only with `--run-checks` (and `--policy` permitting execution), without a shell (`shell=False`), with allowlisted environment variables (secret variables stripped), process-tree termination on timeout, and bounded secret-redacted output capture. On hosts without Linux `bwrap`/`firejail`, execution remains `restricted-direct` (not OS-sandboxed); pass `--require-sandbox` to fail closed if OS isolation is required. Only run contracts you trust. `evidence create --run-checks` refuses to write a manifest if repository state changes during command execution.
- **Secret-safe findings.** Matched credential values are never echoed in any format. `SP002` files are flagged by path without reading content.
- **Hardened inputs.** Text output strips ANSI escapes, control, format and bidi characters; Markdown/HTML/XML escape repository-controlled strings. Path helpers reject traversal, UNC/DOS device paths, non-regular special files, case/NFC collisions, and escaping symlinks; config, baseline, policy, evidence and contract files are bounded and parsed safely (XXE-blocked XML and depth-limited JSON).
- **Hardened Git usage.** Git runs with isolated global/system config (`GIT_CONFIG_GLOBAL=devnull`, `GIT_CONFIG_NOSYSTEM=1`), `core.fsmonitor=false`, a 60-second timeout, bounded output capture, `--no-ext-diff`, `--no-textconv`, `--no-color` and validated revision arguments. It does not run repository hooks or fetch remote submodules.
- **Evidence integrity vs. authenticity.** SHA-256 digests alone detect edits to the manifest body, not signer identity; optional Ed25519 signing via `ctxproof[signing]` (`--sign-key`, `--trust-store`, `--require-signature`) authenticates manifests against trusted public keys with rotation and revocation support.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). The detailed trust model is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## Documentation

| Document | Contents |
|---|---|
| [docs/REPORT.md](docs/REPORT.md) | Problem analysis, architecture, rule reference, validation, benchmarks and limitations |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Module map, data flow, invariants and extension points |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Assets, trust boundaries, threats, mitigations and residual risks |
| [docs/AGENT_WORKFLOW.md](docs/AGENT_WORKFLOW.md) | Contracts (schema 1 & 2), 15 claim kinds, verdicts, `--run-checks` and exit codes |
| [docs/EVIDENCE.md](docs/EVIDENCE.md) | Manifest schema 2 structure, state binding, freshness/replay checks and limits |
| [docs/SIGNING.md](docs/SIGNING.md) | Optional Ed25519 keygen, embedded/detached signing, trust stores, rotation and revocation |
| [docs/POLICY.md](docs/POLICY.md) | External trusted operator policies (`--policy`), precedence and config ceiling |
| [docs/MIGRATION.md](docs/MIGRATION.md) | Migrating safely from v2.0.0 to v2.1.0 |
| [docs/MCP.md](docs/MCP.md) | Hardened read-only MCP server protocol, tools, client setup and errors |
| [schemas/](schemas/) | JSON Schema files for report v2 and evidence v1 / v2 |
| [examples/](examples/) | Configuration, contracts, action workflow, GitLab, pre-commit and agent template |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development, testing, rule authoring and review expectations |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting and security model |
| [SUPPORT.md](SUPPORT.md) | Where to get help |
| [GOVERNANCE.md](GOVERNANCE.md) | Project decision-making and maintainer roles |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Community expectations |
| [docs/engineering/](docs/engineering/) | Engineering plan, ADRs, audit findings, security review, test and benchmark records, release readiness |

---

## Limitations and honest boundaries in v2.1.0

`ctxproof` is a deterministic review gate backed by observable evidence, not a formal verifier or a guarantee of bug-free or exploit-free software. Key boundaries:

- Rules are deterministic heuristics plus Python AST checks. Non-Python `SEC001`/`SEC002`/syntax checks and unparseable files still fall back to line patterns; obfuscated payloads or deeper data-flow bugs can be missed.
- Python AST analysis parses according to the running interpreter's Python version within line/node caps (`25,000` lines / `150,000` AST nodes).
- JavaScript/TypeScript import edges extract relative specifiers via line patterns only; no call graph, type inference, or inter-procedural taint analysis is included.
- On hosts without Linux `bwrap` or `firejail` (such as Windows or macOS), `--run-checks` uses `restricted-direct` (allowlisted env, timeout + process-tree termination, bounded redacted output, NO kernel filesystem/network isolation). Use `--require-sandbox` to fail closed if OS isolation is required.
- Verification of Ed25519 signatures proves a key holder signed an unchanged manifest state; it does not prove runtime business-logic correctness or offline key compromise resistance without revocation lists.
- Deferred beyond v2.1.0: local web GUI, VS Code extension, GitHub App, inter-procedural taint/data-flow engines, Tree-sitter native grammars, and online CVE fetching.
- Validation for v2.1.0 executed 353 tests on Windows across Python 3.11.1 (`.venv`), 3.12.16 (`-I`), and 3.13.18 (`-I`), Hypothesis fuzzing (2,100 inputs), AST mutation testing (48 mutants), wheel/sdist packaging + SBOM verification, and local benchmarks; native Linux container, macOS runner, and hosted GitHub Actions executions were not run locally during this release pass.

---

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), run the full test suite, and keep the core offline and dependency-free. For security issues, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

MIT - see [LICENSE](LICENSE).
