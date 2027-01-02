<p align="center">
  <img src="https://raw.githubusercontent.com/kmm405sa-cyber/ctxproof/main/assets/banner.png" alt="ctxproof 2.3.1 - The Independent Verification Layer for AI-Generated Code" width="100%" />
</p>

<p align="center">
  <a href="https://pypi.org/project/ctxproof/"><img src="https://img.shields.io/badge/pypi-v2.3.1-10B981?style=flat-square&amp;labelColor=0B1220&amp;logo=pypi&amp;logoColor=white" alt="PyPI v2.3.1" /></a>
  <a href="https://github.com/kmm405sa-cyber/ctxproof/releases"><img src="https://img.shields.io/badge/release-v2.3.1-2DD4BF?style=flat-square&amp;labelColor=0B1220" alt="Version v2.3.1" /></a>
  <a href="https://github.com/kmm405sa-cyber/ctxproof/blob/main/pyproject.toml"><img src="https://img.shields.io/badge/python-3.11%2B-38BDF8?style=flat-square&amp;labelColor=0B1220&amp;logo=python&amp;logoColor=white" alt="Python 3.11+" /></a>
  <img src="https://img.shields.io/badge/core%20dependencies-0-34D399?style=flat-square&amp;labelColor=0B1220" alt="Zero mandatory runtime dependencies" />
  <a href="https://github.com/kmm405sa-cyber/ctxproof/blob/main/SECURITY.md"><img src="https://img.shields.io/badge/network-offline-2DD4BF?style=flat-square&amp;labelColor=0B1220" alt="Offline by design" /></a>
  <a href="https://github.com/kmm405sa-cyber/ctxproof/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-818CF8?style=flat-square&amp;labelColor=0B1220" alt="MIT License" /></a>
</p>

# The Independent Verification Layer for AI-Generated Code

**Your AI agent says the task is complete. CTXPROOF checks the evidence.**

`ctxproof` is a 100% free, MIT-licensed, offline-first, deterministic verification layer for code changes and AI-agent work. It checks diffs against repository context, evaluates task contracts against observable repository state rather than agent prose, enforces trusted external operator policies, produces tamper-evident and optionally Ed25519-signed evidence manifests and offline `.zip` verification bundles, and exposes a strictly read-only MCP stdio server.

### Free & Open-Source Pledge

- **100% free and MIT-licensed** — no accounts, no paywalls, no feature gates, and no telemetry.
- **Zero mandatory runtime dependencies** (`dependencies = []`) — core verification runs offline using only Python 3.11+ and `git`.
- **No implicit code execution** — repository files are inspected as data unless you explicitly pass `--run-checks` for a trusted contract and an active policy permits execution.

---

## Why AI-generated code needs independent verification

AI coding agents write diffs rapidly and summarize their own work confidently. A persuasive summary is not verification:

- **Linters** check single-file syntax and formatting, not whether changed code left docs stale, deleted matching tests, bypassed TLS, or exceeded review scope.
- **AI code reviewers** generate probabilistic opinions that can hallucinate, agree with agent prose, or change across runs and require remote API keys.
- **`ctxproof`** pairs deterministic diff + repository-context rules (`29` rules including `ROT001`–`ROT004`) with cached multi-language symbol mapping, token-budgeted context packing, instruction validation, checkable task & natural-language contracts (`15` claim kinds, `7` verification states), external non-weakening operator policies, and state-bound evidence manifests. Given the same repository state, configuration, contract, and date, it produces the exact same output every time.

See [docs/COMPARISON.md](docs/COMPARISON.md) for a detailed comparison alongside linters, SAST tools, secret scanners, and AI reviewers.

<p align="center">
  <img src="https://raw.githubusercontent.com/kmm405sa-cyber/ctxproof/main/assets/architecture.png" alt="ctxproof 2.3.1 architecture: git diff inputs, Tree-sitter & lexer symbol map, exact-byte & BPE token optimization, 29 rules including context rot, instruction validation, Claude Stop hooks, signed evidence bundles, and 14 read-only MCP tools" width="100%" />
</p>

---

## Quick start

**Requirements:** Python 3.11 or newer and Git.

```bash
# Install core package from PyPI (zero mandatory runtime dependencies)
python -m pip install ctxproof

# Optional extras:
python -m pip install 'ctxproof[signing]'   # Ed25519 signing/verification (cryptography>=42.0)
python -m pip install 'ctxproof[parsers]'   # Optional Tree-sitter detection (tree-sitter>=0.22)
python -m pip install 'ctxproof[tokens]'    # Exact BPE token counting via tiktoken (o200k_base, cl100k_base, p50k_base)
python -m pip install 'ctxproof[all]'       # Signing, parsers, and exact tokenizer extras

# Or run directly from a local source checkout without installing
git clone https://github.com/kmm405sa-cyber/ctxproof.git
cd ctxproof
python -m ctxproof check --color never
```

Run inside any Git repository:

```bash
# 1. Scan working tree, staged changes, or branch diffs
ctxproof check
ctxproof check --base origin/main --format markdown --output ctxproof.md
ctxproof rot --repo
ctxproof instructions check
ctxproof doctor --sandbox
ctxproof rules

# 2. Index symbols and pack token-bounded verification context
ctxproof map --symbol verify --format json
ctxproof context --budget 4000 --format markdown
ctxproof context --budget 4000 --tokenizer code-aware --format json
ctxproof context --budget 4000 --tokenizer o200k_base --format json   # requires ctxproof[tokens]

# 3. Verify TOML contracts or natural-language claims, preview doc/format repairs, and install hooks
ctxproof agent template -o .ctxproof-contract.toml
ctxproof agent verify --contract .ctxproof-contract.toml --format json
ctxproof agent verify --text "Updated README.md and added parse_config in src/cfg.py"
ctxproof docs repair --dry-run --format diff
ctxproof format --check --format diff
ctxproof hook install-claude --dry-run

# 4. Create, verify, and archive state-bound evidence manifests & bundles
ctxproof evidence create --contract .ctxproof-contract.toml --run-checks --nonce ci-run-42
ctxproof evidence verify --expect-nonce ci-run-42
ctxproof evidence bundle --output .ctxproof/proof-bundle.zip
ctxproof evidence verify-bundle .ctxproof/proof-bundle.zip
```

Example `ctxproof check` output on a modified Python module with a TODO marker, no matching test, and no documentation change:

```text
ctxproof v2.3.1 · independent verification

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

The default threshold is `error` (exit `0`). Passing `--profile strict` or `--fail-on warning` exits `1` without changing the measured findings.

<p align="center">
  <img src="https://raw.githubusercontent.com/kmm405sa-cyber/ctxproof/main/assets/demo.png" alt="ctxproof 2.3.1 terminal output showing findings, risk assessment, score, and FAIL result" width="82%" />
</p>

---

## Independent external benchmarks (`v2.3.1`)

Evaluated across **5 pinned third-party open-source repositories** (`pallets/click`, `psf/requests`, `go-chi/chi`, `sindresorhus/ky`, and `BurntSushi/ripgrep` — `824` tracked files, `207` changed files, `5,361` indexed symbols) using [`scripts/benchmark_independent.py`](scripts/benchmark_independent.py) with `tiktoken 0.14.0` exact verification on Windows 11 (`AMD64`, Python `3.11.1`):

| Repository | Lang | Scan Cold -> Warm (ms) | Candidate Byte Reduction | Strict Raw `o200k_base` Tokens | Packed `o200k_base` Tokens (`--tokenizer o200k_base`) | Exact BPE Reduction |
|---|---|---:|---:|---:|---:|---:|
| [`pallets/click`](https://github.com/pallets/click) | Python | `11,643.6` -> `3,333.7` (`3.49x`) | **`98.59%`** | `227,779` | `3,995` | **`98.25%`** |
| [`psf/requests`](https://github.com/psf/requests) | Python | `1,969.8` -> `1,377.6` (`1.43x`) | **`96.46%`** | `28,423` | `1,720` | **`93.95%`** |
| [`go-chi/chi`](https://github.com/go-chi/chi) | Go | `3,847.3` -> `1,435.9` (`2.68x`) | **`92.97%`** | `53,613` | `3,994` | **`92.55%`** |
| [`sindresorhus/ky`](https://github.com/sindresorhus/ky) | TS | `15,565.1` -> `2,106.9` (`7.39x`) | **`96.73%`** | `124,952` | `3,995` | **`96.80%`** |
| [`BurntSushi/ripgrep`](https://github.com/BurntSushi/ripgrep) | Rust | `7,940.1` -> `1,959.4` (`4.05x`) | **`98.45%`** | `241,608` | `4,020` | **`98.34%`** |

- **Mean packed payload reduction (5 external repos):** **`96.64%`** UTF-8 candidate bytes saved (`92.97%`–`98.59%`) and **`95.98%`** exact `o200k_base` BPE tokens saved vs. strict raw changed files (`92.55%`–`98.34%`).
- **Why exact bytes & optional `tiktoken` matter:** Heuristics (`chars-per-4`) remain offline with zero dependencies, yet undercount dense Rust/Go code by `-17.5%` to `-23.2%` vs. `o200k_base` and `-42.4%` on multilingual UTF-8 vs. `cl100k_base`, while `cl100k_base` and `o200k_base` themselves diverge by `1.597x` on non-ASCII text. `ctxproof` therefore always reports **exact UTF-8 byte metrics** (`byte_reduction_percent`), provides a `--tokenizer code-aware` heuristic, and supports `--tokenizer o200k_base|cl100k_base|p50k_base|auto` via `ctxproof[tokens]`.

See [docs/engineering/INDEPENDENT_BENCHMARKS.md](docs/engineering/INDEPENDENT_BENCHMARKS.md) and [docs/PERFORMANCE.md](docs/PERFORMANCE.md) for methodology, omitted-index caveats, and raw JSON metrics.

---

## v2.3.1 feature matrix

| Capability | v2.3.1 Scope | Highlights |
|---|---|---|
| **Deterministic rules** | **29 rules** across 9 categories | Adds `ROT001`–`ROT004` context rot detection alongside `SP001`–`SP003`, `SEC001`–`SEC002`, `DOC001`–`DOC005`, `TST001`–`TST004`, `AST001`–`AST004`, `QLT001`–`QLT003`, `RSK001`, `DEP001`–`DEP002`, `REPO001` |
| **Syntax & Tree-sitter engine** | **16 languages** (`ast-aware` + `syntax-aware`) | Python stdlib `ast` + optional `tree-sitter>=0.22` CST engine (`ctxproof[parsers]`) across 14 language packages with bounded iterative traversal and deterministic `ctxproof-lexer-v1` fallback |
| **Repository Symbol Map & Token Optimizer** | Cached index + exact byte/BPE packing | `ctxproof map` indexes qualified declarations, signatures, imports, and dependents; `ctxproof context` (`pack`) reports exact UTF-8 byte savings (`byte_reduction_percent`) alongside `chars-per-4`, calibrated `code-aware`, offline-safe `auto`, or exact BPE tokenizers (`o200k_base`, `cl100k_base`, `p50k_base` via `ctxproof[tokens]`) and explicit `omitted` tracking |
| **Context Rot & Instruction Hygiene** | `ROT001`–`ROT004` + `INS001`–`INS006` | Audits docs, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, and `.claude/settings*.json` for stale paths/symbols/scripts, leaked secrets, dangerous bypasses, and cross-file conflicts |
| **Claude Code Stop Hook & NL Claims** | Loop-safe hook + prose verification | `ctxproof hook claude-stop` / `install-claude` implements Claude Code's `Stop` protocol passively with `--max-blocks`; `ctxproof agent verify --text` and `extract-contract` verify natural-language summaries deterministically offline (`UNVERIFIABLE` for subjective prose) |
| **Safe Doc Repair & Diff Formatting** | Preview-first (`--dry-run` / `--check`) | `ctxproof docs repair` fixes renamed links & 1-to-1 symbol renames cleanly; `ctxproof format` scopes whitespace/newline normalization solely to changed diff lines (opt-in `--apply`; external tools require `--allow-tools`) |
| **Verification states & contracts** | **7 normalized states** · **15 claim kinds** | `VERIFIED`, `PARTIALLY_VERIFIED`, `FAILED`, `INCONCLUSIVE`, `UNVERIFIABLE`, `POLICY_VIOLATION`, `NOT_APPLICABLE` + structured JUnit/TAP/`unittest`/`pytest` collectors |
| **Policy engine & signed bundles** | External `--policy` + `ctxproof-bundle-v1` | Non-weakening `extends` inheritance, detached Ed25519 manifest/policy signatures (`ctxproof[signing]`), trust stores, and zip-slip/zip-bomb-protected bundles |
| **MCP stdio server** | **14 read-only tools** | Adds `ctxproof_symbol_map`, `ctxproof_optimize_context`, `ctxproof_context_rot`, `ctxproof_validate_instructions`, and `ctxproof_verify_nl_claims` to the 9 core verification tools |
| **Native Binary Distribution** | Single-file executable build | PyInstaller packaging (`scripts/build_binary.py`), SHA-256 verification, smoke tests, and cross-OS workflows (see [docs/NATIVE_BINARIES.md](docs/NATIVE_BINARIES.md)) |

---

## Rule catalog (29 deterministic rules)

Confidence is declared per rule in [ctxproof/catalog.py](ctxproof/catalog.py). Python AST rules inspect syntax, control flow, security calls, and signatures semantically; `lang_parsers.py` strips comments and strings via language lexers before non-Python `SEC001`/`SEC002`/`AST003`/`TST004` checks.

| Rule | Severity | Confidence | Category | What it checks |
|---|---|---|---|---|
| `SP001` | error | high | security | Credential formats (cloud keys, provider tokens, JWTs, private-key headers, Slack/Discord webhook URLs, URL-embedded credentials) and secret-like assignments in added lines; values are never echoed |
| `SP002` | error | high | security | Non-deletion changes to `.env*` files, private key files, keystores, and credential stores; file bytes are not read |
| `SP003` | warning | medium | security | High-entropy quoted literals assigned to secret-like names outside docs and tests |
| `SEC001` | error | high | security | Added `eval`/`exec`, `new Function`, unsafe YAML load, unsafe pickle/marshal/dill deserialization, `os.system`/`os.popen`, `child_process.exec`, and `subprocess` with `shell=True` in non-test code (Python AST + comment-stripped lexing) |
| `SEC002` | error | high | security | Added TLS verification bypasses (`verify=False`, unverified SSL contexts, `CERT_NONE`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `sslVerify=false`, `check_hostname=False`) in non-test code |
| `DOC001` | error | high | documentation | Broken relative links and images in changed Markdown (escaping links reported; external URLs ignored) |
| `DOC002` | warning | medium | documentation | Documentation still mentioning a symbol removed by the change and absent from remaining non-test code |
| `DOC003` | info | low | documentation | Source changed without a documentation update |
| `DOC004` | warning | medium | documentation | Documentation still advertising a CLI flag removed from code |
| `DOC005` | warning | high | documentation | Unchanged documentation linking to files deleted or moved by the change |
| `TST001` | warning | medium | tests | Changed source module with no conventionally named matching test file |
| `TST002` | warning | high | tests | Deleted test files or test files renamed to non-test paths |
| `TST003` | warning | high | tests | Added skip/disable markers in tests (unittest/pytest, Jest/Mocha/Vitest, JUnit, xUnit, NUnit, Go, Rust, RSpec, PHP) |
| `TST004` | warning | high | tests | Tautological constant/self-comparison assertions (`assert True`, `assert x == x`, `expect(true).toBe(true)`) or empty pass-only test functions |
| `AST001` | error | high | syntax | Python files failing `ast.parse` where the error touches an added line |
| `AST002` | warning | high | syntax | Mutable Python default arguments (`[]`, `{}`, `set()`, comprehensions, empty `list()`/`dict()`/`set()`) in touched code |
| `AST003` | warning | high | syntax | Bare `except:` or broad `except Exception:` / `except BaseException:` with pass-only bodies in Python, plus empty JS/TS/Java/C#/C++/PHP `catch {}` blocks |
| `AST004` | warning | high | syntax | Unreachable Python statements directly after `return`, `raise`, `break`, or `continue` in the same block |
| `QLT001` | error | high | hygiene | Added merge conflict markers |
| `QLT002` | warning | high | hygiene | Added TODO/FIXME/HACK/XXX markers and unimplemented stubs |
| `QLT003` | warning | high | hygiene | Added debugger statements and breakpoints |
| `RSK001` | warning | medium | risk | Change exceeding configured file or changed-line limits (defaults: 15 files, 400 lines) |
| `DEP001` | info | medium | dependencies | Lockfile changed without its matching manifest |
| `DEP002` | warning | medium | dependencies | Unpinned wildcards (`*`, `latest`), plain HTTP package/index URLs, or unpinned `git+https://`/`git+ssh://` dependencies added to manifests |
| `ROT001` | warning | high | rot | Stale file path reference in docs or agent instructions that no longer exists in the repository |
| `ROT002` | warning | high | rot | Stale removed/renamed symbol mention or function call arity mismatch in docs or instructions |
| `ROT003` | info | medium | rot | Removed `package.json`/`Makefile` script reference or explicit `ctxproof` version pin drift |
| `ROT004` | warning | medium | rot | Contradictory test runner or package manager directives across instruction files |
| `REPO001` | warning | high | repository | Repository missing a root README |

Run `ctxproof explain RULE_ID` for remediation details or `ctxproof rules --json` for machine-readable catalog output.

---

## Language support (honest capability levels)

| Language group | Extensions | Capability level | Backend |
|---|---|---|---|
| **Python & stubs** | `.py`, `.pyw`, `.pyi` | `ast-aware` | Python stdlib `ast` (`ctxproof/astpy.py`): syntax, security nodes + alias tracking, intraprocedural taint signal, CFG unreachable statements, silent excepts, mutable defaults, signatures, API compatibility, imports |
| **15 syntax-aware languages** | `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`, `.go`, `.rs`, `.java`, `.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hpp`, `.hh`, `.hxx`, `.cs`, `.rb`, `.php`, `.sh`, `.bash`, `.zsh`, `.ps1`, `.psm1`, `.psd1`, `.lua`, `.luau`, `.sql` | `syntax-aware` | Zero-dependency lexical tokenizers (`ctxproof-lexer-v1` in `ctxproof/lang_parsers.py`): comment/string stripping, symbol & signature extraction, imports, empty `catch` detection, weak test assertions (`tree-sitter` optional via `ctxproof[parsers]`) |
| **Pattern-only languages** | `.kt`, `.kts`, `.swift`, `.scala`, `.dart`, `.vue`, `.svelte` | `text-based` / `line-pattern` | Line-pattern rules and test conventions (`Kotlin`/`Swift`/`Scala` also support regex symbol lookup) |
| **Documentation** | `.md`, `.markdown`, `.mdx`, `.rst` | `documentation-links` | Markdown link resolution, removed-symbol mentions, CLI flag drift, and deleted-target checks |

Run `ctxproof doctor --json` to inspect live analyzer capabilities, optional dependencies, and sandbox backends on your machine.

---

## Verify agent work & signed evidence

### Task contracts & 7 verification states

Contracts live in TOML (schema `1` or `2`, typically `.ctxproof-contract.toml`). Every claim evaluates deterministically to status `verified`, `refuted`, or `unverified` alongside a normalized `state` from the 7-state model (`VERIFIED`, `PARTIALLY_VERIFIED`, `FAILED`, `INCONCLUSIVE`, `UNVERIFIABLE`, `POLICY_VIOLATION`, `NOT_APPLICABLE`) while preserving top-level `verdict` (`verified`, `failed`, `unverified`) for backward compatibility:

- `VERIFIED` — all required (and applicable optional) claims verified cleanly.
- `PARTIALLY_VERIFIED` — all required claims verified, with one or more optional claims unverified/refuted.
- `FAILED` — one or more required claims refuted (`verdict = "failed"`).
- `INCONCLUSIVE` — required claims remain unverified due to missing runtime evidence (for example `--run-checks` omitted).
- `UNVERIFIABLE` — verification cannot proceed safely (unsupported analyzer or missing optional crypto backend).
- `POLICY_VIOLATION` — active `--policy` constraints violated.
- `NOT_APPLICABLE` — non-applicable optional check context.

```bash
# Dry verification (never executes contract commands)
ctxproof agent verify --contract .ctxproof-contract.toml --format json

# Opt-in check execution (requires --run-checks and policy allow_execution = true)
ctxproof agent verify --contract .ctxproof-contract.toml --run-checks --policy /etc/ctxproof/policy.toml
```

### State-bound evidence, Ed25519 signing, and bundles

```bash
# Generate Ed25519 signing keys outside the repository
ctxproof evidence keygen --private ~/.config/ctxproof/ci.priv.pem --public ~/.config/ctxproof/ci.pub.pem

# Create a signed schema 2 evidence manifest with replay nonce
ctxproof evidence create --contract .ctxproof-contract.toml --run-checks \
  --nonce ci-run-42 \
  --sign-key ~/.config/ctxproof/ci.priv.pem \
  --detached-sig

# Verify integrity, signature trust, freshness, and verdict
ctxproof evidence verify \
  --trust-store /etc/ctxproof/trust-store.json \
  --require-signature \
  --expect-nonce ci-run-42

# Package and verify an offline verification bundle (ctxproof-bundle-v1)
ctxproof evidence bundle --output .ctxproof/proof.ctxproof.zip
ctxproof evidence verify-bundle .ctxproof/proof.ctxproof.zip \
  --trust-store /etc/ctxproof/trust-store.json \
  --require-signature
```

See [docs/AGENT_WORKFLOW.md](docs/AGENT_WORKFLOW.md), [docs/EVIDENCE.md](docs/EVIDENCE.md), and [docs/SIGNING.md](docs/SIGNING.md).

---

## Trusted external policies

`.ctxproof.toml` and `.ctxproof-contract.toml` sit inside the repository and are treated as untrusted input. Supply an external operator policy with `--policy PATH` (rejected with exit `2` if placed inside the repository):

- Supports multi-level inheritance (`extends = "base-policy.toml"`) while rejecting any child rule that weakens `fail_on`, `min_confidence`, `max_files`, `max_lines`, `max_risk_score`, `min_tests`, `allowed_paths`, `allowed_commands`, `allowed_package_sources`, or boolean gates.
- Enforces `required_rules`, `forbidden_suppressions`, `forbidden_findings`, `required_claims`, `blocked_packages`, `allowed_package_sources`, `require_complete_coverage`, `require_fresh_evidence`, `require_structured_tests`, `require_signature`, and detached Ed25519 policy signatures (`require_policy_signature`, signed via `ctxproof policy sign`).
- Browse ready-to-adapt templates in [examples/policies/](examples/policies/) and read [docs/POLICY.md](docs/POLICY.md).

---

## Command reference

| Command | Purpose |
|---|---|
| `ctxproof check` (alias `scan`) | Verify a change set (`worktree`, `--staged`, `--base REF`, `--range SPEC`). Supports `--profile`, `--policy PATH`, `--no-cache`, `--fail-on`, `--baseline PATH`, `--config PATH`, `--include-submodules`, `-q/--quiet`, `-v/--verbose`, `--debug`, `--non-interactive`, `--format`, `-o/--output`, `--color/--no-color` |
| `ctxproof policy check --policy PATH` | Validate external policy inheritance and detect config weakening |
| `ctxproof policy sign --policy PATH --key PATH` | Sign an external TOML policy file with detached Ed25519 signature |
| `ctxproof baseline` | Record current finding fingerprints in `.ctxproof-baseline.json` (or `-o PATH`) |
| `ctxproof rules [--json]` | List all 29 deterministic rules with severity, category, confidence, and title |
| `ctxproof explain RULE_ID` | Show summary, fix guidance, and suppression syntax for one rule |
| `ctxproof map [--symbol Q] [--path Q]` | Build or query the cached multi-language Repository Symbol Map (`text`, `json`, `markdown`) |
| `ctxproof context [--budget N] [--tokenizer MODE]` (alias `pack`) | Rank and pack findings, compact diffs, affected symbol signatures, and impact metadata with exact UTF-8 byte metrics and selectable heuristic or `tiktoken` (`ctxproof[tokens]`) token counting |
| `ctxproof rot [--repo | --base REF]` | Detect context rot (`ROT001`–`ROT004`) across docs, instructions, and manifests |
| `ctxproof instructions [check]` | Validate agent instruction files (`AGENTS.md`, `CLAUDE.md`, rules) for secrets, bypasses, dead paths, and conflicts |
| `ctxproof docs repair [--dry-run | --apply]` | Preview or safely write deterministic Markdown link and 1-to-1 symbol rename repairs |
| `ctxproof format [--check | --apply] [--tool NAME]` | Check or normalize formatting strictly scoped to changed diff lines |
| `ctxproof hook claude-stop | install-claude` | Evaluate Claude Code Stop hook JSON payload safely or preview/install `.claude/settings.local.json` snippet |
| `ctxproof init [--force]` | Create a starter schema 2 `.ctxproof.toml` |
| `ctxproof doctor [--json] [--sandbox]` | Report Python, Git, repository, config, signing backend, sandbox capability, and Tree-sitter/language status |
| `ctxproof graph [--format json\|dot]` | Export the bounded deterministic import graph |
| `ctxproof impact [--format text\|json] [--depth N]` | Show reverse-import dependents, related tests, and related docs for a change |
| `ctxproof agent template [-o PATH]` | Write an annotated contract template |
| `ctxproof agent verify [--text STR | --message-file PATH] [--run-checks]` | Evaluate TOML contracts (15 claims) or deterministic natural-language prose claims across 7 verification states |
| `ctxproof agent extract-contract --text STR` | Generate a verifiable `.ctxproof-contract.toml` draft from prose task summaries |
| `ctxproof evidence create [--run-checks] [--sign-key PATH] [--detached-sig] [--nonce VAL]` | Create a state-bound schema 2 evidence manifest (default `.ctxproof/evidence.json`) |
| `ctxproof evidence verify [PATH] [--trust-store PATH] [--require-signature] [--expect-nonce VAL]` | Verify integrity, optional Ed25519 authenticity, state binding, freshness, and verdict |
| `ctxproof evidence bundle [-o PATH]` | Package manifest, signature, report, contract, and policy into a deterministic `ctxproof-bundle-v1` archive |
| `ctxproof evidence verify-bundle PATH [--trust-store PATH] [--require-signature]` | Verify an offline `.zip` verification bundle with zip-slip/zip-bomb protection |
| `ctxproof evidence keygen --private PATH --public PATH` | Generate an Ed25519 PEM keypair outside source control (`ctxproof[signing]`) |
| `ctxproof evidence sign [PATH] --key PATH [--detached]` | Sign an existing schema 2 manifest with Ed25519 |
| `ctxproof mcp [--config PATH] [--policy PATH] [--trust-store PATH]` | Start the hardened 14-tool read-only MCP stdio server |
| `ctxproof completions <bash\|zsh\|powershell>` | Print static shell completion script |

Global options `-C PATH`, `--debug`, and `--non-interactive` appear before the subcommand where global parsing applies; run `ctxproof --help` or `ctxproof COMMAND --help` for full syntax.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success: no findings at or above the threshold; or agent/evidence verdict `verified` |
| `1` | Findings met the threshold; policy violated; or verdict is `failed` / `unverified` |
| `2` | Usage, Git, configuration, profile, contract, policy, archive, or evidence error |

---

## MCP server & coding agent integrations

`ctxproof mcp` runs a bounded newline-delimited JSON-RPC 2.0 server over stdio supporting MCP protocol versions `2024-11-05`, `2025-03-26`, and `2025-06-18`. All **14 tools** are strictly read-only (`readOnlyHint: true`):

- `ctxproof_check` — deterministic scan report (`json`, `markdown`, `text`)
- `ctxproof_list_rules` — full 29-rule catalog metadata
- `ctxproof_explain_rule` — summary, confidence, and fix for one rule
- `ctxproof_impact` — reverse-import dependents, related tests, and docs
- `ctxproof_evidence_status` — verify evidence manifest integrity, signature, and freshness
- `ctxproof_languages` — language analyzer capability matrix
- `ctxproof_verify_contract` — read-only contract verification (never runs commands)
- `ctxproof_sandbox_status` — active OS isolation & resource-containment capability report
- `ctxproof_policy_status` — active trusted operator policy summary & compliance check
- `ctxproof_symbol_map` — query cached repository symbol definitions, signatures, and dependents
- `ctxproof_optimize_context` — pack token-budgeted verification context with omitted tracking
- `ctxproof_context_rot` — detect stale paths, symbol mismatches, script drift, and contradictions
- `ctxproof_validate_instructions` — audit `CLAUDE.md`, `AGENTS.md`, and coding-agent rules
- `ctxproof_verify_nl_claims` — extract and passively verify claims from prose summaries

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

See [docs/MCP.md](docs/MCP.md) for schemas and [docs/AGENT_INTEGRATIONS.md](docs/AGENT_INTEGRATIONS.md) for ready-to-use setup guides across Claude Code, Codex, Cursor, GitHub Copilot, Gemini CLI, Cline, Roo Code, and Aider.

---

## CI, integrations & documentation

- **CI templates:** [action.yml](action.yml), [.github/workflows/ctxproof-reusable.yml](.github/workflows/ctxproof-reusable.yml), [examples/github-actions.yml](examples/github-actions.yml), [examples/gitlab-ci.yml](examples/gitlab-ci.yml), [examples/pre-commit-config.yaml](examples/pre-commit-config.yaml), and multi-provider CI templates under [examples/ci/](examples/ci/) (supporting `--annotations github` workflow annotations).
- **Policy templates:** [examples/policies/](examples/policies/) contains curated strict, security, agent, and supply-chain starter policies.
- **Static docs site & roadmap:** browse [docs/site/index.html](docs/site/index.html) and [docs/VSCODE_ROADMAP.md](docs/VSCODE_ROADMAP.md).
- **Migration:** upgrading from v2.0.0–v2.3.0? Read [docs/MIGRATION.md](docs/MIGRATION.md).

| Document | Contents |
|---|---|
| [docs/engineering/INDEPENDENT_BENCHMARKS.md](docs/engineering/INDEPENDENT_BENCHMARKS.md) | Reproducible measurements across 5 external OSS repos, exact UTF-8 byte savings, and cross-model `tiktoken` variance |
| [docs/AGENT_INTEGRATIONS.md](docs/AGENT_INTEGRATIONS.md) | Setup guides for Claude Code, Codex, Cursor, Copilot, Gemini CLI, Cline, Roo Code, and Aider |
| [docs/COMPARISON.md](docs/COMPARISON.md) | Detailed comparison with linters, SAST scanners, secret scanners, and AI reviewers |
| [docs/MIGRATION.md](docs/MIGRATION.md) | Migrating safely from v2.0.0 -> v2.1.0 -> v2.2.0 -> v2.3.0 |
| [docs/NATIVE_BINARIES.md](docs/NATIVE_BINARIES.md) | Standalone PyInstaller binary build, SHA-256 verification, and cross-OS CI matrix |
| [docs/REPORT.md](docs/REPORT.md) | Full engineering report, methodology, risk scoring, and validation design |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Module map, pipeline data flow, invariants, and extension points |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Assets, trust boundaries, threats, mitigations, and residual risks |
| [docs/AGENT_WORKFLOW.md](docs/AGENT_WORKFLOW.md) | Contracts (schema 1 & 2), 15 claim kinds, 7 verification states, and `--run-checks` |
| [docs/EVIDENCE.md](docs/EVIDENCE.md) | Evidence manifest schema 2 structure, state binding, bundles, and anti-replay checks |
| [docs/SIGNING.md](docs/SIGNING.md) | Optional Ed25519 keygen, manifest/policy signing, trust stores, rotation, and revocation |
| [docs/POLICY.md](docs/POLICY.md) | External trusted operator policies, inheritance (`extends`), package rules, and precedence |
| [docs/MCP.md](docs/MCP.md) | Hardened 14-tool read-only MCP stdio server protocol and schemas |
| [docs/VSCODE_ROADMAP.md](docs/VSCODE_ROADMAP.md) | Architecture and feasibility plan for future IDE integration |
| [docs/site/index.html](docs/site/index.html) | Offline-friendly static documentation site |
| [examples/ci/](examples/ci/) & [examples/policies/](examples/policies/) | CI workflows, pre-commit hooks, agent instructions, contracts, and policy templates |
| [schemas/](schemas/) | JSON Schema files for report v2 and evidence v1 / v2 |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development, testing, rule authoring, and review expectations |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting and security model |
| [SUPPORT.md](SUPPORT.md) | Where to get help |
| [GOVERNANCE.md](GOVERNANCE.md) | Project decision-making and maintainer roles |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Community expectations |
| [docs/engineering/](docs/engineering/) | Baseline audit, v2.3.0 progress tracker, ADRs, security review, test & benchmark records |

---

## Limitations and honest boundaries

`ctxproof` is a deterministic verification gate backed by observable evidence, not a formal verifier or a guarantee of defect-free or exploit-free software:

- **Lexical vs. semantic depth:** The 15 non-Python `syntax-aware` analyzers use deterministic stdlib lexical tokenizers (`ctxproof-lexer-v1`) rather than full compilers, macro expanders, or typecheckers (`tsc`, `rustc`, `luau-analyze`). Optional `ctxproof[parsers]` (`tree-sitter`) detection does not replace native compiler semantics.
- **Intraprocedural Python scope:** Python AST rules inspect single-module ASTs and intraprocedural taint flows (`astpy.python_dataflow_hits`); dynamic metaprogramming (`getattr`, monkey-patching) and whole-program interprocedural aliasing are outside scope.
- **Heuristic rules & dependency hygiene:** Pattern rules can miss obfuscated payloads and can flag synthetic test strings (use reviewed `[[ctxproof.suppress]]` with expiry). `DEP002` and policy package checks inspect manifest text signals offline; `ctxproof` never queries online CVE databases.
- **Execution isolation boundaries:** Strong kernel namespace/network isolation requires Linux `bwrap`/`firejail` or supported rootless containers (`--require-sandbox` fails closed when unavailable). Windows Job Objects and POSIX `rlimit` bound process resources without full filesystem/network virtualization.
- **Integrity vs. cryptographic authenticity:** Unsigned SHA-256 manifests and bundles verify state binding and integrity only. Use Ed25519 signing (`ctxproof[signing]`) with an explicit trust store and `--require-signature` when cryptographic signer authentication is needed.
- **Token accounting across models:** `ctxproof context` always measures exact UTF-8 bytes (`baseline_bytes`, `optimized_bytes`, `saved_bytes`, `byte_reduction_percent`). Default `--tokenizer chars-per-4` and `--tokenizer code-aware` are fast deterministic heuristics; exact OpenAI BPE counts require optional `ctxproof[tokens]` (`tiktoken`), while `ctxproof map --budget` and `ctxproof instructions --max-tokens-warning` use `chars-per-4` estimates.
- **Deferred beyond v2.3.1:** Local web GUI, VS Code extension (see [docs/VSCODE_ROADMAP.md](docs/VSCODE_ROADMAP.md)), GitHub App, interprocedural whole-program taint engines, and online vulnerability lookup.

---

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), run the test suite, and keep the core offline and dependency-free. For security issues, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

MIT — see [LICENSE](LICENSE).
