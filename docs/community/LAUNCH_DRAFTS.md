# Community Launch Drafts — `ctxproof` v2.3.0

These drafts are prepared for maintainer review prior to posting. They follow an understated, engineering-first voice, accurately describe `ctxproof` v2.3.0 capabilities and boundaries, and avoid exaggerated claims, fabricated metrics, or unverified benchmarks.

---

## 1. Elevator Pitch

**One-line:**
`ctxproof` is an offline, zero-dependency Python CLI and read-only MCP server that checks code changes against repository context, evaluates declarative agent task contracts against observable repo state, and produces optionally Ed25519-signed evidence bundles.

**Short paragraph:**
Coding assistants produce diffs quickly and summarize them confidently, but prose summaries are not proof. `ctxproof` inspects a git diff alongside repository files using 29 deterministic rules across Python's standard-library AST, optional Tree-sitter CST grammars (`ctxproof[parsers]`), 16-language syntax-aware parser support (`ctxproof-lexer-v1` + Python AST/tokenizer), context rot checks (`ROT001`–`ROT004`), and agent instruction audits. Authors or agents can build compact symbol maps (`ctxproof map`), pack token-budgeted context (`ctxproof context`), verify natural-language or TOML task contracts (15 claim kinds), run a loop-guarded Claude Code `Stop` hook, validate against external trusted operator policies that repo configs cannot weaken, and seal deterministic schema 2 evidence manifests or `.zip` verification bundles signed with optional Ed25519 keys (`ctxproof[signing]`). Core analysis runs completely offline with zero mandatory runtime dependencies.

---

## 2. Reproducible Quickstart Demo (Offline Local Repo)

Run this self-contained demo in a fresh temporary Git repository (Python 3.11+ and `git` required; no network calls):

```bash
# 1. Install ctxproof (or run from source checkout with `python -m ctxproof`)
python -m pip install ctxproof

# 2. Initialize a temporary Git repository
mkdir ctxproof-demo && cd ctxproof-demo
git init -q
git config user.email "demo@example.invalid"
git config user.name "Demo Author"

cat <<'EOF' > README.md
# Demo Service
Validates incoming orders.
EOF

mkdir -p src tests
cat <<'EOF' > src/orders.py
def validate_order(total: int) -> bool:
    return total > 0
EOF

cat <<'EOF' > tests/test_orders.py
import unittest
from src.orders import validate_order

class OrderTests(unittest.TestCase):
    def test_positive(self):
        self.assertTrue(validate_order(10))
EOF

git add . && git commit -q -m "initial commit"

# 3. Introduce a risky change (silent exception handler + vacuous test assertion)
cat <<'EOF' > src/orders.py
def validate_order(total: int) -> bool:
    try:
        return total > 0
    except Exception:
        pass
EOF

cat <<'EOF' > tests/test_orders.py
import unittest

class OrderTests(unittest.TestCase):
    def test_placeholder(self):
        assert True
EOF

# 4. Run deterministic diff verification and environment diagnostics
ctxproof check
ctxproof doctor --sandbox

# 5. Create and verify a declarative agent task contract
ctxproof agent template -o .ctxproof-contract.toml
```

After editing `.ctxproof-contract.toml` with concrete `[[claims]]` (such as `symbol_defined`, `test_passes`, and `no_findings`), verify claims and produce portable evidence:

```bash
# Verify structural claims without executing any command
ctxproof agent verify --contract .ctxproof-contract.toml --format json

# Explicitly authorize contract test commands, then seal and verify a state-bound manifest
ctxproof evidence create --contract .ctxproof-contract.toml --run-checks
ctxproof evidence verify
ctxproof evidence bundle
ctxproof evidence verify-bundle
```

---

## 3. Hacker News (`Show HN`) Draft

**Title:**
`Show HN: ctxproof – Offline deterministic verification layer and evidence bundles for code changes`

**Body:**
Hi HN,

I built `ctxproof` (MIT, Python 3.11+, zero mandatory runtime dependencies) to sit in front of PR reviews and AI-assisted code edits as an offline verification gate.

The motivation is simple: coding agents describe changes confidently ("tests pass, docs updated, no issues"), and reviewers often lack a fast, reproducible way to verify those claims against repository state without trusting agent prose or granting an assistant shell execution inside MCP.

What `ctxproof` v2.3.0 does locally against a git diff (`worktree`, `--staged`, `--base REF`, or `--range SPEC`):

1. **29 deterministic rules across 9 categories**: checks hardcoded credentials/URL secrets/webhook URLs without echoing matched values (`SP001`–`SP003`), dangerous APIs & disabled TLS (`SEC001`–`SEC002`), broken Markdown links & removed symbol/flag doc drift (`DOC001`–`DOC005`), context rot across docs and instructions (`ROT001`–`ROT004`), missing/deleted/skipped/tautological tests (`TST001`–`TST004`), Python AST syntax/mutable defaults/silent broad `except:`/unreachable statements (`AST001`–`AST004`), conflict/TODO/debugger hygiene (`QLT001`–`QLT003`), change size (`RSK001`), lockfile/manifest dependency signals (`DEP001`–`DEP002`), and root README (`REPO001`).
2. **Honest language capability tiers**: Python gets standard-library `ast` semantic checks (alias tracking, signature/API compatibility diffs, intraprocedural taint helpers). Fifteen additional languages (JS, TS, Go, Rust, Java, C, C++, C#, Ruby, PHP, Bash, PowerShell, Lua, Luau, SQL) get zero-dependency lexical tokenizers (`ctxproof-lexer-v1`) that strip comments and string literals accurately, plus optional bounded Tree-sitter CST support via `pip install 'ctxproof[parsers]'` across 14 grammars.
3. **Symbol maps, token optimization & agent instruction audits**: `ctxproof map` builds an offline cached repository symbol index; `ctxproof context` packs findings, diffs, signatures, and dependents under a strict `--budget` with omitted-item accounting; `ctxproof instructions` audits `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, and hook settings (`INS001`–`INS006`); `docs repair` and `format` preview link/symbol fixes and added-line formatting safely (`--dry-run` / `--check` default).
4. **Declarative & natural-language task contracts, Claude Code Stop hook & state-bound evidence**: `.ctxproof-contract.toml` defines 15 checkable claim kinds (`agent verify --contract`), while `agent verify --text` extracts structured claims offline from prose summaries and marks subjective/unexecuted claims `UNVERIFIABLE`. `hook claude-stop` gates agent stops passively with loop protection (`--max-blocks`). `evidence create` binds repository identity, `HEAD`, tree hash, submodules, contract digest, policy digest, and worktree content into a schema 2 manifest, with optional Ed25519 signing and `.zip` bundles (`evidence bundle` / `verify-bundle`).
5. **External trusted operator policies (`--policy`)**: Because `.ctxproof.toml` and contracts live inside the reviewed repo, an author or agent could modify them. External `--policy` files (refused if placed inside the repo, optionally Ed25519-signed with `policy sign`) prevent repo configs from ignoring required rules, suppressing protected rules, or enabling `--run-checks`.
6. **Hardened read-only MCP stdio server (`ctxproof mcp`)**: Exposes 14 read-only tools (`ctxproof_check`, `ctxproof_verify_contract`, `ctxproof_symbol_map`, `ctxproof_optimize_context`, `ctxproof_context_rot`, `ctxproof_validate_instructions`, `ctxproof_verify_nl_claims`, `ctxproof_impact`, `ctxproof_evidence_status`, `ctxproof_policy_status`, `ctxproof_sandbox_status`, `ctxproof_list_rules`, `ctxproof_explain_rule`, `ctxproof_languages`) with bounded 1 MiB message reads, JSON depth caps, and zero write or execution capabilities.

Honest limitations: this is a deterministic review gate, not formal verification or a whole-program compiler/taint engine. On Windows and macOS (without Linux `bwrap`/`firejail`, rootless `podman`, or `sandbox-exec`), `--run-checks` applies resource-bounded / `restricted-direct` controls (Windows Job Object process/memory caps on Windows, env allowlist, secret stripping, process-tree timeout, redacted output — not an OS filesystem namespace sandbox), and `--require-sandbox` fails closed if OS isolation is absent.

Repo: https://github.com/kmm405sa-cyber/ctxproof
PyPI: https://pypi.org/project/ctxproof/

Curious to hear feedback on the trust boundary between in-repo contracts and external operator policies, or which language lexers and IDE integrations would be most useful next.

---

## 4. Reddit Draft (`r/Python` / `r/LocalLLaMA` / `r/devops`)

**Title:**
`ctxproof v2.3.0: Offline, zero-dependency Python CLI + 14-tool MCP server to verify diffs, context rot, and AI-agent task claims`

**Body:**
I have been working on `ctxproof`, an MIT-licensed, offline-first CLI and read-only MCP server built on Python 3.11+ and local `git` with zero mandatory runtime dependencies (`dependencies = []`).

The core idea is separating **what an author or coding agent says it did** from **observable repository state**.

### What's in v2.3.0
- **29 deterministic scan rules across 9 categories**: secrets (`SP001`–`SP003`, never echoing matched values), dangerous calls/TLS bypasses (`SEC001`–`SEC002`), Markdown link and symbol/flag doc drift (`DOC001`–`DOC005`), context rot (`ROT001`–`ROT004`), missing/deleted/skipped/vacuous tests (`TST001`–`TST004`), Python AST checks (`AST001`–`AST004` including silent broad `except:` and unreachable code after `return`/`raise`), hygiene (`QLT001`–`QLT003`), review budget (`RSK001`), lockfile/manifest signals (`DEP001`–`DEP002`), and root README (`REPO001`).
- **Python AST + optional Tree-sitter (`ctxproof[parsers]`) + 16-language parser matrix**: Python uses stdlib `ast`. 15 other languages (JS, TS, Go, Rust, Java, C, C++, C#, Ruby, PHP, Bash, PowerShell, Lua, Luau, SQL) use deterministic stdlib lexical tokenizers (`ctxproof-lexer-v1`), upgrading seamlessly to CST extraction when optional `tree-sitter` grammars are installed.
- **Repository symbol map (`ctxproof map`), token optimization (`ctxproof context`), instruction auditor (`ctxproof instructions`), dry-run docs repair (`docs repair`), and diff-scoped format (`format`)**: Keep coding-agent sessions focused within `--budget` while auditing `CLAUDE.md`/`AGENTS.md`/`GEMINI.md` (`INS001`–`INS006`) and gating Claude Code stops passively (`hook claude-stop`).
- **Task contracts & prose claim verification (`ctxproof agent verify`)**: Evaluate 15 deterministic claim kinds from `.ctxproof-contract.toml` or extract verifiable claims from prose (`--text`), classifying subjective assertions honestly as `UNVERIFIABLE`. Test commands never execute without `--run-checks` + policy approval.
- **Evidence manifests & bundles (`evidence create` / `bundle` / `verify-bundle`)**: Bind `HEAD`, git tree, submodules, diff, contract, and worktree digests into schema 2 JSON manifests or deterministic `.zip` archives with zip-slip/symlink/zip-bomb guards and optional Ed25519 signing.
- **External trusted policy ceiling (`--policy` / `policy check`)**: Keeps repo-local `.ctxproof.toml` files from weakening required rules, forbidden suppressions, or path restrictions.
- **Read-only MCP server (`ctxproof mcp`)**: Serves 14 read-only JSON-RPC stdio tools (`ctxproof_check`, `ctxproof_verify_contract`, `ctxproof_symbol_map`, `ctxproof_optimize_context`, `ctxproof_context_rot`, `ctxproof_validate_instructions`, `ctxproof_verify_nl_claims`, `ctxproof_impact`, `ctxproof_evidence_status`, `ctxproof_policy_status`, `ctxproof_sandbox_status`, `ctxproof_list_rules`, `ctxproof_explain_rule`, `ctxproof_languages`).
- **Standalone native binary packaging & sandbox check**: Includes `ctxproof doctor --sandbox` diagnostics and PyInstaller build tooling (`scripts/build_binary.py`).

### Explicit non-goals & limits
- No network calls, telemetry, or external API keys.
- Not a whole-program interprocedural SAST engine; non-Python languages are lexer/token-based rather than full typecheckers.
- Unsigned SHA-256 digests prove state integrity, not signer identity (use `--require-signature` + `--trust-store` when cryptographic authenticity is needed).

Source & docs: https://github.com/kmm405sa-cyber/ctxproof
Install: `python -m pip install ctxproof` (or `pip install 'ctxproof[signing]'` for Ed25519 support).

Feedback, bug reports, and starter contributions (especially Tree-sitter optional packs or additional lexers) are welcome.

---

## 5. LinkedIn Draft

When AI coding assistants write code faster than teams can review it, the bottleneck moves from authoring to verification.

I just released `ctxproof` v2.3.0 — an open-source (MIT), offline-first verification layer for Git diffs and AI-assisted development workflows, built with Python 3.11+ and zero mandatory runtime dependencies.

Instead of trusting an agent's "task complete" summary at face value, `ctxproof` verifies observable repository state:
- **29 deterministic checks** covering secret leaks (with values redacted), unsafe calls and disabled TLS, broken documentation links and removed-symbol drift, context rot (`ROT001`–`ROT004`), missing/skipped/tautological tests, Python AST bugs (silent `except:` handlers, unreachable statements, mutable defaults), and dependency signals.
- **Python AST, optional Tree-sitter CST (`ctxproof[parsers]`) & 16-language parser matrix**: combining Python's standard-library AST with deterministic lexical tokenizers across JS, TS, Go, Rust, Java, C/C++, C#, Ruby, PHP, Bash, PowerShell, Lua, Luau, and SQL.
- **Repository symbol mapping, token-budget context optimization & instruction hygiene**: `ctxproof map`, `ctxproof context --budget`, `ctxproof instructions` (`INS001`–`INS006`), passive Claude Code `Stop` hooks, dry-run docs repair, and diff-scoped formatting.
- **Declarative & natural-language task contracts (`ctxproof agent verify`)** evaluating 15 checkable claim kinds (or extracting claims from prose with explicit `UNVERIFIABLE` guards), plus structured test verification (JUnit XML, TAP, `unittest`, `pytest`).
- **External operator policies (`policy check` / `policy sign`)** so repository configs edited by a contributor or agent cannot weaken CI gates.
- **Tamper-evident evidence bundles (`evidence create` / `bundle` / `verify-bundle`)** with state binding and optional Ed25519 signatures via PyCA `cryptography`.
- **Hardened 14-tool read-only MCP server (`ctxproof mcp`)** giving local assistants visibility into scan findings, symbol maps, context packing, rot, and impact without write or command-execution access.

Every check runs locally on your machine or CI runner with zero telemetry and zero network calls.

Repository & documentation: https://github.com/kmm405sa-cyber/ctxproof

---

## 6. Technical Blog Post Draft

### Why Agent "Done" Summaries Need Deterministic Evidence

AI coding tools have changed how quickly diffs appear in pull requests and local branches. They have not changed what a reviewer or release pipeline actually needs to know before merging:

1. Did a secret, unsafe API, or disabled TLS check enter the diff?
2. Do tests exist, actually execute non-empty cases, and pass without tautological assertions?
3. Did documentation links, symbol references, or CLI flags drift out of sync with the code?
4. Can an external reviewer verify those claims deterministically against the exact `HEAD` and working tree on disk?

#### The Problem With Unbound Verification and In-Repo Configs

Two subtle failure modes show up when teams wire verification tools into agentic workflows:

- **In-repo configuration tampering:** If a repository's `.ctxproof.toml` or `.ctxproof-contract.toml` defines what rules run or whether commands can execute, any contributor or coding agent with write access to the branch can silence a check by editing that config in the same PR.
- **Stale or disconnected check results:** Running tests at minute 2 and editing one more file at minute 4 leaves a green terminal log from an outdated tree.

#### How `ctxproof` v2.3.0 Separates Data, Policy, Execution, and Proof

`ctxproof` is structured around strict trust boundaries using only the Python 3.11+ standard library and local `git` (with optional `cryptography` under `ctxproof[signing]`):

1. **Untrusted repository inputs:** Diffs, paths, `.ctxproof.toml`, `.ctxproof-contract.toml`, and generated test reports are bounded by `ResourceBudget` limits (`2 MiB` file cap, `64 MiB` total bytes, `25,000` AST lines, JSON depth `64`, DTD/XXE-blocked XML) and checked with `O_NOFOLLOW`, `S_ISREG`, and path-containment guards.
2. **Python AST + 16-language lexical tokenization:** Python files parse through `ast.parse` (enabling alias-aware `SEC001`/`SEC002` checks, `AST001`–`AST004`, signature/API compatibility claims, and intraprocedural taint helpers). Fifteen non-Python languages run through `ctxproof-lexer-v1` tokenizers that strip comments and strings cleanly so documentation examples or commented lines do not trigger false alarms while catching empty `catch` blocks (`AST003`) and tautological assertions (`TST004`).
3. **External operator policies (`--policy`):** Policy files must live outside the inspected repository root (and can carry detached Ed25519 signatures via `ctxproof policy sign`). Repository configs cannot disable `required_rules`, suppress `forbidden_suppressions`, widen `max_files`/`max_lines`, or authorize `test_passes` execution.
4. **Opt-in execution and structured test checks:** Commands in `test_passes` never run without `--run-checks` and policy approval. `execsec.py` runs `shell=False` with an environment allowlist, secret stripping, process-tree termination on timeout, and optional Linux `bwrap`/`firejail` sandboxing (`--require-sandbox` fails closed where unavailable, verified upfront with `ctxproof doctor --sandbox`). Structured adapters verify JUnit XML, TAP, `unittest`, and `pytest` output rather than trusting exit code `0` on empty or stale suites.
5. **State-bound evidence & portable bundles:** `ctxproof evidence create` binds `repository.identity`, `HEAD`, tree hash, submodule state, active policy digest, contract digest, and worktree content into a schema 2 manifest. `ctxproof evidence bundle` exports a deterministic `ctxproof-bundle-v1` `.zip` verified offline by `evidence verify-bundle` with zip-slip, symlink, duplicate-entry, and zip-bomb protections.

#### Honest Boundaries Matter

No static tool is a substitute for semantic review or test design. `ctxproof` documents its parser levels explicitly in `ctxproof doctor --json` and `ctxproof_languages`, distinguishes SHA-256 integrity (`unsigned`) from Ed25519 trust-store authenticity (`valid_trusted`), and records `coverage_complete: false` whenever resource limits cap a scan.

You can explore the source, engineering threat model, and starter issues at <https://github.com/kmm405sa-cyber/ctxproof>.
