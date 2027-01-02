# AI Coding Agent Integrations (CTXPROOF v2.3.1)

Independent verification separates what an autonomous or interactive coding tool
*reports* from what is deterministically true in the repository.

Every integration below uses standard documented mechanisms (`ctxproof` CLI flags
and the read-only `ctxproof mcp` JSON-RPC 2.0 server). No proprietary API, account,
cloud service, or official vendor partnership is implied or required.

## Core 8-Step Verification Workflow

1. **Define a task contract** before edits begin (scoped `allowed_paths`, `forbidden_paths`, and explicit `[[claims]]`):
   ```bash
   ctxproof agent template -o .ctxproof-contract.toml
   ```
2. **Capture the baseline repository state** cleanly (`git status`, clean `HEAD` commit).
3. **Allow the coding tool to implement changes** within the repository.
4. **Keep operator policies and signing keys outside source control** (for example `/etc/ctxproof/policy.toml` or `../operator-policy.toml`), never inside the inspected repo.
5. **Run passive independent verification** (zero execution by default):
   ```bash
   ctxproof check --format json --fail-on warning
   ctxproof agent verify --contract .ctxproof-contract.toml --policy ../operator-policy.toml --format json
   ```
6. **Run test execution only when permitted** by an explicit `--run-checks` flag and active operator policy:
   ```bash
   ctxproof agent verify --contract .ctxproof-contract.toml --policy ../operator-policy.toml --run-checks --format json
   ```
7. **Bind and export verifiable evidence**:
   ```bash
   ctxproof evidence create --contract .ctxproof-contract.toml --policy ../operator-policy.toml --output .ctxproof/evidence.json --sign-key ../keys/priv.pem --detached-sig --signer ci-bot
   ctxproof evidence bundle .ctxproof/evidence.json -o .ctxproof/proof-bundle.zip --contract .ctxproof-contract.toml --policy ../operator-policy.toml
   ```
8. **Gate merges in CI or operator review**:
   ```bash
   ctxproof evidence verify .ctxproof/evidence.json --policy ../operator-policy.toml --trust-store ../keys/trust-store.json --require-signature
   ```

Exit codes across CLI gates are deterministic:
- `0`: checks pass / contract verified / evidence valid
- `1`: findings meet threshold, claims refuted or unverified, or policy violation
- `2`: invalid arguments, unreadable git/contract state, malformed/tampered evidence, or signature failure

---

## Read-Only MCP Server Capabilities (14 Tools)

Start CTXPROOF as a read-only stdio MCP server (`ctxproof mcp`):

| Tool | Purpose | Mutates Repo / Executes Shell |
|---|---|---|
| `ctxproof_check` | Run enabled rule checks across diff scope (`base`, `staged`, `format`) | No |
| `ctxproof_verify_contract` | Verify `.ctxproof-contract.toml` claims passively (`run_checks=False`) | No |
| `ctxproof_symbol_map` | Query indexed symbol definitions, signatures, and dependents | No |
| `ctxproof_optimize_context` | Pack token-budgeted findings, diff hunks, and symbol signatures (`--tokenizer`: `chars-per-4`, `code-aware`, `o200k_base`, `cl100k_base`, `p50k_base`, `auto`) with exact UTF-8 byte savings | No |
| `ctxproof_context_rot` | Detect stale paths, removed symbols, and contradictory instructions | No |
| `ctxproof_validate_instructions` | Audit CLAUDE.md, AGENTS.md, and agent rule files passively | No |
| `ctxproof_verify_nl_claims` | Extract and passively verify claims from prose task summaries | No |
| `ctxproof_impact` | Trace reverse import dependents, related tests, and docs | No |
| `ctxproof_evidence_status` | Validate manifest digest, worktree state binding, and signatures | No |
| `ctxproof_policy_status` | Validate external `--policy` compliance against repo config | No |
| `ctxproof_sandbox_status` | Inspect host sandbox & resource-bounding backend availability | No |
| `ctxproof_list_rules` | List all 29 catalog rules with severity and confidence | No |
| `ctxproof_explain_rule` | Explain rule summary, limitations, and remediation | No |
| `ctxproof_languages` | Return language analyzer capability levels and notes | No |

Note: If an external `--policy` is active via `ctxproof mcp --policy ../policy.toml`, CTXPROOF enforces policy boundaries on both `ctxproof_check` and `ctxproof_verify_contract`. Repository files are treated as untrusted data.

---

## Tool-Specific Guides & Templates

All ready-to-copy configs live under [`examples/agents/`](../examples/agents/).

### 1. Claude Code

- MCP config: [`examples/agents/claude-mcp.json`](../examples/agents/claude-mcp.json)
- Stop hook template: [`examples/agents/claude-hooks.json`](../examples/agents/claude-hooks.json)
- Instruction template: [`examples/agents/CLAUDE.ctxproof.md`](../examples/agents/CLAUDE.ctxproof.md)

Register the stdio MCP server in `.mcp.json` or Claude user config, and install the loop-safe passive `Stop` hook (`ctxproof hook install-claude --dry-run` to preview, `--apply` to write `.claude/settings.local.json`) so unverified completion claims block cleanly before handoff.

### 2. OpenAI Codex

- Instruction template: [`examples/agents/codex-AGENTS.ctxproof.md`](../examples/agents/codex-AGENTS.ctxproof.md)

Add CTXPROOF CLI verification commands to `AGENTS.md` so edits require `ctxproof check --non-interactive --format json` and `ctxproof agent verify` exit code `0` before handoff.

### 3. Cursor

- MCP config: [`examples/agents/cursor-mcp.json`](../examples/agents/cursor-mcp.json)
- Project rule: [`examples/agents/cursor-ctxproof.mdc`](../examples/agents/cursor-ctxproof.mdc)

Place `.cursor/mcp.json` and `.cursor/rules/ctxproof.mdc` inside your project configuration to bind read-only MCP checks cleanly.

### 4. GitHub Copilot

- Instruction template: [`examples/agents/copilot-instructions.ctxproof.md`](../examples/agents/copilot-instructions.ctxproof.md)

Copy into `.github/copilot-instructions.md` and pair with VS Code MCP (`"servers": {"ctxproof": ...}`) to keep suggestions verifiable against `.ctxproof-contract.toml`.

### 5. Gemini CLI

- Settings config: [`examples/agents/gemini-settings.json`](../examples/agents/gemini-settings.json)
- Context file: [`examples/agents/GEMINI.ctxproof.md`](../examples/agents/GEMINI.ctxproof.md)

Configure `mcpServers.ctxproof` in `.gemini/settings.json` and require passive verification via `ctxproof_verify_contract` before concluding a task.

### 6. Cline

- Rule template: [`examples/agents/clinerules.ctxproof.md`](../examples/agents/clinerules.ctxproof.md)

### 7. Roo Code

- MCP config: [`examples/agents/roocode-mcp.json`](../examples/agents/roocode-mcp.json)

### 8. Aider

- YAML config snippet: [`examples/agents/aider.conf.ctxproof.yml`](../examples/agents/aider.conf.ctxproof.yml)

---

## Handling Verification Failures

When `ctxproof check` or `ctxproof agent verify` returns non-zero:

1. Inspect `results` / `claims` in JSON output (`finding_explanations` includes per-finding remediation; `claims[*].remediation` states why a claim was `FAILED` or `INCONCLUSIVE`).
2. Never add rule suppressions (`[[ctxproof.suppress]]`) or empty/tautological assertions (`assert True`) to silence warnings — `TST002`, `TST003`, `TST004`, `AST003`, and trusted policy rules explicitly flag suppression/test weakening.
3. Never treat `unverified` (`INCONCLUSIVE` / `UNVERIFIABLE`) as `VERIFIED`; re-run with authorized external operator policy and structured JUnit/TAP test reports when verification requires test execution.
4. For CI annotations in GitHub Actions, pair `--format json` or `--format sarif` with `--annotations github` so inline PR annotations never corrupt machine-readable stdout.
