# Trusted Operator Policies

`.ctxproof.toml` and `.ctxproof-contract.toml` live inside the inspected
repository, which makes them **untrusted repository input** when reviewing work
from an AI coding agent or an external pull request. An external **trusted operator
policy** (`--policy PATH`) solves that trust boundary.

## Policy precedence guarantee

1. External `--policy PATH` must reside **outside** the inspected repository root.
   Passing a file inside the repository fails immediately with exit `2` (`PolicyError`).
2. When an active policy is loaded:
   - Repository `.ctxproof.toml` **cannot ignore** any rule in `policy.required_rules`.
   - Repository `.ctxproof.toml` **cannot suppress** (via config or baseline) any rule
     in `policy.forbidden_suppressions`.
   - Repository `.ctxproof.toml` **cannot relax** `fail_on`, `max_files`, or
     `max_lines` beyond the policy ceiling.
   - Repository `.ctxproof-contract.toml` `[execution]` metadata **never** grants
     command execution, sandbox bypasses, or allowlist exceptions.
   - Weakening attempts are blocked and recorded as `PolicyViolation` entries
     when `block_config_weakening = true` (default).

---

## Policy schema (`schema = 1`)

```toml
schema = 1

[policy]
id = "ci-production-gate"
description = "Strict policy for release branches"
fail_on = "warning"
required_rules = ["SP001", "SP002", "SEC001", "SEC002", "AST001"]
forbidden_suppressions = ["SP001", "SEC001"]
forbidden_findings = ["SP001"]
min_confidence = "medium"

allow_execution = false
allowed_commands = [["python", "-m", "unittest"]]
require_sandbox = false

require_signature = true
trust_store = "/etc/ctxproof/trust-store.json"
require_complete_coverage = true
require_fresh_evidence = true
require_structured_tests = true
min_tests = 1

allowed_paths = ["ctxproof/*", "tests/*", "docs/*"]
forbidden_paths = [".github/workflows/*", "secrets/*"]
max_files = 25
max_lines = 800
block_config_weakening = true
```

---

## CLI commands

### Check policy against config before scanning

```bash
ctxproof policy check --policy /etc/ctxproof/policy.toml
ctxproof policy check --policy /etc/ctxproof/policy.toml --format json
```

Exits `0` when the repository configuration does not weaken any policy rule or limit;
exits `1` when weakening attempts exist; exits `2` on invalid or in-repo policy files.

### Enforce policy across scan, agent verify, evidence verify, and MCP

```bash
ctxproof check --base origin/main --policy /etc/ctxproof/policy.toml
ctxproof agent verify --contract .ctxproof-contract.toml --policy /etc/ctxproof/policy.toml
ctxproof evidence verify --policy /etc/ctxproof/policy.toml
ctxproof mcp --policy /etc/ctxproof/policy.toml --trust-store /etc/ctxproof/trust-store.json
```

When any `PolicyViolation` triggers during `check`, `agent verify`, or
`evidence verify`, the command exits `1` (or `2` if manifest integrity/state fails)
and surfaces the violations clearly in text, JSON, Markdown, and HTML outputs.
