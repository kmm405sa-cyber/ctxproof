# Examples

Small, copyable integrations for ctxproof 2.0. Read the linked guides before
using them in a real repository.

| File | Purpose |
|---|---|
| [.ctxproof.toml](.ctxproof.toml) | Schema 2 configuration with excludes and a commented suppression |
| [agent-contract.toml](agent-contract.toml) | Minimal valid agent contract with deterministic repository claims |
| [agent-contract-with-checks.toml](agent-contract-with-checks.toml) | Contract with an opt-in `test_passes` command and a scan claim |
| [AGENTS.md](AGENTS.md) | Instruction template for coding agents working in an adopting repository |
| [github-actions.yml](github-actions.yml) | Pull request workflow using the composite action |
| [gitlab-ci.yml](gitlab-ci.yml) | Merge request job for GitLab CI |
| [pre-commit-config.yaml](pre-commit-config.yaml) | Local or remote pre-commit hook configuration |

See [Agent workflow](../docs/AGENT_WORKFLOW.md), [Evidence manifests](../docs/EVIDENCE.md),
[MCP server](../docs/MCP.md) and the [rule reference](../README.md#what-it-checks) for details.
