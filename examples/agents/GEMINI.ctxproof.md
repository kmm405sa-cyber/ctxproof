# Verification Protocol for Gemini CLI

Use the read-only `ctxproof` MCP tools (`ctxproof_check`, `ctxproof_verify_contract`, `ctxproof_impact`, `ctxproof_policy_status`) or the CLI directly before reporting completion:

```bash
ctxproof check --non-interactive --format json --fail-on warning
ctxproof agent verify --contract .ctxproof-contract.toml --non-interactive --format json
```

Do not claim verification succeeded unless `exit_code == 0` and all required contract claims report `status == "verified"`.
