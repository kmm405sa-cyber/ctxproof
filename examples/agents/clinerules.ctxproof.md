# Cline Project Rules for Independent Verification

- Before completing a task, run `ctxproof check --non-interactive --format json` or invoke the read-only `ctxproof_check` MCP tool.
- When `.ctxproof-contract.toml` exists, verify it using `ctxproof_verify_contract`.
- Treat any `SP001`/`SEC001`/`SEC002`/`AST001`/`QLT001` error or `POLICY_VIOLATION` as a strict blocker.
