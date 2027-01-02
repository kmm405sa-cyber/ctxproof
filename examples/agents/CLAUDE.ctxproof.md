# Verification Policy for Claude Code

Before declaring any task complete:

1. Run static verification on uncommitted changes:
   `ctxproof check --non-interactive --format json --fail-on warning`
2. Verify the active task contract without fabricating evidence:
   `ctxproof agent verify --contract .ctxproof-contract.toml --non-interactive --format json`
3. Resolve every finding (`SP*`, `SEC*`, `AST*`, `TST*`, `DOC*`, `QLT*`) rather than bypassing rules with empty catch handlers or trivial assertions (`assert True`).
4. Never edit external operator policy TOML files or private signing keys.
