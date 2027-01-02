# Repository Verification Contract (AGENTS.md)

After making code or documentation edits in this repository:

- Run `ctxproof check --non-interactive --format json --fail-on warning` and require exit code `0`.
- Run `ctxproof agent verify --contract .ctxproof-contract.toml --non-interactive --format json` to confirm observable file, symbol, API, and doc claims.
- Only treat `verification_state == "VERIFIED"` (exit code `0`) as complete; never treat `INCONCLUSIVE`, `UNVERIFIABLE`, `FAILED`, or `POLICY_VIOLATION` as passing.
- Do not modify `.ctxproof.toml`, CI workflow permissions, or test assertions merely to pass gates.
