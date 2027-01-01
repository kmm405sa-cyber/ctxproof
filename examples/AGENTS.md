# Agent instructions template for a repository using ctxproof

Copy this section into your repository's `AGENTS.md` or equivalent agent guide.
Replace placeholders before use. Agent statements are not evidence; only
deterministic checks and current-state manifests count.

## Before you start

- Read the task and identify which files should change.
- Do not edit `.ctxproof/evidence.json` or baseline files by hand.
- Do not weaken `.ctxproof.toml`, tests, or rules to make a check pass. Fix the code or document a reviewed suppression with a reason and expiry.

## When you finish a task

1. Run the repository's tests and the offline verification scan:

   ```bash
   python -m ctxproof check --fail-on error --color never
   ```

2. Write a task contract at `.ctxproof-contract.toml` using `ctxproof agent template` as a starting point. Every required claim must be checkable. Supported claim kinds are `file_changed`, `file_exists`, `symbol_defined`, `test_passes`, `docs_updated` and `no_findings`.
3. Verify the contract without executing commands first:

   ```bash
   ctxproof agent verify --contract .ctxproof-contract.toml --format json
   ```

4. Only for a trusted contract you wrote yourself, permit declared checks to run:

   ```bash
   ctxproof agent verify --contract .ctxproof-contract.toml --run-checks
   ```

   `--run-checks` executes commands from the contract with your privileges, without a sandbox. Command output is discarded from ctxproof output; do not rely on it for diagnostics.
5. Create and verify state-bound evidence for handoff:

   ```bash
   ctxproof evidence create --run-checks
   ctxproof evidence verify
   ```

6. Report the exact verdict (`verified`, `failed` or `unverified`), the contract path and the manifest digest. If a claim is refuted or unverified, say so and explain what remains. Do not claim success from a manifest that is stale or invalid.

## Rules for honest reporting

- Never state that tests pass unless the `test_passes` claim was actually executed and verified.
- Never commit real credentials, tokens or private keys, even in fixtures. Use synthetic values.
- If you change files after creating evidence, the evidence is stale; re-run `evidence create` and `evidence verify`.
- Do not claim coverage for languages or analyses that ctxproof documents as line-pattern only.
