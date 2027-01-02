# Copilot Verification Instructions

When proposing or applying changes in this repository:

1. Ensure `ctxproof check --non-interactive --format json` finishes with exit code `0`.
2. Update matching documentation and relative Markdown links alongside CLI/API changes (`DOC001`-`DOC005`).
3. Ensure every modified testable module has meaningful unit assertions covering real behavior rather than constant comparisons (`TST004`) or skipped tests (`TST003`).
4. When a `.ctxproof-contract.toml` is present, verify every declared claim with `ctxproof agent verify --contract .ctxproof-contract.toml --format json`.
