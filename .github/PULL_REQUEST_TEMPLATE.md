## Summary

Describe what this change does and why. Link related issues.

## Type of change

- [ ] Bug fix
- [ ] New or updated rule
- [ ] CLI, configuration or output contract change
- [ ] Agent verification or evidence manifest change
- [ ] MCP server change
- [ ] Documentation or governance
- [ ] Packaging or CI

## Verification

- [ ] `python -m unittest discover -s tests -t . -v` passes locally.
- [ ] `python -m ctxproof check --fail-on error --color never` passes for this change (or findings are explained below).
- [ ] New or changed behavior has tests, including negative cases.
- [ ] Documentation, `CHANGELOG.md` and JSON schemas are updated where contracts changed.
- [ ] No secrets, private data, generated build artifacts or unrelated files are included.

## Security and compatibility

Describe any effect on trust boundaries, `--run-checks` execution, symlink/path handling, git invocation, output sanitization, network use or backward compatibility. Write `None` if there is no security or compatibility impact.

## Notes for reviewers

Call out tricky cases, follow-up work or intentionally deferred items.
