# Contributing to ctxproof

Thanks for taking the time to improve `ctxproof`. This document explains how the project is organized, how to run the checks locally, and what a good change looks like.

## Ground rules

- **Zero runtime dependencies.** Everything must work with the Python 3.11+ standard library and a local `git` executable. Pull requests that add third-party runtime imports will not be merged.
- **Offline and read-only.** No network calls, no telemetry, no repository code execution. `git` must be invoked with the hardened flags already used in `ctxproof/gitio.py`.
- **Deterministic output.** The same repository state must always produce the same findings, order, score, and rendered bytes. Do not introduce timestamps, random identifiers, or unordered iteration into output.
- **Secrets stay hidden.** Any rule that matches a credential must never echo the matched value in a finding, log line, or error message.
- **English only** in code, comments, documentation, commit messages, and release notes.

## Getting started

Requirements: Python 3.11 or newer and Git.

```bash
git clone https://github.com/kmm405sa-cyber/ctxproof.git
cd ctxproof

# Run the test suite (no installation required)
python -m unittest discover -s tests -t . -v

# Run the tool from source
python -m ctxproof check
python -m ctxproof rules
python -m ctxproof explain SP001
```

To verify the packaged entry point:

```bash
python -m pip install .
ctxproof --version
```

## Project layout

| Path | Purpose |
|---|---|
| `ctxproof/catalog.py` | Rule catalog: IDs, severities, titles, summaries, fixes |
| `ctxproof/gitio.py` | Read-only git integration and diff collection |
| `ctxproof/diffparse.py` | Unified diff parser |
| `ctxproof/context.py` | Lazy repository snapshot shared by rules |
| `ctxproof/rules/` | Rule implementations grouped by family |
| `ctxproof/model.py` | Data model, scoring, report |
| `ctxproof/render.py` | Text, JSON, Markdown, and SARIF renderers |
| `ctxproof/cli.py` | Command-line interface and exit codes |
| `tests/` | `unittest` suite |

## Making a change

1. Open an issue for anything larger than a small fix, so the design can be discussed first.
2. Keep the change focused. `ctxproof` checks its own pull requests with a 15-file / 400-line review budget for a reason.
3. Add or update tests. Rule changes need both a positive test (the rule fires) and negative tests (the rule stays silent for known safe patterns).
4. Update documentation in the same change: `README.md`, `ctxproof explain` output (through `catalog.py`), and `CHANGELOG.md` under an `Unreleased` heading when appropriate.
5. Run the full suite and a self-check before opening a pull request:

```bash
python -m unittest discover -s tests -t . -v
python -m ctxproof check --fail-on error
```

## Adding a rule

1. Add a `RuleDef` entry to `catalog.py` with a unique ID, severity, summary, and remediation. Use an existing prefix (`SP`, `DOC`, `TST`, `QLT`, `RSK`, `DEP`, `REPO`) or add a new family consistently.
2. Implement the check in the appropriate module under `ctxproof/rules/`, returning findings created with `make(...)`.
3. Register the rule ID and function in `_registry()` in `ctxproof/rules/__init__.py`.
4. Add tests in `tests/` covering severity, message, location, and the main false-positive cases.
5. Update the rule table in `README.md` and the rule reference in `docs/REPORT.md`.

Rules must derive their findings from the diff plus the repository snapshot. Commit messages, author identity, network lookups, and wall-clock time are not valid inputs.

## Reporting issues

- Use GitHub Issues for bugs and feature requests: <https://github.com/kmm405sa-cyber/ctxproof/issues>.
- Report security problems privately as described in [SECURITY.md](SECURITY.md).
- Include the `ctxproof --version`, your Python version, your operating system, and the command you ran. Reduce the reproduction to a tiny repository whenever possible.

## Code style

- Follow PEP 8 and the existing module conventions (type hints, `from __future__ import annotations`, small focused functions).
- Public functions and classes have short docstrings.
- Prefer plain standard-library constructs over clever abstractions.
- Keep messages actionable: state what was found and, where the catalog provides it, how to fix it.

## License

By contributing, you agree that your contributions are licensed under the MIT License in [LICENSE](LICENSE).
