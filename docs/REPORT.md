# ctxproof — Engineering Report

**Offline, context-aware verification for code changes**

| | |
|---|---|
| Version | 1.0.0 |
| Date | January 2027 |
| License | MIT |
| Runtime | Python 3.11+ and Git, zero third-party dependencies |

---

## Contents

1. [Executive summary](#1-executive-summary)
2. [Problem analysis](#2-problem-analysis)
3. [System design](#3-system-design)
4. [Rule reference](#4-rule-reference)
5. [Scoring and exit semantics](#5-scoring-and-exit-semantics)
6. [Output contracts](#6-output-contracts)
7. [Security and privacy model](#7-security-and-privacy-model)
8. [Validation](#8-validation)
9. [Limitations](#9-limitations)
10. [Relationship to adjacent tooling](#10-relationship-to-adjacent-tooling)
11. [Roadmap](#11-roadmap)
12. [References](#12-references)
- [Appendix A: Rule catalog](#appendix-a-rule-catalog)
- [Appendix B: Exit codes](#appendix-b-exit-codes)

---

## 1. Executive summary

Code review is no longer limited by how fast code can be written. It is limited by how fast a change can be **verified against its context**: the documentation that describes it, the tests that should cover it, the secrets that must not ship with it, and the repository conventions it is expected to respect.

`ctxproof` is a command-line gate that reads a git diff, inspects the repository around it, and reports where the change and the codebase disagree. It is built around five properties:

- **Offline and read-only.** No network access, no telemetry, no account, and no execution of repository code.
- **Zero runtime dependencies.** The Python standard library plus a local `git` executable. Python 3.11+ is required for `tomllib`.
- **Context-aware.** Rules combine the diff with the repository snapshot: existing files, documentation, defined symbols, test layout, and code references.
- **Deterministic.** The same repository state always produces the same findings, order, score, and bytes of output.
- **CI-native.** One score, one exit code, and four output formats (`text`, `json`, `markdown`, `sarif`).

Version 1.0.0 ships 16 rules across 7 families: secrets and sensitive files, documentation drift, missing tests, code hygiene, change risk, dependency-manifest drift, and repository hygiene. It is validated by 113 `unittest` tests running against disposable real git repositories and a packaged-install smoke test in an isolated environment; the repository also ships a CI workflow with a five-runner test matrix and a packaging job.

---

## 2. Problem analysis

### 2.1 What the evidence says

The case for a change-level verification gate rests on a consistent pattern across independent industry surveys and platform data:

| Source | Finding | Implication for this project |
|---|---|---|
| [Stack Overflow 2025](https://survey.stackoverflow.co/2025/ai) (49,000+ responses, 177 countries) | **84%** of respondents use or plan to use AI tools in their workflow. **66%** cite solutions that are *"almost right, but not quite"*; **45.2%** say debugging AI-generated code is more time-consuming. **46%** distrust the accuracy of AI output versus **33%** who trust it. | Output is plentiful but needs verification. Review attention should be directed at concrete, checkable facts first. |
| [Stack Overflow 2026](https://survey.stackoverflow.co/2026/ai) (30,903 responses, 169 countries) | **73%** of respondents use coding assistants or agents daily. **48%** trust AI when they can easily validate the answers; only **16%** extend that trust to most tasks beyond important work decisions. | Trust is conditional on *easy validation*. Fast, local, legible checks lower the cost of validating. |
| [Stack Overflow 2026 — Knowledge](https://survey.stackoverflow.co/2026/knowledge) | **93%** say the source of an answer is at least somewhat important when deciding whether to trust it. The context ranked most important is project goals (**85%**), followed by code and technical documentation (**73%**). | Context is the scarce input. Documentation that drifts from code silently poisons both human and automated reasoning. |
| [DORA 2025](https://dora.dev/research/2025/dora-report/) | AI's primary role is as an **amplifier**, magnifying an organization's existing strengths and weaknesses. | Adding more code generation without adding verification capacity magnifies existing process gaps. |
| [GitHub Octoverse 2025](https://github.blog/news-insights/octoverse/octoverse-a-new-developer-joins-github-every-second-as-ai-leads-typescript-to-1/) | **180M+** developers; **36M** joined in a year. Pull requests created rose **20.4%** (47.5M vs 39.5M) while comments on commits fell **27%**. Dependabot alerts run at **3–4M per month** against roughly **1M** merges. **151k+** repositories were flagged for broken access control (**+172%** year over year). About **63%** of public repositories include a README. | Review bandwidth is not growing with change volume. Hygiene gaps are measurable at platform scale, including basics such as a missing README. |
| [GitGuardian 2026](https://www.gitguardian.com/state-of-secrets-sprawl-report-2026) | **28,649,024** new secrets were detected in public GitHub commits in 2025, up **34%** year over year. Commits co-authored by Claude Code leaked secrets at roughly **2×** the baseline. | Secret exposure is growing alongside code volume and needs a check at the earliest, cheapest point: before merge. |

These are observational industry signals, not a controlled study of `ctxproof`'s impact. They are used here to justify the problem shape, not to promise a measured outcome.

### 2.2 The verification gap in concrete terms

Most defects that `ctxproof` targets are not syntax errors. They are **consistency failures between a change and its surroundings**:

1. **A credential enters the diff.** A live key is pasted into a config module, an `.env` file is committed, or an opaque high-entropy literal is assigned to a key-like variable.
2. **Documentation stops being true.** A function is renamed but the docs still mention the old name; a CLI flag is removed but the manual still advertises it; a guide moves and inbound links break; a new source module ships without any documentation update.
3. **Tests do not follow the code.** A new module has no matching test file, or a test file is deleted or renamed into a non-test path.
4. **Review hygiene slips.** Conflict markers, TODO/FIXME stubs, debugger statements, or an oversized diff reach review.
5. **Dependency updates lose their paper trail.** A lockfile changes without its manifest.
6. **The repository lacks a baseline.** There is no root README at all.

Each of these is mechanically checkable from two inputs that are already local: the diff and the repository tree. Yet they are typically spread across separate tools — or not checked at all — because each specialist tool has its own installation, configuration, and execution model.

### 2.3 Requirements derived from the problem

| Requirement | Design consequence |
|---|---|
| Verification must be cheap enough to run on every change | Runs directly on a git diff; no build, no test execution, no service |
| It must work in restricted and air-gapped environments | Offline; zero runtime dependencies; no account or token |
| It must be trustworthy in CI | Deterministic ordering and output; explicit exit codes; strict config validation |
| It must not become its own attack surface | Read-only git usage; hardened git flags; no repository code execution; bounded file reads |
| It must respect the sensitivity of secrets | Matched credential values are never echoed in any output |
| It must be useful to both humans and machines | Four formats: terminal text, JSON, Markdown, SARIF 2.1.0 |
| It must be honest about heuristics | Every rule documented; configurable ignore, exclude, and risk limits; limitations stated |

---

## 3. System design

### 3.1 Architecture

![ctxproof architecture: git diff sources feed a parser, context-aware rule engine, report builder, and four outputs](../assets/architecture.png)

The pipeline has five stages:

1. **Collect** (`gitio.py`) — runs read-only git commands for the selected mode and captures a unified diff plus untracked files where applicable.
2. **Parse** (`diffparse.py`) — converts `git diff --unified=0` output into file changes with status, rename information, binary flags, and line-numbered added and removed lines.
3. **Build context** (`context.py`, `config.py`, `paths.py`) — lists repository files through git, loads configuration, and provides lazy, cached, bounded access to file contents.
4. **Verify** (`rules/`) — each rule combines the change set with repository context and emits findings through a single registry.
5. **Report** (`model.py`, `render.py`, `cli.py`) — findings are filtered, deduplicated, sorted, scored, and rendered into one of four formats; the CLI maps the result to an exit code.

The rule catalog (`catalog.py`) is the single source of truth for rule IDs, titles, severities, summaries, and fix guidance. The `rules` command, the `explain` command, and SARIF rule descriptors are all generated from it, so documentation and output cannot silently diverge.

### 3.2 Change collection and diff modes

| Mode | Command flag | Reference point | Untracked files | Typical use |
|---|---|---|---|---|
| Working tree (default) | — | `HEAD` → working tree | Included | Local self-check before committing |
| Staged | `--staged` | `HEAD` → index | Excluded | Pre-commit hook |
| Base | `--base REF` | merge-base(`REF`, `HEAD`) → working tree | Included | Feature branch and pull request checks |
| Range | `--range SPEC` | Passed directly to `git diff` | Excluded | Release ranges such as `v1.2.0..HEAD` |

Implementation notes:

- **Unborn repositories are supported.** When `HEAD` does not exist, working-tree and staged diffs are taken against git's empty tree object, computed with `git hash-object -t tree --stdin`.
- **Base mode requires history.** `--base` verifies that `REF` resolves to a commit, that `HEAD` exists, and that the two share a merge-base; otherwise the run exits with code `2` and an explanatory message.
- **Untracked files are first-class changes.** In working-tree and base mode they are enumerated with `git ls-files --others --exclude-standard -z`, so files ignored by `.gitignore` are not picked up. Files larger than 2 MiB, or containing a NUL byte in the first 8000 bytes, are recorded as binary additions and are not decoded.
- **Excludes are applied early.** Paths matching configured `exclude` globs are removed before rules run, and findings for excluded files are filtered out again as a second guard.
- **Hardened git invocation.** Every diff runs through:

  ```text
  git -c core.quotepath=false diff --no-color --no-ext-diff --no-textconv \
      --unified=0 --find-renames --src-prefix=a/ --dst-prefix=b/
  ```

  `--no-ext-diff` and `--no-textconv` prevent repository-configured external diff drivers and textconv filters from running. `-c core.quotepath=false` avoids unnecessary path quoting while the parser still handles C-quoted paths for repositories that force it.
- **Line-level accuracy from zero context.** `--unified=0` yields only added and removed lines, each tagged with its line number on the appropriate side of the diff. Rules that need to inspect the resulting file read it from the working tree, bounded and cached.

### 3.3 Diff parser

`diffparse.py` is independent of git so it can be unit-tested with fixtures. It handles:

- standard file headers (`diff --git`, `---`, `+++`), including paths containing spaces;
- C-quoted paths with the common escapes and octal byte sequences, decoded as bytes before UTF-8 replacement — matching how git encodes non-ASCII paths;
- file status: added, deleted, modified, renamed (with `old_path` and similarity), and copies treated as additions;
- binary markers (`Binary files ... differ`, `GIT binary patch`);
- multiple hunks with per-side line counters;
- content lines that themselves look like headers (for example an added line beginning with `++ `).

### 3.4 Repository context

Rules share a single `Context` object that exposes the change set and a lazily built repository snapshot:

- **Repository files** come from `git ls-files -z --cached --others --exclude-standard`, deduplicated and filtered to paths that currently exist on disk. This includes untracked, non-ignored files so that new test files or documentation count immediately.
- **Case-exact path existence** is evaluated against that file set and a derived directory set. On case-insensitive filesystems this reproduces GitHub's behavior: `docs/guide.md` does not resolve when the repository contains `Docs/Guide.md`.
- **File text** is read on demand, cached per path, limited to 2 MiB, and skipped when a NUL byte appears in the first 8000 bytes. UTF-8 decoding uses replacement characters so arbitrary text cannot crash analysis.
- **Documentation drift scans** (`DOC002`, `DOC004`, `DOC005`) exclude historical documents by filename prefix: `CHANGELOG`, `CHANGES`, `HISTORY`, `NEWS`, `RELEASE`, `MIGRATION`, `UPGRADING`, and `BREAKING`. These files are expected to mention removed symbols, flags, and paths.
- **Path classification** (`paths.py`) recognizes 4 documentation extensions (`.md`, `.markdown`, `.mdx`, `.rst`), 32 source-code extensions, test locations (`test`, `tests`, `__tests__`, `spec`, `specs` directories and common naming patterns), and package plumbing modules such as `__init__.py` and `__main__.py`.

### 3.5 Rule engine

- Each rule is a function `Context -> list[Finding]` registered in a deterministic order.
- Ignored rule IDs are skipped before any work is done.
- Findings with a file location are filtered against `exclude`; repository-level findings are kept.
- Duplicate findings are removed while preserving order; the remainder is sorted by severity (highest first), rule ID, file, line, and message.
- Findings are immutable values carrying only rule ID, message, file, and line. Titles, severities, categories, and fix guidance are resolved from the catalog at render time.

---

## 4. Rule reference

Sixteen rules are grouped into seven families. Each entry below states what is detected and which noise controls are applied.

### 4.1 Security and secrets

**SP001 — Hardcoded secret in added line (error).**
Scans every added line in every changed text file. Two layers:

- *Known credential formats*: AWS access key IDs, GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, fine-grained `github_pat_`), Slack tokens, Stripe live secret and restricted keys, Google API keys, OpenAI-style keys, npm tokens, PyPI tokens, Hugging Face tokens, SendGrid keys, JSON Web Tokens, and PEM private-key headers.
- *Secret-like assignments*: typed assignments (for example TypeScript declarations), quoted assignments (JSON, Python, YAML-like), and dotenv-style `NAME=value` lines. The identifier must contain a secret hint such as `api_key`, `secret`, `token`, `password`, `credential`, `private_key`, or `access_key`.

Noise controls: values shorter than 8 characters; placeholder words (`changeme`, `password`, `example`, `none`, …); repeated characters; template syntax (`<...>`, `${...}`, `{{ ... }}`, `%(...)`); environment lookups (`process.env`, `os.environ`, `os.getenv`); shell punctuation in dotenv values; and sample markers (`EXAMPLE`, `FAKE`, `DUMMY`, `PLACEHOLDER`, `REDACTED`, `XXXX`) for known formats (which is why AWS's documented `AKIAIOSFODNN7EXAMPLE` key is not reported). **The matched value is never included in the finding.**

**SP002 — Sensitive file changed (error).**
Flags non-deletion changes to `.env` and `.env.*` files (except template names such as `.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `.env.defaults`, and `.env.schema`), private key files (`id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `id_xmss`), keystore and certificate-container extensions (`.key`, `.p12`, `.pfx`, `.jks`, `.keystore`, `.kdbx`), credential stores (`.netrc`, `.pypirc`, `.htpasswd`, `.pgpass`, `credentials.json`), and `.aws/credentials`. File contents are never read by this rule, and deleting a sensitive file is not flagged.

**SP003 — High-entropy secret-like value (warning).**
Finds quoted literals of 24+ characters assigned to names containing secret-related words (including `signing_key`, `encryption_key`, `passphrase`, `master_key`, `hmac_key`, and `salt`, which SP001 does not cover) and computes Shannon entropy. Values at or above 4.2 bits per character are reported. Excludes documentation and test files, placeholder-like values, path- or URL-like values, and lines already flagged by SP001. The value is never echoed; the message includes only the identifier and rounded entropy.

### 4.2 Documentation and context

**DOC001 — Broken relative Markdown link (error).**
For changed Markdown files (`.md`, `.mdx`, `.markdown`; `.rst` files are skipped), extracts inline links, images, and reference-style link definitions outside fenced code blocks and inline code spans. External schemes, fragment-only links, root-absolute paths, and templated targets are ignored. Relative targets are stripped of anchors and queries, percent-decoded, resolved against the document's directory, and checked for case-exact existence. Links that escape the repository are reported as broken. Each line and message pair is reported once.

**DOC002 — Docs reference removed symbol (warning).**
Collects definition lines (functions, classes, types, interfaces, enums, traits, and similar declarations) removed by the change across 18 source suffixes, including Python, JavaScript/TypeScript, Go, Java, Kotlin, C#, Ruby, PHP, Rust, Swift, and Scala. Short names, common entry points (`main`, `init`, `call`, `test`, `setup`, `teardown`), and dunder names are ignored. A candidate is considered removed only if no remaining non-test code file in the repository still defines it. Non-historical documentation is then scanned for whole-word mentions; each removed symbol is reported at its first mention per document.

**DOC003 — Code changed without documentation update (info).**
When at least one non-test source file changed and no documentation file was added, changed, or deleted, one repository-level informational finding lists up to three affected source paths. Advisory by design.

**DOC004 — Removed CLI flag still in docs (warning).**
Extracts `--flag-name` tokens from removed code lines. A flag is considered removed only if it no longer appears in any remaining repository code file (matched with boundaries, so `--verbose` does not match inside `--verbose-extra`). Remaining docs are then scanned for the flag; each flagged flag is reported at its first mention per document.

**DOC005 — Deleted file still linked from docs (warning).**
For files deleted by the change and old paths of renamed files, scans documentation files that are **not** part of the change for relative links resolving to those paths. Changed documentation is already covered by DOC001.

### 4.3 Tests

**TST001 — Source changed without matching test (warning).**
Applies to changed source modules in Python, JavaScript/TypeScript, Go, Ruby, PHP, Java, Kotlin, and C#. It skips test files, package plumbing (`__init__.py`, `__main__.py`), examples and documentation directories, common entry points (`main.py`, `app.py`, `manage.py`, `wsgi.py`, `asgi.py`, `setup.py`, `conftest.py`, `index.ts`, …), and generated or config-like JavaScript files (`.d.ts`, `.config.`, `.stories.`, `.min.`).

A matching test exists when the repository contains a file with a conventional name for the stem: `test_<stem>.py` or `<stem>_test.py`; `<stem>.test|spec|tests.<ext>` or `<stem>_test.<ext>` for the JS/TS family; `<stem>_test.rb`, `<stem>_spec.rb`, `test_<stem>.rb`; `<stem>test.php` or `test<stem>.php`; Java, Kotlin, and C# `<Stem>Test`/`<Stem>Tests` forms. Two extra rules cover common layouts: Go requires `<stem>_test.go` in the same directory (architecture and OS suffixes are stripped first), and a JS/TS source matches when a file under a test path has the same basename. JS/TS stems containing dots also try the first segment, so `orders.service.ts` can be covered by `orders.spec.ts`.

**TST002 — Test file deleted (warning).**
Flags deleted test files and test files renamed to non-test paths, so dropped coverage is an explicit, visible decision.

### 4.4 Code hygiene

**QLT001 — Merge conflict marker added (error).**
Flags added lines beginning with `<<<<<<<` or `>>>>>>>` and, outside documentation files, `=======`. Documentation files skip the middle marker so Markdown setext headings are not reported.

**QLT002 — Placeholder or TODO marker added (warning).**
Flags added lines in non-test code files containing the uppercase markers `TODO`, `FIXME`, `HACK`, or `XXX`, and unimplemented stubs (`NotImplementedError`, `NotImplementedException`, `todo!(`, `unimplemented!(`). Markers are case-sensitive to reduce noise from prose; one finding is emitted per line.

**QLT003 — Debug statement added (warning).**
Flags added debug statements in code files: `pdb.set_trace()`, whole-line `breakpoint()`, `import pdb` / `from pdb import`, `ipdb`/`pudb`/`web_pdb` breakpoints and imports, whole-line `debugger` (JavaScript/TypeScript), `Debugger.Break()`, `binding.pry` / `binding.irb`, and `xdebug_break()`. Ordinary output such as `print(...)` or `console.log(...)` is not flagged.

### 4.5 Change risk

**RSK001 — Large change (warning).**
Emits one repository-level warning when the change touches more files than `max_files` (default 15) or changes more lines than `max_lines` (default 400, counting added plus removed lines across text files). Binary files count as files only. Both limits are configurable in `.ctxproof.toml`.

### 4.6 Dependencies

**DEP001 — Lockfile changed without manifest (info).**
Notes when a lockfile is added or modified without its manifest in the same change. It recognizes 25 lockfile names: 24 manifest mappings, including `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`/`bun.lockb` → `package.json`; `cargo.lock` → `cargo.toml`; `poetry.lock`, `uv.lock`, `pdm.lock` → `pyproject.toml`; `pipfile.lock` → `pipfile`; `go.sum` → `go.mod`; `gemfile.lock` → `gemfile`; `composer.lock` → `composer.json`; `gradle.lockfile` → `build.gradle`/`build.gradle.kts`; `pubspec.lock` → `pubspec.yaml`; `podfile.lock` → `podfile`; `cartfile.resolved` → `cartfile`; `package.resolved` → `package.swift`; `flake.lock` → `flake.nix`; `mix.lock` → `mix.exs`; `conan.lock` → `conanfile.txt`/`conanfile.py`; `deno.lock` → `deno.json`/`deno.jsonc`; `paket.lock` → `paket.dependencies`; plus NuGet `packages.lock.json`, which requires a `.csproj` in the same directory. Deleted lockfiles are not flagged.

### 4.7 Repository

**REPO001 — README missing (warning).**
Reports a repository-level warning when the root contains no README in any common spelling or extension (`README`, `.md`, `.rst`, `.txt`, `.adoc`, `.markdown`, case-insensitive).

---

## 5. Scoring and exit semantics

Every run produces a deterministic score from 0 to 100:

```text
score = max(0, 100 − 15 × errors − 5 × warnings − 1 × infos)
```

| Score | Grade |
|---|---|
| 90–100 | A |
| 80–89 | B |
| 70–79 | C |
| 60–69 | D |
| 0–59 | F |

The score is **informational**. Pass or fail is decided only by the failure threshold:

| `--fail-on` | Fails when the report contains at least one… |
|---|---|
| `error` (default) | error |
| `warning` | warning or error |
| `info` | info, warning, or error |
| `never` | never — the run passes as long as the scan succeeded |

This separation is deliberate. A change with two warnings scores 90 (A) under the default threshold and still passes; a team that wants warnings to block merges can opt in with `--fail-on warning` without changing how findings are ranked. The `--fail-on never` mode exists for reporting jobs that want a report artifact regardless of findings.

Exit codes:

| Code | Meaning |
|---|---|
| `0` | Scan completed and no finding met the threshold (also `--help`, `--version`, `rules`, `explain`, `init` success) |
| `1` | Scan completed and at least one finding met the threshold |
| `2` | Usage, git, or configuration error (not a git repository, invalid ref or range, missing or invalid config, unknown rule ID, unwritable output path) |

---

## 6. Output contracts

### 6.1 Text

The terminal report includes a header, repository and diff metadata, change counts, findings grouped as blocks (severity badge, rule ID, title, location, message, fix), and a summary with counts, score, grade, result, and threshold. ANSI color is applied only to `text` output when enabled:

- `--color auto` (default): color only when stdout is a TTY, `NO_COLOR` is unset, and `TERM` is not `dumb`;
- `--color always` / `--color never` / `--no-color`: explicit overrides;
- color is always disabled for non-text formats and whenever `--output` is used.

### 6.2 JSON

A stable document with `schema: 1`:

```json
{
  "tool": "ctxproof",
  "version": "1.0.0",
  "schema": 1,
  "repository": "acme-orders",
  "diff": { "mode": "worktree", "label": "working tree vs HEAD" },
  "summary": {
    "files": 3,
    "added": 8,
    "removed": 1,
    "errors": 2,
    "warnings": 2,
    "infos": 0,
    "score": 60,
    "grade": "D",
    "fail_on": "error",
    "result": "fail"
  },
  "findings": [
    {
      "rule": "SP001",
      "severity": "error",
      "category": "security",
      "title": "Hardcoded secret in added line",
      "file": "src/config.py",
      "line": 4,
      "message": "possible Stripe secret key added (value hidden)",
      "fix": "Remove the credential from the change and load it from the environment or a secret manager."
    }
  ]
}
```

Repository-level findings have `"file": null` and `"line": null`. Findings are already sorted in output order. Keys and ordering are deterministic; `ensure_ascii=False` preserves UTF-8 paths and messages.

### 6.3 Markdown

A report designed for pull request comments and `$GITHUB_STEP_SUMMARY`: a result header, a metrics table, and one section per finding with severity, category, location, detail, and fix. Pipe characters in messages are escaped for table safety. No ANSI sequences are emitted.

### 6.4 SARIF

SARIF 2.1.0 output for code-scanning dashboards and security tooling:

- `$schema` is `https://json.schemastore.org/sarif-2.1.0.json` and `version` is `2.1.0`.
- The driver `ctxproof` publishes all 16 rule descriptors ordered by rule ID, each with `id`, descriptions, help text, default configuration level (`error`, `warning`, or `info` mapped to `note`), and properties for category and severity.
- Each result includes `ruleId`, `ruleIndex` matching the descriptor array, a message, and properties with the original severity, category, and fix.
- File findings carry a physical location with a percent-encoded relative URI (`/` kept safe) and a `startLine` region when a line is known. Repository-level findings have no `locations` array.
- `run.properties` records repository, diff mode and label, score, grade, fail threshold, and result.

### 6.5 Determinism and secret safety across formats

No renderer emits timestamps, random IDs, hostnames, absolute paths, or environment details. Secret findings carry only a label or identifier and a generic message; the tests assert that matched values never appear in any of the four renderers.

---

## 7. Security and privacy model

`ctxproof` inspects repositories it did not write, so its own attack surface is part of the design.

| Concern | Control |
|---|---|
| Malicious repository content | Files are treated strictly as data. Nothing from the inspected repository is imported, sourced, compiled, or executed — including Python modules, `ctxproof` configuration hooks, git hooks, and build scripts. |
| Hostile git configuration | Diffs run with `--no-ext-diff` and `--no-textconv`, disabling repository-configured external diff drivers and textconv filters. `git diff` does not run hooks. |
| Path traversal through documentation | Relative Markdown links are resolved with POSIX path normalization; targets that escape the repository root are reported as broken and never opened. |
| Resource exhaustion through large files | Repository text reads are capped at 2 MiB; files larger than 2 MiB and files with NUL bytes in the first 8000 bytes are skipped for analysis. Untracked files over the cap are recorded as binary changes without being read. |
| Binary and non-UTF-8 content | Decoding uses UTF-8 with replacement characters; binary diff blocks are parsed as metadata, not content. |
| Secret disclosure through output | `SP001` and `SP003` never echo matched values or surrounding line content. `SP002` never reads file contents. Reports can therefore be attached to pull requests or CI logs with the same care as any metadata about file names. |
| Supply chain | Zero runtime dependencies: only the Python standard library. The build uses `setuptools>=77`; there is no transpiler, bundler, or plugin ecosystem to audit at runtime. |
| Network exfiltration | No HTTP or socket usage anywhere in the package. Output is written only to stdout/stderr or the explicit `--output` path. |
| Configuration tampering | `.ctxproof.toml` is parsed with `tomllib`; unknown keys, non-string list entries, non-positive integers (including booleans), unknown rule IDs, and malformed files are rejected with exit code `2`. |
| Accidental repository writes | The only write paths are the `--output` file and the `.ctxproof.toml` created by `ctxproof init` (which refuses to overwrite unless `--force` is given). |
| Command-line robustness | `--staged`, `--base`, and `--range` are mutually exclusive; refs and ranges are validated; symlinked paths and missing directories produce code `2` errors rather than tracebacks. |

**Trust boundary.** `ctxproof` assumes the local Python interpreter and the `git` executable on `PATH` are trusted. It assumes the inspected repository, its configuration, and its file contents are untrusted. Its findings describe repository state at scan time; they are not a proof of safety.

---

## 8. Validation

### 8.1 Test suite

The suite uses only `unittest` and the standard library: **113 tests** in seven modules, run with:

```bash
python -m unittest discover -s tests -t . -v
```

| Module | Tests | Focus |
|---|---|---|
| `test_diffparse.py` | 15 | Unified diff parsing: statuses, renames, copies, binary blocks, C-quoted and octal paths, paths with spaces, hunk edge cases, header-like content lines |
| `test_config.py` | 10 | Defaults, explicit config paths, strict TOML validation, ignore normalization, exclude normalization, positive-integer checks |
| `test_security_rules.py` | 12 | `SP001`–`SP003` detection, placeholder and sample exemptions, env indirection, secret redaction across all four renderers, deleted sensitive files |
| `test_documentation_rules.py` | 15 | `DOC001`–`DOC005`: link parsing, fenced code and inline code, case-exact paths, escaping links, removed symbols, docs updated, flags, deleted and renamed files, historical docs |
| `test_structure_rules.py` | 22 | `TST001`/`TST002` naming conventions across languages, `QLT001`–`QLT003`, `RSK001` limits, `DEP001` mappings, `REPO001` variants |
| `test_render.py` | 11 | Scoring weights and floor, grade boundaries, fail thresholds, sort order, text/JSON/Markdown/SARIF contracts |
| `test_cli.py` | 28 | End-to-end runs against real temporary git repositories: all four diff modes, unborn `HEAD`, staged-only, untracked files, binary files, exit codes, output files, config discovery, error paths, subprocess entry point |

Test design choices:

- **Real git, no mocks.** Rule and CLI tests create disposable repositories with an initial commit and run real `git` commands for edits, staging, deletions, renames, and branches. This exercises the actual git output formats rather than assumed ones.
- **In-process CLI invocation.** Tests call `cli.main([...])`, capturing stdout and stderr, so the suite is fast while still validating exit codes; one subprocess test covers the `python -m ctxproof` entry point.
- **Secret hygiene in fixtures.** Detection tests construct fake keys from fragments so the test files themselves can be scanned by `ctxproof` without tripping `SP001`.

### 8.2 Continuous integration workflow

`.github/workflows/ci.yml` is included for GitHub Actions and defines:

- a five-runner test matrix for the full `unittest` suite: Ubuntu with Python 3.11, 3.12, and 3.13, plus Windows and macOS with Python 3.12;
- a self-check on pull requests: `python -m ctxproof check --base origin/<base> --fail-on error --color never`;
- a packaging job that runs `pip install .` and exercises the installed `ctxproof` entry point (`--version`, `rules`, `explain SP001`, `check`).

Dogfooding with `--fail-on error` rather than a stricter threshold is intentional: the rule definitions, catalog, and tests necessarily contain the marker literals and synthetic patterns they detect, which produce advisory findings when those files change.

### 8.3 Verification during development

- The full `unittest` suite (113 tests) passed on Windows with Python 3.11.1.
- A realistic sample repository ("acme-orders") with a broken documentation link, a Stripe live key, a TODO marker, and a new source module without a test produced the expected four findings and a score of 60/100 (grade D), as shown in the [demo image](../assets/demo.png) and described in the README.
- The packaged CLI was installed with pip into an isolated virtual environment and smoke-tested for version, catalog, explanation, and check commands.
- All relative Markdown links and images in this repository were checked with `ctxproof check` itself.

---

## 9. Limitations

`ctxproof` is a deterministic heuristic gate, not a compiler, test runner, or formal verifier.

- **Secret detection is pattern and entropy based.** It catches common credential formats and simple assignments in added lines. It does not scan git history, cannot detect credentials split across lines or assembled at runtime, and does not perform data-flow analysis. It complements full-history secret scanners; it does not replace them. Because `SP001` scans every added line in every text file, documentation or test fixtures containing realistic fake credentials should use sample markers or fragment the value.
- **Code understanding is line-oriented.** Symbol and flag extraction uses per-language regular expressions on removed lines. Definitions inside multi-line constructs, decorators, macros, or unusual formatting may be missed. A definition keyword inside a string or comment can be misread as a definition (reducing or, rarely, changing findings). `DOC002` covers 18 source suffixes; other languages are ignored for symbol extraction.
- **Test mapping is naming based.** It does not run tests and cannot know whether a test actually exercises a change. Custom layouts require matching names or an `ignore` entry. Entry-point files such as `index.ts`, `main.py`, and `app.py` are deliberately skipped, so logic placed directly in them is not checked by `TST001`.
- **Documentation checks are scoped.** `DOC001` validates relative Markdown links and images only (not reStructuredText links, HTML `src`/`href` attributes, or heading anchors). Link targets that rely on runtime templating or VitePress/Docusaurus-specific resolution may need an exclude or ignore entry.
- **Historical documents are excluded by filename prefix.** Changelogs, migration guides, release notes, and similar files are skipped by `DOC002`, `DOC004`, and `DOC005`. A historical document with an unusual name may produce stale-reference findings; rename it or exclude it.
- **Dependency matching uses manifest basenames.** `DEP001` does not verify that a manifest and lockfile belong to the same package directory (except NuGet's same-directory rule). Monorepos with several manifests may therefore see fewer findings than expected.
- **Only the current diff is checked.** There is no baseline file or per-line suppression in 1.0.0; existing debt is handled with `ignore` and `exclude` or by running on a change range.
- **No explicit diff-size cap.** Very large diffs are processed in memory; git itself and the 2 MiB per-file text cap bound the work, but an enormous number of changed files is not rejected or streamed.
- **Platform behavior.** Case-exact link resolution uses the file list reported by git, so results match what is committed rather than the quirks of a case-insensitive filesystem. Tests are written for Python 3.11+ and rely on `subprocess` and `tomllib`.
- **Messages are English-only.** There is no localization layer in 1.0.0.

---

## 10. Relationship to adjacent tooling

`ctxproof` overlaps with several categories but is designed to sit beside them rather than replace them.

| Category | Typical focus | How `ctxproof` differs |
|---|---|---|
| Language linters and formatters | Syntax- and AST-aware correctness and style inside one language | Language-agnostic and change-scoped; checks the relationship between a diff and the repository rather than code style |
| Hosted secret scanners | Broad credential detection, often across full history and many providers | Diff-only, offline, zero-setup check for common formats plus generic assignments; no history scanning |
| Documentation link checkers | Whole-site link graphs, anchors, and deployment previews | Validates links only in changed Markdown and links to files deleted or moved by the change, plus symbol and flag drift |
| Coverage and mutation tools | Runtime evidence that tests execute code | Never runs tests; derives a quick static signal from naming conventions |
| Hosted pull-request bots | Policy automation through an app installation and network access | Runs locally or in CI with no account, no network, and stable machine-readable output |

The intended workflow is to run `ctxproof` first — in a pre-commit hook or as an early CI step — so that specialized tools start from a change that is already documented, tested in outline, and free of obvious secrets and hygiene noise.

---

## 11. Roadmap

These are directions, not commitments.

**Near term (1.x)**

- Publish a JSON Schema for the `schema: 1` document and add `partialFingerprints` to SARIF results for better deduplication in code-scanning dashboards.
- Add a baseline or budget mechanism so legacy repositories can ratchet rules on without blanket ignores.
- Ship a composite GitHub Action and a `.pre-commit-hooks.yaml` definition as thin wrappers around the CLI.
- Expand `QLT003` and `SP001` multi-line coverage (for example constructor-style client initialization that spans lines).

**Medium term**

- Additional symbol extractors and test naming conventions for Rust, Swift, Scala, and Dart.
- Documentation link extraction for reStructuredText, AsciiDoc, and HTML `href`/`src` attributes, plus optional heading-anchor validation.
- Per-path configuration overrides (for example relaxed rules under `legacy/`).
- Streaming diff processing and an explicit maximum-diff guard for very large repositories.

**Explicit non-goals**

- Executing repository code, tests, or build scripts.
- Network lookups, hosted services, or telemetry.
- Becoming a full AST or data-flow analysis engine.
- Automatic code modification or auto-fix.

---

## 12. References

1. Stack Overflow. *2025 Developer Survey — AI.* <https://survey.stackoverflow.co/2025/ai>
2. Stack Overflow. *2025 Developer Survey.* <https://survey.stackoverflow.co/2025/>
3. Stack Overflow. *2026 Developer Survey — AI.* <https://survey.stackoverflow.co/2026/ai>
4. Stack Overflow. *2026 Developer Survey — Knowledge.* <https://survey.stackoverflow.co/2026/knowledge>
5. Stack Overflow. *2026 Developer Survey.* <https://survey.stackoverflow.co/2026/>
6. DORA / Google Cloud. *State of AI-assisted Software Development — 2025 DORA Report.* <https://dora.dev/research/2025/dora-report/>
7. GitHub. *Octoverse 2025: A new developer joins GitHub every second as AI leads TypeScript to #1.* <https://github.blog/news-insights/octoverse/octoverse-a-new-developer-joins-github-every-second-as-ai-leads-typescript-to-1/>
8. GitGuardian. *The State of Secrets Sprawl 2026.* <https://www.gitguardian.com/state-of-secrets-sprawl-report-2026>
9. GitHub Docs. *SARIF support for code scanning.* <https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning>
10. OASIS. *SARIF Version 2.1.0.* <https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html>

Survey figures are reported as published by their sources; see those publications for methodology, sample definitions, and margin of error.

---

## Appendix A: Rule catalog

| Rule | Severity | Family | Title |
|---|---|---|---|
| `SP001` | error | Security & secrets | Hardcoded secret in added line |
| `SP002` | error | Security & secrets | Sensitive file changed |
| `SP003` | warning | Security & secrets | High-entropy secret-like value |
| `DOC001` | error | Documentation & context | Broken relative Markdown link |
| `DOC002` | warning | Documentation & context | Docs reference removed symbol |
| `DOC003` | info | Documentation & context | Code changed without documentation update |
| `DOC004` | warning | Documentation & context | Removed CLI flag still in docs |
| `DOC005` | warning | Documentation & context | Deleted file still linked from docs |
| `TST001` | warning | Tests | Source changed without matching test |
| `TST002` | warning | Tests | Test file deleted |
| `QLT001` | error | Code hygiene | Merge conflict marker added |
| `QLT002` | warning | Code hygiene | Placeholder or TODO marker added |
| `QLT003` | warning | Code hygiene | Debug statement added |
| `RSK001` | warning | Change risk | Large change |
| `DEP001` | info | Dependencies | Lockfile changed without manifest |
| `REPO001` | warning | Repository | README missing |

The live catalog is available with `ctxproof rules` (or `ctxproof rules --json`), and each rule's summary and remediation with `ctxproof explain RULE_ID`.

## Appendix B: Exit codes

| Code | Meaning |
|---|---|
| `0` | Pass: no finding at or above the `--fail-on` threshold |
| `1` | Fail: at least one finding at or above the threshold |
| `2` | Error: usage, git, or configuration problem |

---

*ctxproof is released under the MIT License. See [LICENSE](../LICENSE).*
