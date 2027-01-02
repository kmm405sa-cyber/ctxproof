# VS Code Extension Specification & Implementation Roadmap

**Status:** Planned specification — **not implemented or shipped in `v2.3.0`**.  
Rather than releasing an untested or stub extension alongside `ctxproof` v2.3.0, this document defines the concrete technical architecture, security boundaries, and phased roadmap for a free, offline, lightweight VS Code extension integrating the local `ctxproof` CLI and SARIF 2.1.0 outputs.

---

## 1. Design Goals & Non-Goals

### Goals
- **100% free and offline-first:** MIT-licensed, zero network calls, zero telemetry, zero accounts or external services.
- **Thin integration over the local CLI:** All verification logic, rule definitions, policy checks, agent contract evaluation, and evidence verification stay inside the user's installed `ctxproof` executable (or `python -m ctxproof`). No rule or parsing logic is duplicated in TypeScript.
- **Standards-based diagnostics:** Consume `ctxproof check --format sarif` (SARIF 2.1.0) and `ctxproof check --format json` (Schema 2, [schemas/report-v2.schema.json](../schemas/report-v2.schema.json)) to drive native VS Code Problems diagnostics and optional SARIF Viewer interoperability.
- **Safe in untrusted workspaces:** Respect VS Code Workspace Trust (`vscode.workspace.isTrusted`) so inspecting an unfamiliar repository never auto-executes repository-configured interpreters, hooks, or `--run-checks` commands.

### Non-Goals
- Reimplementing `ctxproof` rules, Python AST parsing, or lexical tokenizers inside TypeScript.
- Implicit background command execution (`--run-checks`) on file open or save.
- Bundling Python runtimes or third-party cloud integrations inside the `.vsix`.

---

## 2. Technical Architecture

```text
+-------------------------------------------------------------------+
| VS Code Extension Host (TypeScript, zero runtime npm deps)        |
|                                                                   |
|  Commands / On-Save Trigger / Status Bar / Claims TreeView        |
|       |                                                           |
|       +--> Workspace Trust Gate & Path/Policy Validation          |
|       |                                                           |
|       +--> child_process.execFile (shell: false, timeout, cancel) |
|                |                                                  |
|                v                                                  |
|         Local `ctxproof` CLI (`-C <folder> ... --format json|sarif`)
|                |                                                  |
|       +--------+-------------------+---------------------+        |
|       |                            |                     |        |
|       v                            v                     v        |
|  DiagnosticCollection      Agent Claims &        SARIF Export     |
|  (Problems + Quick-Fix     Evidence Status       (.sarif file for |
|   Explain / Suppress)      (read-only TreeView)   SARIF Viewer)   |
+-------------------------------------------------------------------+
```

### Key components

1. **CLI Runner & Process Safety (`src/runner.ts`)**
   - Invokes `execFile` (`shell: false`, never shell string concatenation) with `-C <workspaceFolder.uri.fsPath>` pinned to a single Git root per workspace folder.
   - Enforces configurable timeouts (default `30_000 ms`), output byte caps, and `vscode.CancellationToken` termination when a user edits rapidly or cancels a run.
   - Debounces optional on-save runs (minimum `1_000 ms`) and deduplicates overlapping invocations per workspace folder.
   - Sanitizes CLI stdout/stderr snippets before writing to the VS Code Output Channel.

2. **Diagnostics & SARIF Bridge (`src/diagnostics.ts`)**
   - Parses `ctxproof check --format json` (Schema 2) to populate `vscode.DiagnosticCollection`:
     - Maps `error` -> `Error`, `warning` -> `Warning`, `info` -> `Information`.
     - Maps `rule` -> `Diagnostic.code` (`value: rule`, `target: docs/explain` or command URI) and preserves `finding.fingerprint` and `finding.fix` in diagnostic metadata.
     - Repository-level findings (`file: null`) surface via the status bar and a summary entry in the extension panel rather than attaching misleading line numbers to arbitrary files.
   - Supports writing `ctxproof check --format sarif -o .ctxproof/report.sarif` (or a scratch temp path) so users with the Microsoft SARIF Viewer extension installed can inspect full SARIF 2.1.0 runs, `ruleIndex`, `partialFingerprints`, and remediation Markdown side by side.

3. **Code Actions (`src/codeActions.ts`)**
   - **Explain Rule:** Invokes `ctxproof explain <RULE_ID>` (or formats catalog metadata cached per session from `ctxproof rules --json`) in a read-only Markdown webview/panel.
   - **Insert Reviewed Suppression Template:** Inserts a structured `[[ctxproof.suppress]]` entry into `.ctxproof.toml` containing `rule`, `path`, `fingerprint`, placeholder `reason = "..."`, and `expires = "YYYY-MM-DD"`—never silently adding blanket `ignore` entries.

4. **Agent Contract & Evidence Status View (`src/evidenceView.ts`)**
   - Read-only `TreeDataProvider` displaying:
     - Active `.ctxproof-contract.toml` verdict and per-claim `VERIFICATION_STATES` (`VERIFIED`, `PARTIALLY_VERIFIED`, `FAILED`, `INCONCLUSIVE`, `UNVERIFIABLE`, `POLICY_VIOLATION`, `NOT_APPLICABLE`), `evidence_source`, and `confidence_limitations` via `ctxproof agent verify --format json` (always **without** `--run-checks`).
     - `.ctxproof/evidence.json` status (`status`, `integrity_ok`, `authenticity`, `freshness`, `completeness`) via `ctxproof evidence verify --format json`.
   - Any `--run-checks` action requires explicit command invocation by the user, explicit Workspace Trust (`vscode.workspace.isTrusted === true`), and a confirmation modal warning that contract commands execute locally (subject to active external `--policy` and `--require-sandbox` settings).

5. **Optional MCP Client Registration**
   - Can register `ctxproof mcp` configuration snippets for local VS Code MCP-compatible extensions via standard stdio config (`command: "ctxproof"`, `args: ["-C", "<root>", "mcp"]`), keeping MCP execution read-only.

---

## 3. Configuration Surface (Planned)

| Setting | Type | Default | Description |
|---|---|---|---|
| `ctxproof.executablePath` | `string` | `"ctxproof"` | Absolute path or executable name (note: overridden/restricted in Untrusted Workspaces if workspace-local) |
| `ctxproof.pythonPath` | `string` | `""` | Optional Python interpreter to invoke `-m ctxproof` when CLI is not on `PATH` |
| `ctxproof.profile` | `enum` | `"default"` | `"default" \| "strict" \| "security" \| "lightweight"` |
| `ctxproof.diffMode` | `enum` | `"worktree"` | `"worktree" \| "staged" \| "base"` |
| `ctxproof.baseRef` | `string` | `"origin/main"` | Reference used when `diffMode` is `"base"` |
| `ctxproof.policyPath` | `string` | `""` | Optional external `--policy` path (resolved outside workspace) |
| `ctxproof.trustStorePath` | `string` | `""` | Optional external `--trust-store` path for `evidence verify` |
| `ctxproof.runOnSave` | `boolean` | `false` | Opt-in debounced `ctxproof check` on file save |
| `ctxproof.timeoutMs` | `number` | `30000` | Per-invocation timeout before killing the child process |

---

## 4. Security Requirements for the Extension

1. **Workspace Trust enforcement:**
   - In Restricted Mode (`!vscode.workspace.isTrusted`), reject workspace-scoped `executablePath` / `pythonPath` settings (preventing a repo `.vscode/settings.json` from launching an attacker script), block `--run-checks`, and block workspace-defined `--policy` overrides.
2. **Command argument safety:**
   - Never invoke a shell (`shell: false`). Validate `baseRef` (reject leading `-`, NUL, newlines) before passing to `ctxproof`.
   - Reject `--policy` paths located inside the workspace root (matching [policy.py](../ctxproof/policy.py)).
3. **Secret & markup hygiene:**
   - Rely on `ctxproof` findings' no-echo guarantee for `SP001`–`SP003`; escape all repository strings before rendering in any VS Code MarkdownString or Webview (with strict CSP `default-src 'none'`).

---

## 5. Phased Implementation Roadmap

### Phase 1 — Core Diagnostics & CLI Integration (MVP)
- Scaffold TypeScript extension package (`package.json`, `tsconfig.json`, strict ESLint) with zero runtime dependencies.
- Implement `runner.ts` (`check --format json`), `diagnostics.ts` (`DiagnosticCollection` + status bar score/risk badge), Workspace Trust guards, and multi-root Git folder support.
- Automated unit tests for JSON Schema 2 parsing, argument validation, cancellation, and Restricted Mode behavior.

### Phase 2 — SARIF 2.1.0, Rule Explain & Suppression Actions
- Add `ctxproof check --format sarif` command and detection/handoff to SARIF Viewer when installed.
- Add `ctxproof explain` code action and structured `[[ctxproof.suppress]]` insertion code action (including `fingerprint` and `expires`).
- Support `diffMode` switching (`worktree` / `staged` / `base`) and external `--policy` / `--trust-store` settings.

### Phase 3 — Agent Contract & Evidence Inspector
- Add read-only TreeView for `ctxproof agent verify --format json` (showing `VERIFICATION_STATES`, reasons, and `confidence_limitations`) and `ctxproof evidence verify --format json` (`authenticity`, `freshness`, `completeness`).
- Add explicit, confirmation-gated command for `agent verify --run-checks` (Trusted Workspaces only, honoring `--require-sandbox`).

### Phase 4 — Cross-Platform Packaging & Distribution
- Add `@vscode/test-electron` integration test suite running against temporary Git repositories across Linux, Windows, and macOS.
- Publish reproducible `.vsix` builds with SHA-256 checksums to GitHub Releases, VS Code Marketplace, and Open VSX (keeping the extension 100% free and MIT-licensed).

---

## 6. Dependencies on Core `ctxproof`

- Stable JSON Schema 2 report format ([schemas/report-v2.schema.json](../schemas/report-v2.schema.json)), SARIF 2.1.0 output, and Evidence Schema 2 ([schemas/evidence-v2.schema.json](../schemas/evidence-v2.schema.json)).
- Normalized `VERIFICATION_STATES` and per-claim `confidence_limitations` / `remediation` in [agent.py](../ctxproof/agent.py).
- Full JSON/MCP parity with the 14 read-only tools in `ctxproof mcp` (`ctxproof_verify_contract`, `ctxproof_sandbox_status`, `ctxproof_policy_status`, `ctxproof_symbol_map`, `ctxproof_optimize_context`, `ctxproof_context_rot`, `ctxproof_validate_instructions`, `ctxproof_verify_nl_claims`, and siblings).
