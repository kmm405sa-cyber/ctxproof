# Read-Only MCP Server

`ctxproof mcp` exposes ctxproof analysis to Model Context Protocol (MCP) clients
over standard input/output. It is intended for local coding assistants that need
to inspect a repository or check an evidence manifest without giving the assistant
write or command-execution tools.

## Properties

- **Transport:** newline-delimited JSON-RPC 2.0 over stdio. One JSON message per
  line on stdin/stdout; logs/errors are never written to stdout (startup errors go
  to stderr and exit `2`).
- **Protocol versions:** `2024-11-05`, `2025-03-26`, `2025-06-18`. The server echoes
  a requested supported version or selects the latest (`2025-06-18`) when the
  requested version is missing or unsupported.
- **Read-only:** tools never write files, never modify the repository, never execute
  contract commands or repository code, and never access the network.
- **Scope & policy:** bound to the repository root, configuration, optional
  `--policy PATH`, and `--trust-store PATH` resolved at startup. Exits `2` outside
  a Git working tree or on invalid policy/config.
- **Bounds & cancellation:** requests capped at 1 MiB lines and JSON depth `64`;
  string parameters validated for length and control characters; `notifications/cancelled`
  requests aborted cleanly; error text secret-redacted.
- **Batch requests:** not supported; a JSON array returns `-32600`.
- **Notifications:** accepted without a response. `notifications/initialized` is
  accepted after initialization; other notifications are ignored.

## Lifecycle

1. Client sends `initialize` with protocol version and client info. The server
   replies with protocol version, `capabilities: {"tools": {"listChanged": false}}`,
   `serverInfo: {"name": "ctxproof", "version": "2.3.1"}` and instructions.
2. Client sends `notifications/initialized` (no response).
3. Client calls `tools/list` and `tools/call`. Before `initialize`, only `initialize`
   and `ping` are accepted; other requests return error `-32002`.

Example:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"my-client","version":"1.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ctxproof_check","arguments":{"format":"json"}}}
```

Response to `initialize`:

```json
{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"ctxproof","version":"2.3.1"},"instructions":"ctxproof is an offline, read-only verification layer..."}}
```

## Tools

Every tool advertises `readOnlyHint: true`, `destructiveHint: false`,
`idempotentHint: true`, `openWorldHint: false` and an input schema with
`additionalProperties: false`. Unknown arguments or wrong types return JSON-RPC
error `-32602`. Tool-level failures (for example a missing manifest or an invalid
base ref) return a normal result with `isError: true` and a sanitized message.

| Tool | Arguments | Result |
|---|---|---|
| `ctxproof_check` | `base` (non-empty string, optional), `staged` (boolean, default false), `format` (`json` default, `markdown`, `text`) | Full scan report in the requested format. `base` and `staged: true` cannot be combined. |
| `ctxproof_list_rules` | none | JSON array of `{id, title, severity, category, summary, fix, confidence}` |
| `ctxproof_explain_rule` | `rule_id` (non-empty string, required) | Human-readable severity, category, confidence, summary and fix; unknown rule returns `isError: true` |
| `ctxproof_impact` | `base` (optional string), `staged` (boolean, optional), `format` (`json` default, `text`) | Impact analysis JSON or text |
| `ctxproof_evidence_status` | `path` (optional string, default `.ctxproof/evidence.json`) | JSON status from `verify_manifest`: `status`, `verdict`, `integrity_ok`, `state_matches`, `reasons`, `checks`; path traversal or malformed manifests return `isError: true` |
| `ctxproof_languages` | none | JSON language capability matrix |
| `ctxproof_verify_contract` | `contract` (optional str), `base` (optional str), `staged` (optional bool), `format` (`json` default, `markdown`, `text`) | Passively verify task contract claims (`run_checks` disabled) |
| `ctxproof_sandbox_status` | none | OS sandbox backend availability and default ExecutionPolicy JSON |
| `ctxproof_policy_status` | `policy` (optional external TOML path) | Active policy summary and repository config ceiling compliance |
| `ctxproof_symbol_map` | `symbol`, `path`, `limit`, `max_tokens`, `format` (`json`, `markdown`, `text`) | Cached multi-language symbol map, signatures, imports, and reverse dependents |
| `ctxproof_optimize_context` | `base`, `staged`, `budget` (`64`–`500000`), `include_bodies`, `tokenizer` (`auto`, `chars-per-4`, `code-aware`, `o200k_base`, `cl100k_base`, `p50k_base`), `format` | Token-budgeted packed context with exact UTF-8 byte savings, heuristic or optional `tiktoken` counts, `estimator_note`, and omitted list |
| `ctxproof_context_rot` | `repo` (bool), `base`, `staged`, `format` | Stale file paths, symbol/signature mismatches, script/version drift, contradictions |
| `ctxproof_validate_instructions` | `max_tokens_warning` (int), `format` | Audit repo agent instructions for secrets, bypasses, stale paths, and conflicts |
| `ctxproof_verify_nl_claims` | `text` (required bounded string), `base`, `staged`, `format` (`json`, `markdown`, `text`, `toml`) | Extract and passively verify claims from prose summaries |

`ctxproof_check` and `ctxproof_impact` honor the configuration loaded at server
startup (`--config` or `.ctxproof.toml`), including profile, excludes, ignore list,
suppressions and threshold resolution for check. They do not offer a `--run-checks`
equivalent; MCP never runs contract commands. The `check` tool does not return the
process exit code; inspect `summary.result` (`pass`/`fail`) and findings in JSON.
`ctxproof_evidence_status` does not regenerate or sign evidence.

## Client configuration

For an installed package (stdio server):

```json
{
  "mcpServers": {
    "ctxproof": {
      "command": "ctxproof",
      "args": ["-C", "/absolute/path/to/repository", "mcp"]
    }
  }
}
```

From a source checkout:

```json
{
  "mcpServers": {
    "ctxproof": {
      "command": "python",
      "args": ["-m", "ctxproof", "-C", "/absolute/path/to/repository", "mcp"]
    }
  }
}
```

`-C` is a global option and must appear before the `mcp` subcommand. Use an
absolute repository path. If your client supports environment variables,
set `PYTHONPATH` to the source checkout when running the module with `python`.
Configuration formats differ between clients; these snippets show the standard
command/args shape. Only stdio transport is implemented; there is no HTTP/SSE
endpoint.

## Errors

| Code | Meaning |
|---|---|
| `-32700` | Invalid JSON on a line (response has `id: null`; session continues) |
| `-32600` | Invalid JSON-RPC request (wrong `jsonrpc`, missing/non-string method, non-object message or batch array) |
| `-32601` | Unknown method |
| `-32602` | Invalid params, unknown tool, invalid argument type/value, unknown argument |
| `-32603` | Unexpected internal error (sanitized; no traceback on stdout) |
| `-32002` | Request received before `initialize` |

## Security notes

- The server trusts the local client to send well-formed JSON-RPC. It validates
  message shapes, argument names/types and repository containment for evidence
  paths.
- Scan and impact results can include repository paths, file names, finding
  messages and (hidden) secret metadata, but rule messages never include matched
  secret values.
- A malicious or buggy client can consume CPU/disk by repeatedly requesting scans of
  large repositories; there is no rate limit.
- The server does not authenticate clients. Protect the local process boundary and
  do not expose stdio to untrusted remote users.
- Any repository content returned by tools is untrusted data for the client. The
  server sanitizes its own text outputs; JSON outputs are structured data.
- See [THREAT_MODEL.md](THREAT_MODEL.md) for the full trust model.
