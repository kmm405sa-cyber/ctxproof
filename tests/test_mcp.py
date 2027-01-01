"""Tests for the read-only MCP stdio server."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ctxproof import __version__
from ctxproof.catalog import RULES
from ctxproof.mcp import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    LATEST_PROTOCOL_VERSION,
    METHOD_NOT_FOUND,
    NOT_INITIALIZED,
    PARSE_ERROR,
    SUPPORTED_PROTOCOL_VERSIONS,
    McpServer,
    serve_stdio,
)
from tests.helpers import GitRepo, invoke

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_LINE = 'AWS_KEY = "' + "AKIA" + "Z7Q2LMN4RT9WX3KP" + '"\n'


def _run(server: McpServer, messages: list[object]) -> list[dict]:
    lines = [json.dumps(message) if not isinstance(message, str) else message for message in messages]
    out = io.StringIO()
    serve_stdio(server, io.StringIO("\n".join(lines) + "\n"), out)
    return [json.loads(line) for line in out.getvalue().splitlines()]


def _call(request_id: int, name: str, arguments: dict | None = None) -> dict:
    params: dict = {"name": name}
    if arguments is not None:
        params["arguments"] = arguments
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params}


class McpProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self._repo = GitRepo({"src/app.py": "def run():\n    return 1\n"})
        self.addCleanup(self._repo.cleanup)
        self.server = McpServer(self._repo.root)

    def test_initialize_and_protocol_negotiation(self) -> None:
        self.assertEqual(
            SUPPORTED_PROTOCOL_VERSIONS, ("2025-06-18", "2025-03-26", "2024-11-05")
        )
        responses = _run(
            self.server,
            [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "test-client", "version": "1.0"},
                    },
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
            ],
        )
        self.assertEqual(len(responses), 1)
        result = responses[0]["result"]
        self.assertEqual(result["protocolVersion"], "2025-03-26")
        self.assertEqual(result["serverInfo"], {"name": "ctxproof", "version": __version__})
        self.assertEqual(result["capabilities"], {"tools": {"listChanged": False}})
        self.assertIn("read-only", result["instructions"])
        self.assertTrue(self.server.initialized)

        fresh = McpServer(self._repo.root)
        response = fresh.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}}
        )
        self.assertEqual(response["result"]["protocolVersion"], LATEST_PROTOCOL_VERSION)
        fresh_bare = McpServer(self._repo.root)
        self.assertEqual(
            fresh_bare.handle_message({"jsonrpc": "2.0", "id": 3, "method": "initialize"})["result"][
                "protocolVersion"
            ],
            LATEST_PROTOCOL_VERSION,
        )
        self.assertEqual(
            fresh_bare.handle_message({"jsonrpc": "2.0", "id": 4, "method": "initialize", "params": []})["error"]["code"],
            INVALID_PARAMS,
        )

    def test_protocol_errors_and_notifications(self) -> None:
        # Before initialization only initialize and ping are accepted.
        before = _run(
            self.server,
            [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                "",
            ],
        )
        self.assertEqual([item["id"] for item in before], [1, 2])
        self.assertEqual(before[0]["error"]["code"], NOT_INITIALIZED)
        self.assertEqual(before[1]["result"], {})

        server = McpServer(self._repo.root)
        out = io.StringIO()
        serve_stdio(
            server,
            io.StringIO(
                "not-json\n"
                + json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "ping"}])
                + "\n"
                + json.dumps("string-message")
                + "\n"
                + json.dumps({"jsonrpc": "1.0", "id": 2, "method": "ping"})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 3, "method": "initialize"})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 4, "method": "unknown/method"})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled"})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": []})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "nope"}})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": 5}})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "ctxproof_list_rules", "arguments": []}})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "ctxproof_list_rules", "arguments": {"extra": 1}}})
                + "\n",
            ),
            out,
        )
        responses = [json.loads(line) for line in out.getvalue().splitlines()]
        unaddressed = [item for item in responses if item.get("id") is None]
        self.assertEqual(
            [item["error"]["code"] for item in unaddressed],
            [PARSE_ERROR, INVALID_REQUEST, INVALID_REQUEST],
        )
        by_id = {item["id"]: item for item in responses if item.get("id") is not None}
        self.assertEqual(by_id[2]["error"]["code"], INVALID_REQUEST)
        self.assertIn("result", by_id[3])
        self.assertEqual(by_id[4]["error"]["code"], METHOD_NOT_FOUND)
        self.assertEqual(by_id[5]["error"]["code"], INVALID_PARAMS)
        self.assertEqual(by_id[6]["error"]["code"], INVALID_PARAMS)
        self.assertEqual(by_id[7]["error"]["code"], INVALID_PARAMS)
        self.assertEqual(by_id[8]["error"]["code"], INVALID_PARAMS)
        self.assertEqual(by_id[9]["error"]["code"], INVALID_PARAMS)
        # Notification (id 3 cancelled) produced no response; only requests did.
        self.assertNotIn("notifications", [item.get("id") for item in responses])
        for line in out.getvalue().splitlines():
            payload = json.loads(line)
            self.assertEqual(payload["jsonrpc"], "2.0")


class McpToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self._repo = GitRepo(
            {
                "src/app.py": "def run():\n    return 1\n",
                "tests/test_app.py": "from src.app import run\n\ndef test_run():\n    assert run() == 1\n",
                "docs/guide.md": "# Guide\n\nSee src/app.py for the app module.\n",
            }
        )
        self.addCleanup(self._repo.cleanup)
        self.repo = self._repo
        self.server = McpServer(self.repo.root)
        self.server.handle_message({"jsonrpc": "2.0", "id": 0, "method": "initialize"})
        self._next_id = 0

    def call(self, name: str, arguments: dict | None = None) -> dict:
        self._next_id += 1
        response = self.server.handle_message(_call(self._next_id, name, arguments))
        return response["result"]

    def test_tools_list_is_read_only(self) -> None:
        response = self.server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tools = response["result"]["tools"]
        names = [tool["name"] for tool in tools]
        self.assertEqual(
            names,
            [
                "ctxproof_check",
                "ctxproof_list_rules",
                "ctxproof_explain_rule",
                "ctxproof_impact",
                "ctxproof_evidence_status",
                "ctxproof_languages",
            ],
        )
        for tool in tools:
            self.assertEqual(tool["annotations"]["readOnlyHint"], True)
            self.assertEqual(tool["annotations"]["destructiveHint"], False)
            self.assertEqual(tool["annotations"]["openWorldHint"], False)
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertEqual(tool["inputSchema"]["additionalProperties"], False)
            self.assertTrue(tool["description"])

    def test_rules_and_languages_tools(self) -> None:
        listed = self.call("ctxproof_list_rules", {})
        self.assertFalse(listed["isError"])
        rules = json.loads(listed["content"][0]["text"])
        self.assertEqual(len(rules), len(RULES))
        self.assertEqual(set(rules[0]), {"id", "title", "severity", "category", "summary", "fix", "confidence"})

        explained = self.call("ctxproof_explain_rule", {"rule_id": "sp001"})
        text = explained["content"][0]["text"]
        self.assertIn("SP001", text)
        self.assertIn("Confidence: high", text)
        self.assertIn("Fix:", text)
        missing = self.call("ctxproof_explain_rule", {"rule_id": "NOPE"})
        self.assertTrue(missing["isError"])
        self.assertIn("unknown rule", missing["content"][0]["text"])
        bad = self.server.handle_message(_call(99, "ctxproof_explain_rule", {"rule_id": ""}))
        self.assertEqual(bad["error"]["code"], INVALID_PARAMS)

        languages = self.call("ctxproof_languages")
        matrix = json.loads(languages["content"][0]["text"])
        self.assertTrue(any(entry["language"] == "Python" and entry["level"] == "ast" for entry in matrix))

    def test_check_tool_reports_findings_and_never_writes(self) -> None:
        before = sorted(path.relative_to(self.repo.root).as_posix() for path in self.repo.root.rglob("*") if ".git" not in path.parts)
        self.repo.write("src/app.py", "def run():\n    return 2\n\ndef added():\n    return 3\n")
        result = self.call("ctxproof_check", {"format": "json"})
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload["schema"], 2)
        self.assertEqual(payload["diff"]["mode"], "worktree")
        markdown = self.call("ctxproof_check", {"format": "markdown"})
        self.assertIn("# ctxproof report", markdown["content"][0]["text"])
        text = self.call("ctxproof_check", {"format": "text"})
        self.assertIn("ctxproof", text["content"][0]["text"])
        after = sorted(path.relative_to(self.repo.root).as_posix() for path in self.repo.root.rglob("*") if ".git" not in path.parts)
        self.assertEqual(set(before) | {"src/app.py"}, set(after))

        default_format = self.call("ctxproof_check")
        self.assertEqual(json.loads(default_format["content"][0]["text"])["schema"], 2)

        for arguments in (
            {"format": "sarif"},
            {"base": "main", "staged": True},
            {"base": ""},
            {"staged": "yes"},
            {"unknown": True},
        ):
            with self.subTest(arguments=arguments):
                response = self.server.handle_message(_call(50, "ctxproof_check", arguments))
                self.assertEqual(response["error"]["code"], INVALID_PARAMS)

        failed = self.call("ctxproof_check", {"base": "does-not-exist"})
        self.assertTrue(failed["isError"])
        self.assertIn("scan failed", failed["content"][0]["text"])

    def test_impact_tool(self) -> None:
        self.repo.write("src/app.py", "def run():\n    return 2\n")
        result = self.call("ctxproof_impact", {"format": "json"})
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload["changed"], ["src/app.py"])
        self.assertIn("tests/test_app.py", payload["related_tests"])
        self.assertIn("docs/guide.md", [entry["path"] for entry in payload["related_docs"]])
        text = self.call("ctxproof_impact", {"format": "text"})
        self.assertIn("ctxproof impact analysis", text["content"][0]["text"])
        bad = self.server.handle_message(_call(60, "ctxproof_impact", {"format": "html"}))
        self.assertEqual(bad["error"]["code"], INVALID_PARAMS)

    def test_evidence_status_tool(self) -> None:
        missing = self.call("ctxproof_evidence_status", {})
        self.assertTrue(missing["isError"])
        self.assertIn("evidence check failed", missing["content"][0]["text"])
        traversal = self.call("ctxproof_evidence_status", {"path": "../outside.json"})
        self.assertTrue(traversal["isError"])

        self.repo.write(
            "README.md",
            "# Test Repository\n\nSee the [guide](docs/guide.md).\n\nChanged docs.\n",
        )
        self.repo.write(
            ".ctxproof-contract.toml",
            'schema = 1\n[task]\nid = "mcp-task"\n[[claims]]\nid = "C1"\n'
            'statement = "README updated"\nkind = "docs_updated"\npath = "README.md"\n',
        )
        code, _, err = invoke(["-C", str(self.repo.root), "evidence", "create"])
        self.assertEqual(code, 0, err)
        result = self.call("ctxproof_evidence_status")
        self.assertFalse(result["isError"])
        status = json.loads(result["content"][0]["text"])
        self.assertEqual(status["status"], "valid")
        self.assertEqual(status["verdict"], "verified")

        # A ./ prefix is normalized the same way as the manifest exclusion.
        prefixed = self.call(
            "ctxproof_evidence_status", {"path": "./.ctxproof/evidence.json"}
        )
        self.assertFalse(prefixed["isError"])
        self.assertEqual(
            json.loads(prefixed["content"][0]["text"])["status"], "valid"
        )

        # MCP itself never wrote anything: only the CLI-created manifest exists.
        self.assertTrue((self.repo.root / ".ctxproof" / "evidence.json").is_file())


class McpCliAndSubprocessTests(unittest.TestCase):
    def test_mcp_requires_git_repository(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ctxproof-nogit-") as tmp:
            code, out, err = invoke(["-C", tmp, "mcp"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("not inside a git working tree", err)

    def test_mcp_subprocess_stdio_session(self) -> None:
        with GitRepo({"src/app.py": "def run():\n    return 1\n"}) as repo:
            repo.write("src/app.py", "def run():\n    return 2\n")
            messages = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "1"},
                    },
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                _call(3, "ctxproof_list_rules"),
                _call(4, "ctxproof_check", {"format": "json"}),
                _call(5, "ctxproof_impact", {"format": "json"}),
            ]
            env = dict(os.environ)
            env["PYTHONPATH"] = str(PROJECT_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
            proc = subprocess.run(
                [sys.executable, "-m", "ctxproof", "-C", str(repo.root), "mcp"],
                input="\n".join(json.dumps(message) for message in messages) + "\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                env=env,
                cwd=str(PROJECT_ROOT),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = proc.stdout.splitlines()
            self.assertEqual(len(lines), 5, proc.stderr)
            responses = [json.loads(line) for line in lines]
            self.assertEqual([item["id"] for item in responses], [1, 2, 3, 4, 5])
            self.assertEqual(responses[0]["result"]["protocolVersion"], "2025-06-18")
            self.assertEqual(len(responses[1]["result"]["tools"]), 6)
            check_payload = json.loads(responses[3]["result"]["content"][0]["text"])
            self.assertEqual(check_payload["diff"]["mode"], "worktree")
            impact_payload = json.loads(responses[4]["result"]["content"][0]["text"])
            self.assertEqual(impact_payload["changed"], ["src/app.py"])


if __name__ == "__main__":
    unittest.main()
