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
from unittest import mock

from ctxproof import __version__
from ctxproof.catalog import RULES
from ctxproof.config import Config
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
from ctxproof.policy import load_policy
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

    def test_oversized_messages_and_depth_bounds(self) -> None:
        server = McpServer(self._repo.root)
        oversized = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "pad": "x" * 600})
        deep = '{"jsonrpc":"2.0","id":2,"method":"ping","params":' + ("{\"a\":" * 70) + "1" + ("}" * 70) + "}"
        out = io.StringIO()
        serve_stdio(
            server,
            io.StringIO(
                oversized
                + "\n"
                + deep
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"})
                + "\n"
            ),
            out,
            max_message_bytes=512,
        )
        responses = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(len(responses), 3)
        self.assertEqual(responses[0]["error"]["code"], INVALID_REQUEST)
        self.assertIn("byte limit", responses[0]["error"]["message"])
        self.assertEqual(responses[1]["error"]["code"], PARSE_ERROR)
        self.assertIn("nesting depth", responses[1]["error"]["message"])
        self.assertEqual(responses[2]["id"], 3)
        self.assertEqual(responses[2]["result"], {})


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
                "ctxproof_verify_contract",
                "ctxproof_sandbox_status",
                "ctxproof_policy_status",
                "ctxproof_symbol_map",
                "ctxproof_optimize_context",
                "ctxproof_context_rot",
                "ctxproof_validate_instructions",
                "ctxproof_verify_nl_claims",
            ],
        )
        for tool in tools:
            self.assertEqual(tool["annotations"]["readOnlyHint"], True)
            self.assertEqual(tool["annotations"]["destructiveHint"], False)
            self.assertEqual(tool["annotations"]["idempotentHint"], True)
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
        for bad_rule_args in ({"rule_id": ""}, {"rule_id": "R" * 33}, {"rule_id": "SP001\n"}):
            with self.subTest(bad_rule_args=bad_rule_args):
                bad = self.server.handle_message(_call(99, "ctxproof_explain_rule", bad_rule_args))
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
            {"base": "x" * 257},
            {"base": "main\nHEAD"},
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

    def test_verify_contract_tool_passive_and_formats(self) -> None:
        missing = self.call("ctxproof_verify_contract")
        self.assertTrue(missing["isError"])
        self.assertIn("contract verification failed", missing["content"][0]["text"])

        for bad_contract_path in ("../outside.toml", "/etc/passwd", "CON", "\\\\server\\share\\c.toml"):
            with self.subTest(bad_contract_path=bad_contract_path):
                bad_path_res = self.call("ctxproof_verify_contract", {"contract": bad_contract_path})
                self.assertTrue(bad_path_res["isError"])
                self.assertIn("contract verification failed", bad_path_res["content"][0]["text"])

        self.repo.write("src/app.py", "def run():\n    return 2\n\ndef added():\n    return 3\n")
        cmd_literal = json.dumps(
            [sys.executable, "-c", "from pathlib import Path; Path('executed.txt').write_text('x')"]
        )
        self.repo.write(
            ".ctxproof-contract.toml",
            'schema = 1\n[task]\nid = "mcp-verify"\ntitle = "Passive check"\n'
            '[[claims]]\nid = "C1"\nstatement = "added is defined"\nkind = "symbol_defined"\n'
            'path = "src/app.py"\nsymbol = "added"\n'
            '[[claims]]\nid = "C2"\nstatement = "tests pass"\nkind = "test_passes"\n'
            f"command = {cmd_literal}\n",
        )

        with mock.patch(
            "ctxproof.agent.run_and_collect_test_evidence",
            side_effect=AssertionError("MCP must never execute contract commands"),
        ), mock.patch(
            "ctxproof.execsec.execute_command",
            side_effect=AssertionError("MCP must never spawn subprocesses"),
        ):
            res = self.call("ctxproof_verify_contract")
            self.assertFalse(res["isError"])
            payload = json.loads(res["content"][0]["text"])
            self.assertEqual(payload["schema"], 1)
            result = payload["result"]
            self.assertEqual(result["contract"]["id"], "mcp-verify")
            self.assertEqual(result["verdict"], "unverified")
            self.assertEqual(result["verification_state"], "INCONCLUSIVE")
            self.assertNotIn("policy", payload)
            claims = {claim["id"]: claim for claim in result["claims"]}
            self.assertEqual(claims["C1"]["status"], "verified")
            self.assertEqual(claims["C2"]["status"], "unverified")
            self.assertFalse(claims["C2"]["evidence"]["executed"])
            self.assertEqual(claims["C2"]["evidence"]["report_source"], "none")
            self.assertFalse((self.repo.root / "executed.txt").exists())

            md_res = self.call("ctxproof_verify_contract", {"format": "markdown"})
            self.assertFalse(md_res["isError"])
            self.assertIn("# ctxproof agent verification", md_res["content"][0]["text"])
            self.assertIn("**Verdict:** `UNVERIFIED`", md_res["content"][0]["text"])

            txt_res = self.call("ctxproof_verify_contract", {"format": "text"})
            self.assertFalse(txt_res["isError"])
            self.assertIn("agent verification", txt_res["content"][0]["text"])
            self.assertIn("UNVERIFIED", txt_res["content"][0]["text"])

        # Passive-only contract reaches VERIFIED state; staged scope works too.
        self.repo.write(
            "contracts/passive.toml",
            'schema = 1\n[task]\nid = "passive-only"\n'
            '[[claims]]\nid = "C1"\nstatement = "app changed"\nkind = "file_changed"\npath = "src/app.py"\n',
        )
        self.repo.stage()
        staged_res = self.call(
            "ctxproof_verify_contract",
            {"contract": "contracts/passive.toml", "staged": True},
        )
        self.assertFalse(staged_res["isError"])
        staged_payload = json.loads(staged_res["content"][0]["text"])
        self.assertEqual(staged_payload["result"]["verdict"], "verified")
        self.assertEqual(staged_payload["result"]["verification_state"], "VERIFIED")

        for arguments in (
            {"format": "sarif"},
            {"base": "main", "staged": True},
            {"base": ""},
            {"base": "b" * 257},
            {"staged": "true"},
            {"contract": ""},
            {"contract": "c" * 513},
            {"contract": "bad\x00contract.toml"},
            {"run_checks": True},
        ):
            with self.subTest(arguments=arguments):
                bad = self.server.handle_message(_call(70, "ctxproof_verify_contract", arguments))
                self.assertEqual(bad["error"]["code"], INVALID_PARAMS)

    def test_verify_contract_enforces_active_policy(self) -> None:
        self.repo.write("src/app.py", "def run():\n    return 2\n")
        self.repo.write("secrets/key.txt", "changed\n")
        self.repo.write(
            ".ctxproof-contract.toml",
            'schema = 1\n[task]\nid = "pol-task"\n'
            '[[claims]]\nid = "C1"\nstatement = "app exists"\nkind = "file_exists"\npath = "src/app.py"\n',
        )
        with tempfile.TemporaryDirectory(prefix="ctxproof-mcp-pol-") as ext:
            pol_path = Path(ext) / "strict-policy.toml"
            pol_path.write_text(
                'schema = 1\n[policy]\nid = "strict-mcp"\n'
                'required_rules = ["SP001"]\n'
                'forbidden_paths = ["secrets/*"]\n'
                "require_structured_tests = true\n",
                encoding="utf-8",
            )
            policy = load_policy(pol_path, repo_root=self.repo.root)
            weak_cfg = Config(ignore=("SP001",))
            pol_server = McpServer(self.repo.root, config=weak_cfg, policy=policy)
            pol_server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})

            res = pol_server.handle_message(_call(2, "ctxproof_verify_contract"))["result"]
            self.assertFalse(res["isError"])
            payload = json.loads(res["content"][0]["text"])
            self.assertEqual(payload["result"]["verdict"], "verified")
            self.assertEqual(payload["result"]["verification_state"], "POLICY_VIOLATION")
            self.assertTrue(payload["policy"]["external_policy_applied"])
            self.assertFalse(payload["policy"]["passed"])
            codes = {v["code"] for v in payload["policy"]["violations"]}
            self.assertIn("POL_IGNORED_REQUIRED_RULE", codes)
            self.assertIn("POL_FORBIDDEN_PATH", codes)
            self.assertIn("POL_MISSING_TEST_EVIDENCE", codes)

            md_res = pol_server.handle_message(
                _call(3, "ctxproof_verify_contract", {"format": "markdown"})
            )["result"]
            self.assertIn("## Policy", md_res["content"][0]["text"])
            self.assertIn("POLICY_VIOLATION", md_res["content"][0]["text"])

            txt_res = pol_server.handle_message(
                _call(4, "ctxproof_verify_contract", {"format": "text"})
            )["result"]
            self.assertIn("Policy     FAIL", txt_res["content"][0]["text"])

            # Compliant policy reports passed=True and keeps VERIFIED state.
            ok_path = Path(ext) / "ok-policy.toml"
            ok_path.write_text('schema = 1\n[policy]\nid = "ok-mcp"\n', encoding="utf-8")
            ok_policy = load_policy(ok_path, repo_root=self.repo.root)
            ok_server = McpServer(self.repo.root, policy=ok_policy)
            ok_server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            ok_res = ok_server.handle_message(_call(2, "ctxproof_verify_contract"))["result"]
            ok_payload = json.loads(ok_res["content"][0]["text"])
            self.assertEqual(ok_payload["result"]["verification_state"], "VERIFIED")
            self.assertTrue(ok_payload["policy"]["passed"])
            self.assertEqual(ok_payload["policy"]["violations"], [])

    def test_sandbox_status_tool(self) -> None:
        res = self.call("ctxproof_sandbox_status")
        self.assertFalse(res["isError"])
        payload = json.loads(res["content"][0]["text"])
        self.assertIn("bwrap", payload["sandbox_backends"])
        self.assertIn("firejail", payload["sandbox_backends"])
        self.assertIn("restricted-direct", payload["sandbox_backends"])
        self.assertFalse(payload["sandbox_backends"]["restricted-direct"]["isolated"])
        self.assertFalse(payload["default_execution_policy"]["allow_execution"])
        self.assertFalse(payload["mcp_execution_permitted"])

        bad = self.server.handle_message(_call(80, "ctxproof_sandbox_status", {"extra": 1}))
        self.assertEqual(bad["error"]["code"], INVALID_PARAMS)

    def test_policy_status_tool(self) -> None:
        inactive = self.call("ctxproof_policy_status")
        self.assertFalse(inactive["isError"])
        inactive_payload = json.loads(inactive["content"][0]["text"])
        self.assertFalse(inactive_payload["active"])
        self.assertIsNone(inactive_payload["policy_id"])
        self.assertIsNone(inactive_payload["policy_digest"])
        self.assertTrue(inactive_payload["compliant"])
        self.assertEqual(inactive_payload["violations"], [])

        # In-repo policies must always be rejected (both relative and absolute paths).
        self.repo.write("policy.toml", 'schema = 1\n[policy]\nid = "in-repo"\n')
        for bad_pol in ("policy.toml", str(self.repo.root / "policy.toml"), "\\\\server\\share\\p.toml"):
            with self.subTest(bad_pol=bad_pol):
                rejected = self.call("ctxproof_policy_status", {"policy": bad_pol})
                self.assertTrue(rejected["isError"])
                self.assertIn("policy check failed", rejected["content"][0]["text"])

        with tempfile.TemporaryDirectory(prefix="ctxproof-mcp-extpol-") as ext:
            ext_pol = Path(ext) / "org-policy.toml"
            ext_pol.write_text(
                'schema = 1\n[policy]\nid = "org-gate"\nfail_on = "error"\n'
                'required_rules = ["SP001"]\nmax_files = 15\n',
                encoding="utf-8",
            )
            ok_res = self.call("ctxproof_policy_status", {"policy": str(ext_pol)})
            self.assertFalse(ok_res["isError"])
            ok_payload = json.loads(ok_res["content"][0]["text"])
            self.assertTrue(ok_payload["active"])
            self.assertEqual(ok_payload["policy_id"], "org-gate")
            self.assertEqual(len(ok_payload["policy_digest"]), 64)
            self.assertTrue(ok_payload["compliant"])
            self.assertEqual(ok_payload["violations"], [])

            loaded = load_policy(ext_pol, repo_root=self.repo.root)
            weak_server = McpServer(
                self.repo.root,
                config=Config(ignore=("SP001",), max_files=100, fail_on="never"),
                policy=loaded,
            )
            weak_server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            weak_res = weak_server.handle_message(_call(2, "ctxproof_policy_status"))["result"]
            self.assertFalse(weak_res["isError"])
            weak_payload = json.loads(weak_res["content"][0]["text"])
            self.assertTrue(weak_payload["active"])
            self.assertFalse(weak_payload["compliant"])
            self.assertEqual(
                {v["code"] for v in weak_payload["violations"]},
                {"POL_IGNORED_REQUIRED_RULE", "POL_WEAKENED_MAX_FILES", "POL_WEAKENED_FAIL_ON"},
            )

        for invalid_args in (
            {"policy": ""},
            {"policy": 42},
            {"policy": "p" * 513},
            {"policy": "bad\npath.toml"},
            {"unknown": True},
        ):
            with self.subTest(invalid_args=invalid_args):
                bad = self.server.handle_message(_call(85, "ctxproof_policy_status", invalid_args))
                self.assertEqual(bad["error"]["code"], INVALID_PARAMS)

    def test_error_secret_redaction(self) -> None:
        env_val = "MCP_ENV_" + "VAL_987654"
        gh_tok = "ghp_" + "9fK2mQ7xR4tV8wZ1nC6bH3jL5sD0pY2aE7uG"
        with mock.patch.dict(os.environ, {"MCP_TEST_API_TOKEN": env_val}):
            secret_server = McpServer(self.repo.root)
        secret_server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})

        check_tok = secret_server.handle_message(
            _call(2, "ctxproof_check", {"base": gh_tok})
        )["result"]
        self.assertTrue(check_tok["isError"])
        self.assertNotIn(gh_tok, check_tok["content"][0]["text"])
        self.assertIn("[REDACTED]", check_tok["content"][0]["text"])

        check_env = secret_server.handle_message(
            _call(3, "ctxproof_check", {"base": env_val})
        )["result"]
        self.assertTrue(check_env["isError"])
        self.assertNotIn(env_val, check_env["content"][0]["text"])
        self.assertIn("[REDACTED]", check_env["content"][0]["text"])

        contract_err = secret_server.handle_message(
            _call(4, "ctxproof_verify_contract", {"contract": f"missing-{gh_tok}.toml"})
        )["result"]
        self.assertTrue(contract_err["isError"])
        self.assertNotIn(gh_tok, contract_err["content"][0]["text"])
        self.assertIn("[REDACTED]", contract_err["content"][0]["text"])

        with tempfile.TemporaryDirectory(prefix="ctxproof-mcp-sec-") as ext:
            missing_pol = Path(ext) / f"missing_{env_val}.toml"
            pol_err = secret_server.handle_message(
                _call(5, "ctxproof_policy_status", {"policy": str(missing_pol)})
            )["result"]
            self.assertTrue(pol_err["isError"])
            self.assertNotIn(env_val, pol_err["content"][0]["text"])
            self.assertIn("[REDACTED]", pol_err["content"][0]["text"])

        param_err = secret_server.handle_message(
            _call(6, "ctxproof_policy_status", {gh_tok: 1})
        )
        self.assertEqual(param_err["error"]["code"], INVALID_PARAMS)
        self.assertNotIn(gh_tok, param_err["error"]["message"])
        self.assertIn("[REDACTED]", param_err["error"]["message"])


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
                _call(6, "ctxproof_sandbox_status"),
                _call(7, "ctxproof_policy_status"),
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
            self.assertEqual(len(lines), 7, proc.stderr)
            responses = [json.loads(line) for line in lines]
            self.assertEqual([item["id"] for item in responses], [1, 2, 3, 4, 5, 6, 7])
            self.assertEqual(responses[0]["result"]["protocolVersion"], "2025-06-18")
            self.assertEqual(len(responses[1]["result"]["tools"]), 14)
            check_payload = json.loads(responses[3]["result"]["content"][0]["text"])
            self.assertEqual(check_payload["diff"]["mode"], "worktree")
            impact_payload = json.loads(responses[4]["result"]["content"][0]["text"])
            self.assertEqual(impact_payload["changed"], ["src/app.py"])
            sandbox_payload = json.loads(responses[5]["result"]["content"][0]["text"])
            self.assertFalse(sandbox_payload["default_execution_policy"]["allow_execution"])
            policy_payload = json.loads(responses[6]["result"]["content"][0]["text"])
            self.assertFalse(policy_payload["active"])


class McpV23ToolsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._repo = GitRepo(
            {
                "src/auth.py": "def verify_user(token: str) -> bool:\n    return bool(token)\n",
                "docs/guide.md": "# Guide\n\nSee `src/missing_old.py`.\n",
                "AGENTS.md": "# Instructions\n\nRun pytest cleanly.\n",
            }
        )
        self.addCleanup(self._repo.cleanup)
        self._repo.write("src/auth.py", "def verify_user(token: str) -> bool:\n    return len(token) > 3\n")
        self.server = McpServer(self._repo.root)
        self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
            }
        )

    def _call(self, cid: int, name: str, args: dict | None = None) -> dict:
        return self.server.handle_message(_call(cid, name, args or {}))

    def test_v23_tools_happy_paths_and_read_only_behavior(self) -> None:
        sym_res = self._call(1, "ctxproof_symbol_map", {"symbol": "verify_user", "format": "json"})["result"]
        self.assertFalse(sym_res["isError"])
        sym_data = json.loads(sym_res["content"][0]["text"])
        self.assertEqual(sym_data["returned_symbols"], 1)

        opt_res = self._call(2, "ctxproof_optimize_context", {"budget": 1500, "tokenizer": "code-aware", "format": "json"})["result"]
        self.assertFalse(opt_res["isError"])
        opt_data = json.loads(opt_res["content"][0]["text"])
        self.assertEqual(opt_data["budget_tokens"], 1500)
        self.assertEqual(opt_data["metadata"]["estimator"], "code-aware")
        self.assertTrue(opt_data["metadata"]["exact_bytes_verified"])

        rot_res = self._call(3, "ctxproof_context_rot", {"repo": True, "format": "json"})["result"]
        self.assertFalse(rot_res["isError"])
        rot_data = json.loads(rot_res["content"][0]["text"])
        self.assertTrue(any(i["rule"] == "ROT001" for i in rot_data["issues"]))

        ins_res = self._call(4, "ctxproof_validate_instructions", {"format": "json"})["result"]
        self.assertFalse(ins_res["isError"])
        ins_data = json.loads(ins_res["content"][0]["text"])
        self.assertIn("AGENTS.md", ins_data["files_scanned"])

        nl_res = self._call(
            5,
            "ctxproof_verify_nl_claims",
            {"text": "Updated src/auth.py and improved readability cleanly.", "format": "json"},
        )["result"]
        self.assertFalse(nl_res["isError"])
        nl_payload = json.loads(nl_res["content"][0]["text"])
        nl_data = nl_payload["result"]
        self.assertEqual(nl_data["verifiable_count"], 1)
        self.assertEqual(nl_data["unverifiable_count"], 1)

    def test_v23_tools_input_validation_bounds(self) -> None:
        bad_calls = [
            _call(10, "ctxproof_symbol_map", {"limit": 0}),
            _call(11, "ctxproof_symbol_map", {"max_tokens": True}),
            _call(12, "ctxproof_optimize_context", {"budget": 10}),
            _call(17, "ctxproof_optimize_context", {"budget": 200, "tokenizer": "invalid_model"}),
            _call(13, "ctxproof_context_rot", {"repo": True, "base": "HEAD"}),
            _call(14, "ctxproof_validate_instructions", {"max_tokens_warning": -5}),
            _call(15, "ctxproof_verify_nl_claims", {"text": ""}),
            _call(16, "ctxproof_verify_nl_claims", {"text": "ok\0bad"}),
        ]
        for req in bad_calls:
            resp = self.server.handle_message(req)
            self.assertEqual(resp["error"]["code"], INVALID_PARAMS, req)


if __name__ == "__main__":
    unittest.main()
