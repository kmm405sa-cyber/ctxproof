"""Tests for agent contracts, deterministic claim verification and verdicts."""

from __future__ import annotations

import json
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from ctxproof.agent import (
    CONTRACT_TEMPLATE,
    ContractError,
    load_contract,
    parse_contract,
    render_agent,
    render_agent_json,
    render_agent_markdown,
    render_agent_text,
    verify_contract,
)
from ctxproof.config import Config, Suppression
from tests.helpers import GitRepo, invoke

FIXTURE_LINE = 'AWS_KEY = "' + "AKIA" + "Z7Q2LMN4RT9WX3KP" + '"\n'


def _base(title: str = "Test task", task_id: str = "task-1") -> dict:
    return {"schema": 1, "task": {"id": task_id, "title": title, "description": "desc"}}


def _with_claims(*claims: dict, title: str = "Test task", task_id: str = "task-1") -> dict:
    data = _base(title, task_id)
    data["claims"] = list(claims)
    return data


def _claim(claim_id: str, kind: str, **kwargs) -> dict:
    data = {"id": claim_id, "statement": f"claim {claim_id}", "kind": kind}
    data.update(kwargs)
    return data


class ContractParsingTests(unittest.TestCase):
    def test_full_contract(self) -> None:
        data = _with_claims(
            _claim("C1", "file_changed", path="./src/orders.py"),
            _claim("C2", "file_exists", path="src/orders.py"),
            _claim("C3", "symbol_defined", path="src/orders.py", symbol="validate_order"),
            _claim("C4", "test_passes", command=["python", "-m", "unittest"], timeout=30),
            _claim("C5", "docs_updated", path="docs/*.md"),
            _claim("C6", "no_findings", severity="warning", required=False),
            title="  Deliver   feature  ",
        )
        data["task"]["description"] = "  line one\n  line two  "
        contract = parse_contract(data, source="test")
        self.assertEqual(contract.id, "task-1")
        self.assertEqual(contract.title, "Deliver feature")
        self.assertEqual(contract.description, "line one line two")
        self.assertEqual(contract.claims[0].path, "src/orders.py")
        self.assertTrue(contract.claims[0].required)
        self.assertEqual(contract.claims[3].command, ("python", "-m", "unittest"))
        self.assertEqual(contract.claims[3].timeout, 30)
        self.assertEqual(contract.claims[5].severity, "warning")
        self.assertFalse(contract.claims[5].required)
        self.assertEqual(contract.claims[5].statement, "claim C6")

    def test_defaults_for_optional_fields(self) -> None:
        contract = parse_contract(
            _with_claims(
                _claim("C1", "docs_updated"),
                _claim("C2", "no_findings"),
                _claim("C3", "test_passes", command=["true"]),
            )
        )
        self.assertIsNone(contract.claims[0].path)
        self.assertEqual(contract.claims[1].severity, "error")
        self.assertEqual(contract.claims[2].timeout, 120)
        self.assertEqual(contract.title, "Test task")

    def test_invalid_contracts_are_rejected(self) -> None:
        valid = _claim("C1", "file_exists", path="src/app.py")
        cases: dict[str, dict] = {
            "unknown top": {**_with_claims(valid), "extra": 1},
            "schema": {**_with_claims(valid), "schema": 99},
            "missing task": {"claims": [valid]},
            "task not table": {"task": "x", "claims": [valid]},
            "task unknown key": {"task": {"id": "t", "owner": "me"}, "claims": [valid]},
            "bad task id": {"task": {"id": "has spaces"}, "claims": [valid]},
            "long title": {"task": {"id": "t", "title": "x" * 201}, "claims": [valid]},
            "long description": {"task": {"id": "t", "description": "x" * 1001}, "claims": [valid]},
            "missing claims": {"task": {"id": "t"}},
            "empty claims": {"task": {"id": "t"}, "claims": []},
            "claim not table": {"task": {"id": "t"}, "claims": ["C1"]},
            "bad claim id": _with_claims({**valid, "id": "bad id"}),
            "duplicate id": _with_claims(valid, valid),
            "unknown kind": _with_claims({**valid, "kind": "trust_me"}),
            "empty statement": _with_claims({**valid, "statement": "   "}),
            "long statement": _with_claims({**valid, "statement": "x" * 501}),
            "required not bool": _with_claims({**valid, "required": "yes"}),
            "unknown claim key": _with_claims({**valid, "optional": True}),
            "missing path": _with_claims(_claim("C1", "file_changed")),
            "missing exists path": _with_claims(_claim("C1", "file_exists")),
            "absolute path": _with_claims(_claim("C1", "file_exists", path="/etc/passwd")),
            "escaping path": _with_claims(_claim("C1", "file_exists", path="../secret")),
            "drive path": _with_claims(_claim("C1", "file_exists", path="C:/secret")),
            "glob literal path": _with_claims(_claim("C1", "file_exists", path="src/*.py")),
            "path key on test kind": _with_claims(_claim("C1", "test_passes", command=["true"], path="x")),
            "missing command": _with_claims(_claim("C1", "test_passes")),
            "empty command": _with_claims(_claim("C1", "test_passes", command=[])),
            "empty command part": _with_claims(_claim("C1", "test_passes", command=["python", ""])),
            "command not list": _with_claims(_claim("C1", "test_passes", command="pytest")),
            "timeout too low": _with_claims(_claim("C1", "test_passes", command=["true"], timeout=0)),
            "timeout too high": _with_claims(_claim("C1", "test_passes", command=["true"], timeout=301)),
            "timeout bool": _with_claims(_claim("C1", "test_passes", command=["true"], timeout=True)),
            "bad severity": _with_claims(_claim("C1", "no_findings", severity="fatal")),
            "symbol missing": _with_claims(_claim("C1", "symbol_defined", path="a.py")),
            "symbol invalid": _with_claims(
                _claim("C1", "symbol_defined", path="a.py", symbol="not valid!")
            ),
            "all optional": _with_claims(_claim("C1", "file_exists", path="a.py", required=False)),
        }
        for name, data in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(ContractError):
                    parse_contract(data, source="test")

    def test_template_parses_as_toml_but_requires_claims(self) -> None:
        data = tomllib.loads(CONTRACT_TEMPLATE)
        self.assertEqual(data["schema"], 1)
        self.assertIn("id", data["task"])
        with self.assertRaises(ContractError):
            parse_contract(data)


class ContractLoadingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ctxproof-contract-")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_load_records_digest(self) -> None:
        path = self.root / "c.toml"
        text = 'schema = 1\n[task]\nid = "t1"\n[[claims]]\nid = "C1"\nstatement = "exists"\nkind = "file_exists"\npath = "a.py"\n'
        path.write_text(text, encoding="utf-8", newline="\n")
        contract = load_contract(path)
        self.assertEqual(contract.path, path)
        self.assertEqual(contract.id, "t1")
        self.assertEqual(len(contract.sha256), 64)

    def test_load_errors(self) -> None:
        with self.assertRaises(ContractError) as ctx:
            load_contract(self.root / "missing.toml")
        self.assertIn("not found", str(ctx.exception))
        bad = self.root / "bad.toml"
        bad.write_text("[task\n", encoding="utf-8")
        with self.assertRaises(ContractError) as ctx:
            load_contract(bad)
        self.assertIn("invalid TOML", str(ctx.exception))
        big = self.root / "big.toml"
        big.write_bytes(b"#" * (1024 * 1024 + 1))
        with self.assertRaises(ContractError) as ctx:
            load_contract(big)
        self.assertIn("larger than", str(ctx.exception))


class VerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = GitRepo(
            {
                "src/app.py": "def existing():\n    return 1\n",
                "web/app.js": "export function validateOrder(x) {\n  return x > 0;\n}\n",
                "src/legacy.txt": "nothing here\n",
            }
        )
        self.addCleanup(self.repo.cleanup)
        self.repo.write("src/app.py", "def existing():\n    return 2\n\ndef added():\n    return 3\n")
        self.repo.write("README.md", "# Test Repository\n\nSee the [guide](docs/guide.md).\n\nUpdated docs.\n")

    def _contract(self, *claims: dict):
        return parse_contract(_with_claims(*claims), source="test")

    def test_change_exists_and_symbol_claims(self) -> None:
        report = self.repo.scan()
        contract = self._contract(
            _claim("C1", "file_changed", path="src/*.py"),
            _claim("C2", "file_changed", path="src/*.js"),
            _claim("C3", "file_exists", path="src/app.py"),
            _claim("C4", "file_exists", path="src/missing.py"),
            _claim("C5", "symbol_defined", path="src/app.py", symbol="added"),
            _claim("C6", "symbol_defined", path="src/app.py", symbol="existing"),
            _claim("C7", "symbol_defined", path="src/app.py", symbol="phantom"),
            _claim("C8", "symbol_defined", path="web/app.js", symbol="validateOrder"),
            _claim("C9", "symbol_defined", path="web/app.js", symbol="nopeSymbol"),
            _claim("C10", "symbol_defined", path="src/legacy.txt", symbol="anything"),
            _claim("C11", "docs_updated", path="docs/*.md"),
            _claim("C12", "docs_updated", path="README.md"),
        )
        result = verify_contract(self.repo.root, contract, report)
        status = {claim.id: claim.status for claim in result.claims}
        self.assertEqual(
            status,
            {
                "C1": "verified",
                "C2": "refuted",
                "C3": "verified",
                "C4": "refuted",
                "C5": "verified",
                "C6": "verified",
                "C7": "refuted",
                "C8": "verified",
                "C9": "refuted",
                "C10": "unverified",
                "C11": "refuted",
                "C12": "verified",
            },
        )
        by_id = {claim.id: claim for claim in result.claims}
        self.assertEqual(by_id["C1"].evidence["matched"], ["src/app.py"])
        self.assertEqual(by_id["C5"].evidence["kind"], "ast")
        self.assertEqual(by_id["C5"].evidence["line"], 4)
        self.assertEqual(by_id["C8"].evidence["kind"], "line-pattern")
        self.assertIn("no symbol extractor", by_id["C10"].reason)
        self.assertEqual(result.verdict, "failed")
        self.assertEqual(result.counts, {"verified": 6, "refuted": 5, "unverified": 1})

    def test_symbol_defined_refutations_for_bad_or_nested_python(self) -> None:
        self.repo.write("src/nested.py", "def outer():\n    def inner():\n        pass\n")
        self.repo.write("src/broken.py", "def broken(:\n    pass\n")
        report = self.repo.scan()
        contract = self._contract(
            _claim("C1", "symbol_defined", path="src/nested.py", symbol="inner"),
            _claim("C2", "symbol_defined", path="src/nested.py", symbol="outer"),
            _claim("C3", "symbol_defined", path="src/broken.py", symbol="broken"),
            _claim("C4", "symbol_defined", path="src/missing.py", symbol="ghost"),
        )
        status = {c.id: (c.status, c.reason) for c in verify_contract(self.repo.root, contract, report).claims}
        self.assertEqual(status["C1"][0], "refuted")
        self.assertIn("not defined at module top level", status["C1"][1])
        self.assertEqual(status["C2"][0], "verified")
        self.assertEqual(status["C3"][0], "refuted")
        self.assertIn("could not be parsed", status["C3"][1])
        self.assertEqual(status["C4"][0], "refuted")
        self.assertIn("missing", status["C4"][1])

    def test_optional_claims_do_not_change_verdict(self) -> None:
        report = self.repo.scan()
        contract = self._contract(
            _claim("C1", "file_exists", path="src/app.py"),
            _claim("C2", "file_exists", path="missing.py", required=False),
            _claim("C3", "test_passes", command=["definitely-not-a-real-binary"], required=False),
        )
        result = verify_contract(self.repo.root, contract, report)
        self.assertEqual(result.verdict, "verified")
        self.assertEqual(result.counts, {"verified": 1, "refuted": 1, "unverified": 1})

    def test_unverified_required_claim_makes_verdict_unverified(self) -> None:
        report = self.repo.scan()
        contract = self._contract(
            _claim("C1", "file_exists", path="src/app.py"),
            _claim("C2", "test_passes", command=[sys.executable, "-c", "raise SystemExit(0)"]),
        )
        result = verify_contract(self.repo.root, contract, report)
        self.assertEqual(result.verdict, "unverified")
        claim = result.claims[1]
        self.assertEqual(claim.status, "unverified")
        self.assertIn("--run-checks", claim.reason)
        self.assertFalse(claim.evidence["executed"])

    def test_refuted_takes_precedence_over_unverified(self) -> None:
        report = self.repo.scan()
        contract = self._contract(
            _claim("C1", "file_exists", path="missing.py"),
            _claim("C2", "test_passes", command=["true"]),
        )
        result = verify_contract(self.repo.root, contract, report)
        self.assertEqual(result.verdict, "failed")

    def test_test_passes_execution_gating_and_outcomes(self) -> None:
        report = self.repo.scan()
        leak = "LEAK_" + "SENTINEL_OUTPUT"
        contract = self._contract(
            _claim(
                "C1",
                "test_passes",
                command=[sys.executable, "-c", "print('LEAK_' + 'SENTINEL_OUTPUT')"],
            ),
            _claim("C2", "test_passes", command=[sys.executable, "-c", "raise SystemExit(3)"]),
            _claim("C3", "test_passes", command=["definitely-not-a-real-binary-xyz"]),
            _claim(
                "C4",
                "test_passes",
                command=[sys.executable, "-c", "import time; time.sleep(5)"],
                timeout=1,
            ),
            _claim("C5", "test_passes", command=["./../../escape.sh"]),
        )
        offline = verify_contract(self.repo.root, contract, report, run_checks=False)
        self.assertEqual({claim.status for claim in offline.claims}, {"unverified"})
        self.assertEqual(offline.verdict, "unverified")

        executed = verify_contract(self.repo.root, contract, report, run_checks=True)
        by_id = {claim.id: claim for claim in executed.claims}
        self.assertEqual(by_id["C1"].status, "verified")
        self.assertTrue(by_id["C1"].evidence["executed"])
        self.assertEqual(by_id["C1"].evidence["exit_code"], 0)
        self.assertEqual(by_id["C2"].status, "refuted")
        self.assertEqual(by_id["C2"].evidence["exit_code"], 3)
        self.assertEqual(by_id["C3"].status, "unverified")
        self.assertIn("FileNotFoundError", by_id["C3"].reason)
        self.assertEqual(by_id["C4"].status, "refuted")
        self.assertTrue(by_id["C4"].evidence["timed_out"])
        self.assertIn("timed out after 1s", by_id["C4"].reason)
        self.assertEqual(by_id["C5"].status, "unverified")
        self.assertIn("escapes the repository", by_id["C5"].reason)
        self.assertEqual(executed.verdict, "failed")

        for output in (
            render_agent_text(executed),
            render_agent_markdown(executed),
            render_agent_json(executed),
        ):
            self.assertNotIn(leak, output)

    def test_no_findings_claim_uses_active_findings_only(self) -> None:
        self.repo.write("src/secret.py", "x = 1\n" + FIXTURE_LINE)
        report = self.repo.scan()
        contract = self._contract(
            _claim("C1", "no_findings", severity="error"),
            _claim("C2", "no_findings", severity="info", required=False),
        )
        result = verify_contract(self.repo.root, contract, report)
        self.assertEqual(result.verdict, "failed")
        first = result.claims[0]
        self.assertEqual(first.status, "refuted")
        self.assertEqual(first.evidence["rule_ids"], ["SP001"])
        self.assertEqual(result.claims[1].status, "refuted")
        self.assertGreater(result.claims[0].evidence["matching_findings"], 0)

        suppressed_report = self.repo.scan(
            config=Config(suppressions=(Suppression(rule="SP001", reason="fixture"),))
        )
        clean_contract = self._contract(_claim("C1", "no_findings", severity="error"))
        self.assertEqual(
            verify_contract(self.repo.root, clean_contract, suppressed_report).verdict, "verified"
        )


class AgentRenderTests(unittest.TestCase):
    def _result(self, root: Path):
        contract = parse_contract(
            _with_claims(
                _claim("C1", "file_exists", path="src/app.py"),
                _claim(
                    "C2",
                    "file_exists",
                    path="missing.py",
                    statement="pipe | <script>alert(1)</script>\x1b[31m",
                ),
                title="Title <b> & more",
                task_id="task-1",
            )
        )
        return verify_contract(root, contract, _empty_report())

    def test_text_markdown_json_rendering(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ctxproof-agent-render-") as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            result = self._result(root)
        text = render_agent(result, "text")
        self.assertIn("agent verification", text)
        self.assertIn("FAILED", text)
        self.assertIn("PASS  C1", text)
        self.assertIn("FAIL  C2", text)
        self.assertIn("1 verified \u00b7 1 refuted \u00b7 0 unverified", text)
        self.assertIn("deterministic evidence", text)
        self.assertNotIn("\x1b", text)

        colored = render_agent_text(result, color=True)
        self.assertIn("\x1b[", colored)

        markdown = render_agent_markdown(result)
        self.assertIn("# ctxproof agent verification", markdown)
        self.assertIn("**Verdict:** `FAILED`", markdown)
        self.assertIn("| `C1` | file_exists | yes | `verified` |", markdown)
        self.assertIn("pipe \\| &lt;script&gt;alert(1)&lt;/script&gt;", markdown)
        self.assertNotIn("<script>alert", markdown)
        self.assertIn("Title &lt;b&gt; &amp; more", markdown)

        payload = json.loads(render_agent_json(result))
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["result"]["verdict"], "failed")
        self.assertEqual(payload["result"]["summary"]["total"], 2)
        self.assertEqual(
            payload["result"]["summary"],
            {"verified": 1, "refuted": 1, "unverified": 0, "total": 2, "required": 2},
        )
        with self.assertRaises(ValueError):
            render_agent(result, "xml")


def _empty_report():
    from ctxproof.model import ChangeSet, Report

    return Report(
        repository="demo",
        mode="worktree",
        label="working tree vs HEAD",
        changes=ChangeSet(files=[], mode="worktree", label="working tree vs HEAD"),
        findings=[],
    )


class AgentCliTests(unittest.TestCase):
    def test_template_command_writes_file(self) -> None:
        with GitRepo() as repo:
            target = repo.root / "contract-template.toml"
            code, out, err = invoke(["agent", "template", "-o", str(target)])
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "")
            self.assertEqual(target.read_text(encoding="utf-8"), CONTRACT_TEMPLATE)
            code, out, _ = invoke(["agent", "template"])
            self.assertEqual(code, 0)
            self.assertEqual(out, CONTRACT_TEMPLATE)

    def test_cli_verify_exit_codes_and_run_checks(self) -> None:
        with GitRepo({"src/app.py": "def run():\n    return 1\n"}) as repo:
            repo.write("src/app.py", "def run():\n    return 2\n\ndef added():\n    return True\n")
            command = [sys.executable, "-c", "print('CLI_' + 'LEAK'); raise SystemExit(0)"]
            command_toml = "[" + ", ".join(json.dumps(part) for part in command) + "]"
            contract_text = (
                'schema = 1\n[task]\nid = "cli-task"\ntitle = "CLI task"\n'
                '[[claims]]\nid = "C1"\nstatement = "added exists"\nkind = "symbol_defined"\n'
                'path = "src/app.py"\nsymbol = "added"\n'
                '[[claims]]\nid = "C2"\nstatement = "checks pass"\nkind = "test_passes"\n'
                f"command = {command_toml}\n"
            )
            repo.write(".ctxproof-contract.toml", contract_text)

            code, out, err = invoke(["-C", str(repo.root), "agent", "verify", "--format", "json"])
            self.assertEqual(code, 1, err)
            payload = json.loads(out)
            self.assertEqual(payload["result"]["verdict"], "unverified")

            code, out, err = invoke(
                ["-C", str(repo.root), "agent", "verify", "--run-checks", "--format", "json"]
            )
            self.assertEqual(code, 0, err)
            payload = json.loads(out)
            self.assertEqual(payload["result"]["verdict"], "verified")
            self.assertNotIn("CLI_LEAK", out + err)

            code, out, err = invoke(["-C", str(repo.root), "agent", "verify", "--run-checks"])
            self.assertEqual(code, 0, err)
            self.assertIn("VERIFIED", out)
            self.assertIn("C1", out)
            self.assertNotIn("CLI_LEAK", out + err)

            repo.write(
                ".ctxproof-contract.toml",
                contract_text.replace('symbol = "added"', 'symbol = "missing"'),
            )
            code, out, err = invoke(
                ["-C", str(repo.root), "agent", "verify", "--run-checks", "--format", "markdown"]
            )
            self.assertEqual(code, 1)
            self.assertIn("**Verdict:** `FAILED`", out)

    def test_cli_contract_errors_return_two(self) -> None:
        with GitRepo() as repo:
            code, _, err = invoke(["-C", str(repo.root), "agent", "verify"])
            self.assertEqual(code, 2)
            self.assertIn("contract file not found", err)
            repo.write(".ctxproof-contract.toml", "schema = 1\n[task]\nid = 't'\n")
            code, _, err = invoke(["-C", str(repo.root), "agent", "verify"])
            self.assertEqual(code, 2)
            self.assertIn("at least one [[claims]]", err)

    def test_cli_contract_path_must_stay_inside_repository(self) -> None:
        with GitRepo() as repo:
            outside = Path(repo.root).parent / "ctxproof-outside-contract.toml"
            outside.write_text(
                'schema = 1\n[task]\nid = "outside"\n[[claims]]\nid = "C1"\n'
                'statement = "outside exists"\nkind = "file_exists"\npath = "README.md"\n',
                encoding="utf-8",
            )
            try:
                for value in ("../" + outside.name, str(outside)):
                    with self.subTest(value=value):
                        code, _, err = invoke(
                            ["-C", str(repo.root), "agent", "verify", "--contract", value]
                        )
                        self.assertEqual(code, 2)
                        self.assertIn("must be inside the repository", err)
            finally:
                outside.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
