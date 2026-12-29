"""Unit tests for Claude Code and Google Antigravity PreToolUse adapters."""
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Dict

from agent_guard.adapters import antigravity, claude_code
from agent_guard.engine import evaluate
from agent_guard.types import Decision, GuardConfig, GuardResult


class IsolatedEnvTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.home_dir = base / "home"
        self.claude_dir = base / "claude"
        self.agy_dir = base / "agy"
        self.ag_cfg_dir = base / "agent-guard-cfg"
        self.git_global_cfg = base / "gitconfig"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.isolated_env: Dict[str, str] = {
            "HOME": str(self.home_dir),
            "CLAUDE_CONFIG_DIR": str(self.claude_dir),
            "AGY_CONFIG_DIR": str(self.agy_dir),
            "AGENT_GUARD_CONFIG_DIR": str(self.ag_cfg_dir),
            "GIT_CONFIG_GLOBAL": str(self.git_global_cfg),
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()


class TestClaudeCodeAdapter(IsolatedEnvTestCase):
    def test_parse_bash_and_powershell_payloads(self) -> None:
        bash_raw = json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "gh repo create demo --public"},
                "cwd": str(self.home_dir),
            }
        )
        inv = claude_code.parse_payload(bash_raw)
        self.assertIsNotNone(inv)
        assert inv is not None
        self.assertEqual(inv.harness, "claude")
        self.assertEqual(inv.tool_name, "Bash")
        self.assertEqual(inv.command, "gh repo create demo --public")
        self.assertEqual(inv.cwd, str(self.home_dir))

        ps_raw = json.dumps(
            {
                "tool_name": "PowerShell",
                "tool_input": {"command": "gh repo edit acme/app --visibility public"},
            }
        )
        ps_inv = claude_code.parse_payload(ps_raw)
        self.assertIsNotNone(ps_inv)
        assert ps_inv is not None
        self.assertEqual(ps_inv.tool_name, "PowerShell")
        self.assertIn("--visibility public", ps_inv.command)

    def test_parse_ignores_irrelevant_or_malformed_claude_payloads(self) -> None:
        cases = [
            "",
            "{not-json",
            "[]",
            json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}}),
            json.dumps({"tool_name": "Bash", "tool_input": {"command": "   "}}),
            json.dumps({"tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}}),
            json.dumps({"tool_name": "mcp__docs__get_page", "tool_input": {"id": "123"}}),
        ]
        for raw in cases:
            self.assertIsNone(claude_code.parse_payload(raw), msg=f"Expected None for {raw!r}")

    def test_parse_outward_mcp_tools_extracts_text_and_file_paths(self) -> None:
        outward_tools = [
            "mcp__docs__publish_version",
            "mcp__docs__edit_version",
            "mcp__site__publish_files",
            "mcp__tracker__create",
            "mcp__wiki__update",
            "mcp__cms__batch",
        ]
        for tool_name in outward_tools:
            raw = json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": tool_name,
                    "cwd": str(self.home_dir),
                    "tool_input": {
                        "title": "Project Summary",
                        "content": "Architecture overview for Northwind",
                        "new_text": "Updated section",
                        "files": ["a.md", "b.md"],
                        "file_paths": ["c.md"],
                        "path": "root.md",
                    },
                }
            )
            inv = claude_code.parse_payload(raw)
            self.assertIsNotNone(inv, msg=f"Expected ToolInvocation for {tool_name}")
            assert inv is not None
            self.assertEqual(inv.harness, "claude")
            self.assertEqual(inv.tool_name, tool_name)
            field_dict = dict(inv.text_fields)
            self.assertEqual(field_dict.get("title"), "Project Summary")
            self.assertEqual(field_dict.get("content"), "Architecture overview for Northwind")
            self.assertEqual(field_dict.get("new_text"), "Updated section")
            self.assertEqual(inv.file_paths, ("a.md", "b.md", "c.md", "root.md"))

        env = dict(self.isolated_env)
        env["AGENT_GUARD_BLOCKLIST_TEXT"] = "Northwind\n"
        mcp_inv = claude_code.parse_payload(
            json.dumps(
                {
                    "tool_name": "mcp__docs__publish_version",
                    "cwd": str(self.home_dir),
                    "tool_input": {"title": "Northwind Architecture", "content": "Details"},
                }
            )
        )
        assert mcp_inv is not None
        res = evaluate(mcp_inv, GuardConfig(), env=env)
        self.assertEqual(res.decision, Decision.ASK)

        nested_batch = claude_code.parse_payload(
            json.dumps(
                {
                    "tool_name": "mcp__cms__batch",
                    "cwd": str(self.home_dir),
                    "tool_input": {
                        "operations": [{"title": "Release Plan", "content": "Northwind rollout"}],
                        "files": [{"path": "virtual/slug.md", "content": "Inline body"}],
                    },
                }
            )
        )
        self.assertIsNotNone(nested_batch)
        assert nested_batch is not None
        self.assertEqual(nested_batch.file_paths, ())
        self.assertEqual(evaluate(nested_batch, GuardConfig(), env=env).decision, Decision.ASK)

    def test_claude_format_response_and_stderr_warnings(self) -> None:
        deny_out = claude_code.format_response(GuardResult.deny("public_repo", "Public repos disabled"))
        self.assertEqual(
            json.loads(deny_out),
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": "Public repos disabled",
                }
            },
        )

        ask_out = claude_code.format_response(GuardResult.ask("sensitive_terms", "Confirm outward term"))
        self.assertEqual(
            json.loads(ask_out),
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "ask",
                    "permissionDecisionReason": "Confirm outward term",
                }
            },
        )

        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            allow_out = claude_code.format_response(
                GuardResult.allow("agent-guard", warnings=("Invalid timezone", "Missing blocklist"))
            )
        self.assertEqual(allow_out, "")
        self.assertIn("Invalid timezone", err_buf.getvalue())
        self.assertIn("Missing blocklist", err_buf.getvalue())


class TestAntigravityAdapter(IsolatedEnvTestCase):
    def test_parse_antigravity_pre_tool_use_run_command(self) -> None:
        raw = json.dumps(
            {
                "conversationId": "conv-123",
                "hookEventName": "PreToolUse",
                "cwd": str(self.home_dir),
                "toolCall": {
                    "id": "call-1",
                    "name": "run_command",
                    "args": {"CommandLine": "gh repo create demo --public"},
                },
            }
        )
        inv = antigravity.parse_payload(raw)
        self.assertIsNotNone(inv)
        assert inv is not None
        self.assertEqual(inv.harness, "antigravity")
        self.assertEqual(inv.tool_name, "run_command")
        self.assertEqual(inv.command, "gh repo create demo --public")
        self.assertEqual(inv.cwd, str(self.home_dir))

    def test_parse_antigravity_rejects_non_pretooluse_or_non_run_command(self) -> None:
        cases = [
            "",
            "{invalid",
            json.dumps(
                {
                    "hookEventName": "PostToolUse",
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}},
                }
            ),
            json.dumps(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"name": "read_file", "args": {"Path": "/tmp/a"}},
                }
            ),
            json.dumps(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "   "}},
                }
            ),
            json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}}}),
        ]
        for raw in cases:
            self.assertIsNone(antigravity.parse_payload(raw), msg=f"Expected None for {raw!r}")

    def test_antigravity_strict_protojson_and_stderr_warning_routing(self) -> None:
        err_deny = io.StringIO()
        with contextlib.redirect_stderr(err_deny):
            deny_str = antigravity.format_response(
                GuardResult.deny("public_repo", "Blocked public creation", warnings=("warn-one",))
            )
        deny_obj = json.loads(deny_str)
        self.assertEqual(set(deny_obj.keys()), {"decision", "reason"})
        self.assertEqual(deny_obj, {"decision": "deny", "reason": "Blocked public creation"})
        self.assertIn("warn-one", err_deny.getvalue())

        ask_str = antigravity.format_response(GuardResult.ask("sensitive_terms", "Confirm gist secret"))
        ask_obj = json.loads(ask_str)
        self.assertEqual(set(ask_obj.keys()), {"decision", "reason"})
        self.assertEqual(ask_obj, {"decision": "force_ask", "reason": "Confirm gist secret"})

        err_allow = io.StringIO()
        with contextlib.redirect_stderr(err_allow):
            allow_str = antigravity.format_response(
                GuardResult.allow("agent-guard", warnings=("tz fallback warning",))
            )
        allow_obj = json.loads(allow_str)
        self.assertEqual(allow_obj, {})
        self.assertEqual(list(allow_obj.keys()), [])
        self.assertIn("tz fallback warning", err_allow.getvalue())
        self.assertNotIn("tz fallback warning", allow_str)


if __name__ == "__main__":
    unittest.main()
