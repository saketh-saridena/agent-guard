"""Unit tests for Claude Code, Google Antigravity, Grok Build (Cursor), and OpenAI Codex adapters."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Dict

from agent_guard.adapters import antigravity, claude_code, codex, cursor
from agent_guard.engine import evaluate
from agent_guard.types import Decision, GuardConfig, GuardResult


class IsolatedEnvTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.home_dir = base / "home"
        self.claude_dir = base / "claude"
        self.agy_dir = base / "agy"
        self.cursor_dir = base / "cursor"
        self.codex_dir = base / "codex"
        self.ag_cfg_dir = base / "agent-guard-cfg"
        self.git_global_cfg = base / "gitconfig"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.isolated_env: Dict[str, str] = {
            "HOME": str(self.home_dir),
            "CLAUDE_CONFIG_DIR": str(self.claude_dir),
            "AGY_CONFIG_DIR": str(self.agy_dir),
            "CURSOR_CONFIG_DIR": str(self.cursor_dir),
            "CODEX_HOME": str(self.codex_dir),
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


class TestCursorAdapter(IsolatedEnvTestCase):
    def test_parse_cursor_before_shell_execution_and_workspace_roots_fallback(self) -> None:
        raw = json.dumps(
            {
                "conversation_id": "conv-cursor-1",
                "hook_event_name": "beforeShellExecution",
                "command": "gh repo create demo --public",
                "cwd": str(self.home_dir),
                "workspace_roots": ["/unused/fallback"],
            }
        )
        inv = cursor.parse_payload(raw)
        self.assertIsNotNone(inv)
        assert inv is not None
        self.assertEqual(inv.harness, "cursor")
        self.assertEqual(inv.tool_name, "shell")
        self.assertEqual(inv.command, "gh repo create demo --public")
        self.assertEqual(inv.cwd, str(self.home_dir))

        # Fallback to workspace_roots[0] when cwd is empty or omitted, and hook_event_name omitted.
        fallback_raw = json.dumps(
            {
                "command": "git status",
                "cwd": "",
                "workspace_roots": [str(self.home_dir), "/tmp/secondary"],
            }
        )
        fallback_inv = cursor.parse_payload(fallback_raw)
        self.assertIsNotNone(fallback_inv)
        assert fallback_inv is not None
        self.assertEqual(fallback_inv.harness, "cursor")
        self.assertEqual(fallback_inv.tool_name, "shell")
        self.assertEqual(fallback_inv.command, "git status")
        self.assertEqual(fallback_inv.cwd, str(self.home_dir))

        # Non-string or empty workspace_roots falls back cleanly to "".
        no_ws_inv = cursor.parse_payload(
            json.dumps({"command": "pwd", "workspace_roots": [123]})
        )
        self.assertIsNotNone(no_ws_inv)
        assert no_ws_inv is not None
        self.assertEqual(no_ws_inv.cwd, "")

    def test_parse_cursor_rejects_invalid_or_other_hook_events(self) -> None:
        cases = [
            "",
            "{invalid",
            "[]",
            json.dumps({"hook_event_name": "afterFileEdit", "command": "ls"}),
            json.dumps({"hook_event_name": "stop", "command": "ls"}),
            json.dumps({"hook_event_name": "beforeShellExecution", "command": "   "}),
            json.dumps({"hook_event_name": "beforeShellExecution"}),
            json.dumps({"command": ["ls", "-la"]}),
        ]
        for raw in cases:
            self.assertIsNone(cursor.parse_payload(raw), msg=f"Expected None for {raw!r}")

    def test_cursor_format_response_exit_codes_and_stderr_warnings(self) -> None:
        err_deny = io.StringIO()
        with contextlib.redirect_stderr(err_deny):
            deny_str, deny_rc = cursor.format_response(
                GuardResult.deny("public_repo", "Public repos disabled", warnings=("cursor-warn-1",))
            )
        self.assertEqual(deny_rc, 2)
        self.assertEqual(
            json.loads(deny_str),
            {
                "permission": "deny",
                "user_message": "Public repos disabled",
                "agent_message": "Public repos disabled",
            },
        )
        self.assertNotIn("userMessage", json.loads(deny_str))
        self.assertNotIn("agentMessage", json.loads(deny_str))
        self.assertIn("cursor-warn-1", err_deny.getvalue())
        self.assertNotIn("cursor-warn-1", deny_str)

        ask_str, ask_rc = cursor.format_response(
            GuardResult.ask("sensitive_terms", "Confirm outward term")
        )
        self.assertEqual(ask_rc, 0)
        self.assertEqual(
            json.loads(ask_str),
            {
                "permission": "ask",
                "user_message": "Confirm outward term",
                "agent_message": "Confirm outward term",
            },
        )

        err_allow = io.StringIO()
        with contextlib.redirect_stderr(err_allow):
            allow_str, allow_rc = cursor.format_response(
                GuardResult.allow("agent-guard", warnings=("cursor-tz-warn",))
            )
        self.assertEqual(allow_rc, 0)
        self.assertEqual(json.loads(allow_str), {"permission": "allow"})
        self.assertIn("cursor-tz-warn", err_allow.getvalue())
        self.assertNotIn("cursor-tz-warn", allow_str)

        # End-to-end engine check on parsed Cursor invocation.
        inv = cursor.parse_payload(
            json.dumps(
                {
                    "hook_event_name": "beforeShellExecution",
                    "command": "gh repo create demo --public",
                }
            )
        )
        assert inv is not None
        res = evaluate(inv, GuardConfig(), env=self.isolated_env)
        formatted, rc = cursor.format_response(res)
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(formatted)["permission"], "deny")

    def test_grok_build_cli_harness_parity_with_cursor_adapter(self) -> None:
        from agent_guard.cli import main as cli_main

        deny_payload = json.dumps(
            {
                "hook_event_name": "beforeShellExecution",
                "command": "rm -rf ~",
            }
        )
        grok_out = io.StringIO()
        cur_out = io.StringIO()
        rc_grok = cli_main(
            ["check", "--harness", "grok-build"],
            stdin=io.StringIO(deny_payload),
            stdout=grok_out,
            stderr=io.StringIO(),
            env=self.isolated_env,
        )
        rc_cur = cli_main(
            ["check", "--harness", "cursor"],
            stdin=io.StringIO(deny_payload),
            stdout=cur_out,
            stderr=io.StringIO(),
            env=self.isolated_env,
        )
        self.assertEqual(rc_grok, 2)
        self.assertEqual(rc_grok, rc_cur)
        self.assertEqual(json.loads(grok_out.getvalue()), json.loads(cur_out.getvalue()))

        bad_out = io.StringIO()
        rc_bad = cli_main(
            ["check", "--harness", "grok-build"],
            stdin=io.StringIO("{malformed"),
            stdout=bad_out,
            stderr=io.StringIO(),
            env=self.isolated_env,
        )
        self.assertEqual(rc_bad, 0)
        self.assertEqual(json.loads(bad_out.getvalue()), {"permission": "allow"})


class TestCodexAdapter(IsolatedEnvTestCase):
    def test_parse_codex_bash_shell_powershell_with_command_and_cmd(self) -> None:
        bash_raw = json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "gh repo create demo --public"},
                "cwd": str(self.home_dir),
            }
        )
        bash_inv = codex.parse_payload(bash_raw)
        self.assertIsNotNone(bash_inv)
        assert bash_inv is not None
        self.assertEqual(bash_inv.harness, "codex")
        self.assertEqual(bash_inv.tool_name, "Bash")
        self.assertEqual(bash_inv.command, "gh repo create demo --public")
        self.assertEqual(bash_inv.cwd, str(self.home_dir))

        shell_raw = json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "shell",
                "tool_input": {"cmd": "gh repo edit org/app --visibility public"},
                "cwd": str(self.home_dir),
            }
        )
        shell_inv = codex.parse_payload(shell_raw)
        self.assertIsNotNone(shell_inv)
        assert shell_inv is not None
        self.assertEqual(shell_inv.harness, "codex")
        self.assertEqual(shell_inv.tool_name, "shell")
        self.assertEqual(shell_inv.command, "gh repo edit org/app --visibility public")

        ps_raw = json.dumps(
            {
                "tool_name": "PowerShell",
                "tool_input": {"command": "git status"},
            }
        )
        ps_inv = codex.parse_payload(ps_raw)
        self.assertIsNotNone(ps_inv)
        assert ps_inv is not None
        self.assertEqual(ps_inv.tool_name, "PowerShell")
        self.assertEqual(ps_inv.command, "git status")

    def test_parse_codex_rejects_invalid_or_non_pretooluse_payloads(self) -> None:
        cases = [
            "",
            "{not-json",
            "[]",
            json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}}),
            json.dumps({"hook_event_name": "Stop", "tool_name": "Bash", "tool_input": {"command": "ls"}}),
            json.dumps({"tool_name": "Bash", "tool_input": {"command": "   "}}),
            json.dumps({"tool_name": "shell", "tool_input": {"cmd": ""}}),
            json.dumps({"tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}}),
            json.dumps({"tool_name": "mcp__docs__get_page", "tool_input": {"id": "123"}}),
        ]
        for raw in cases:
            self.assertIsNone(codex.parse_payload(raw), msg=f"Expected None for {raw!r}")

    def test_parse_codex_outward_mcp_tools(self) -> None:
        env = dict(self.isolated_env)
        env["AGENT_GUARD_BLOCKLIST_TEXT"] = "Northwind\n"
        raw = json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "mcp__docs__publish_version",
                "cwd": str(self.home_dir),
                "tool_input": {
                    "title": "Northwind Architecture",
                    "content": "Overview",
                    "files": ["doc.md"],
                },
            }
        )
        inv = codex.parse_payload(raw)
        self.assertIsNotNone(inv)
        assert inv is not None
        self.assertEqual(inv.harness, "codex")
        self.assertEqual(inv.tool_name, "mcp__docs__publish_version")
        self.assertEqual(inv.file_paths, ("doc.md",))
        self.assertEqual(dict(inv.text_fields).get("title"), "Northwind Architecture")

        note = self.home_dir / "doc.md"
        note.write_text("clean content\n", encoding="utf-8")
        res = evaluate(inv, GuardConfig(), env=env)
        self.assertEqual(res.decision, Decision.ASK)

    def test_codex_format_response_and_stderr_warnings(self) -> None:
        self.assertEqual(
            codex.CODEX_PRETOOLUSE_MATCHER,
            "Bash|shell|PowerShell|mcp__.*__(publish_version|edit_version|publish_files|create|update|batch)",
        )
        err_deny = io.StringIO()
        with contextlib.redirect_stderr(err_deny):
            deny_str, deny_rc = codex.format_response(
                GuardResult.deny("public_repo", "Public repos disabled", warnings=("codex-warn-1",))
            )
        self.assertEqual(deny_rc, 0)
        self.assertEqual(
            json.loads(deny_str),
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": "Public repos disabled",
                }
            },
        )
        self.assertIn("codex-warn-1", err_deny.getvalue())
        self.assertNotIn("codex-warn-1", deny_str)

        ask_str, ask_rc = codex.format_response(
            GuardResult.ask("sensitive_terms", "Confirm outward term")
        )
        self.assertEqual(ask_rc, 0)
        self.assertEqual(
            json.loads(ask_str),
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": "Confirmation required: Confirm outward term",
                }
            },
        )

        err_allow = io.StringIO()
        with contextlib.redirect_stderr(err_allow):
            allow_str, allow_rc = codex.format_response(
                GuardResult.allow("agent-guard", warnings=("codex-warn-2",))
            )
        self.assertEqual(allow_rc, 0)
        self.assertEqual(allow_str, "")
        self.assertIn("codex-warn-2", err_allow.getvalue())


if __name__ == "__main__":
    unittest.main()
