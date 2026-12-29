"""Unit tests for the multi-guard evaluation engine."""
import unittest

from agent_guard.engine import evaluate
from agent_guard.types import Decision, DeployWindowRule, GuardConfig, ToolInvocation


class TestEngine(unittest.TestCase):
    def _window_rule(self, tz: str = "UTC") -> DeployWindowRule:
        return DeployWindowRule(
            name="utc-freeze",
            timezone=tz,
            start="08:00",
            end="18:00",
            app_patterns=("prod-*",),
        )

    def test_clean_allow(self) -> None:
        inv = ToolInvocation(
            harness="claude",
            tool_name="Bash",
            command="gh repo create internal-tool --private && pytest -q",
        )
        res = evaluate(
            inv,
            GuardConfig(deploy_windows=(self._window_rule(),)),
            env={"AGENT_GUARD_NOW": "2026-12-28T12:00:00Z", "AGENT_GUARD_CONFIG_DIR": "/nonexistent"},
        )
        self.assertEqual(res.decision, Decision.ALLOW)
        self.assertEqual(res.warnings, ())

    def test_public_repo_deny_takes_precedence_over_deploy_and_ask(self) -> None:
        inv = ToolInvocation(
            harness="claude",
            tool_name="Bash",
            command=(
                "gh repo create demo --public && "
                "cloudcli apps deploy prod-orders && "
                "gh gist create - <<'EOF'\nNorthwind\nEOF\n"
            ),
        )
        res = evaluate(
            inv,
            GuardConfig(deploy_windows=(self._window_rule(),)),
            env={
                "AGENT_GUARD_NOW": "2026-12-28T12:00:00Z",
                "AGENT_GUARD_BLOCKLIST_TEXT": "Northwind\n",
            },
        )
        self.assertEqual(res.decision, Decision.DENY)
        self.assertEqual(res.guard, "public_repo")

    def test_deploy_window_deny_overrides_sensitive_terms_ask(self) -> None:
        inv = ToolInvocation(
            harness="claude",
            tool_name="Bash",
            command=(
                "cloudcli apps deploy prod-orders && "
                "gh gist create - <<'EOF'\nNorthwind confidential\nEOF\n"
            ),
        )
        res = evaluate(
            inv,
            GuardConfig(deploy_windows=(self._window_rule(),)),
            env={
                "AGENT_GUARD_NOW": "2026-12-28T12:00:00Z",
                "AGENT_GUARD_BLOCKLIST_TEXT": "Northwind\n",
            },
        )
        self.assertEqual(res.decision, Decision.DENY)
        self.assertEqual(res.guard, "deploy_window")

    def test_sensitive_terms_ask_returned_when_deny_guards_pass(self) -> None:
        inv = ToolInvocation(
            harness="claude",
            tool_name="mcp__issues__create",
            text_fields=(("title", "Update for Northwind"),),
        )
        res = evaluate(
            inv,
            GuardConfig(deploy_windows=(self._window_rule(),)),
            env={
                "AGENT_GUARD_NOW": "2026-12-28T12:00:00Z",
                "AGENT_GUARD_BLOCKLIST_TEXT": "Northwind\n",
            },
        )
        self.assertEqual(res.decision, Decision.ASK)
        self.assertEqual(res.guard, "sensitive_terms")
        self.assertIn("Northwind", res.reason)

    def test_warnings_propagated_across_guards_on_allow_and_ask(self) -> None:
        bad_tz_cfg = GuardConfig(deploy_windows=(self._window_rule(tz="Invalid/Zone_Name"),))
        env = {"AGENT_GUARD_BLOCKLIST": "/nonexistent/missing-blocklist.txt"}

        inv_allow = ToolInvocation(
            harness="claude",
            tool_name="mcp__slack__post",
            command="echo ok",
            text_fields=(("text", "clean status update"),),
        )
        res_allow = evaluate(inv_allow, bad_tz_cfg, env=env)
        self.assertEqual(res_allow.decision, Decision.ALLOW)
        self.assertEqual(len(res_allow.warnings), 2)

        tok = "".join(["AK", "IA", "M1N2O3P4Q5R6S7T8"])
        inv_ask = ToolInvocation(
            harness="claude",
            tool_name="mcp__slack__post",
            command="echo ok",
            text_fields=(("text", f"key {tok}"),),
        )
        res_ask = evaluate(inv_ask, bad_tz_cfg, env=env)
        self.assertEqual(res_ask.decision, Decision.ASK)
        self.assertEqual(len(res_ask.warnings), 2)
        self.assertNotIn(tok, res_ask.reason)


if __name__ == "__main__":
    unittest.main()
