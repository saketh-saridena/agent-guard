"""Unit tests for secret scanning, blocklist matching, and outward sensitive terms guard."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from agent_guard.guards.sensitive_terms import (
    BUILTIN_SECRET_PATTERNS,
    Finding,
    check_sensitive_terms,
    scan_text,
)
from agent_guard.types import Decision, GuardConfig, ToolInvocation


def _build_synthetic_secrets() -> list:
    """Assemble synthetic secret test values at runtime so source files stay clean."""
    return [
        ("aws", "".join(["AK", "IA", "A1B2C3D4E5F6G7H8"])),
        ("gh_classic", "".join(["gh", "p_", "a1B2" * 9])),
        ("gh_fine", "".join(["github", "_pat_", "Z9y8" * 7])),
        ("anthropic", "".join(["sk", "-ant-", "api03-", "x1Y2" * 6])),
        ("openai", "".join(["sk", "-proj-", "Q1w2E3r4" * 4])),
        ("slack", "".join(["xox", "b-", "123456-789012-abcdef"])),
        ("pem", "".join(["-----BE", "GIN RSA PRI", "VATE KEY-----"])),
        ("stripe", "".join(["sk", "_live_", "9a8b7c6d5e4f3g2h1i0jklmn"])),
    ]


class TestSensitiveTerms(unittest.TestCase):
    def test_builtin_secret_patterns_detected_without_leaking_values(self) -> None:
        self.assertGreaterEqual(len(BUILTIN_SECRET_PATTERNS), 8)
        for label, token in _build_synthetic_secrets():
            text = f"header line\ncredential = {token}\nfooter line\n"
            findings = scan_text(text, blocklist=[], location="sample.env")
            self.assertEqual(len(findings), 1, msg=f"Expected 1 finding for {label}")
            finding = findings[0]
            self.assertEqual(finding, Finding(
                kind="secret",
                rule_id=finding.rule_id,
                location="sample.env",
                line=2,
            ))
            self.assertNotIn(token, finding.rule_id)
            self.assertNotIn(token, repr(finding))

            inv = ToolInvocation(
                harness="claude",
                tool_name="mcp__slack__post_message",
                text_fields=(("text", text),),
            )
            res = check_sensitive_terms(inv, GuardConfig(), env={"AGENT_GUARD_CONFIG_DIR": "/nonexistent"})
            self.assertEqual(res.decision, Decision.ASK)
            self.assertNotIn(token, res.reason)
            self.assertIn(finding.rule_id, res.reason)

    def test_extra_secret_patterns_and_toggle_flags(self) -> None:
        tok = "".join(["INT", "ERNAL_", "9876543210"])
        findings = scan_text(
            f"key={tok}",
            blocklist=["Northwind"],
            extra_secret_patterns=(("internal-token", r"INTERNAL_[0-9]{10}"),),
        )
        self.assertEqual([f.rule_id for f in findings], ["internal-token"])

        disabled = scan_text(
            f"key={tok} Northwind",
            blocklist=["Northwind"],
            extra_secret_patterns=(("internal-token", r"INTERNAL_[0-9]{10}"),),
            scan_secrets=False,
            scan_blocklist=False,
        )
        self.assertEqual(disabled, [])

    def test_blocklist_slug_camel_snake_and_html_entity_matching(self) -> None:
        blocklist = ["Northwind Corp", "Fabrikam"]
        cases = [
            "Project for Northwind Corp Q4",
            "repo: northwind-corp-service",
            "module_name = northwind_corp_etl",
            "class NorthwindCorpClient:",
            "encoded Northwind&#x20;Corp title",
            "nbsp Northwind&nbsp;Corp entity",
            "decimal &#78;orthwind Corp entity",
        ]
        for sample in cases:
            findings = scan_text(sample, blocklist=blocklist, scan_secrets=False)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["Northwind Corp"],
                msg=f"Expected match on: {sample!r}",
            )

    def test_word_boundaries_prevent_substring_false_positives(self) -> None:
        findings = scan_text(
            "starting action department chart",
            blocklist=["art", "ion"],
            scan_secrets=False,
        )
        self.assertEqual(findings, [])

    def test_allowlist_removed_before_matching_so_shorter_term_still_matches(self) -> None:
        findings = scan_text(
            "Working on Northwind Labs integration",
            blocklist=["Northwind", "Northwind Labs"],
            allowed_terms=["northwind labs"],
            scan_secrets=False,
        )
        self.assertEqual([f.rule_id for f in findings], ["Northwind"])

        clean = scan_text(
            "Working on Northwind Labs integration",
            blocklist=["Northwind Labs"],
            allowed_terms=["Northwind Labs"],
            scan_secrets=False,
        )
        self.assertEqual(clean, [])

    def test_allowlist_in_git_repo_and_non_git_directory(self) -> None:
        env = {"AGENT_GUARD_BLOCKLIST_TEXT": "Northwind\nContoso\n"}

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "git-proj"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "config", "agent-guard.allowTerms", "Northwind"],
                check=True,
            )

            allowed_inv = ToolInvocation(
                harness="claude",
                tool_name="mcp__issues__create",
                cwd=str(repo),
                text_fields=(("body", "Scoped update for Northwind"),),
            )
            res_ok = check_sensitive_terms(allowed_inv, GuardConfig(), env=env)
            self.assertEqual(res_ok.decision, Decision.ALLOW)

            blocked_inv = ToolInvocation(
                harness="claude",
                tool_name="mcp__issues__create",
                cwd=str(repo),
                text_fields=(("body", "Scoped update for Contoso"),),
            )
            res_ask = check_sensitive_terms(blocked_inv, GuardConfig(), env=env)
            self.assertEqual(res_ask.decision, Decision.ASK)
            self.assertIn("Contoso", res_ask.reason)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "plain-dir"
            sub = root / "nested"
            sub.mkdir(parents=True)
            (root / ".agent-guard-allow").write_text("# comment\nContoso\n", encoding="utf-8")

            inv = ToolInvocation(
                harness="antigravity",
                tool_name="mcp__docs__publish",
                cwd=str(sub),
                text_fields=(("body", "Notes for Contoso"),),
            )
            res = check_sensitive_terms(inv, GuardConfig(), env=env)
            self.assertEqual(res.decision, Decision.ALLOW)

    def test_mcp_file_paths_scanned_and_missing_file_asks(self) -> None:
        env = {"AGENT_GUARD_BLOCKLIST_TEXT": "Fabrikam\n"}
        with tempfile.TemporaryDirectory() as tmp:
            note = Path(tmp) / "report.md"
            note.write_text("Line 1\nConfidential Fabrikam roadmap\n", encoding="utf-8")

            inv = ToolInvocation(
                harness="claude",
                tool_name="mcp__drive__upload",
                cwd=tmp,
                file_paths=("report.md",),
            )
            res = check_sensitive_terms(inv, GuardConfig(), env=env)
            self.assertEqual(res.decision, Decision.ASK)
            self.assertIn("Fabrikam", res.reason)
            self.assertIn("line 2", res.reason)

            missing_inv = ToolInvocation(
                harness="claude",
                tool_name="mcp__drive__upload",
                cwd=tmp,
                file_paths=("does-not-exist.md",),
            )
            missing_res = check_sensitive_terms(missing_inv, GuardConfig(), env=env)
            self.assertEqual(missing_res.decision, Decision.ASK)
            self.assertIn("does-not-exist.md", missing_res.reason)

    def test_gh_gist_create_scans_file_heredoc_desc_and_pipe(self) -> None:
        env = {"AGENT_GUARD_BLOCKLIST_TEXT": "Redwood Systems\n"}
        aws_tok = "".join(["AK", "IA", "Z9Y8X7W6V5U4T3S2"])

        with tempfile.TemporaryDirectory() as tmp:
            f_path = Path(tmp) / "snippet.py"
            f_path.write_text("print('Redwood Systems')\n", encoding="utf-8")

            file_inv = ToolInvocation(
                harness="claude",
                tool_name="Bash",
                cwd=tmp,
                command="gh gist create snippet.py --public",
            )
            res_file = check_sensitive_terms(file_inv, GuardConfig(), env=env)
            self.assertEqual(res_file.decision, Decision.ASK)
            self.assertIn("Redwood Systems", res_file.reason)

            pipe_file = Path(tmp) / "piped.txt"
            pipe_file.write_text(f"export KEY={aws_tok}\n", encoding="utf-8")
            pipe_inv = ToolInvocation(
                harness="claude",
                tool_name="Bash",
                cwd=tmp,
                command="cat piped.txt | gh gist create -f config.env -",
            )
            res_pipe = check_sensitive_terms(pipe_inv, GuardConfig(), env=env)
            self.assertEqual(res_pipe.decision, Decision.ASK)
            self.assertNotIn(aws_tok, res_pipe.reason)

            heredoc_inv = ToolInvocation(
                harness="claude",
                tool_name="Bash",
                cwd=tmp,
                command=(
                    "gh gist create - <<'EOF'\n"
                    " architecture notes for redwood-systems\n"
                    "EOF\n"
                ),
            )
            res_hd = check_sensitive_terms(heredoc_inv, GuardConfig(), env=env)
            self.assertEqual(res_hd.decision, Decision.ASK)
            self.assertIn("Redwood Systems", res_hd.reason)

            edit_missing = ToolInvocation(
                harness="claude",
                tool_name="Bash",
                cwd=tmp,
                command="gh gist edit abcdef123456 -a missing.py",
            )
            res_missing = check_sensitive_terms(edit_missing, GuardConfig(), env=env)
            self.assertEqual(res_missing.decision, Decision.ASK)
            self.assertIn("missing.py", res_missing.reason)

            clean_file = Path(tmp) / "clean.py"
            clean_file.write_text("print('hello world')\n", encoding="utf-8")
            clean_inv = ToolInvocation(
                harness="claude",
                tool_name="Bash",
                cwd=tmp,
                command="gh gist create clean.py -d 'generic utility'",
            )
            res_clean = check_sensitive_terms(clean_inv, GuardConfig(), env=env)
            self.assertEqual(res_clean.decision, Decision.ALLOW)

    def test_local_shell_commands_not_flagged_by_outward_guard(self) -> None:
        env = {"AGENT_GUARD_BLOCKLIST_TEXT": "Northwind\n"}
        inv = ToolInvocation(
            harness="claude",
            tool_name="Bash",
            command="grep -rn Northwind src/ && pytest -q",
        )
        res = check_sensitive_terms(inv, GuardConfig(), env=env)
        self.assertEqual(res.decision, Decision.ALLOW)


if __name__ == "__main__":
    unittest.main()
