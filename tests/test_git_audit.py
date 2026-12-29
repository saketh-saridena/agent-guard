"""Integration tests for full-history git audit and git pre-push commit scanning."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List

from agent_guard.adapters.git_audit import audit_repo, scan_push_stdin
from agent_guard.types import GuardConfig

ZERO_SHA = "0" * 40


def _synthetic_aws_key() -> str:
    return "".join(["AK", "IA", "Q9W8E7R6T5Y4U3I2"])


def _synthetic_gh_token() -> str:
    return "".join(["gh", "p_", "m9N8b7V6" * 5])


class TestGitAudit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.home_dir = self.base / "home"
        self.claude_dir = self.base / "claude"
        self.agy_dir = self.base / "agy"
        self.cursor_dir = self.base / "cursor"
        self.codex_dir = self.base / "codex"
        self.ag_cfg_dir = self.base / "ag-config"
        self.git_global_cfg = self.base / "gitconfig"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.ag_cfg_dir.mkdir(parents=True, exist_ok=True)

        self.env: Dict[str, str] = {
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

    def _git(self, repo: Path, *args: str) -> str:
        sub_env = dict(os.environ)
        sub_env.update(self.env)
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            env=sub_env,
            check=True,
        )
        return proc.stdout.strip()

    def _init_repo(self, name: str) -> Path:
        repo = self.base / name
        repo.mkdir(parents=True, exist_ok=True)
        self._git(repo, "init", "-q", "-b", "main")
        self._git(repo, "config", "user.name", "Test Builder")
        self._git(repo, "config", "user.email", "builder@example.test")
        return repo

    def test_clean_history_passes_audit(self) -> None:
        repo = self._init_repo("clean-repo")
        (repo / "README.md").write_text("# Clean Project\nAll clear.\n", encoding="utf-8")
        self._git(repo, "add", "README.md")
        self._git(repo, "commit", "-q", "-m", "Initial clean commit")

        (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        self._git(repo, "add", "app.py")
        self._git(repo, "commit", "-q", "-m", "Add arithmetic helper")

        env = dict(self.env)
        env["AGENT_GUARD_BLOCKLIST_TEXT"] = "Northwind\n"
        findings, commits_scanned, warnings = audit_repo(str(repo), GuardConfig(), env=env)
        self.assertEqual(findings, [])
        self.assertEqual(commits_scanned, 2)
        self.assertEqual(warnings, [])

    def test_audit_catches_leaked_secret_in_old_non_head_commit_without_printing_secret(self) -> None:
        repo = self._init_repo("leaky-history")
        secret = _synthetic_aws_key()

        (repo / "config.ini").write_text(f"[auth]\nkey = {secret}\n", encoding="utf-8")
        self._git(repo, "add", "config.ini")
        self._git(repo, "commit", "-q", "-m", "Add initial configuration")

        # Overwrite and remove the secret in HEAD so working tree is completely clean.
        (repo / "config.ini").write_text("[auth]\nkey = ${AUTH_KEY}\n", encoding="utf-8")
        self._git(repo, "add", "config.ini")
        self._git(repo, "commit", "-q", "-m", "Read key from environment")

        findings, commits_scanned, _ = audit_repo(str(repo), GuardConfig(), env=self.env)
        self.assertEqual(commits_scanned, 2)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].kind, "secret")
        self.assertEqual(findings[0].rule_id, "aws-access-key")
        self.assertEqual(findings[0].line, 2)
        self.assertNotIn(secret, repr(findings[0]))

    def test_audit_skips_binary_and_oversized_blobs_with_warnings(self) -> None:
        repo = self._init_repo("binary-repo")
        secret_bytes = _synthetic_aws_key().encode("ascii")
        (repo / "asset.bin").write_bytes(b"\x89PNG\x00\x01" + secret_bytes)
        (repo / "large.txt").write_bytes(b"A" * (2 * 1024 * 1024 + 64))
        self._git(repo, "add", "asset.bin", "large.txt")
        self._git(repo, "commit", "-q", "-m", "Add binary and large fixtures")

        findings, commits_scanned, warnings = audit_repo(str(repo), GuardConfig(), env=self.env)
        self.assertEqual(commits_scanned, 1)
        self.assertEqual(findings, [])
        joined_warnings = "\n".join(warnings)
        self.assertIn("binary", joined_warnings.lower())
        self.assertIn("2 MB", joined_warnings)

    def test_pre_push_blocks_new_secret_and_blocklist_allows_allowlist_and_deletions(self) -> None:
        remote_bare = self.base / "origin.git"
        remote_bare.mkdir()
        sub_env = dict(os.environ)
        sub_env.update(self.env)
        subprocess.run(["git", "-C", str(remote_bare), "init", "--bare", "-q"], env=sub_env, check=True)

        repo = self._init_repo("work-repo")
        self._git(repo, "remote", "add", "origin", str(remote_bare))

        (repo / "main.py").write_text("print('ready')\n", encoding="utf-8")
        self._git(repo, "add", "main.py")
        self._git(repo, "commit", "-q", "-m", "Base commit")
        base_sha = self._git(repo, "rev-parse", "HEAD")
        self._git(repo, "push", "-q", "-u", "origin", "main")

        env = dict(self.env)
        env["AGENT_GUARD_BLOCKLIST_TEXT"] = "Northwind\nContoso\n"

        # 1. Branch deletion is always allowed.
        del_lines = [f"(delete) {ZERO_SHA} refs/heads/old-feature {base_sha}"]
        del_findings, _ = scan_push_stdin(str(repo), del_lines, GuardConfig(), env=env)
        self.assertEqual(del_findings, [])

        # 2. New commit introducing a secret is blocked on remote_sha..local_sha.
        gh_tok = _synthetic_gh_token()
        (repo / "deploy.env").write_text(f"TOKEN={gh_tok}\n", encoding="utf-8")
        self._git(repo, "add", "deploy.env")
        self._git(repo, "commit", "-q", "-m", "Add token config")
        secret_sha = self._git(repo, "rev-parse", "HEAD")

        push_lines = [f"refs/heads/main {secret_sha} refs/heads/main {base_sha}"]
        sec_findings, _ = scan_push_stdin(str(repo), push_lines, GuardConfig(), env=env)
        self.assertEqual(len(sec_findings), 1)
        self.assertEqual(sec_findings[0].kind, "secret")
        self.assertEqual(sec_findings[0].rule_id, "github-token")
        self.assertNotIn(gh_tok, repr(sec_findings))

        # Reset back to base_sha and test blocklist + repo allowTerms on a new branch push.
        self._git(repo, "reset", "--hard", base_sha)
        self._git(repo, "checkout", "-q", "-b", "feature/ScopedWork")
        (repo / "notes.md").write_text("Scoped delivery notes for Northwind.\n", encoding="utf-8")
        self._git(repo, "add", "notes.md")
        self._git(repo, "commit", "-q", "-m", "Document Northwind workflow")
        feat_sha = self._git(repo, "rev-parse", "HEAD")

        new_branch_lines = [f"refs/heads/feature/ScopedWork {feat_sha} refs/heads/feature/ScopedWork {ZERO_SHA}"]
        blocked_findings, _ = scan_push_stdin(str(repo), new_branch_lines, GuardConfig(), env=env)
        self.assertGreaterEqual(len(blocked_findings), 1)
        self.assertTrue(all(f.rule_id == "Northwind" for f in blocked_findings))

        # Allow Northwind in repo git config: Northwind passes, Contoso would still block.
        self._git(repo, "config", "--add", "agent-guard.allowTerms", "Northwind")
        allowed_findings, _ = scan_push_stdin(str(repo), new_branch_lines, GuardConfig(), env=env)
        self.assertEqual(allowed_findings, [])

    def test_secret_in_filename_caught_and_never_echoed_in_location_or_output(self) -> None:
        import io
        from agent_guard.cli import main as cli_main

        repo = self._init_repo("path-secret-repo")
        secret = _synthetic_aws_key()
        secret_dir = repo / "fixtures"
        secret_dir.mkdir(parents=True)
        leaky_file = secret_dir / f"key_{secret}.txt"
        leaky_file.write_text("harmless body\n", encoding="utf-8")
        self._git(repo, "add", str(leaky_file.relative_to(repo)))
        self._git(repo, "commit", "-q", "-m", "Add file with secret in path")
        head_sha = self._git(repo, "rev-parse", "HEAD")

        findings, commits_scanned, _ = audit_repo(str(repo), GuardConfig(), env=self.env)
        self.assertEqual(commits_scanned, 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].kind, "secret")
        self.assertEqual(findings[0].rule_id, "aws-access-key")
        self.assertEqual(findings[0].location, "path:<redacted>")
        self.assertNotIn(secret, findings[0].location)
        self.assertNotIn(secret, repr(findings))

        audit_out = io.StringIO()
        audit_err = io.StringIO()
        rc_audit = cli_main(["audit", str(repo)], stdout=audit_out, stderr=audit_err, env=self.env)
        self.assertEqual(rc_audit, 1)
        self.assertIn("path:<redacted>", audit_out.getvalue())
        self.assertNotIn(secret, audit_out.getvalue())
        self.assertNotIn(secret, audit_err.getvalue())

        push_lines = f"refs/heads/main {head_sha} refs/heads/main {ZERO_SHA}\n"
        push_err = io.StringIO()
        rc_push = cli_main(
            ["pre-push", "--repo", str(repo)],
            stdin=io.StringIO(push_lines),
            stdout=io.StringIO(),
            stderr=push_err,
            env=self.env,
        )
        self.assertEqual(rc_push, 1)
        self.assertIn("path:<redacted>", push_err.getvalue())
        self.assertNotIn(secret, push_err.getvalue())


if __name__ == "__main__":
    unittest.main()
