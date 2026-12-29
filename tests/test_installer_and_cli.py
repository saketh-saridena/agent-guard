"""Tests for installer, doctor, CLI subcommands, and install.sh in isolated temp dirs."""
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict

from agent_guard.cli import main as cli_main
from agent_guard.config import load_config
from agent_guard.installer import doctor, init_config, install_targets

REPO_ROOT = Path(__file__).resolve().parent.parent


def _synthetic_aws_key() -> str:
    return "".join(["AK", "IA", "L1K2J3H4G5F6D7S8"])


class TestInstallerAndCLI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.home_dir = self.base / "home"
        self.claude_dir = self.base / "claude-home"
        self.agy_dir = self.base / "agy-config"
        self.ag_cfg_dir = self.base / "agent-guard-config"
        self.git_global_cfg = self.base / "gitconfig-global"
        self.home_dir.mkdir(parents=True, exist_ok=True)

        self.env: Dict[str, str] = {
            "HOME": str(self.home_dir),
            "CLAUDE_CONFIG_DIR": str(self.claude_dir),
            "AGY_CONFIG_DIR": str(self.agy_dir),
            "AGENT_GUARD_CONFIG_DIR": str(self.ag_cfg_dir),
            "GIT_CONFIG_GLOBAL": str(self.git_global_cfg),
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _sub_env(self) -> Dict[str, str]:
        merged = dict(os.environ)
        merged.update(self.env)
        merged["PYTHONPATH"] = str(REPO_ROOT / "src")
        return merged

    def test_init_creates_0700_and_0600_files_and_respects_force(self) -> None:
        lines = init_config(env=self.env, force=False)
        self.assertTrue(any("config.json" in line for line in lines))

        dir_mode = stat.S_IMODE(self.ag_cfg_dir.stat().st_mode)
        self.assertEqual(dir_mode, 0o700)

        cfg_file = self.ag_cfg_dir / "config.json"
        bl_file = self.ag_cfg_dir / "blocklist.txt"
        self.assertTrue(cfg_file.is_file())
        self.assertTrue(bl_file.is_file())
        self.assertEqual(stat.S_IMODE(bl_file.stat().st_mode), 0o600)

        loaded = load_config(env=self.env)
        self.assertTrue(loaded.block_public_repos)
        self.assertTrue(loaded.scan_secrets)
        self.assertTrue(loaded.scan_blocklist)
        self.assertEqual(loaded.deploy_windows, ())

        # Custom edit is preserved without force=True.
        bl_file.write_text("# custom\nNorthwind\n", encoding="utf-8")
        os.chmod(bl_file, 0o600)
        init_config(env=self.env, force=False)
        self.assertIn("Northwind", bl_file.read_text(encoding="utf-8"))

        # force=True resets starter files.
        init_config(env=self.env, force=True)
        self.assertNotIn("Northwind", bl_file.read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE(bl_file.stat().st_mode), 0o600)

    def test_install_dry_run_touches_nothing(self) -> None:
        self.claude_dir.mkdir(parents=True)
        self.agy_dir.mkdir(parents=True)

        lines = install_targets(targets=(), dry_run=True, env=self.env)
        self.assertTrue(len(lines) > 0)
        self.assertFalse(self.ag_cfg_dir.exists())
        self.assertFalse((self.claude_dir / "settings.json").exists())
        self.assertFalse((self.claude_dir / "hooks").exists())
        self.assertFalse((self.agy_dir / "plugins").exists())
        self.assertFalse((self.home_dir / ".config" / "git" / "agent-guard-hooks").exists())
        self.assertFalse(self.git_global_cfg.exists())

    def test_install_idempotent_across_claude_antigravity_and_git(self) -> None:
        self.claude_dir.mkdir(parents=True)
        self.agy_dir.mkdir(parents=True)

        # Pre-populate existing Claude settings and a sibling Antigravity plugin.
        orig_settings = {
            "model": "sonnet",
            "permissions": {"allow": ["Read"]},
            "hooks": {
                "PostToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "echo post"}]}],
                "PreToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "echo write"}]}],
            },
        }
        settings_path = self.claude_dir / "settings.json"
        settings_path.write_text(json.dumps(orig_settings, indent=2), encoding="utf-8")

        sibling_plugin = self.agy_dir / "plugins" / "other-plugin"
        sibling_plugin.mkdir(parents=True)
        (sibling_plugin / "plugin.json").write_text('{"name": "other-plugin"}\n', encoding="utf-8")

        # Run install twice to verify idempotency.
        install_targets(targets=(), dry_run=False, env=self.env)
        install_targets(targets=(), dry_run=False, env=self.env)

        # 1. Verify Claude settings backup, preserved keys, single hook entry, and working wrapper.
        backup_path = self.claude_dir / "settings.json.bak"
        self.assertTrue(backup_path.is_file())
        self.assertEqual(json.loads(backup_path.read_text(encoding="utf-8"))["model"], "sonnet")

        merged = json.loads(settings_path.read_text(encoding="utf-8"))
        self.assertEqual(merged["model"], "sonnet")
        self.assertEqual(merged["permissions"], {"allow": ["Read"]})
        self.assertEqual(len(merged["hooks"]["PostToolUse"]), 1)
        self.assertEqual(len(merged["hooks"]["PreToolUse"]), 2)

        claude_wrapper = self.claude_dir / "hooks" / "agent-guard-hook.py"
        self.assertTrue(claude_wrapper.is_file())

        # Execute the installed Claude wrapper from an unrelated working directory (/tmp).
        deny_payload = json.dumps(
            {"tool_name": "Bash", "tool_input": {"command": "gh repo create demo --public"}}
        )
        wrapper_env = dict(os.environ)
        wrapper_env.update(self.env)
        wrapper_env.pop("PYTHONPATH", None)
        proc_claude = subprocess.run(
            [sys.executable, "-I", str(claude_wrapper)],
            input=deny_payload,
            capture_output=True,
            text=True,
            cwd=str(self.base),
            env=wrapper_env,
            check=True,
        )
        claude_resp = json.loads(proc_claude.stdout)
        self.assertEqual(claude_resp["hookSpecificOutput"]["permissionDecision"], "deny")

        # 2. Verify Antigravity native plugin and untouched sibling plugin.
        self.assertEqual(
            json.loads((sibling_plugin / "plugin.json").read_text(encoding="utf-8")),
            {"name": "other-plugin"},
        )
        agy_plugin = self.agy_dir / "plugins" / "agent-guard"
        self.assertEqual(
            json.loads((agy_plugin / "plugin.json").read_text(encoding="utf-8")),
            {"name": "agent-guard"},
        )
        hooks_json = json.loads((agy_plugin / "hooks.json").read_text(encoding="utf-8"))
        pre_entries = hooks_json["agent-guard"]["PreToolUse"]
        self.assertEqual(pre_entries[0]["matcher"], "run_command")
        self.assertEqual(pre_entries[0]["hooks"][0]["command"], "python3 -I ./hooks/run.py")

        agy_payload = json.dumps(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "run_command", "args": {"CommandLine": "gh repo create p --public"}},
            }
        )
        proc_agy = subprocess.run(
            [sys.executable, "-I", "./hooks/run.py"],
            input=agy_payload,
            capture_output=True,
            text=True,
            cwd=str(agy_plugin),
            env=wrapper_env,
            check=True,
        )
        self.assertEqual(json.loads(proc_agy.stdout)["decision"], "deny")

        # 3. Verify global git core.hooksPath and _chain pass-through.
        hooks_dir = self.home_dir / ".config" / "git" / "agent-guard-hooks"
        self.assertTrue((hooks_dir / "pre-push").is_file())
        self.assertTrue((hooks_dir / "_chain").is_file())

        proc_git_cfg = subprocess.run(
            ["git", "config", "--global", "--get", "core.hooksPath"],
            capture_output=True,
            text=True,
            env=self._sub_env(),
            check=True,
        )
        self.assertEqual(Path(proc_git_cfg.stdout.strip()).resolve(), hooks_dir.resolve())

        # Verify _chain executes a local repository pre-commit hook!
        sample_repo = self.base / "chain-repo"
        sample_repo.mkdir()
        subprocess.run(["git", "-C", str(sample_repo), "init", "-q"], env=self._sub_env(), check=True)
        marker = self.base / "local-hook-ran.txt"
        local_pre_commit = sample_repo / ".git" / "hooks" / "pre-commit"
        local_pre_commit.write_text(f"#!/bin/sh\necho ok > '{marker}'\n", encoding="utf-8")
        os.chmod(local_pre_commit, 0o755)

        subprocess.run(
            [str(hooks_dir / "pre-commit")],
            cwd=str(sample_repo),
            env=self._sub_env(),
            check=True,
        )
        self.assertTrue(marker.is_file())

        # 4. Doctor reports healthy state after init + install.
        healthy, doc_lines = doctor(env=self.env)
        self.assertTrue(healthy, msg="\n".join(doc_lines))

        # Loosening blocklist.txt permissions triggers a clear warning in doctor.
        os.chmod(self.ag_cfg_dir / "blocklist.txt", 0o644)
        _, warn_lines = doctor(env=self.env)
        self.assertTrue(any("0600" in line for line in warn_lines), msg="\n".join(warn_lines))

    def test_install_refuses_third_party_git_hooks_path(self) -> None:
        third_party = self.base / "custom-husky-hooks"
        third_party.mkdir()
        subprocess.run(
            ["git", "config", "--global", "core.hooksPath", str(third_party)],
            env=self._sub_env(),
            check=True,
        )

        lines = install_targets(targets=("git",), dry_run=False, env=self.env)
        self.assertTrue(any("core.hooksPath" in line for line in lines), msg="\n".join(lines))

        proc = subprocess.run(
            ["git", "config", "--global", "--get", "core.hooksPath"],
            capture_output=True,
            text=True,
            env=self._sub_env(),
            check=True,
        )
        self.assertEqual(Path(proc.stdout.strip()), third_party)

    def test_cli_check_command_exit_codes_json_audit_and_failsafe_check(self) -> None:
        init_config(env=self.env)
        cfg_path = self.ag_cfg_dir / "config.json"
        cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg_data["deploy_windows"] = [
            {
                "name": "utc-freeze",
                "timezone": "UTC",
                "start": "08:00",
                "end": "18:00",
                "app_patterns": ["prod-*"],
            }
        ]
        cfg_path.write_text(json.dumps(cfg_data), encoding="utf-8")
        (self.ag_cfg_dir / "blocklist.txt").write_text("Northwind\n", encoding="utf-8")
        os.chmod(self.ag_cfg_dir / "blocklist.txt", 0o600)

        # Exit 0 on ALLOW
        out_allow = io.StringIO()
        rc_allow = cli_main(
            ["check-command", "gh repo create internal-app --private", "--now", "2026-12-28T12:00:00Z"],
            stdout=out_allow,
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_allow, 0)
        self.assertIn("ALLOW", out_allow.getvalue())

        # Exit 1 on ASK + --json
        secret = _synthetic_aws_key()
        snippet = self.base / "note.txt"
        snippet.write_text(f"token={secret}\n", encoding="utf-8")
        out_ask = io.StringIO()
        rc_ask = cli_main(
            ["check-command", f"gh gist create {snippet}", "--cwd", str(self.base), "--json"],
            stdout=out_ask,
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_ask, 1)
        ask_json = json.loads(out_ask.getvalue())
        self.assertEqual(ask_json["decision"], "ask")
        self.assertNotIn(secret, out_ask.getvalue())

        # Exit 2 on DENY (deploy window freeze)
        out_deny = io.StringIO()
        rc_deny = cli_main(
            ["check-command", "cloudcli apps deploy prod-api", "--now", "2026-12-28T12:00:00Z", "--json"],
            stdout=out_deny,
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_deny, 2)
        self.assertEqual(json.loads(out_deny.getvalue())["decision"], "deny")

        # Fail-safe exit 0 on malformed stdin in `agent-guard check`
        out_ag = io.StringIO()
        rc_bad = cli_main(
            ["check", "--harness", "antigravity"],
            stdin=io.StringIO("{broken json"),
            stdout=out_ag,
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_bad, 0)
        self.assertEqual(json.loads(out_ag.getvalue()), {})

        # CLI `audit` returns 0 on clean repo and 1 on leaked commit without printing secret
        repo = self.base / "cli-audit-repo"
        repo.mkdir()
        subprocess.run(["git", "-C", str(repo), "init", "-q"], env=self._sub_env(), check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Builder"], env=self._sub_env(), check=True)
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.email", "builder@example.test"],
            env=self._sub_env(),
            check=True,
        )
        (repo / "ok.txt").write_text("hello\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "ok.txt"], env=self._sub_env(), check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "clean"], env=self._sub_env(), check=True)

        self.assertEqual(
            cli_main(["audit", str(repo)], stdout=io.StringIO(), stderr=io.StringIO(), env=self.env),
            0,
        )

        (repo / "leak.txt").write_text(f"k={secret}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "leak.txt"], env=self._sub_env(), check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "oops"], env=self._sub_env(), check=True)

        audit_out = io.StringIO()
        audit_err = io.StringIO()
        self.assertEqual(
            cli_main(["audit", str(repo), "--json"], stdout=audit_out, stderr=audit_err, env=self.env),
            1,
        )
        self.assertNotIn(secret, audit_out.getvalue())
        self.assertNotIn(secret, audit_err.getvalue())
        parsed_audit = json.loads(audit_out.getvalue())
        self.assertFalse(parsed_audit["clean"])
        self.assertEqual(parsed_audit["findings"][0]["rule_id"], "aws-access-key")

        ver_out = io.StringIO()
        self.assertEqual(cli_main(["--version"], stdout=ver_out, stderr=io.StringIO(), env=self.env), 0)
        self.assertIn("agent-guard", ver_out.getvalue())

    def test_installed_global_git_pre_push_blocks_real_git_push_and_chains_local_hook(self) -> None:
        self.assertEqual(
            cli_main(
                ["install", "--only", "git"],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                env=self.env,
            ),
            0,
        )
        sub_env = dict(os.environ)
        sub_env.update(self.env)
        sub_env.pop("PYTHONPATH", None)

        remote = self.base / "bare-remote.git"
        remote.mkdir()
        subprocess.run(["git", "-C", str(remote), "init", "--bare", "-q"], env=sub_env, check=True)

        work = self.base / "push-client"
        work.mkdir()
        subprocess.run(["git", "-C", str(work), "init", "-q", "-b", "main"], env=sub_env, check=True)
        subprocess.run(["git", "-C", str(work), "config", "user.name", "Builder"], env=sub_env, check=True)
        subprocess.run(
            ["git", "-C", str(work), "config", "user.email", "builder@example.test"],
            env=sub_env,
            check=True,
        )
        subprocess.run(["git", "-C", str(work), "remote", "add", "origin", str(remote)], env=sub_env, check=True)

        chain_log = self.base / "chained-pre-push.log"
        local_hook = work / ".git" / "hooks" / "pre-push"
        local_hook.write_text(f"#!/bin/sh\ncat >> '{chain_log}'\n", encoding="utf-8")
        os.chmod(local_hook, 0o755)

        (work / "clean.py").write_text("x = 1\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(work), "add", "clean.py"], env=sub_env, check=True)
        subprocess.run(["git", "-C", str(work), "commit", "-q", "-m", "clean base"], env=sub_env, check=True)
        subprocess.run(["git", "-C", str(work), "push", "-q", "-u", "origin", "main"], env=sub_env, check=True)
        self.assertTrue(chain_log.is_file())
        self.assertIn("refs/heads/main", chain_log.read_text(encoding="utf-8"))

        secret = _synthetic_aws_key()
        (work / "secret.env").write_text(f"AWS_KEY={secret}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(work), "add", "secret.env"], env=sub_env, check=True)
        subprocess.run(["git", "-C", str(work), "commit", "-q", "-m", "accidental key"], env=sub_env, check=True)

        blocked_push = subprocess.run(
            ["git", "-C", str(work), "push", "origin", "main"],
            env=sub_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(blocked_push.returncode, 0)
        self.assertIn("aws-access-key", blocked_push.stderr)
        self.assertNotIn(secret, blocked_push.stderr)
        self.assertNotIn(secret, blocked_push.stdout)

    def test_install_sh_dry_run_from_repo_clone(self) -> None:
        install_sh = REPO_ROOT / "install.sh"
        self.assertTrue(install_sh.is_file())
        self.assertTrue(os.access(install_sh, os.X_OK))

        env = dict(os.environ)
        env.update(self.env)
        env.pop("PYTHONPATH", None)
        proc = subprocess.run(
            [str(install_sh), "--dry-run"],
            cwd=str(self.base),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("dry-run", proc.stdout.lower())
        self.assertFalse(self.ag_cfg_dir.exists())
        self.assertFalse(self.git_global_cfg.exists())

    def test_antigravity_wrapper_emits_empty_json_when_import_fails(self) -> None:
        self.agy_dir.mkdir(parents=True)
        install_targets(targets=("antigravity",), dry_run=False, env=self.env)
        runner_path = self.agy_dir / "plugins" / "agent-guard" / "hooks" / "run.py"
        self.assertTrue(runner_path.is_file())

        raw_code = runner_path.read_text(encoding="utf-8")
        broken_code = raw_code.replace(
            f"FALLBACK_SRC = {json.dumps(str(REPO_ROOT / 'src'))}",
            'FALLBACK_SRC = "/nonexistent/agent-guard-missing-src"',
        )
        self.assertNotEqual(raw_code, broken_code)
        runner_path.write_text(broken_code, encoding="utf-8")

        clean_env = dict(os.environ)
        clean_env.update(self.env)
        clean_env.pop("PYTHONPATH", None)
        proc = subprocess.run(
            [sys.executable, "-I", "-S", str(runner_path)],
            input='{"hookEventName":"PreToolUse"}',
            capture_output=True,
            text=True,
            cwd=str(self.base),
            env=clean_env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "{}\n")
        self.assertEqual(json.loads(proc.stdout), {})


if __name__ == "__main__":
    unittest.main()
