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
        self.cursor_dir = self.base / "cursor-config"
        self.codex_dir = self.base / "codex-home"
        self.ag_cfg_dir = self.base / "agent-guard-config"
        self.git_global_cfg = self.base / "gitconfig-global"
        self.home_dir.mkdir(parents=True, exist_ok=True)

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
        self.cursor_dir.mkdir(parents=True)
        self.codex_dir.mkdir(parents=True)

        lines = install_targets(targets=(), dry_run=True, env=self.env)
        self.assertTrue(len(lines) > 0)
        joined = "\n".join(lines)
        self.assertIn("Cursor", joined)
        self.assertIn("Codex", joined)
        self.assertFalse(self.ag_cfg_dir.exists())
        self.assertFalse((self.claude_dir / "settings.json").exists())
        self.assertFalse((self.claude_dir / "hooks").exists())
        self.assertFalse((self.agy_dir / "plugins").exists())
        self.assertFalse((self.cursor_dir / "hooks.json").exists())
        self.assertFalse((self.cursor_dir / "hooks").exists())
        self.assertFalse((self.codex_dir / "hooks.json").exists())
        self.assertFalse((self.codex_dir / "hooks").exists())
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

    def test_install_cursor_and_codex_backup_preserve_idempotent_and_doctor(self) -> None:
        self.claude_dir.mkdir(parents=True)
        self.agy_dir.mkdir(parents=True)
        self.cursor_dir.mkdir(parents=True)
        self.codex_dir.mkdir(parents=True)

        # Before install, doctor warns that Cursor and Codex dirs exist without hooks.
        init_config(env=self.env)
        _, pre_doc = doctor(env=self.env)
        pre_joined = "\n".join(pre_doc)
        self.assertIn("[WARN] Grok Build (Cursor) directory found", pre_joined)
        self.assertIn("[WARN] Codex directory found", pre_joined)

        orig_cursor_hooks = {
            "version": 1,
            "customFlag": "keep-cursor",
            "hooks": {
                "afterFileEdit": [{"command": "echo after-edit"}],
                "beforeShellExecution": [{"command": "echo existing-cursor-guard"}],
            },
        }
        cursor_hooks_path = self.cursor_dir / "hooks.json"
        cursor_hooks_path.write_text(json.dumps(orig_cursor_hooks, indent=2), encoding="utf-8")

        orig_codex_hooks = {
            "customSetting": "keep-codex",
            "hooks": {
                "Stop": [{"hooks": [{"type": "command", "command": "echo codex-stop"}]}],
                "PreToolUse": [
                    {
                        "matcher": "Write",
                        "hooks": [{"type": "command", "command": "echo codex-write"}],
                    }
                ],
            },
        }
        codex_hooks_path = self.codex_dir / "hooks.json"
        codex_hooks_path.write_text(json.dumps(orig_codex_hooks, indent=2), encoding="utf-8")

        # Install twice via auto-detect to verify idempotence across all 5 harnesses.
        install_targets(targets=(), dry_run=False, env=self.env)
        install_targets(targets=(), dry_run=False, env=self.env)

        # 1. Verify Cursor backup, preserved entries, exact hook structure, and live execution.
        cursor_bak = self.cursor_dir / "hooks.json.bak"
        self.assertTrue(cursor_bak.is_file())
        self.assertEqual(
            json.loads(cursor_bak.read_text(encoding="utf-8"))["customFlag"],
            "keep-cursor",
        )

        cursor_wrapper = self.cursor_dir / "hooks" / "agent-guard-cursor.py"
        self.assertTrue(cursor_wrapper.is_file())

        merged_cursor = json.loads(cursor_hooks_path.read_text(encoding="utf-8"))
        self.assertEqual(merged_cursor["version"], 1)
        self.assertEqual(merged_cursor["customFlag"], "keep-cursor")
        self.assertEqual(len(merged_cursor["hooks"]["afterFileEdit"]), 1)
        bse = merged_cursor["hooks"]["beforeShellExecution"]
        self.assertEqual(len(bse), 2)
        self.assertEqual(bse[0], {"command": "echo existing-cursor-guard"})
        self.assertEqual(bse[1], {"command": f"python3 -I {cursor_wrapper}"})

        wrapper_env = dict(os.environ)
        wrapper_env.update(self.env)
        wrapper_env.pop("PYTHONPATH", None)

        proc_cursor_deny = subprocess.run(
            [sys.executable, "-I", str(cursor_wrapper)],
            input=json.dumps(
                {
                    "hook_event_name": "beforeShellExecution",
                    "command": "gh repo create demo --public",
                }
            ),
            capture_output=True,
            text=True,
            cwd=str(self.base),
            env=wrapper_env,
            check=False,
        )
        self.assertEqual(proc_cursor_deny.returncode, 2)
        cursor_deny_json = json.loads(proc_cursor_deny.stdout)
        self.assertEqual(cursor_deny_json["permission"], "deny")
        self.assertIn("user_message", cursor_deny_json)
        self.assertIn("agent_message", cursor_deny_json)

        proc_cursor_allow = subprocess.run(
            [sys.executable, "-I", str(cursor_wrapper)],
            input=json.dumps(
                {
                    "hook_event_name": "beforeShellExecution",
                    "command": "git status",
                }
            ),
            capture_output=True,
            text=True,
            cwd=str(self.base),
            env=wrapper_env,
            check=False,
        )
        self.assertEqual(proc_cursor_allow.returncode, 0)
        self.assertEqual(json.loads(proc_cursor_allow.stdout), {"permission": "allow"})

        # 2. Verify Codex backup, preserved entries, exact hook structure, and live execution.
        codex_bak = self.codex_dir / "hooks.json.bak"
        self.assertTrue(codex_bak.is_file())
        self.assertEqual(
            json.loads(codex_bak.read_text(encoding="utf-8"))["customSetting"],
            "keep-codex",
        )

        codex_wrapper = self.codex_dir / "hooks" / "agent-guard-codex.py"
        self.assertTrue(codex_wrapper.is_file())

        merged_codex = json.loads(codex_hooks_path.read_text(encoding="utf-8"))
        self.assertEqual(merged_codex["customSetting"], "keep-codex")
        self.assertEqual(len(merged_codex["hooks"]["Stop"]), 1)
        codex_pre = merged_codex["hooks"]["PreToolUse"]
        self.assertEqual(len(codex_pre), 2)
        self.assertEqual(codex_pre[0]["matcher"], "Write")
        expected_codex_matcher = (
            "Bash|shell|PowerShell|mcp__.*__(publish_version|edit_version|publish_files|create|update|batch)"
        )
        self.assertEqual(
            codex_pre[1],
            {
                "matcher": expected_codex_matcher,
                "hooks": [
                    {
                        "type": "command",
                        "command": f"python3 -I {codex_wrapper}",
                        "timeout": 30,
                    }
                ],
            },
        )

        proc_codex_deny = subprocess.run(
            [sys.executable, "-I", str(codex_wrapper)],
            input=json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": "gh repo create demo --public"},
                }
            ),
            capture_output=True,
            text=True,
            cwd=str(self.base),
            env=wrapper_env,
            check=False,
        )
        self.assertEqual(proc_codex_deny.returncode, 0)
        self.assertEqual(
            json.loads(proc_codex_deny.stdout)["hookSpecificOutput"]["permissionDecision"],
            "deny",
        )

        proc_codex_allow = subprocess.run(
            [sys.executable, "-I", str(codex_wrapper)],
            input=json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "shell",
                    "tool_input": {"cmd": "git status"},
                }
            ),
            capture_output=True,
            text=True,
            cwd=str(self.base),
            env=wrapper_env,
            check=False,
        )
        self.assertEqual(proc_codex_allow.returncode, 0)
        self.assertEqual(proc_codex_allow.stdout, "")

        # 3. Verify doctor reports OK across all 5 harnesses.
        healthy, doc_lines = doctor(env=self.env)
        doc_joined = "\n".join(doc_lines)
        self.assertTrue(healthy, msg=doc_joined)
        self.assertIn("[OK] Claude Code PreToolUse hook installed", doc_joined)
        self.assertIn("[OK] Antigravity plugin installed", doc_joined)
        self.assertIn("[OK] Grok Build (Cursor) beforeShellExecution hook installed", doc_joined)
        self.assertIn("[OK] Codex PreToolUse hook installed", doc_joined)
        self.assertIn("[OK] Global git pre-push and _chain hooks active", doc_joined)

        # Removing Cursor wrapper causes doctor to report [FAIL].
        cursor_wrapper.unlink()
        healthy_missing, missing_lines = doctor(env=self.env)
        self.assertFalse(healthy_missing)
        self.assertIn("[FAIL] Grok Build (Cursor) hook wrapper missing", "\n".join(missing_lines))

        # Re-installing via CLI `--only cursor,codex` restores health.
        rc_only = cli_main(
            ["install", "--only", "cursor,codex"],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_only, 0)
        healthy_restored, _ = doctor(env=self.env)
        self.assertTrue(healthy_restored)

    def test_cursor_wrapper_emits_allow_json_when_import_fails(self) -> None:
        self.cursor_dir.mkdir(parents=True)
        install_targets(targets=("cursor",), dry_run=False, env=self.env)
        wrapper_path = self.cursor_dir / "hooks" / "agent-guard-cursor.py"
        self.assertTrue(wrapper_path.is_file())

        raw_code = wrapper_path.read_text(encoding="utf-8")
        broken_code = raw_code.replace(
            f"FALLBACK_SRC = {json.dumps(str(REPO_ROOT / 'src'))}",
            'FALLBACK_SRC = "/nonexistent/agent-guard-missing-src"',
        )
        self.assertNotEqual(raw_code, broken_code)
        wrapper_path.write_text(broken_code, encoding="utf-8")

        clean_env = dict(os.environ)
        clean_env.update(self.env)
        clean_env.pop("PYTHONPATH", None)
        proc = subprocess.run(
            [sys.executable, "-I", "-S", str(wrapper_path)],
            input='{"hook_event_name":"beforeShellExecution","command":"ls"}',
            capture_output=True,
            text=True,
            cwd=str(self.base),
            env=clean_env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, '{"permission": "allow"}\n')
        self.assertEqual(json.loads(proc.stdout), {"permission": "allow"})

    def test_cli_check_cursor_and_codex_exit_codes_and_failsafe(self) -> None:
        secret = _synthetic_aws_key()
        note = self.base / "gist-note.txt"
        note.write_text(f"token={secret}\n", encoding="utf-8")

        # Cursor DENY -> exit 2
        cur_deny_out = io.StringIO()
        rc_cur_deny = cli_main(
            ["check", "--harness", "cursor"],
            stdin=io.StringIO(
                json.dumps(
                    {
                        "hook_event_name": "beforeShellExecution",
                        "command": "gh repo create demo --public",
                    }
                )
            ),
            stdout=cur_deny_out,
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_cur_deny, 2)
        cur_deny_obj = json.loads(cur_deny_out.getvalue())
        self.assertEqual(cur_deny_obj["permission"], "deny")
        self.assertIn("user_message", cur_deny_obj)
        self.assertIn("agent_message", cur_deny_obj)

        # Cursor ASK -> exit 0
        cur_ask_out = io.StringIO()
        rc_cur_ask = cli_main(
            ["check", "--harness", "cursor"],
            stdin=io.StringIO(
                json.dumps(
                    {
                        "hook_event_name": "beforeShellExecution",
                        "command": f"gh gist create {note}",
                        "cwd": str(self.base),
                    }
                )
            ),
            stdout=cur_ask_out,
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_cur_ask, 0)
        cur_ask_obj = json.loads(cur_ask_out.getvalue())
        self.assertEqual(cur_ask_obj["permission"], "ask")
        self.assertIn("user_message", cur_ask_obj)
        self.assertIn("agent_message", cur_ask_obj)
        self.assertNotIn(secret, cur_ask_out.getvalue())

        # Cursor malformed JSON -> fail-open exit 0 + allow JSON
        cur_bad_out = io.StringIO()
        rc_cur_bad = cli_main(
            ["check", "--harness", "cursor"],
            stdin=io.StringIO("{broken"),
            stdout=cur_bad_out,
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_cur_bad, 0)
        self.assertEqual(json.loads(cur_bad_out.getvalue()), {"permission": "allow"})

        # Codex DENY -> exit 0
        cdx_deny_out = io.StringIO()
        rc_cdx_deny = cli_main(
            ["check", "--harness", "codex"],
            stdin=io.StringIO(
                json.dumps(
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Bash",
                        "tool_input": {"command": "gh repo create demo --public"},
                    }
                )
            ),
            stdout=cdx_deny_out,
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_cdx_deny, 0)
        cdx_deny_hso = json.loads(cdx_deny_out.getvalue())["hookSpecificOutput"]
        self.assertEqual(cdx_deny_hso["hookEventName"], "PreToolUse")
        self.assertEqual(cdx_deny_hso["permissionDecision"], "deny")

        # Codex ASK -> exit 0 (mapped to deny with Confirmation required prefix because codex-rs rejects ask)
        cdx_ask_out = io.StringIO()
        rc_cdx_ask = cli_main(
            ["check", "--harness", "codex"],
            stdin=io.StringIO(
                json.dumps(
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "shell",
                        "tool_input": {"cmd": f"gh gist create {note}"},
                        "cwd": str(self.base),
                    }
                )
            ),
            stdout=cdx_ask_out,
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_cdx_ask, 0)
        cdx_ask_hso = json.loads(cdx_ask_out.getvalue())["hookSpecificOutput"]
        self.assertEqual(cdx_ask_hso["hookEventName"], "PreToolUse")
        self.assertEqual(cdx_ask_hso["permissionDecision"], "deny")
        self.assertTrue(cdx_ask_hso["permissionDecisionReason"].startswith("Confirmation required: "))

    def test_cli_exec_blocks_deny_and_ask_and_runs_allow_propagating_output_and_exit_code(self) -> None:
        init_config(env=self.env)

        # 1. DENY: exits 2, prints reason to stderr, NEVER executes the command.
        deny_marker = self.base / "deny-must-not-run.txt"
        deny_err = io.StringIO()
        rc_deny = cli_main(
            [
                "exec",
                "--shell",
                "--",
                f"touch '{deny_marker}' && gh repo create demo --public",
            ],
            stdout=io.StringIO(),
            stderr=deny_err,
            env=self.env,
        )
        self.assertEqual(rc_deny, 2)
        self.assertIn("public_repo", deny_err.getvalue())
        self.assertFalse(deny_marker.exists())

        # Also verify argv form without --shell blocks DENY cleanly.
        deny_argv_err = io.StringIO()
        rc_deny_argv = cli_main(
            ["exec", "--", "gh", "repo", "create", "demo", "--public"],
            stdout=io.StringIO(),
            stderr=deny_argv_err,
            env=self.env,
        )
        self.assertEqual(rc_deny_argv, 2)
        self.assertIn("public_repo", deny_argv_err.getvalue())

        # 2. ASK: exits 1 without running command unless --yes is passed.
        fake_bin = self.base / "fake-bin"
        fake_bin.mkdir(parents=True)
        ask_marker = self.base / "ask-gh-ran.txt"
        fake_gh = fake_bin / "gh"
        fake_gh.write_text(
            f"#!/bin/sh\necho ran > '{ask_marker}'\nexit 0\n",
            encoding="utf-8",
        )
        os.chmod(fake_gh, 0o755)

        secret = _synthetic_aws_key()
        secret_note = self.base / "secret-gist.txt"
        secret_note.write_text(f"credential={secret}\n", encoding="utf-8")

        exec_env = dict(self.env)
        exec_env["PATH"] = f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}"

        ask_err = io.StringIO()
        rc_ask = cli_main(
            ["exec", "--cwd", str(self.base), "--", "gh", "gist", "create", "secret-gist.txt"],
            stdout=io.StringIO(),
            stderr=ask_err,
            env=exec_env,
        )
        self.assertEqual(rc_ask, 1)
        self.assertIn("sensitive_terms", ask_err.getvalue())
        self.assertNotIn(secret, ask_err.getvalue())
        self.assertFalse(ask_marker.exists())

        # With --yes, confirmed ASK proceeds and executes command.
        rc_ask_yes = cli_main(
            [
                "exec",
                "--yes",
                "--cwd",
                str(self.base),
                "--",
                "gh",
                "gist",
                "create",
                "secret-gist.txt",
            ],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
            env=exec_env,
        )
        self.assertEqual(rc_ask_yes, 0)
        self.assertTrue(ask_marker.is_file())

        # 3. ALLOW: runs command, propagates stdout and exact exit code (both 0 and non-zero).
        allow_out = io.StringIO()
        rc_allow_7 = cli_main(
            [
                "exec",
                "--",
                sys.executable,
                "-c",
                "import sys; print('exec-allow-output'); sys.exit(7)",
            ],
            stdout=allow_out,
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_allow_7, 7)
        self.assertIn("exec-allow-output", allow_out.getvalue())

        # Single raw command string + real OS subprocess fd inheritance check.
        work_sub = self.base / "exec-workdir"
        work_sub.mkdir()
        proc_real = subprocess.run(
            [
                sys.executable,
                "-m",
                "agent_guard",
                "exec",
                "--cwd",
                str(work_sub),
                "--",
                "pwd && echo real-subprocess-ok",
            ],
            capture_output=True,
            text=True,
            env=self._sub_env(),
            check=False,
        )
        self.assertEqual(proc_real.returncode, 0)
        self.assertIn(str(work_sub.resolve()), str(Path(proc_real.stdout.splitlines()[0]).resolve()))
        self.assertIn("real-subprocess-ok", proc_real.stdout)

        # Quoted echo argument mentioning --public is allowed, while bash -c public create is denied.
        echo_out = io.StringIO()
        rc_echo = cli_main(
            ["exec", "--", "echo", "gh repo create demo --public"],
            stdout=echo_out,
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_echo, 0)
        self.assertIn("gh repo create demo --public", echo_out.getvalue())

        rc_bash_c = cli_main(
            ["exec", "--", "bash", "-c", "gh repo create demo --public"],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
            env=self.env,
        )
        self.assertEqual(rc_bash_c, 2)

        # Missing command after `--` returns exit 2.
        self.assertEqual(
            cli_main(["exec", "--"], stdout=io.StringIO(), stderr=io.StringIO(), env=self.env),
            2,
        )

    def test_cli_exec_single_arg_tilde_executable(self) -> None:
        init_config(env=self.env)
        tilde_script = self.home_dir / "tilde-tool.sh"
        tilde_script.write_text("#!/bin/sh\necho tilde-direct-ok\nexit 0\n", encoding="utf-8")
        os.chmod(tilde_script, 0o755)

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        rc = cli_main(
            ["exec", "--", "~/tilde-tool.sh"],
            stdout=out_buf,
            stderr=err_buf,
            env=self.env,
        )
        self.assertEqual(rc, 0, msg=err_buf.getvalue())
        self.assertIn("tilde-direct-ok", out_buf.getvalue())

        proc = subprocess.run(
            [sys.executable, "-m", "agent_guard", "exec", "--", "~/tilde-tool.sh"],
            capture_output=True,
            text=True,
            env=self._sub_env(),
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("tilde-direct-ok", proc.stdout)

    def test_fresh_cursor_and_codex_install_and_malformed_hooks_json_rejected(self) -> None:
        install_targets(targets=("cursor", "codex"), dry_run=False, env=self.env)

        cursor_hooks = json.loads((self.cursor_dir / "hooks.json").read_text(encoding="utf-8"))
        cursor_wrapper = self.cursor_dir / "hooks" / "agent-guard-cursor.py"
        self.assertEqual(
            cursor_hooks,
            {
                "version": 1,
                "hooks": {
                    "beforeShellExecution": [{"command": f"python3 -I {cursor_wrapper}"}],
                },
            },
        )
        self.assertFalse((self.cursor_dir / "hooks.json.bak").exists())

        codex_hooks = json.loads((self.codex_dir / "hooks.json").read_text(encoding="utf-8"))
        codex_wrapper = self.codex_dir / "hooks" / "agent-guard-codex.py"
        self.assertEqual(
            codex_hooks,
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash|shell|PowerShell|mcp__.*__(publish_version|edit_version|publish_files|create|update|batch)",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": f"python3 -I {codex_wrapper}",
                                    "timeout": 30,
                                }
                            ],
                        }
                    ],
                },
            },
        )
        self.assertFalse((self.codex_dir / "hooks.json.bak").exists())

        # Malformed hooks.json raises ValueError instead of clobbering user config.
        (self.cursor_dir / "hooks.json").write_text("{corrupt", encoding="utf-8")
        with self.assertRaises(ValueError):
            install_targets(targets=("cursor",), dry_run=False, env=self.env)
        healthy, doc_lines = doctor(env=self.env)
        self.assertFalse(healthy)
        self.assertIn("[FAIL] Grok Build (Cursor) hooks.json contains invalid JSON", "\n".join(doc_lines))

    def test_grok_build_target_grok_dir_autodetect_and_env_override(self) -> None:
        # 1. Auto-detect ~/.grok when ~/.cursor does not exist and no override is set.
        grok_home = self.home_dir / ".grok"
        grok_home.mkdir(parents=True)
        auto_env = {
            "HOME": str(self.home_dir),
            "CLAUDE_CONFIG_DIR": str(self.claude_dir),
            "AGY_CONFIG_DIR": str(self.agy_dir),
            "CODEX_HOME": str(self.codex_dir),
            "AGENT_GUARD_CONFIG_DIR": str(self.ag_cfg_dir),
            "GIT_CONFIG_GLOBAL": str(self.git_global_cfg),
        }
        dry_lines = install_targets(targets=(), dry_run=True, env=auto_env)
        self.assertIn(str(grok_home / "hooks.json"), "\n".join(dry_lines))

        rc_install = cli_main(
            ["install", "--only", "grok-build"],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
            env=auto_env,
        )
        self.assertEqual(rc_install, 0)
        self.assertTrue((grok_home / "hooks.json").is_file())
        self.assertTrue((grok_home / "hooks" / "agent-guard-cursor.py").is_file())
        healthy, doc_lines = doctor(env=auto_env)
        self.assertTrue(healthy, msg="\n".join(doc_lines))
        self.assertIn("[OK] Grok Build (Cursor) beforeShellExecution hook installed", "\n".join(doc_lines))

        # 2. GROK_BUILD_CONFIG_DIR overrides CURSOR_CONFIG_DIR.
        custom_grok_dir = self.base / "custom-grok-build"
        override_env = dict(self.env)
        override_env["GROK_BUILD_CONFIG_DIR"] = str(custom_grok_dir)
        install_targets(targets=("grok-build",), dry_run=False, env=override_env)
        self.assertTrue((custom_grok_dir / "hooks.json").is_file())
        self.assertFalse((self.cursor_dir / "hooks.json").exists())


if __name__ == "__main__":
    unittest.main()
