"""Unit tests for configuration, blocklist, and allowlist loading."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from agent_guard.config import (
    config_dir,
    load_allowed_terms,
    load_blocklist,
    load_config,
    load_config_safe,
)
from agent_guard.installer import init_config
from agent_guard.types import GuardConfig


class TestConfig(unittest.TestCase):
    def test_config_dir_env_and_fallback(self) -> None:
        self.assertEqual(
            config_dir({"AGENT_GUARD_CONFIG_DIR": "/tmp/custom-ag"}),
            Path("/tmp/custom-ag"),
        )
        self.assertEqual(
            config_dir({"HOME": "/tmp/fakehome"}),
            Path("/tmp/fakehome/.config/agent-guard"),
        )

    def test_load_config_missing_returns_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(env={"AGENT_GUARD_CONFIG_DIR": tmp})
            self.assertEqual(cfg, GuardConfig())
            self.assertTrue(cfg.block_destructive_ops)
            self.assertTrue(cfg.block_file_exfiltration)
            safe_cfg, warning = load_config_safe(env={"AGENT_GUARD_CONFIG_DIR": tmp})
            self.assertEqual(safe_cfg, GuardConfig())
            self.assertIsNone(warning)

    def test_load_config_parses_destructive_ops_and_file_exfiltration_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "block_destructive_ops": False,
                        "block_file_exfiltration": False,
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(config_path=str(cfg_path))
            self.assertFalse(cfg.block_destructive_ops)
            self.assertFalse(cfg.block_file_exfiltration)
            self.assertNotIn("block_destructive_ops", cfg.extra)
            self.assertNotIn("block_file_exfiltration", cfg.extra)

            bad_path = Path(tmp) / "bad-bool.json"
            bad_path.write_text(json.dumps({"block_destructive_ops": "no"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(config_path=str(bad_path))

            init_dir = Path(tmp) / "starter-cfg"
            init_config(env={"AGENT_GUARD_CONFIG_DIR": str(init_dir)}, force=True)
            starter_raw = json.loads((init_dir / "config.json").read_text(encoding="utf-8"))
            self.assertIs(starter_raw.get("block_destructive_ops"), True)
            self.assertIs(starter_raw.get("block_file_exfiltration"), True)

    def test_load_config_parses_all_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            payload = {
                "block_public_repos": False,
                "scan_secrets": True,
                "scan_blocklist": True,
                "blocklist_path": str(Path(tmp) / "terms.txt"),
                "extra_secret_patterns": [["custom-tok", "CTOK_[0-9]{10}"]],
                "deploy_windows": [
                    {
                        "name": "weekday-freeze",
                        "timezone": "America/New_York",
                        "start": "07:00",
                        "end": "16:00",
                        "days": ["mon", "tue", "wed", "thu", "fri"],
                        "app_patterns": ["prod-*"],
                        "exact_apps": ["billing-live"],
                        "bundle_keys": ["orders_bundle"],
                        "repo_dirs": ["/srv/orders"],
                        "cli_verbs": ["deploy", "start"],
                        "block_unnamed_targets": False,
                    }
                ],
                "custom_flag": 42,
            }
            cfg_path.write_text(json.dumps(payload), encoding="utf-8")
            cfg = load_config(config_path=str(cfg_path))
            self.assertFalse(cfg.block_public_repos)
            self.assertEqual(cfg.extra_secret_patterns, (("custom-tok", "CTOK_[0-9]{10}"),))
            self.assertEqual(len(cfg.deploy_windows), 1)
            win = cfg.deploy_windows[0]
            self.assertEqual(win.name, "weekday-freeze")
            self.assertEqual(win.days, ("mon", "tue", "wed", "thu", "fri"))
            self.assertEqual(win.app_patterns, ("prod-*",))
            self.assertEqual(win.exact_apps, ("billing-live",))
            self.assertFalse(win.block_unnamed_targets)
            self.assertEqual(cfg.extra.get("custom_flag"), 42)

    def test_load_config_malformed_raises_explicit_and_degrades_in_safe_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "config.json"
            bad.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(config_path=str(bad))
            cfg, warning = load_config_safe(config_path=str(bad))
            self.assertEqual(cfg, GuardConfig())
            self.assertIsNotNone(warning)

    def test_load_blocklist_precedence_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bl_file = Path(tmp) / "blocklist.txt"
            bl_file.write_text("# comment\n\nNorthwind Corp\nFabrikam # inline\n", encoding="utf-8")

            terms, warn = load_blocklist(
                GuardConfig(blocklist_path=str(bl_file)),
                env={"AGENT_GUARD_BLOCKLIST_TEXT": "OverrideOne\n# skip\nOverrideTwo\n"},
            )
            self.assertEqual(terms, ["OverrideOne", "OverrideTwo"])
            self.assertIsNone(warn)

            terms2, warn2 = load_blocklist(GuardConfig(blocklist_path=str(bl_file)), env={})
            self.assertEqual(terms2, ["Northwind Corp", "Fabrikam"])
            self.assertIsNone(warn2)

            missing_terms, warn3 = load_blocklist(
                GuardConfig(),
                env={"AGENT_GUARD_BLOCKLIST": str(Path(tmp) / "nope.txt")},
            )
            self.assertEqual(missing_terms, [])
            self.assertIsNotNone(warn3)

    def test_load_allowed_terms_git_and_non_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            git_dir = Path(tmp) / "repo"
            git_dir.mkdir()
            subprocess.run(["git", "-C", str(git_dir), "init", "-q"], check=True)
            subprocess.run(
                ["git", "-C", str(git_dir), "config", "--add", "agent-guard.allowTerms", "Northwind, Contoso"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(git_dir), "config", "--add", "agent-guard.allowTerms", "Fabrikam"],
                check=True,
            )
            sub = git_dir / "src"
            sub.mkdir()
            self.assertEqual(load_allowed_terms(str(sub)), ["Northwind", "Contoso", "Fabrikam"])

        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "workspace"
            child = parent / "notes" / "drafts"
            child.mkdir(parents=True)
            (parent / ".agent-guard-allow").write_text("# allowed\nRedwood Systems\n", encoding="utf-8")
            (parent / "notes" / ".agent-guard-allow").write_text("Starlight Labs\n", encoding="utf-8")
            allowed = load_allowed_terms(str(child))
            self.assertIn("Redwood Systems", allowed)
            self.assertIn("Starlight Labs", allowed)


if __name__ == "__main__":
    unittest.main()
