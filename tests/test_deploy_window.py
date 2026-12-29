"""Unit tests for the time-windowed deployment freeze guard."""
from datetime import datetime, timezone
import tempfile
import unittest
from pathlib import Path

from agent_guard.guards.deploy_window import check_deploy_window
from agent_guard.types import Decision, DeployWindowRule, GuardConfig, ToolInvocation


def _inv(cmd: str, cwd: str = "/tmp/other-project") -> ToolInvocation:
    return ToolInvocation(harness="claude", tool_name="Bash", command=cmd, cwd=cwd)


class TestDeployWindowGuard(unittest.TestCase):
    def _make_config(
        self,
        repo_dir: str = "/srv/guarded-orders",
        start: str = "07:00",
        end: str = "16:00",
        days: tuple = ("mon", "tue", "wed", "thu", "fri"),
        block_unnamed: bool = True,
    ) -> GuardConfig:
        rule = DeployWindowRule(
            name="business-hours-freeze",
            timezone="America/New_York",
            start=start,
            end=end,
            days=days,
            app_patterns=("prod-*", "*-live"),
            exact_apps=("billing-portal",),
            bundle_keys=("orders_etl_job", "billing_sync"),
            repo_dirs=(repo_dir,),
            cli_verbs=("deploy", "start", "apply", "release"),
            block_unnamed_targets=block_unnamed,
        )
        return GuardConfig(deploy_windows=(rule,))

    def test_disabled_when_no_windows_configured(self) -> None:
        res = check_deploy_window(
            _inv("cloudcli apps deploy prod-orders"),
            GuardConfig(),
            env={"AGENT_GUARD_NOW": "2026-12-28T15:00:00Z"},
        )
        self.assertEqual(res.decision, Decision.ALLOW)

    def test_daytime_window_timezone_and_env_override(self) -> None:
        cfg = self._make_config()
        # 2026-12-28 is a Monday. 15:00 UTC == 10:00 America/New_York (inside 07:00..16:00).
        res_inside = check_deploy_window(
            _inv("cloudcli apps deploy prod-orders"),
            cfg,
            env={"AGENT_GUARD_NOW": "2026-12-28T15:00:00Z"},
        )
        self.assertEqual(res_inside.decision, Decision.DENY)
        self.assertEqual(res_inside.guard, "deploy_window")
        self.assertIn("business-hours-freeze", res_inside.reason)

        # 22:00 UTC == 17:00 America/New_York (outside 07:00..16:00).
        res_outside = check_deploy_window(
            _inv("cloudcli apps deploy prod-orders"),
            cfg,
            env={"AGENT_GUARD_NOW": "2026-12-28T22:00:00Z"},
        )
        self.assertEqual(res_outside.decision, Decision.ALLOW)

        # Exact boundary: 16:00 America/New_York (21:00 UTC) ends the freeze window.
        res_end = check_deploy_window(
            _inv("cloudcli apps deploy prod-orders"),
            cfg,
            now=datetime(2026, 12, 28, 21, 0, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(res_end.decision, Decision.ALLOW)

    def test_day_of_week_filter_allows_weekend_when_weekdays_only(self) -> None:
        cfg = self._make_config(days=("mon", "tue", "wed", "thu", "fri"))
        # 2026-12-26 is a Saturday; 15:00 UTC == 10:00 America/New_York.
        res_sat = check_deploy_window(
            _inv("cloudcli apps deploy prod-orders"),
            cfg,
            env={"AGENT_GUARD_NOW": "2026-12-26T15:00:00Z"},
        )
        self.assertEqual(res_sat.decision, Decision.ALLOW)

    def test_overnight_window_wraps_midnight(self) -> None:
        cfg = self._make_config(
            start="22:00",
            end="06:00",
            days=("mon", "tue", "wed", "thu", "fri", "sat", "sun"),
        )
        # 23:30 America/New_York == 04:30 UTC next day -> inside 22:00..06:00.
        res_late = check_deploy_window(
            _inv("cloudcli apps start billing-portal"),
            cfg,
            env={"AGENT_GUARD_NOW": "2026-12-29T04:30:00Z"},
        )
        self.assertEqual(res_late.decision, Decision.DENY)

        # 02:15 America/New_York == 07:15 UTC -> inside 22:00..06:00.
        res_early = check_deploy_window(
            _inv("cloudcli apps release checkout-live"),
            cfg,
            env={"AGENT_GUARD_NOW": "2026-12-29T07:15:00Z"},
        )
        self.assertEqual(res_early.decision, Decision.DENY)

        # 12:00 America/New_York == 17:00 UTC -> outside 22:00..06:00.
        res_noon = check_deploy_window(
            _inv("cloudcli apps deploy prod-orders"),
            cfg,
            env={"AGENT_GUARD_NOW": "2026-12-29T17:00:00Z"},
        )
        self.assertEqual(res_noon.decision, Decision.ALLOW)

    def test_cli_verbs_exact_apps_and_app_patterns(self) -> None:
        cfg = self._make_config()
        active_env = {"AGENT_GUARD_NOW": "2026-12-28T15:00:00Z"}

        for cmd in [
            "cloudcli apps deploy prod-catalog",
            "cloudcli apps start billing-portal",
            "cloudcli release payments-live",
            "kubectl apply --app=prod-gateway",
            'APP=prod-catalog; cloudcli apps deploy "$APP"',
        ]:
            res = check_deploy_window(_inv(cmd), cfg, env=active_env)
            self.assertEqual(res.decision, Decision.DENY, msg=f"Expected DENY for {cmd!r}")

        # Non-matching dev app is allowed.
        res_dev = check_deploy_window(
            _inv("cloudcli apps deploy dev-sandbox"),
            cfg,
            env=active_env,
        )
        self.assertEqual(res_dev.decision, Decision.ALLOW)

    def test_rest_post_deploy_and_start_urls(self) -> None:
        cfg = self._make_config()
        active_env = {"AGENT_GUARD_NOW": "2026-12-28T15:00:00Z"}

        curl_deploy = (
            "curl -X POST https://workspace.example.com/api/2.0/apps/prod-orders/deployments "
            "-d '{\"mode\": \"SNAPSHOT\"}'"
        )
        self.assertEqual(
            check_deploy_window(_inv(curl_deploy), cfg, env=active_env).decision,
            Decision.DENY,
        )

        cli_api_start = "cloudcli api post /api/2.0/apps/billing-portal/start"
        self.assertEqual(
            check_deploy_window(_inv(cli_api_start), cfg, env=active_env).decision,
            Decision.DENY,
        )

        # Read-only REST GET is allowed.
        curl_get = "curl -s https://workspace.example.com/api/2.0/apps/prod-orders"
        self.assertEqual(
            check_deploy_window(_inv(curl_get), cfg, env=active_env).decision,
            Decision.ALLOW,
        )

    def test_bundle_deploy_and_run_in_guarded_repo_or_bundle_keys(self) -> None:
        active_env = {"AGENT_GUARD_NOW": "2026-12-28T15:00:00Z"}
        with tempfile.TemporaryDirectory() as tmp:
            guarded_repo = Path(tmp) / "orders-repo"
            sub_dir = guarded_repo / "bundles"
            other_repo = Path(tmp) / "sandbox-repo"
            sub_dir.mkdir(parents=True)
            other_repo.mkdir(parents=True)

            cfg = self._make_config(repo_dir=str(guarded_repo))

            res_in_repo = check_deploy_window(
                _inv("cloudcli bundle deploy -t prod", cwd=str(sub_dir)),
                cfg,
                env=active_env,
            )
            self.assertEqual(res_in_repo.decision, Decision.DENY)

            res_cd_into_repo = check_deploy_window(
                _inv(f"cd {guarded_repo} && cloudcli bundle deploy", cwd=str(other_repo)),
                cfg,
                env=active_env,
            )
            self.assertEqual(res_cd_into_repo.decision, Decision.DENY)

            res_bundle_key = check_deploy_window(
                _inv("cloudcli bundle run orders_etl_job", cwd=str(other_repo)),
                cfg,
                env=active_env,
            )
            self.assertEqual(res_bundle_key.decision, Decision.DENY)

            res_other_repo = check_deploy_window(
                _inv("cloudcli bundle deploy -t dev", cwd=str(other_repo)),
                cfg,
                env=active_env,
            )
            self.assertEqual(res_other_repo.decision, Decision.ALLOW)

    def test_deploy_scripts_inside_guarded_repo_dirs(self) -> None:
        active_env = {"AGENT_GUARD_NOW": "2026-12-28T15:00:00Z"}
        with tempfile.TemporaryDirectory() as tmp:
            guarded_repo = Path(tmp) / "orders-repo"
            scripts_dir = guarded_repo / "scripts"
            scripts_dir.mkdir(parents=True)
            cfg = self._make_config(repo_dir=str(guarded_repo))

            for cmd, cwd in [
                ("./scripts/deploy.sh", str(guarded_repo)),
                ("bash scripts/release_prod.sh", str(guarded_repo)),
                (f"python3 {scripts_dir / 'deploy_app.py'}", "/tmp"),
                ("make deploy", str(guarded_repo)),
            ]:
                res = check_deploy_window(_inv(cmd, cwd=cwd), cfg, env=active_env)
                self.assertEqual(res.decision, Decision.DENY, msg=f"Expected DENY for {cmd!r}")

            # Non-deploy test script in guarded repo is allowed.
            res_test = check_deploy_window(
                _inv("./scripts/run_tests.sh", cwd=str(guarded_repo)),
                cfg,
                env=active_env,
            )
            self.assertEqual(res_test.decision, Decision.ALLOW)

    def test_dynamic_and_unnamed_targets_controlled_by_flag(self) -> None:
        active_env = {"AGENT_GUARD_NOW": "2026-12-28T15:00:00Z"}
        strict_cfg = self._make_config(block_unnamed=True)
        relaxed_cfg = self._make_config(block_unnamed=False)

        for cmd in [
            'cloudcli apps deploy "$TARGET_APP"',
            "cat apps.txt | xargs cloudcli apps deploy",
            "cat apps.txt | xargs -I{} cloudcli apps start {}",
            "cloudcli apps deploy",
        ]:
            self.assertEqual(
                check_deploy_window(_inv(cmd), strict_cfg, env=active_env).decision,
                Decision.DENY,
                msg=f"Expected strict DENY for {cmd!r}",
            )
            self.assertEqual(
                check_deploy_window(_inv(cmd), relaxed_cfg, env=active_env).decision,
                Decision.ALLOW,
                msg=f"Expected relaxed ALLOW for {cmd!r}",
            )

    def test_read_only_commands_allowed_inside_active_window(self) -> None:
        cfg = self._make_config()
        active_env = {"AGENT_GUARD_NOW": "2026-12-28T15:00:00Z"}

        for cmd in [
            "cloudcli apps get prod-orders",
            "cloudcli apps list",
            "cloudcli apps stop prod-orders",
            "cloudcli bundle validate -t prod",
            "cloudcli apps deploy --help",
            "grep -rn 'deploy prod-orders' scripts/",
            "kubectl get deploy prod-orders",
            'git commit -m "fix deploy prod-orders timeout"',
        ]:
            res = check_deploy_window(_inv(cmd, cwd="/srv/guarded-orders"), cfg, env=active_env)
            self.assertEqual(res.decision, Decision.ALLOW, msg=f"Expected ALLOW for {cmd!r}")

    def test_overnight_weekday_window_friday_wrap_and_sunday_exclusion(self) -> None:
        cfg = self._make_config(
            start="22:00",
            end="06:00",
            days=("mon", "tue", "wed", "thu", "fri"),
        )
        # 2026-12-26 is Saturday; 07:00 UTC == 02:00 America/New_York (Friday night wrap -> ACTIVE).
        res_sat_early = check_deploy_window(
            _inv("cloudcli apps deploy prod-orders"),
            cfg,
            env={"AGENT_GUARD_NOW": "2026-12-26T07:00:00Z"},
        )
        self.assertEqual(res_sat_early.decision, Decision.DENY)

        # 2026-12-28 is Monday; 07:00 UTC == 02:00 America/New_York (Sunday night -> INACTIVE).
        res_mon_early = check_deploy_window(
            _inv("cloudcli apps deploy prod-orders"),
            cfg,
            env={"AGENT_GUARD_NOW": "2026-12-28T07:00:00Z"},
        )
        self.assertEqual(res_mon_early.decision, Decision.ALLOW)

    def test_read_only_subcommands_after_release_and_deploy_allowed(self) -> None:
        cfg = self._make_config()
        active_env = {"AGENT_GUARD_NOW": "2026-12-28T15:00:00Z"}

        for cmd in [
            "gh release view prod-orders",
            "gh release list prod-orders",
            "cloudcli deploy status prod-orders",
            "cloudcli deploy describe prod-orders",
            "cloudcli deploy show prod-orders",
            "cloudcli deploy get prod-orders",
            "cloudcli deploy logs prod-orders",
        ]:
            res = check_deploy_window(_inv(cmd), cfg, env=active_env)
            self.assertEqual(res.decision, Decision.ALLOW, msg=f"Expected ALLOW for {cmd!r}")

        # If an app in exact_apps happens to match a read-only token name, deploying it is still blocked.
        exact_status_rule = DeployWindowRule(
            name="exact-app-collision",
            timezone="America/New_York",
            start="07:00",
            end="16:00",
            days=("mon", "tue", "wed", "thu", "fri"),
            exact_apps=("status",),
            cli_verbs=("deploy", "release"),
        )
        collision_res = check_deploy_window(
            _inv("cloudcli deploy status"),
            GuardConfig(deploy_windows=(exact_status_rule,)),
            env=active_env,
        )
        self.assertEqual(collision_res.decision, Decision.DENY)


if __name__ == "__main__":
    unittest.main()
