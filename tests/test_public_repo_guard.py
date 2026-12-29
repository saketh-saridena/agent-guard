"""Unit tests for the public repository creation and visibility guard."""
import tempfile
import unittest
from pathlib import Path

from agent_guard.guards.public_repo import check_public_repo
from agent_guard.types import Decision, GuardConfig, ToolInvocation


def _bash(cmd: str) -> ToolInvocation:
    return ToolInvocation(harness="claude", tool_name="Bash", command=cmd)


class TestPublicRepoGuard(unittest.TestCase):
    def assertDenied(self, command: str, config: GuardConfig = GuardConfig()) -> None:
        res = check_public_repo(_bash(command), config)
        self.assertEqual(
            res.decision,
            Decision.DENY,
            msg=f"Expected DENY for command: {command!r}, got {res}",
        )
        self.assertEqual(res.guard, "public_repo")
        self.assertTrue(res.reason)

    def assertAllowed(self, command: str, config: GuardConfig = GuardConfig()) -> None:
        res = check_public_repo(_bash(command), config)
        self.assertEqual(
            res.decision,
            Decision.ALLOW,
            msg=f"Expected ALLOW for command: {command!r}, got {res}",
        )

    # --- DENY cases (22 cases) ---

    def test_deny_gh_repo_create_public_flag(self) -> None:
        self.assertDenied("gh repo create demo-app --public")

    def test_deny_gh_repo_create_visibility_space_public(self) -> None:
        self.assertDenied("gh repo create org-a/demo-app --visibility public")

    def test_deny_gh_repo_create_visibility_equals_public(self) -> None:
        self.assertDenied("gh repo create demo-app --visibility=PUBLIC")

    def test_deny_gh_repo_edit_visibility_public(self) -> None:
        self.assertDenied("gh repo edit org-a/demo-app --visibility public --accept-visibility-change-consequences")

    def test_deny_gh_repo_edit_visibility_equals_public(self) -> None:
        self.assertDenied("gh repo edit org-a/demo-app --visibility=public")

    def test_deny_gh_global_repo_flag_before_edit(self) -> None:
        self.assertDenied("gh -R org-a/demo-app repo edit --visibility public")

    def test_deny_sudo_env_timeout_wrapped_gh(self) -> None:
        self.assertDenied("sudo -E env GH_HOST=github.com timeout 20 gh repo create demo-app --public")

    def test_deny_nohup_command_wrapped_gh(self) -> None:
        self.assertDenied("nohup command -p /usr/local/bin/gh repo edit org-a/demo --visibility=public &")

    def test_deny_xargs_wrapped_gh(self) -> None:
        self.assertDenied("echo demo-app | xargs gh repo create --public")

    def test_deny_bash_c_inline(self) -> None:
        self.assertDenied('bash -euo pipefail -c "cd /tmp && gh repo create inline-demo --public"')

    def test_deny_sh_c_and_variable_expansion(self) -> None:
        self.assertDenied("VIS=public; sh -c 'gh repo create demo --visibility '\"$VIS\"")

    def test_deny_eval_bypass_attempt(self) -> None:
        self.assertDenied('FLAG="--public"; eval "gh repo create eval-demo $FLAG"')

    def test_deny_for_loop_public_create(self) -> None:
        self.assertDenied("for r in svc-a svc-b; do gh repo create org-a/$r --public; done")

    def test_deny_bash_stdin_heredoc_execution(self) -> None:
        self.assertDenied("bash <<'EOF'\ngh repo create stdin-demo --public\nEOF\n")

    def test_deny_command_substitution_public_create(self) -> None:
        self.assertDenied("URL=$(gh repo create sub-demo --public)")

    def test_deny_gh_api_user_repos_private_false(self) -> None:
        self.assertDenied("gh api user/repos -f name=demo -F private=false")

    def test_deny_gh_api_org_repos_visibility_public(self) -> None:
        self.assertDenied("gh api /orgs/northwind/repos --method POST --field name=demo --field visibility=public")

    def test_deny_gh_api_patch_repo_raw_field(self) -> None:
        self.assertDenied("gh api https://api.github.com/repos/northwind/demo -X PATCH --raw-field visibility=public")

    def test_deny_gh_api_input_stdin_heredoc_json(self) -> None:
        script = (
            "gh api repos/northwind/demo -X PATCH --input - <<'EOF'\n"
            '{"private": false}\n'
            "EOF\n"
        )
        self.assertDenied(script)

    def test_deny_gh_api_input_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            payload = Path(tmp) / "body.json"
            payload.write_text('{"name": "demo", "visibility": "public"}', encoding="utf-8")
            self.assertDenied(f"gh api user/repos --input {payload}")

    def test_deny_gh_api_graphql_create_public(self) -> None:
        query = (
            'gh api graphql -f query=\'mutation { createRepository(input: '
            '{name: "demo", visibility: PUBLIC}) { repository { id } } }\''
        )
        self.assertDenied(query)

    def test_deny_gh_api_graphql_variable_visibility_public(self) -> None:
        cmd = (
            'gh api graphql -f query=\'mutation($id: ID!, $v: RepositoryVisibility!) '
            '{ updateRepository(input: {repositoryId: $id, visibility: $v}) { repository { id } } }\' '
            "-f v=PUBLIC"
        )
        self.assertDenied(cmd)

    def test_deny_curl_post_user_repos_private_false(self) -> None:
        cmd = (
            'curl -sS -X POST https://api.github.com/user/repos '
            '-H "Authorization: Bearer $TOK" '
            '-d \'{"name": "demo", "private": false}\''
        )
        self.assertDenied(cmd)

    def test_deny_curl_patch_repo_visibility_public(self) -> None:
        cmd = (
            'curl --request PATCH https://api.github.com/repos/northwind/demo '
            '--json \'{"visibility": "public"}\''
        )
        self.assertDenied(cmd)

    # --- ALLOW cases (17 cases) ---

    def test_allow_gh_repo_create_private(self) -> None:
        self.assertAllowed("gh repo create demo-app --private")

    def test_allow_gh_repo_create_internal(self) -> None:
        self.assertAllowed("gh repo create org-a/demo-app --internal")

    def test_allow_gh_repo_create_visibility_private(self) -> None:
        self.assertAllowed("gh repo create demo-app --visibility=private")

    def test_allow_gh_repo_edit_private_with_public_in_description(self) -> None:
        self.assertAllowed('gh repo edit org-a/demo-app --visibility private --description "Never use --public"')

    def test_allow_gh_pr_create_mentioning_public(self) -> None:
        self.assertAllowed('gh pr create --title "Block --public repo creation" --body "Fixes --visibility public"')

    def test_allow_gh_issue_create(self) -> None:
        self.assertAllowed('gh issue create --title "Audit --public flag"')

    def test_allow_git_commit_message_with_public(self) -> None:
        self.assertAllowed('git commit -m "block --public and gh repo create --public"')

    def test_allow_echo_and_printf_strings(self) -> None:
        self.assertAllowed('echo "gh repo create foo --public" && printf "%s\\n" "--visibility public"')

    def test_allow_shell_comments(self) -> None:
        self.assertAllowed("# gh repo create foo --public\ngh repo view org-a/demo")

    def test_allow_cat_heredoc_writing_documentation(self) -> None:
        script = (
            "cat <<'EOF' > README.md\n"
            "Example blocked command:\n"
            "gh repo create demo --public\n"
            "curl -X POST https://api.github.com/user/repos -d '{\"private\": false}'\n"
            "EOF\n"
        )
        self.assertAllowed(script)

    def test_allow_gh_repo_view_and_list(self) -> None:
        self.assertAllowed("gh repo view org-a/demo && gh repo list org-a --visibility public")

    def test_allow_gh_api_get_calls(self) -> None:
        self.assertAllowed("gh api repos/northwind/demo")
        self.assertAllowed("gh api -X GET user/repos -f visibility=public")

    def test_allow_gh_api_create_private_repo(self) -> None:
        self.assertAllowed("gh api user/repos -f name=demo -F private=true")

    def test_allow_gh_api_graphql_read_query(self) -> None:
        self.assertAllowed(
            'gh api graphql -f query=\'query { repository(owner: "a", name: "b") { visibility } }\''
        )

    def test_allow_curl_get_and_curl_private_create(self) -> None:
        self.assertAllowed("curl -s https://api.github.com/repos/northwind/demo")
        self.assertAllowed(
            'curl -X POST https://api.github.com/user/repos -d \'{"name": "demo", "private": true}\''
        )

    def test_allow_when_guard_disabled_in_config(self) -> None:
        self.assertAllowed(
            "gh repo create allowed-when-disabled --public",
            config=GuardConfig(block_public_repos=False),
        )

    def test_allow_empty_command(self) -> None:
        self.assertAllowed("")

    # --- Security review regression tests ---

    def test_deny_nested_double_quoted_cmd_subst_with_unbalanced_paren(self) -> None:
        self.assertDenied('echo "$(echo "$(echo "(")")" ; gh repo create leak --public')

    def test_deny_ansi_c_and_locale_quoted_public_flags(self) -> None:
        self.assertDenied("gh repo create demo $'--public'")
        self.assertDenied('gh repo create demo $"--public"')
        self.assertDenied(r"echo $'it\'s'; gh repo create leak --public")
        self.assertDenied(r"gh repo create demo $'\x2d\x2dpublic'")

    def test_gh_repo_public_equals_values(self) -> None:
        self.assertDenied("gh repo create demo --public=true")
        self.assertDenied("gh repo create demo --public=TRUE")
        self.assertDenied("gh repo create demo --public=1")
        self.assertAllowed("gh repo create demo --public=false")
        self.assertAllowed("gh repo create demo --public=FALSE")
        self.assertAllowed("gh repo create demo --public=0")
        self.assertAllowed("gh repo create demo --public=no")
        self.assertAllowed("gh repo create demo --public=f")

    def test_deny_gh_repo_leading_flags_before_action(self) -> None:
        self.assertDenied("gh repo -R org/demo edit --visibility public")
        self.assertDenied("gh repo --repo=org/demo create --public")

    def test_deny_exec_wrapped_gh_repo_create(self) -> None:
        self.assertDenied("exec gh repo create demo --public")
        self.assertDenied("exec -cl -a custom-name -- gh repo create demo --public")

    def test_deny_gh_api_template_generate_endpoint(self) -> None:
        self.assertDenied("gh api -X POST repos/o/t/generate -f private=false")
        self.assertDenied("gh api -X POST Repos/./o/t/Generate -f visibility=public")

    def test_allow_valid_json_payload_mentioning_visibility_public_in_description(self) -> None:
        cmd = (
            "curl -X POST https://api.github.com/user/repos "
            '-d \'{"name": "demo", "private": true, "description": "never use visibility: public"}\''
        )
        self.assertAllowed(cmd)


if __name__ == "__main__":
    unittest.main()
