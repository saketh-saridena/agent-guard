"""Unit tests for the POSIX shell parser and heredoc extractor."""
import unittest

from agent_guard.shell_parser import ParsedCommand, extract_commands, extract_heredocs


class TestShellParser(unittest.TestCase):
    def test_simple_command(self) -> None:
        cmds = extract_commands("gh repo create demo-app --private")
        self.assertEqual(len(cmds), 1)
        self.assertEqual(cmds[0].argv, ("gh", "repo", "create", "demo-app", "--private"))
        self.assertEqual(cmds[0].env_vars, {})

    def test_single_and_double_quotes(self) -> None:
        cmds = extract_commands("""git commit -m "block --public flag" -m 'single "--public" text'""")
        self.assertEqual(len(cmds), 1)
        self.assertEqual(
            cmds[0].argv,
            ("git", "commit", "-m", "block --public flag", "-m", 'single "--public" text'),
        )

    def test_backslash_escapes_and_line_continuations(self) -> None:
        script = "gh repo \\\n  create my\\ repo \\\n  --visibility=private"
        cmds = extract_commands(script)
        self.assertEqual(len(cmds), 1)
        self.assertEqual(cmds[0].argv, ("gh", "repo", "create", "my repo", "--visibility=private"))

    def test_comments_ignored_only_at_word_boundaries(self) -> None:
        script = (
            "# gh repo create bad --public\n"
            "echo foo#bar # trailing comment --public\n"
            "echo 'not # a comment'\n"
        )
        cmds = extract_commands(script)
        self.assertEqual([c.argv for c in cmds], [
            ("echo", "foo#bar"),
            ("echo", "not # a comment"),
        ])

    def test_command_separators(self) -> None:
        script = "echo one; echo two && echo three || echo four | cat & echo five\necho six"
        cmds = extract_commands(script)
        self.assertEqual(
            [c.argv for c in cmds],
            [
                ("echo", "one"),
                ("echo", "two"),
                ("echo", "three"),
                ("echo", "four"),
                ("cat",),
                ("echo", "five"),
                ("echo", "six"),
            ],
        )

    def test_subshells_and_command_substitution(self) -> None:
        script = "(cd /tmp && gh repo view demo); OUT=$(gh api user/repos -X GET)"
        cmds = extract_commands(script)
        argvs = [c.argv for c in cmds]
        self.assertIn(("cd", "/tmp"), argvs)
        self.assertIn(("gh", "repo", "view", "demo"), argvs)
        self.assertIn(("gh", "api", "user/repos", "-X", "GET"), argvs)

    def test_backtick_command_substitution(self) -> None:
        script = "RES=`gh repo create sneak --public`"
        cmds = extract_commands(script)
        self.assertEqual([c.argv for c in cmds], [("gh", "repo", "create", "sneak", "--public")])

    def test_variable_tracking_and_expansion(self) -> None:
        script = (
            "VIS=public\n"
            "export TARGET=demo-repo\n"
            'gh repo create "$TARGET" --visibility "${VIS}"\n'
            "echo '$VIS'\n"
        )
        cmds = extract_commands(script)
        self.assertEqual(
            [c.argv for c in cmds],
            [
                ("gh", "repo", "create", "demo-repo", "--visibility", "public"),
                ("echo", "$VIS"),
            ],
        )

    def test_unquoted_var_splits_words_while_double_quoted_does_not(self) -> None:
        script = (
            'FLAGS="--visibility public"\n'
            "gh repo create app-one $FLAGS\n"
            'git commit -m "$FLAGS"\n'
        )
        cmds = extract_commands(script)
        self.assertEqual(
            [c.argv for c in cmds],
            [
                ("gh", "repo", "create", "app-one", "--visibility", "public"),
                ("git", "commit", "-m", "--visibility public"),
            ],
        )

    def test_unknown_variable_preserved_for_dynamic_target_detection(self) -> None:
        cmds = extract_commands('mycli deploy "$UNKNOWN_APP" ${OTHER_VAR}')
        self.assertEqual(len(cmds), 1)
        self.assertEqual(cmds[0].argv, ("mycli", "deploy", "$UNKNOWN_APP", "${OTHER_VAR}"))

    def test_prefix_env_vars_captured_on_command_only(self) -> None:
        script = "GH_TOKEN=tok1 FOO=bar gh repo view demo; echo $FOO"
        cmds = extract_commands(script)
        self.assertEqual(len(cmds), 2)
        self.assertEqual(cmds[0].argv, ("gh", "repo", "view", "demo"))
        self.assertEqual(cmds[0].env_vars, {"GH_TOKEN": "tok1", "FOO": "bar"})
        self.assertEqual(cmds[1].argv, ("echo", "$FOO"))

    def test_wrappers_unwrapped(self) -> None:
        script = (
            "sudo -E -u deploy env MODE=live timeout -k 5 30 "
            "nohup command -p gh repo create wrapped --public"
        )
        cmds = extract_commands(script)
        self.assertEqual(len(cmds), 1)
        self.assertEqual(cmds[0].argv, ("gh", "repo", "create", "wrapped", "--public"))
        self.assertEqual(cmds[0].env_vars.get("MODE"), "live")

    def test_command_v_lookup_not_unwrapped(self) -> None:
        cmds = extract_commands("command -v gh")
        self.assertEqual(len(cmds), 1)
        self.assertEqual(cmds[0].argv, ("command", "-v", "gh"))

    def test_xargs_wrapper_unwrapped_preserving_raw(self) -> None:
        cmds = extract_commands("cat targets.txt | xargs -n 1 mycli deploy")
        self.assertEqual([c.argv for c in cmds], [("cat", "targets.txt"), ("mycli", "deploy")])
        self.assertIn("xargs", cmds[1].raw)

    def test_inline_shells_and_eval(self) -> None:
        script = (
            'bash -euo pipefail -c "gh repo create a --public && echo done"\n'
            "sh -ec 'gh repo edit b --visibility public'\n"
            "zsh -c 'echo hi'\n"
            "fish -c 'gh repo create via-fish --public'\n"
            'FLAG=--public; eval "gh repo create c $FLAG"\n'
        )
        cmds = extract_commands(script)
        self.assertEqual(
            [c.argv for c in cmds],
            [
                ("gh", "repo", "create", "a", "--public"),
                ("echo", "done"),
                ("gh", "repo", "edit", "b", "--visibility", "public"),
                ("echo", "hi"),
                ("gh", "repo", "create", "via-fish", "--public"),
                ("gh", "repo", "create", "c", "--public"),
            ],
        )

    def test_loops_and_conditionals(self) -> None:
        script = (
            "for r in one two; do gh repo create $r --public; done\n"
            "if true; then gh repo view ok; else gh repo edit bad --visibility=public; fi\n"
        )
        cmds = extract_commands(script)
        argvs = [c.argv for c in cmds]
        self.assertIn(("gh", "repo", "create", "$r", "--public"), argvs)
        self.assertIn(("gh", "repo", "view", "ok"), argvs)
        self.assertIn(("gh", "repo", "edit", "bad", "--visibility=public"), argvs)

    def test_heredoc_extracted_and_not_misparsed_as_commands(self) -> None:
        script = (
            "cat <<'EOF' | gh gist create -\n"
            "gh repo create not-a-command --public\n"
            "second line of payload\n"
            "EOF\n"
            "echo after\n"
        )
        cmds = extract_commands(script)
        self.assertEqual(
            [c.argv for c in cmds],
            [
                ("cat",),
                ("gh", "gist", "create", "-"),
                ("echo", "after"),
            ],
        )
        heredocs = extract_heredocs(script)
        self.assertEqual(len(heredocs), 1)
        self.assertIn("gh repo create not-a-command --public", heredocs[0])
        self.assertIn("second line of payload", heredocs[0])

    def test_indented_heredoc_and_shell_stdin_heredoc(self) -> None:
        data_script = "cat <<-END\n\talpha\n\tbeta\n\tEND\n"
        heredocs = extract_heredocs(data_script)
        self.assertEqual(len(heredocs), 1)
        self.assertIn("alpha", heredocs[0])

        shell_heredoc = "bash <<'EOF'\ngh repo create via-stdin --public\nEOF\n"
        cmds = extract_commands(shell_heredoc)
        self.assertIn(("gh", "repo", "create", "via-stdin", "--public"), [c.argv for c in cmds])

    def test_redirections_stripped_from_argv(self) -> None:
        cmds = extract_commands("gh repo create demo --public >/dev/null 2>&1")
        self.assertEqual(len(cmds), 1)
        self.assertEqual(cmds[0].argv, ("gh", "repo", "create", "demo", "--public"))

    def test_unterminated_quote_handled_gracefully(self) -> None:
        cmds = extract_commands('gh repo create "unterminated --public')
        self.assertGreaterEqual(len(cmds), 1)
        self.assertEqual(cmds[0].argv[0], "gh")

    def test_nested_cmd_subst_with_inner_quotes_and_arithmetic(self) -> None:
        script = 'echo "$(echo "$(echo "(")")" ; gh repo create leak --public'
        cmds = extract_commands(script)
        argvs = [c.argv for c in cmds]
        self.assertIn(("gh", "repo", "create", "leak", "--public"), argvs)

        arith_script = 'echo "$(echo "$(( (1 + 2) * 3 ))")" ; gh repo create arith-leak --public'
        arith_cmds = extract_commands(arith_script)
        self.assertIn(("gh", "repo", "create", "arith-leak", "--public"), [c.argv for c in arith_cmds])

    def test_ansi_c_and_locale_quoting(self) -> None:
        cmds = extract_commands(
            r"echo $'it\'s\tline1\n' $'\x2d\x2dpublic' $'\055\055 octal' $'\u002d\u002duni' "
            + '$"--public"'
        )
        self.assertEqual(len(cmds), 1)
        self.assertEqual(
            cmds[0].argv,
            ("echo", "it's\tline1\n", "--public", "-- octal", "--uni", "--public"),
        )

    def test_exec_wrapper_unwrapped(self) -> None:
        cmds = extract_commands("exec -c -l -a fake-gh -- gh repo create demo --public")
        self.assertEqual(len(cmds), 1)
        self.assertEqual(cmds[0].argv, ("gh", "repo", "create", "demo", "--public"))

        bare_exec = extract_commands("exec >/dev/null 2>&1")
        self.assertEqual(len(bare_exec), 1)
        self.assertEqual(bare_exec[0].argv, ("exec",))


if __name__ == "__main__":
    unittest.main()
