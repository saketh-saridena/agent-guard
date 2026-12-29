"""Command-line interface for agent-guard."""
import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from typing import IO, List, Mapping, Optional, Sequence

from agent_guard import __version__
from agent_guard.adapters import antigravity, claude_code, codex, cursor
from agent_guard.adapters.git_audit import audit_repo, scan_push_stdin
from agent_guard.config import load_config, load_config_safe
from agent_guard.engine import evaluate
from agent_guard.guards.deploy_window import _parse_iso_now
from agent_guard.installer import _subprocess_env, doctor, init_config, install_targets
from agent_guard.types import Decision, ToolInvocation


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-guard",
        description="Zero-dependency PreToolUse and git pre-push security guardrails.",
        add_help=True,
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Show agent-guard version and exit.",
    )

    subparsers = parser.add_subparsers(dest="subcommand")

    p_check = subparsers.add_parser(
        "check",
        help="Evaluate a PreToolUse or shell hook JSON payload from stdin.",
    )
    p_check.add_argument(
        "--harness",
        required=True,
        choices=("claude", "antigravity", "grok-build", "cursor", "codex"),
        help="Target agent harness format (cursor is an alias for grok-build).",
    )
    p_check.add_argument("--config", default=None, help="Optional path to config.json.")

    p_cmd = subparsers.add_parser(
        "check-command",
        help="Test a shell command against configured guards.",
    )
    p_cmd.add_argument("command", help="Shell command string to evaluate.")
    p_cmd.add_argument("--cwd", default=None, help="Working directory context for evaluation.")
    p_cmd.add_argument("--config", default=None, help="Optional path to config.json.")
    p_cmd.add_argument("--now", default=None, help="Override wall clock with an ISO-8601 timestamp.")
    p_cmd.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    p_exec = subparsers.add_parser(
        "exec",
        help="Evaluate a command against configured guards before executing it.",
    )
    p_exec.add_argument("--cwd", default=None, help="Working directory for evaluation and execution.")
    p_exec.add_argument("--config", default=None, help="Optional path to config.json.")
    p_exec.add_argument("--now", default=None, help="Override wall clock with an ISO-8601 timestamp.")
    p_exec.add_argument("--shell", action="store_true", help="Execute command through the system shell.")
    p_exec.add_argument(
        "--yes",
        action="store_true",
        help="Proceed when a guard returns ASK confirmation.",
    )
    p_exec.add_argument(
        "cmd_args",
        nargs=argparse.REMAINDER,
        metavar="CMD",
        help="Command and arguments to execute (precede with --).",
    )

    p_audit = subparsers.add_parser(
        "audit",
        help="Audit full git commit history across all local refs.",
    )
    p_audit.add_argument("repo", nargs="?", default=".", help="Path to git repository (default: .).")
    p_audit.add_argument("--config", default=None, help="Optional path to config.json.")
    p_audit.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    p_prepush = subparsers.add_parser(
        "pre-push",
        help="Run git pre-push ref scan using lines from stdin.",
    )
    p_prepush.add_argument("--repo", default=".", help="Path to git repository (default: .).")
    p_prepush.add_argument("--config", default=None, help="Optional path to config.json.")
    p_prepush.add_argument("hook_args", nargs="*", help=argparse.SUPPRESS)

    p_init = subparsers.add_parser(
        "init",
        help="Create starter config.json and blocklist.txt.",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing starter files.")

    p_install = subparsers.add_parser(
        "install",
        help="Install PreToolUse and git pre-push hooks.",
    )
    p_install.add_argument("--dry-run", action="store_true", help="Preview actions without modifying files.")
    p_install.add_argument(
        "--only",
        default="",
        help="Comma-separated subset of targets: claude,antigravity,grok-build,codex,git (cursor alias supported).",
    )

    subparsers.add_parser(
        "doctor",
        help="Inspect agent-guard configuration, hook installations, and run a self-test.",
    )

    return parser


def _cmd_check(
    args: argparse.Namespace,
    in_stream: IO[str],
    out_stream: IO[str],
    err_stream: IO[str],
    eff_env: Mapping[str, str],
) -> int:
    harness = args.harness
    try:
        raw_stdin = in_stream.read()
        if harness == "claude":
            inv = claude_code.parse_payload(raw_stdin)
        elif harness == "antigravity":
            inv = antigravity.parse_payload(raw_stdin)
        elif harness in ("grok-build", "cursor"):
            inv = cursor.parse_payload(raw_stdin)
        else:
            inv = codex.parse_payload(raw_stdin)

        if inv is None:
            if harness == "antigravity":
                out_stream.write("{}\n")
            elif harness in ("grok-build", "cursor"):
                out_stream.write('{"permission": "allow"}\n')
            return 0

        cfg, cfg_warn = load_config_safe(config_path=args.config, env=eff_env)
        if cfg_warn:
            err_stream.write(f"agent-guard warning: {cfg_warn}\n")

        result = evaluate(inv, cfg, env=eff_env)
        if harness == "claude":
            formatted, exit_code = claude_code.format_response(result, stderr=err_stream), 0
        elif harness == "antigravity":
            formatted, exit_code = antigravity.format_response(result, stderr=err_stream), 0
        elif harness in ("grok-build", "cursor"):
            formatted, exit_code = cursor.format_response(result, stderr=err_stream)
        else:
            formatted, exit_code = codex.format_response(result, stderr=err_stream)

        if formatted:
            out_stream.write(formatted + "\n")
        return exit_code
    except Exception as exc:
        err_stream.write(f"agent-guard warning: unexpected hook error ({type(exc).__name__})\n")
        if harness == "antigravity":
            out_stream.write("{}\n")
        elif harness in ("grok-build", "cursor"):
            out_stream.write('{"permission": "allow"}\n')
        return 0


def _cmd_check_command(
    args: argparse.Namespace,
    out_stream: IO[str],
    err_stream: IO[str],
    eff_env: Mapping[str, str],
) -> int:
    try:
        cfg = load_config(config_path=args.config, env=eff_env)
    except ValueError as exc:
        err_stream.write(f"agent-guard error: {exc}\n")
        return 2

    now_dt = None
    if args.now:
        try:
            now_dt = _parse_iso_now(args.now)
        except ValueError:
            err_stream.write(f"agent-guard error: invalid --now ISO timestamp: {args.now}\n")
            return 2

    inv = ToolInvocation(
        harness="cli",
        tool_name="Bash",
        command=args.command,
        cwd=args.cwd if args.cwd is not None else os.getcwd(),
    )
    result = evaluate(inv, cfg, now=now_dt, env=eff_env)
    for warning in result.warnings:
        err_stream.write(f"agent-guard warning: {warning}\n")

    if args.as_json:
        payload = {
            "decision": result.decision.value,
            "guard": result.guard,
            "reason": result.reason,
            "warnings": list(result.warnings),
        }
        out_stream.write(json.dumps(payload, indent=2) + "\n")
    else:
        label = result.decision.value.upper()
        if result.reason:
            out_stream.write(f"{label} [{result.guard}]: {result.reason}\n")
        else:
            out_stream.write(f"{label} [{result.guard}]\n")

    if result.decision == Decision.ALLOW:
        return 0
    if result.decision == Decision.ASK:
        return 1
    return 2


def _expand_tilde_path(raw_path: str, eff_env: Mapping[str, str]) -> Path:
    home_val = eff_env.get("HOME", "").strip()
    if home_val:
        if raw_path == "~":
            return Path(home_val).expanduser()
        if raw_path.startswith("~/"):
            return Path(home_val).expanduser() / raw_path[2:]
    return Path(raw_path).expanduser()


def _cmd_exec(
    args: argparse.Namespace,
    out_stream: IO[str],
    err_stream: IO[str],
    eff_env: Mapping[str, str],
    custom_env: Optional[Mapping[str, str]],
) -> int:
    cmd_args = list(args.cmd_args)
    if cmd_args and cmd_args[0] == "--":
        cmd_args = cmd_args[1:]
    if not cmd_args:
        err_stream.write("agent-guard error: exec requires a command to run\n")
        return 2

    try:
        cfg = load_config(config_path=args.config, env=eff_env)
    except ValueError as exc:
        err_stream.write(f"agent-guard error: {exc}\n")
        return 2

    now_dt = None
    if args.now:
        try:
            now_dt = _parse_iso_now(args.now)
        except ValueError:
            err_stream.write(f"agent-guard error: invalid --now ISO timestamp: {args.now}\n")
            return 2

    eval_cwd = args.cwd if args.cwd is not None else os.getcwd()
    sub_env = _subprocess_env(custom_env) if custom_env is not None else None
    path_lookup = (sub_env or os.environ).get("PATH")

    exec_argv = list(cmd_args)
    if args.shell:
        use_shell = True
        command_str = cmd_args[0] if len(cmd_args) == 1 else shlex.join(cmd_args)
    elif len(cmd_args) == 1:
        single = cmd_args[0]
        expanded = _expand_tilde_path(single, eff_env) if single.startswith("~") else Path(single)
        direct_file = expanded if expanded.is_absolute() else (Path(eval_cwd) / expanded)
        if direct_file.is_file():
            use_shell = False
            command_str = shlex.join(cmd_args)
            if single.startswith("~"):
                exec_argv = [str(direct_file)]
        elif shutil.which(single, path=path_lookup) is not None:
            use_shell = False
            command_str = shlex.join(cmd_args)
        else:
            use_shell = True
            command_str = single
    else:
        use_shell = False
        command_str = shlex.join(cmd_args)
        if exec_argv[0].startswith("~"):
            expanded_first = _expand_tilde_path(exec_argv[0], eff_env)
            if expanded_first.is_file():
                exec_argv[0] = str(expanded_first)

    inv = ToolInvocation(
        harness="exec",
        tool_name="Bash",
        command=command_str,
        cwd=eval_cwd,
    )
    result = evaluate(inv, cfg, now=now_dt, env=eff_env)
    for warning in result.warnings:
        if warning:
            err_stream.write(f"agent-guard warning: {warning}\n")

    if result.decision == Decision.DENY:
        err_stream.write(f"agent-guard denied [{result.guard}]: {result.reason}\n")
        return 2

    if result.decision == Decision.ASK and not args.yes:
        err_stream.write(
            f"agent-guard confirmation required [{result.guard}]: {result.reason}\n"
        )
        return 1

    run_target = command_str if use_shell else exec_argv
    try:
        if out_stream is sys.stdout and err_stream is sys.stderr:
            proc = subprocess.run(
                run_target,
                shell=use_shell,
                cwd=args.cwd,
                env=sub_env,
                check=False,
            )
        else:
            proc = subprocess.run(
                run_target,
                shell=use_shell,
                cwd=args.cwd,
                env=sub_env,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.stdout:
                out_stream.write(proc.stdout)
            if proc.stderr:
                err_stream.write(proc.stderr)
        return proc.returncode
    except FileNotFoundError:
        err_stream.write(f"agent-guard error: command not found: {cmd_args[0]}\n")
        return 127
    except OSError as exc:
        err_stream.write(f"agent-guard error: failed to execute command: {exc}\n")
        return 126


def _cmd_audit(
    args: argparse.Namespace,
    out_stream: IO[str],
    err_stream: IO[str],
    eff_env: Mapping[str, str],
) -> int:
    try:
        cfg = load_config(config_path=args.config, env=eff_env)
        findings, commits_scanned, warnings = audit_repo(args.repo, cfg, env=eff_env)
    except (ValueError, OSError) as exc:
        err_stream.write(f"agent-guard error: {exc}\n")
        return 1

    for warning in warnings:
        err_stream.write(f"agent-guard warning: {warning}\n")

    if args.as_json:
        payload = {
            "clean": len(findings) == 0,
            "commits_scanned": commits_scanned,
            "findings": [
                {
                    "kind": f.kind,
                    "rule_id": f.rule_id,
                    "location": f.location,
                    "line": f.line,
                }
                for f in findings
            ],
            "warnings": warnings,
        }
        out_stream.write(json.dumps(payload, indent=2) + "\n")
    else:
        if not findings:
            out_stream.write(f"Audit clean: scanned {commits_scanned} commit(s), 0 findings.\n")
        else:
            out_stream.write(
                f"Audit failed: {len(findings)} finding(s) across {commits_scanned} commit(s):\n"
            )
            for item in findings:
                out_stream.write(f"  - [{item.kind}] {item.rule_id} at {item.location}:{item.line}\n")

    return 0 if not findings else 1


def _cmd_pre_push(
    args: argparse.Namespace,
    in_stream: IO[str],
    err_stream: IO[str],
    eff_env: Mapping[str, str],
) -> int:
    cfg, cfg_warn = load_config_safe(config_path=args.config, env=eff_env)
    if cfg_warn:
        err_stream.write(f"agent-guard warning: {cfg_warn}\n")

    stdin_lines = in_stream.read().splitlines()
    try:
        findings, warnings = scan_push_stdin(args.repo, stdin_lines, cfg, env=eff_env)
    except (ValueError, OSError) as exc:
        err_stream.write(f"agent-guard error: {exc}\n")
        return 1

    for warning in warnings:
        err_stream.write(f"agent-guard warning: {warning}\n")

    if not findings:
        return 0

    err_stream.write("agent-guard blocked git push: sensitive content detected in pushed commits:\n")
    for item in findings:
        err_stream.write(f"  - [{item.kind}] {item.rule_id} at {item.location}:{item.line}\n")
    err_stream.write(
        'Remove detected secrets, or allowlist repository-approved terms with:\n'
        '  git config --add agent-guard.allowTerms "<term>"\n'
    )
    return 1


def main(
    argv: Optional[Sequence[str]] = None,
    *,
    stdin: Optional[IO[str]] = None,
    stdout: Optional[IO[str]] = None,
    stderr: Optional[IO[str]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    """Entry point for the agent-guard CLI."""
    arg_list: List[str] = list(sys.argv[1:] if argv is None else argv)
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr
    eff_env = os.environ if env is None else env

    parser = _build_parser()
    args = parser.parse_args(arg_list)

    if args.version:
        out_stream.write(f"agent-guard {__version__}\n")
        return 0

    if not args.subcommand:
        parser.print_help(file=out_stream)
        return 0

    if args.subcommand == "check":
        return _cmd_check(args, in_stream, out_stream, err_stream, eff_env)

    if args.subcommand == "check-command":
        return _cmd_check_command(args, out_stream, err_stream, eff_env)

    if args.subcommand == "exec":
        return _cmd_exec(args, out_stream, err_stream, eff_env, env)

    if args.subcommand == "audit":
        return _cmd_audit(args, out_stream, err_stream, eff_env)

    if args.subcommand == "pre-push":
        return _cmd_pre_push(args, in_stream, err_stream, eff_env)

    if args.subcommand == "init":
        for line in init_config(env=eff_env, force=args.force):
            out_stream.write(line + "\n")
        return 0

    if args.subcommand == "install":
        targets = [t.strip() for t in args.only.split(",") if t.strip()] if args.only else []
        try:
            lines = install_targets(targets=targets, dry_run=args.dry_run, env=eff_env)
        except ValueError as exc:
            err_stream.write(f"agent-guard error: {exc}\n")
            return 1
        for line in lines:
            out_stream.write(line + "\n")
        return 0

    if args.subcommand == "doctor":
        healthy, lines = doctor(env=eff_env)
        for line in lines:
            out_stream.write(line + "\n")
        return 0 if healthy else 1

    err_stream.write(f"Unknown subcommand: {args.subcommand}\n")
    return 1
