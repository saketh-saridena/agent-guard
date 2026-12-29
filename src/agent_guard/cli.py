"""Command-line interface for agent-guard."""
import argparse
import json
import os
import sys
from typing import IO, List, Mapping, Optional, Sequence

from agent_guard import __version__
from agent_guard.adapters import antigravity, claude_code
from agent_guard.adapters.git_audit import audit_repo, scan_push_stdin
from agent_guard.config import load_config, load_config_safe
from agent_guard.engine import evaluate
from agent_guard.guards.deploy_window import _parse_iso_now
from agent_guard.installer import doctor, init_config, install_targets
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
        help="Evaluate a PreToolUse hook JSON payload from stdin.",
    )
    p_check.add_argument(
        "--harness",
        required=True,
        choices=("claude", "antigravity"),
        help="Target agent harness format.",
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
        help="Comma-separated subset of targets: claude,antigravity,git.",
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
        inv = (
            claude_code.parse_payload(raw_stdin)
            if harness == "claude"
            else antigravity.parse_payload(raw_stdin)
        )
        if inv is None:
            if harness == "antigravity":
                out_stream.write("{}\n")
            return 0

        cfg, cfg_warn = load_config_safe(config_path=args.config, env=eff_env)
        if cfg_warn:
            err_stream.write(f"agent-guard warning: {cfg_warn}\n")

        result = evaluate(inv, cfg, env=eff_env)
        formatted = (
            claude_code.format_response(result, stderr=err_stream)
            if harness == "claude"
            else antigravity.format_response(result, stderr=err_stream)
        )
        if formatted:
            out_stream.write(formatted + "\n")
        return 0
    except Exception as exc:
        err_stream.write(f"agent-guard warning: unexpected hook error ({type(exc).__name__})\n")
        if harness == "antigravity":
            out_stream.write("{}\n")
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
