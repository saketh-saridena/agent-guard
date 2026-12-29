"""Grok Build (formerly Cursor) beforeShellExecution hook adapter."""
import json
import sys
from typing import IO, Optional, Tuple

from agent_guard.types import Decision, GuardResult, ToolInvocation

HARNESS_NAME = "cursor"


def parse_payload(raw_json: str) -> Optional[ToolInvocation]:
    """Parse Cursor beforeShellExecution JSON payload into a ToolInvocation."""
    if not raw_json or not raw_json.strip():
        return None
    try:
        data = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(data, dict):
        return None

    event_name = data.get("hook_event_name")
    if event_name is not None and event_name != "beforeShellExecution":
        return None

    cmd = data.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return None

    raw_cwd = data.get("cwd")
    if isinstance(raw_cwd, str) and raw_cwd.strip():
        cwd = raw_cwd
    else:
        ws_roots = data.get("workspace_roots")
        if (
            isinstance(ws_roots, list)
            and ws_roots
            and all(isinstance(item, str) for item in ws_roots)
            and ws_roots[0].strip()
        ):
            cwd = ws_roots[0]
        else:
            cwd = ""

    return ToolInvocation(
        harness=HARNESS_NAME,
        tool_name="shell",
        command=cmd,
        cwd=cwd,
    )


def format_response(result: GuardResult, stderr: Optional[IO[str]] = None) -> Tuple[str, int]:
    """Format GuardResult as Cursor beforeShellExecution JSON and exit code."""
    err_stream = sys.stderr if stderr is None else stderr
    for warning in result.warnings:
        if warning:
            err_stream.write(f"agent-guard warning: {warning}\n")

    if result.decision == Decision.DENY:
        return (
            json.dumps(
                {
                    "permission": "deny",
                    "user_message": result.reason,
                    "agent_message": result.reason,
                }
            ),
            2,
        )

    if result.decision == Decision.ASK:
        return (
            json.dumps(
                {
                    "permission": "ask",
                    "user_message": result.reason,
                    "agent_message": result.reason,
                }
            ),
            0,
        )

    return json.dumps({"permission": "allow"}), 0
