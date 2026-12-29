"""Google Antigravity PreToolUse protojson adapter."""
import json
import sys
from typing import IO, Optional

from agent_guard.types import Decision, GuardResult, ToolInvocation

HARNESS_NAME = "antigravity"


def parse_payload(raw_json: str) -> Optional[ToolInvocation]:
    """Parse Google Antigravity PreToolUse camelCase protojson into a ToolInvocation."""
    if not raw_json or not raw_json.strip():
        return None
    try:
        data = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(data, dict):
        return None

    if data.get("hookEventName") != "PreToolUse":
        return None

    tool_call = data.get("toolCall")
    if not isinstance(tool_call, dict):
        return None

    if tool_call.get("name") != "run_command":
        return None

    args = tool_call.get("args")
    if not isinstance(args, dict):
        return None

    cmd = args.get("CommandLine")
    if not isinstance(cmd, str) or not cmd.strip():
        return None

    raw_cwd = data.get("cwd")
    if isinstance(raw_cwd, str) and raw_cwd:
        cwd = raw_cwd
    else:
        ws = data.get("workspacePaths")
        if isinstance(ws, list) and ws and isinstance(ws[0], str):
            cwd = ws[0]
        else:
            cwd = ""

    return ToolInvocation(
        harness=HARNESS_NAME,
        tool_name="run_command",
        command=cmd,
        cwd=cwd,
    )


def format_response(result: GuardResult, stderr: Optional[IO[str]] = None) -> str:
    """Format GuardResult as strict Antigravity PreToolUse protojson without unknown keys."""
    err_stream = sys.stderr if stderr is None else stderr
    for warning in result.warnings:
        if warning:
            err_stream.write(f"agent-guard warning: {warning}\n")

    if result.decision == Decision.DENY:
        return json.dumps({"decision": "deny", "reason": result.reason})

    if result.decision == Decision.ASK:
        return json.dumps({"decision": "force_ask", "reason": result.reason})

    return "{}"
