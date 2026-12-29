"""OpenAI Codex CLI PreToolUse hook adapter."""
import json
import sys
from typing import IO, Optional, Tuple

from agent_guard.adapters.claude_code import MCP_OUTWARD_TOOL_RE, extract_mcp_fields
from agent_guard.types import Decision, GuardResult, ToolInvocation

HARNESS_NAME = "codex"

CODEX_PRETOOLUSE_MATCHER = (
    "Bash|shell|PowerShell|mcp__.*__(publish_version|edit_version|publish_files|create|update|batch)"
)


def parse_payload(raw_json: str) -> Optional[ToolInvocation]:
    """Parse OpenAI Codex CLI PreToolUse JSON payload into a ToolInvocation."""
    if not raw_json or not raw_json.strip():
        return None
    try:
        data = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(data, dict):
        return None

    event_name = data.get("hook_event_name")
    if event_name is not None and event_name != "PreToolUse":
        return None

    tool_name = data.get("tool_name")
    if not isinstance(tool_name, str) or not tool_name.strip():
        return None

    raw_input = data.get("tool_input")
    if raw_input is None:
        tool_input = {}
    elif isinstance(raw_input, dict):
        tool_input = raw_input
    else:
        return None

    raw_cwd = data.get("cwd")
    cwd = raw_cwd if isinstance(raw_cwd, str) else ""

    if tool_name in ("Bash", "shell", "PowerShell"):
        cmd = tool_input.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            cmd = tool_input.get("cmd")
        if not isinstance(cmd, str) or not cmd.strip():
            return None
        return ToolInvocation(
            harness=HARNESS_NAME,
            tool_name=tool_name,
            command=cmd,
            cwd=cwd,
        )

    if MCP_OUTWARD_TOOL_RE.match(tool_name):
        text_fields, file_paths = extract_mcp_fields(tool_input)
        return ToolInvocation(
            harness=HARNESS_NAME,
            tool_name=tool_name,
            cwd=cwd,
            text_fields=text_fields,
            file_paths=file_paths,
        )

    return None


def format_response(result: GuardResult, stderr: Optional[IO[str]] = None) -> Tuple[str, int]:
    """Format GuardResult as OpenAI Codex CLI PreToolUse JSON and exit code."""
    err_stream = sys.stderr if stderr is None else stderr
    for warning in result.warnings:
        if warning:
            err_stream.write(f"agent-guard warning: {warning}\n")

    if result.decision == Decision.DENY:
        return (
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": result.reason,
                    }
                }
            ),
            0,
        )

    if result.decision == Decision.ASK:
        return (
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": f"Confirmation required: {result.reason}",
                    }
                }
            ),
            0,
        )

    return "", 0
