"""Claude Code PreToolUse adapter."""
import json
import re
import sys
from typing import Dict, IO, List, Optional, Set, Tuple

from agent_guard.types import Decision, GuardResult, ToolInvocation

HARNESS_NAME = "claude"

MCP_OUTWARD_TOOL_RE = re.compile(
    r"^mcp__.+__(?:publish_version|edit_version|publish_files|create|update|batch)$"
)

CLAUDE_PRETOOLUSE_MATCHER = (
    "Bash|PowerShell|mcp__.*__(publish_version|edit_version|publish_files|create|update|batch)"
)

_TEXT_FIELD_KEYS = frozenset(
    {
        "content",
        "title",
        "new_text",
        "body",
        "text",
        "description",
        "summary",
        "markdown",
        "html",
        "message",
        "comment",
        "name",
        "subject",
        "notes",
        "caption",
    }
)
_FILE_LIST_KEYS = frozenset({"files", "file_paths"})
_SINGLE_FILE_KEYS = frozenset({"path", "file_path"})
_INLINE_CONTENT_KEYS = frozenset({"content", "new_text", "body", "text", "markdown", "html"})


def _collect_mcp_fields(
    obj: object,
    prefix: str,
    text_fields: List[Tuple[str, str]],
    file_paths: List[str],
    seen_files: Set[str],
    depth: int = 0,
) -> None:
    if depth > 6:
        return

    if isinstance(obj, dict):
        for key, val in obj.items():
            if not isinstance(key, str):
                continue
            field_label = f"{prefix}.{key}" if prefix else key

            if key in _FILE_LIST_KEYS:
                if isinstance(val, str) and val.strip():
                    cleaned = val.strip()
                    if cleaned not in seen_files:
                        seen_files.add(cleaned)
                        file_paths.append(cleaned)
                elif isinstance(val, list):
                    for idx, item in enumerate(val):
                        if isinstance(item, str) and item.strip():
                            cleaned = item.strip()
                            if cleaned not in seen_files:
                                seen_files.add(cleaned)
                                file_paths.append(cleaned)
                        elif isinstance(item, dict):
                            has_inline = any(
                                k in item and isinstance(item[k], str) for k in _INLINE_CONTENT_KEYS
                            )
                            if has_inline:
                                for sub_k, sub_v in item.items():
                                    if sub_k in _TEXT_FIELD_KEYS and isinstance(sub_v, str) and sub_v:
                                        text_fields.append((f"{field_label}[{idx}].{sub_k}", sub_v))
                                    elif sub_k == "file_path" and isinstance(sub_v, str) and sub_v.strip():
                                        cleaned = sub_v.strip()
                                        if cleaned not in seen_files:
                                            seen_files.add(cleaned)
                                            file_paths.append(cleaned)
                            else:
                                _collect_mcp_fields(
                                    item,
                                    f"{field_label}[{idx}]",
                                    text_fields,
                                    file_paths,
                                    seen_files,
                                    depth + 1,
                                )
                continue

            if key in _SINGLE_FILE_KEYS:
                if isinstance(val, str) and val.strip():
                    cleaned = val.strip()
                    if cleaned not in seen_files:
                        seen_files.add(cleaned)
                        file_paths.append(cleaned)
                continue

            if key in _TEXT_FIELD_KEYS:
                if isinstance(val, str) and val:
                    text_fields.append((field_label, val))
                continue

            if isinstance(val, (dict, list)):
                _collect_mcp_fields(val, field_label, text_fields, file_paths, seen_files, depth + 1)

    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if isinstance(item, (dict, list)):
                item_label = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
                _collect_mcp_fields(item, item_label, text_fields, file_paths, seen_files, depth + 1)


def extract_mcp_fields(
    tool_input: Dict[str, object],
) -> Tuple[Tuple[Tuple[str, str], ...], Tuple[str, ...]]:
    """Extract text fields and file paths from an outward MCP tool payload."""
    text_fields: List[Tuple[str, str]] = []
    file_paths: List[str] = []
    seen_files: Set[str] = set()
    _collect_mcp_fields(tool_input, "", text_fields, file_paths, seen_files)
    return tuple(text_fields), tuple(file_paths)


def parse_payload(raw_json: str) -> Optional[ToolInvocation]:
    """Parse Claude Code PreToolUse JSON payload into a ToolInvocation."""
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

    if tool_name in ("Bash", "PowerShell"):
        cmd = tool_input.get("command")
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


def format_response(result: GuardResult, stderr: Optional[IO[str]] = None) -> str:
    """Format GuardResult as Claude Code PreToolUse hook JSON, routing warnings to stderr."""
    err_stream = sys.stderr if stderr is None else stderr
    for warning in result.warnings:
        if warning:
            err_stream.write(f"agent-guard warning: {warning}\n")

    if result.decision == Decision.DENY:
        return json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": result.reason,
                }
            }
        )

    if result.decision == Decision.ASK:
        return json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "ask",
                    "permissionDecisionReason": result.reason,
                }
            }
        )

    return ""
