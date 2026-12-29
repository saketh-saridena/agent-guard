"""Guard preventing unapproved public GitHub repository creation or visibility changes."""
import json
import os
from pathlib import Path
import re
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from agent_guard.shell_parser import ParsedCommand, extract_commands, extract_heredocs
from agent_guard.types import GuardConfig, GuardResult, ToolInvocation

GUARD_NAME = "public_repo"

_GH_GLOBAL_VALUE_FLAGS = frozenset({"-R", "--repo", "--hostname"})
_GH_REPO_VALUE_FLAGS = frozenset(
    {
        "-d",
        "--description",
        "-h",
        "--homepage",
        "-t",
        "--team",
        "-l",
        "--license",
        "-g",
        "--gitignore",
        "--template",
        "-p",
        "--source",
        "--remote",
        "--add-topic",
        "--remove-topic",
        "--default-branch",
    }
)
_GH_API_OTHER_VALUE_FLAGS = frozenset(
    {"-H", "--header", "-q", "--jq", "-t", "--template", "--cache", "--hostname", "-p", "--preview"}
)
_CURL_OTHER_VALUE_FLAGS = frozenset(
    {
        "-H",
        "--header",
        "-u",
        "--user",
        "-o",
        "--output",
        "-A",
        "--user-agent",
        "-e",
        "--referer",
        "-b",
        "--cookie",
        "-c",
        "--cookie-jar",
        "-w",
        "--write-out",
        "--connect-timeout",
        "-m",
        "--max-time",
        "--retry",
    }
)
_CURL_DATA_FLAGS = frozenset(
    {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json"}
)

_JSON_PRIVATE_FALSE_RE = re.compile(r"""["']?private["']?\s*[:=]\s*false\b""", re.IGNORECASE)
_JSON_VISIBILITY_PUBLIC_RE = re.compile(r"""["']?visibility["']?\s*[:=]\s*["']?public["']?\b""", re.IGNORECASE)
_GQL_MUTATION_RE = re.compile(r"\bmutation\b", re.IGNORECASE)
_GQL_REPO_OP_RE = re.compile(
    r"\b(createRepository|updateRepository|changeRepositoryVisibility|RepositoryVisibility)\b",
    re.IGNORECASE,
)
_GQL_INLINE_PUBLIC_RE = re.compile(r"""\bvisibility\s*:\s*["']?PUBLIC["']?\b""", re.IGNORECASE)
_GQL_VAR_VISIBILITY_RE = re.compile(r"\bvisibility\s*:\s*\$([A-Za-z_][A-Za-z0-9_]*)")
_MAX_PAYLOAD_FILE_BYTES = 262144


def _read_payload_file(raw_path: str, cwd: str) -> str:
    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute() and cwd:
        candidate = Path(cwd).expanduser() / candidate
    try:
        if not candidate.is_file() or candidate.stat().st_size > _MAX_PAYLOAD_FILE_BYTES:
            return ""
        return candidate.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _normalize_github_api_path(raw_target: str) -> Optional[str]:
    target = raw_target.strip()
    if not target:
        return None
    if "://" in target:
        parsed = urlparse(target)
        if parsed.hostname and parsed.hostname.lower() != "api.github.com":
            return None
        path = parsed.path
    elif target.lower().startswith("api.github.com/"):
        path = target[len("api.github.com/") :]
    else:
        path = target
    path = path.split("?", 1)[0].split("#", 1)[0].strip("/")
    return path


def _is_repo_rest_endpoint(api_path: str) -> bool:
    parts: List[str] = []
    for raw_seg in api_path.split("/"):
        seg = raw_seg.strip().lower()
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    if parts == ["user", "repos"]:
        return True
    if len(parts) == 3 and parts[0] == "orgs" and parts[2] == "repos":
        return True
    if len(parts) == 3 and parts[0] == "repos":
        return True
    if len(parts) == 4 and parts[0] == "repos" and parts[3] == "generate":
        return True
    return False


def _is_graphql_endpoint(api_path: str) -> bool:
    parts = [p.strip().lower() for p in api_path.split("/") if p.strip() and p.strip() != "."]
    return parts == ["graphql"]


def _payload_sets_public_repo(payload: str) -> bool:
    if not payload or not payload.strip():
        return False
    try:
        parsed = json.loads(payload)
        if isinstance(parsed, dict):
            priv = parsed.get("private")
            if priv is False or (isinstance(priv, str) and priv.strip().lower() in ("false", "0")):
                return True
            vis = parsed.get("visibility")
            if isinstance(vis, str) and vis.strip().lower() == "public":
                return True
            return False
    except (json.JSONDecodeError, TypeError):
        pass
    if _JSON_PRIVATE_FALSE_RE.search(payload):
        return True
    if _JSON_VISIBILITY_PUBLIC_RE.search(payload):
        return True
    return False


def _graphql_sets_public_repo(texts: Sequence[str], variables: Dict[str, str]) -> bool:
    combined = "\n".join(texts)
    if not _GQL_MUTATION_RE.search(combined) or not _GQL_REPO_OP_RE.search(combined):
        return False
    if _GQL_INLINE_PUBLIC_RE.search(combined):
        return True
    for match in _GQL_VAR_VISIBILITY_RE.finditer(combined):
        var_name = match.group(1)
        val = variables.get(var_name, "")
        if val.strip().lower() == "public":
            return True
    for payload in texts:
        try:
            parsed = json.loads(payload)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(parsed, dict) and isinstance(parsed.get("variables"), dict):
            for v_key, v_val in parsed["variables"].items():
                if isinstance(v_val, str) and v_val.strip().lower() == "public":
                    if re.search(rf"\bvisibility\s*:\s*\${re.escape(str(v_key))}\b", combined):
                        return True
                if isinstance(v_val, dict):
                    inner_vis = v_val.get("visibility")
                    if isinstance(inner_vis, str) and inner_vis.strip().lower() == "public":
                        return True
    return False


def _split_gh_subcommand(argv: Tuple[str, ...]) -> Tuple[Optional[str], List[str]]:
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok in _GH_GLOBAL_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith(("--repo=", "--hostname=")):
            i += 1
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        return tok, list(argv[i + 1 :])
    return None, []


def _check_gh_repo(args: List[str]) -> Optional[str]:
    if not args:
        return None

    action: Optional[str] = None
    action_idx = -1
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            break
        if tok in _GH_GLOBAL_VALUE_FLAGS or tok in _GH_REPO_VALUE_FLAGS or tok == "--visibility":
            idx += 2
            continue
        if tok.startswith("-") and "=" in tok:
            idx += 1
            continue
        if tok.startswith("-") and tok != "-":
            idx += 1
            continue
        action = tok
        action_idx = idx
        break

    if action not in ("create", "edit"):
        return None

    i = 0
    while i < len(args):
        if i == action_idx:
            i += 1
            continue
        tok = args[i]
        if tok == "--":
            break
        if tok in _GH_GLOBAL_VALUE_FLAGS or tok in _GH_REPO_VALUE_FLAGS:
            i += 2
            continue
        if tok == "--public":
            return f"Blocked 'gh repo {action}' with --public; repositories must remain private."
        if tok.lower().startswith("--public="):
            pub_val = tok.split("=", 1)[1].strip().lower()
            if pub_val not in ("false", "0", "no", "f"):
                return f"Blocked 'gh repo {action}' with {tok}; repositories must remain private."
            i += 1
            continue
        if tok == "--visibility":
            if i + 1 < len(args) and args[i + 1].strip().lower() == "public":
                return f"Blocked 'gh repo {action}' with --visibility public; repositories must remain private."
            i += 2
            continue
        if tok.lower().startswith("--visibility="):
            vis_val = tok.split("=", 1)[1].strip().lower()
            if vis_val == "public":
                return f"Blocked 'gh repo {action}' with --visibility=public; repositories must remain private."
        i += 1
    return None


def _collect_piped_strings(all_cmds: Sequence[ParsedCommand]) -> List[str]:
    snippets: List[str] = []
    for cmd in all_cmds:
        if not cmd.argv:
            continue
        prog = os.path.basename(cmd.argv[0])
        if prog in ("echo", "printf") and len(cmd.argv) > 1:
            snippets.append(" ".join(cmd.argv[1:]))
    return snippets


def _check_gh_api(
    args: List[str],
    cwd: str,
    heredocs: Sequence[str],
    all_cmds: Sequence[ParsedCommand],
) -> Optional[str]:
    endpoint: Optional[str] = None
    explicit_method: Optional[str] = None
    fields: Dict[str, str] = {}
    field_values: List[str] = []
    input_target: Optional[str] = None

    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("-X", "--method") and i + 1 < len(args):
            explicit_method = args[i + 1].strip().upper()
            i += 2
            continue
        if tok.startswith("--method="):
            explicit_method = tok.split("=", 1)[1].strip().upper()
            i += 1
            continue
        if tok.startswith("-X") and len(tok) > 2:
            explicit_method = tok[2:].strip().upper()
            i += 1
            continue
        if tok in ("-f", "-F", "--field", "--raw-field") and i + 1 < len(args):
            kv = args[i + 1]
            if "=" in kv:
                k, v = kv.split("=", 1)
                fields[k.strip()] = v.strip()
                field_values.append(v.strip())
            i += 2
            continue
        if tok.startswith(("--field=", "--raw-field=")):
            kv = tok.split("=", 1)[1]
            if "=" in kv:
                k, v = kv.split("=", 1)
                fields[k.strip()] = v.strip()
                field_values.append(v.strip())
            i += 1
            continue
        if (tok.startswith("-f") or tok.startswith("-F")) and len(tok) > 2 and "=" in tok[2:]:
            k, v = tok[2:].split("=", 1)
            fields[k.strip()] = v.strip()
            field_values.append(v.strip())
            i += 1
            continue
        if tok == "--input" and i + 1 < len(args):
            input_target = args[i + 1]
            i += 2
            continue
        if tok.startswith("--input="):
            input_target = tok.split("=", 1)[1]
            i += 1
            continue
        if tok in _GH_API_OTHER_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith(("--header=", "--jq=", "--template=", "--cache=", "--hostname=", "--preview=")):
            i += 1
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        if endpoint is None:
            endpoint = tok
        i += 1

    if endpoint is None:
        return None

    api_path = _normalize_github_api_path(endpoint)
    if api_path is None:
        return None

    effective_method = explicit_method
    if effective_method is None:
        effective_method = "POST" if (fields or input_target is not None) else "GET"

    if effective_method in ("GET", "HEAD"):
        return None

    body_texts: List[str] = []
    if input_target == "-":
        body_texts.extend(heredocs)
        body_texts.extend(_collect_piped_strings(all_cmds))
    elif input_target:
        loaded = _read_payload_file(input_target, cwd)
        if loaded:
            body_texts.append(loaded)

    if _is_repo_rest_endpoint(api_path):
        for k, v in fields.items():
            kl = k.lower()
            vl = v.lower()
            if kl == "private" and vl in ("false", "0"):
                return f"Blocked 'gh api {api_path}' setting private=false; repositories must remain private."
            if kl == "visibility" and vl == "public":
                return f"Blocked 'gh api {api_path}' setting visibility=public; repositories must remain private."
        for payload in body_texts:
            if _payload_sets_public_repo(payload):
                return f"Blocked 'gh api {api_path}' JSON payload making repository public."

    if _is_graphql_endpoint(api_path):
        gql_texts = list(field_values) + body_texts
        if _graphql_sets_public_repo(gql_texts, fields):
            return "Blocked 'gh api graphql' mutation setting repository visibility to PUBLIC."

    return None


def _check_curl(
    argv: Tuple[str, ...],
    cwd: str,
    heredocs: Sequence[str],
    all_cmds: Sequence[ParsedCommand],
) -> Optional[str]:
    explicit_method: Optional[str] = None
    force_get = False
    urls: List[str] = []
    raw_payloads: List[str] = []

    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok in ("-I", "--head", "-G", "--get"):
            force_get = True
            i += 1
            continue
        if tok in ("-X", "--request") and i + 1 < len(argv):
            explicit_method = argv[i + 1].strip().upper()
            i += 2
            continue
        if tok.startswith("--request="):
            explicit_method = tok.split("=", 1)[1].strip().upper()
            i += 1
            continue
        if tok.startswith("-X") and len(tok) > 2:
            explicit_method = tok[2:].strip().upper()
            i += 1
            continue
        if tok in _CURL_DATA_FLAGS and i + 1 < len(argv):
            raw_payloads.append(argv[i + 1])
            i += 2
            continue
        if tok.startswith(("--data=", "--data-raw=", "--data-binary=", "--data-ascii=", "--data-urlencode=", "--json=")):
            raw_payloads.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok.startswith("-d") and len(tok) > 2:
            raw_payloads.append(tok[2:])
            i += 1
            continue
        if tok == "--url" and i + 1 < len(argv):
            urls.append(argv[i + 1])
            i += 2
            continue
        if tok.startswith("--url="):
            urls.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok in _CURL_OTHER_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith(("--header=", "--user=", "--output=", "--user-agent=", "--referer=", "--max-time=")):
            i += 1
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        if "://" in tok or tok.lower().startswith("api.github.com"):
            urls.append(tok)
        i += 1

    if force_get and explicit_method not in ("POST", "PATCH", "PUT"):
        return None

    effective_method = explicit_method or ("POST" if raw_payloads else "GET")
    if effective_method not in ("POST", "PATCH", "PUT"):
        return None

    resolved_payloads: List[str] = []
    for item in raw_payloads:
        if item == "@-":
            resolved_payloads.extend(heredocs)
            resolved_payloads.extend(_collect_piped_strings(all_cmds))
        elif item.startswith("@") and len(item) > 1:
            loaded = _read_payload_file(item[1:], cwd)
            if loaded:
                resolved_payloads.append(loaded)
        else:
            resolved_payloads.append(item)

    for url in urls:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        if not parsed.hostname or parsed.hostname.lower() != "api.github.com":
            continue
        api_path = _normalize_github_api_path(url)
        if api_path is None:
            continue
        if _is_repo_rest_endpoint(api_path):
            for payload in resolved_payloads:
                if _payload_sets_public_repo(payload):
                    return f"Blocked curl {effective_method} to api.github.com/{api_path} setting repository public."
        if _is_graphql_endpoint(api_path):
            if _graphql_sets_public_repo(resolved_payloads, {}):
                return "Blocked curl GraphQL mutation to api.github.com/graphql setting visibility to PUBLIC."

    return None


def check_public_repo(invocation: ToolInvocation, config: GuardConfig) -> GuardResult:
    """Block shell commands that create or convert a GitHub repository to public."""
    if not config.block_public_repos:
        return GuardResult.allow(GUARD_NAME)
    if not invocation.command or not invocation.command.strip():
        return GuardResult.allow(GUARD_NAME)

    commands = extract_commands(invocation.command)
    if not commands:
        return GuardResult.allow(GUARD_NAME)

    heredocs = extract_heredocs(invocation.command)

    for cmd in commands:
        if not cmd.argv:
            continue
        prog = os.path.basename(cmd.argv[0])

        if prog == "gh":
            subcmd, rest = _split_gh_subcommand(cmd.argv)
            if subcmd == "repo":
                reason = _check_gh_repo(rest)
                if reason:
                    return GuardResult.deny(GUARD_NAME, reason)
            elif subcmd == "api":
                reason = _check_gh_api(rest, invocation.cwd, heredocs, commands)
                if reason:
                    return GuardResult.deny(GUARD_NAME, reason)

        elif prog == "curl":
            reason = _check_curl(cmd.argv, invocation.cwd, heredocs, commands)
            if reason:
                return GuardResult.deny(GUARD_NAME, reason)

    return GuardResult.allow(GUARD_NAME)
