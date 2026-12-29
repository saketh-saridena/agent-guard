"""Time-windowed deployment freeze guard."""
from datetime import datetime, timezone
import fnmatch
import json
import os
from pathlib import Path
import re
from typing import List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

from agent_guard.shell_parser import ParsedCommand, extract_commands
from agent_guard.types import DeployWindowRule, GuardConfig, GuardResult, ToolInvocation

GUARD_NAME = "deploy_window"
_DAY_NAMES = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")

_SAFE_PROGS = frozenset(
    {
        "echo",
        "printf",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "cat",
        "head",
        "tail",
        "less",
        "more",
        "wc",
        "ls",
        "stat",
        "file",
        "find",
        "which",
        "whereis",
        "type",
        "true",
        "false",
        "test",
        "[",
    }
)
_READ_ONLY_VERBS = frozenset(
    {
        "get",
        "list",
        "ls",
        "stop",
        "validate",
        "describe",
        "status",
        "logs",
        "show",
        "inspect",
        "view",
        "check",
        "diff",
        "plan",
        "help",
        "version",
        "summary",
    }
)
_HELP_FLAGS = frozenset({"-h", "--help", "--version"})
_INTERPRETERS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "python", "python3"})
_SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".py")
_TARGET_VALUE_FLAGS = frozenset({"--app", "--name", "--service", "--resource", "-a", "-n", "-f", "--filename"})
_TARGET_EQ_PREFIXES = ("--app=", "--name=", "--service=", "--resource=", "--target=", "--filename=")
_NON_TARGET_VALUE_FLAGS = frozenset(
    {"--profile", "-p", "--output", "-o", "--region", "--namespace", "--env", "--format", "--log-level"}
)
_CURL_DATA_FLAGS = frozenset(
    {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json"}
)
_REGEX_METACHARS = frozenset("^$()+|\\{}")


def _effective_env(env: Optional[Mapping[str, str]]) -> Mapping[str, str]:
    return os.environ if env is None else env


def _parse_iso_now(raw: str) -> datetime:
    cleaned = raw.strip()
    if cleaned.endswith(("Z", "z")):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _resolve_now(
    now: Optional[datetime],
    env: Optional[Mapping[str, str]],
) -> Tuple[datetime, List[str]]:
    if now is not None:
        if now.tzinfo is None:
            return now.replace(tzinfo=timezone.utc), []
        return now, []

    eff = _effective_env(env)
    override = eff.get("AGENT_GUARD_NOW", "").strip()
    if override:
        try:
            return _parse_iso_now(override), []
        except ValueError:
            return datetime.now(timezone.utc), [f"Ignoring invalid AGENT_GUARD_NOW timestamp: {override}"]

    return datetime.now(timezone.utc), []


def _parse_wall_seconds(hhmm: str) -> Optional[int]:
    parts = hhmm.strip().split(":")
    if len(parts) not in (2, 3):
        return None
    try:
        hour = int(parts[0])
        minute = int(parts[1])
        sec = int(parts[2]) if len(parts) == 3 else 0
    except ValueError:
        return None
    if hour == 24 and minute == 0 and sec == 0:
        return 86400
    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= sec <= 59):
        return None
    return hour * 3600 + minute * 60 + sec


def _is_window_active(rule: DeployWindowRule, now: datetime, warnings: List[str]) -> bool:
    try:
        tz = ZoneInfo(rule.timezone)
    except Exception:
        warnings.append(f"Invalid timezone '{rule.timezone}' in deploy window '{rule.name}'")
        return False

    start_sec = _parse_wall_seconds(rule.start)
    end_sec = _parse_wall_seconds(rule.end)
    if start_sec is None or end_sec is None:
        warnings.append(f"Invalid start/end time in deploy window '{rule.name}'")
        return False

    local_dt = now.astimezone(tz)
    day_name = _DAY_NAMES[local_dt.weekday()]
    allowed_days = {d.strip().lower()[:3] for d in rule.days}
    cur_sec = local_dt.hour * 3600 + local_dt.minute * 60 + local_dt.second

    if start_sec <= end_sec:
        return day_name in allowed_days and (start_sec <= cur_sec < end_sec)

    if cur_sec >= start_sec:
        return day_name in allowed_days
    if cur_sec < end_sec:
        prev_day = _DAY_NAMES[(local_dt.weekday() - 1) % 7]
        return prev_day in allowed_days
    return False


def _pattern_matches(target: str, pattern: str) -> bool:
    if not target or not pattern:
        return False
    if ".*" in pattern or any(ch in _REGEX_METACHARS for ch in pattern):
        try:
            return re.search(pattern, target) is not None
        except re.error:
            return False
    return fnmatch.fnmatchcase(target, pattern)


def _matches_app_rule(target: str, rule: DeployWindowRule) -> bool:
    if target in rule.exact_apps:
        return True
    for pat in rule.app_patterns:
        if _pattern_matches(target, pat):
            return True
    return False


def _matches_bundle_key(target: str, rule: DeployWindowRule) -> bool:
    for key in rule.bundle_keys:
        if target == key or _pattern_matches(target, key):
            return True
    return False


def _is_dynamic_token(token: str) -> bool:
    return "$" in token or "`" in token or token in ("{}", "%")


def _is_inside_repo_dirs(candidate_path: str, cwd: str, repo_dirs: Sequence[str]) -> bool:
    if not repo_dirs:
        return False
    base = candidate_path.strip() if candidate_path else cwd.strip()
    if not base:
        return False
    p = Path(base).expanduser()
    if not p.is_absolute() and cwd:
        p = Path(cwd).expanduser() / p
    real_target = Path(os.path.realpath(str(p)))

    for raw_repo in repo_dirs:
        if not raw_repo or not raw_repo.strip():
            continue
        repo_path = Path(os.path.realpath(str(Path(raw_repo).expanduser())))
        if real_target == repo_path or repo_path in real_target.parents:
            return True
    return False


def _deny_reason(rule: DeployWindowRule, detail: str) -> str:
    return (
        f"Deployment blocked during active freeze window '{rule.name}' "
        f"({rule.start}-{rule.end} {rule.timezone}): {detail}"
    )


def _check_deploy_script(
    cmd: ParsedCommand,
    effective_cwd: str,
    rule: DeployWindowRule,
    verbs_lower: Set[str],
) -> Optional[str]:
    if not rule.repo_dirs or not cmd.argv:
        return None

    prog = os.path.basename(cmd.argv[0])

    if prog in ("make", "just"):
        target_dir = effective_cwd
        targets: List[str] = []
        i = 1
        while i < len(cmd.argv):
            tok = cmd.argv[i]
            if tok in ("-C", "--directory") and i + 1 < len(cmd.argv):
                target_dir = cmd.argv[i + 1]
                i += 2
                continue
            if tok.startswith("--directory="):
                target_dir = tok.split("=", 1)[1]
                i += 1
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if "=" not in tok:
                targets.append(tok)
            i += 1

        if _is_inside_repo_dirs(target_dir, effective_cwd, rule.repo_dirs):
            for t in targets:
                parts = {p for p in re.split(r"[^A-Za-z0-9]+", t.lower()) if p}
                if parts & verbs_lower and not (parts & _READ_ONLY_VERBS):
                    return _deny_reason(rule, f"'{prog} {t}' inside guarded repository")
        return None

    script_arg: Optional[str] = None
    if "/" in cmd.argv[0] or cmd.argv[0].endswith(_SCRIPT_SUFFIXES):
        script_arg = cmd.argv[0]
    elif prog in _INTERPRETERS:
        for tok in cmd.argv[1:]:
            if tok == "--":
                continue
            if tok.startswith("-"):
                continue
            if "/" in tok or tok.endswith(_SCRIPT_SUFFIXES):
                script_arg = tok
            break

    if not script_arg:
        return None

    if not _is_inside_repo_dirs(script_arg, effective_cwd, rule.repo_dirs):
        return None

    stem_tokens = {p for p in re.split(r"[^A-Za-z0-9]+", Path(script_arg).stem.lower()) if p}
    if (stem_tokens & _READ_ONLY_VERBS) or "test" in stem_tokens or "tests" in stem_tokens:
        return None
    if stem_tokens & verbs_lower:
        return _deny_reason(rule, f"deploy script '{script_arg}' inside guarded repository")
    return None


def _extract_app_from_deploy_url(raw_url: str, verbs_lower: Set[str]) -> Tuple[bool, Optional[str]]:
    url = raw_url.strip()
    if not url:
        return False, None
    parsed = urlparse(url if "://" in url else f"https://placeholder.local/{url.lstrip('/')}")
    segments = [s for s in parsed.path.split("/") if s]
    if not segments:
        return False, None

    deploy_actions = verbs_lower | {"deployments", "deployment", "releases"}
    for idx, seg in enumerate(segments):
        if seg.lower() in deploy_actions:
            if idx >= 1 and segments[idx - 1].lower() not in ("api", "v1", "v2", "2.0", "apps", "services"):
                return True, segments[idx - 1]
            return True, None
    return False, None


def _check_rest_deploy(
    cmd: ParsedCommand,
    rule: DeployWindowRule,
    verbs_lower: Set[str],
) -> Optional[str]:
    if not cmd.argv:
        return None
    prog = os.path.basename(cmd.argv[0])

    if prog == "curl":
        explicit_method: Optional[str] = None
        force_get = False
        urls: List[str] = []
        payloads: List[str] = []

        i = 1
        while i < len(cmd.argv):
            tok = cmd.argv[i]
            if tok in ("-I", "--head", "-G", "--get"):
                force_get = True
                i += 1
                continue
            if tok in ("-X", "--request") and i + 1 < len(cmd.argv):
                explicit_method = cmd.argv[i + 1].strip().upper()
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
            if tok in _CURL_DATA_FLAGS and i + 1 < len(cmd.argv):
                payloads.append(cmd.argv[i + 1])
                i += 2
                continue
            if tok.startswith(("--data=", "--data-raw=", "--data-binary=", "--json=")):
                payloads.append(tok.split("=", 1)[1])
                i += 1
                continue
            if tok == "--url" and i + 1 < len(cmd.argv):
                urls.append(cmd.argv[i + 1])
                i += 2
                continue
            if tok.startswith("--url="):
                urls.append(tok.split("=", 1)[1])
                i += 1
                continue
            if tok in ("-H", "--header", "-u", "--user", "-o", "--output"):
                i += 2
                continue
            if tok.startswith("-") and tok != "-":
                i += 1
                continue
            if "://" in tok or tok.startswith("/"):
                urls.append(tok)
            i += 1

        if force_get and explicit_method != "POST":
            return None
        method = explicit_method or ("POST" if payloads else "GET")
        if method != "POST":
            return None

        body_apps: List[str] = []
        for raw_body in payloads:
            try:
                parsed_json = json.loads(raw_body)
                if isinstance(parsed_json, dict):
                    for k in ("app_name", "app", "name", "service"):
                        val = parsed_json.get(k)
                        if isinstance(val, str) and val:
                            body_apps.append(val)
            except (json.JSONDecodeError, TypeError):
                pass

        for url in urls:
            is_deploy_url, app_seg = _extract_app_from_deploy_url(url, verbs_lower)
            if not is_deploy_url:
                continue
            candidates = ([app_seg] if app_seg else []) + body_apps
            for cand in candidates:
                if _matches_app_rule(cand, rule):
                    return _deny_reason(rule, f"REST POST deploy/start targeting '{cand}'")
                if _is_dynamic_token(cand) and rule.block_unnamed_targets:
                    return _deny_reason(rule, f"REST POST deploy/start with dynamic target '{cand}'")
            if not candidates and rule.block_unnamed_targets:
                return _deny_reason(rule, "REST POST deploy/start with unnamed target")
        return None

    # Generic '<cli> api post <url>' pattern.
    lower_tokens = [t.lower() for t in cmd.argv[1:]]
    if len(lower_tokens) >= 3 and lower_tokens[0] == "api" and lower_tokens[1] == "post":
        for raw_arg in cmd.argv[3:]:
            if raw_arg.startswith("-"):
                continue
            is_deploy_url, app_seg = _extract_app_from_deploy_url(raw_arg, verbs_lower)
            if is_deploy_url:
                if app_seg and _matches_app_rule(app_seg, rule):
                    return _deny_reason(rule, f"API POST deploy/start targeting '{app_seg}'")
                if app_seg and _is_dynamic_token(app_seg) and rule.block_unnamed_targets:
                    return _deny_reason(rule, f"API POST deploy/start with dynamic target '{app_seg}'")
                if not app_seg and rule.block_unnamed_targets:
                    return _deny_reason(rule, "API POST deploy/start with unnamed target")

    return None


def _check_bundle_command(
    cmd: ParsedCommand,
    effective_cwd: str,
    rule: DeployWindowRule,
    verbs_lower: Set[str],
) -> Tuple[bool, Optional[str]]:
    """Return (handled_as_bundle_cmd, deny_reason_or_None)."""
    positionals = [tok for tok in cmd.argv[1:] if not tok.startswith("-")]
    if len(positionals) < 2 or positionals[0].lower() != "bundle":
        return False, None

    action = positionals[1].lower()
    if action in _READ_ONLY_VERBS:
        return True, None

    if action not in (verbs_lower | {"run"}):
        return True, None

    if _is_inside_repo_dirs("", effective_cwd, rule.repo_dirs):
        return True, _deny_reason(rule, f"'bundle {action}' inside guarded repository")

    for tok in cmd.argv[1:]:
        val = tok.split("=", 1)[1] if "=" in tok and tok.startswith("-") else tok
        if val.startswith("-"):
            continue
        if _matches_bundle_key(val, rule) or _matches_app_rule(val, rule):
            return True, _deny_reason(rule, f"'bundle {action}' targeting guarded key '{val}'")

    for target in positionals[2:]:
        if _is_dynamic_token(target) and rule.block_unnamed_targets:
            return True, _deny_reason(rule, f"'bundle {action}' with dynamic target '{target}'")

    return True, None


def _check_cli_verb_command(
    cmd: ParsedCommand,
    rule: DeployWindowRule,
    verbs_lower: Set[str],
) -> Optional[str]:
    argv = cmd.argv
    if not argv:
        return None
    prog = os.path.basename(argv[0])
    if prog in ("curl", "make", "just"):
        return None
    if prog == "git" and "push" not in verbs_lower:
        return None

    verb_idx: Optional[int] = None
    matched_verb = ""

    if prog.lower() in verbs_lower:
        verb_idx = 0
        matched_verb = prog.lower()
    else:
        i = 1
        while i < len(argv):
            tok = argv[i]
            if tok == "--":
                break
            if tok in _NON_TARGET_VALUE_FLAGS or tok in _TARGET_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            low = tok.lower()
            if low in _READ_ONLY_VERBS:
                return None
            if low in verbs_lower:
                verb_idx = i
                matched_verb = low
                break
            i += 1

    if verb_idx is None:
        return None

    if (
        matched_verb in ("release", "deploy")
        and verb_idx + 1 < len(argv)
        and argv[verb_idx + 1].lower() in _READ_ONLY_VERBS
        and argv[verb_idx + 1] not in rule.exact_apps
    ):
        return None

    candidates: List[str] = []
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            candidates.extend(argv[i + 1 :])
            break
        if tok in _TARGET_VALUE_FLAGS and i + 1 < len(argv):
            candidates.append(argv[i + 1])
            i += 2
            continue
        if tok.startswith(_TARGET_EQ_PREFIXES):
            candidates.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok in _NON_TARGET_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if i > verb_idx:
            candidates.append(tok)
        i += 1

    for cand in candidates:
        stem = Path(cand).stem if ("/" in cand or cand.endswith((".yaml", ".yml", ".json"))) else cand
        if _matches_app_rule(cand, rule) or (stem != cand and _matches_app_rule(stem, rule)):
            return _deny_reason(rule, f"'{matched_verb}' targeting guarded app '{cand}'")
        if _is_dynamic_token(cand) and rule.block_unnamed_targets:
            return _deny_reason(rule, f"'{matched_verb}' with dynamic target '{cand}'")

    via_xargs = bool(re.search(r"(?:^|[|;&]\s*)xargs\b", cmd.raw))
    if (not candidates or via_xargs) and rule.block_unnamed_targets:
        return _deny_reason(rule, f"'{matched_verb}' with unnamed or xargs target")

    return None


def _update_effective_cwd(cmd: ParsedCommand, current_cwd: str) -> str:
    if len(cmd.argv) < 2 or cmd.argv[0] != "cd":
        return current_cwd
    dest = cmd.argv[1]
    if dest == "-":
        return current_cwd
    dest_path = Path(dest).expanduser()
    if dest_path.is_absolute() or not current_cwd:
        return str(dest_path)
    return str(Path(current_cwd).expanduser() / dest_path)


def check_deploy_window(
    invocation: ToolInvocation,
    config: GuardConfig,
    now: Optional[datetime] = None,
    env: Optional[Mapping[str, str]] = None,
) -> GuardResult:
    """Block deployment commands matching active configured deploy freeze windows."""
    if not config.deploy_windows:
        return GuardResult.allow(GUARD_NAME)
    if not invocation.command or not invocation.command.strip():
        return GuardResult.allow(GUARD_NAME)

    resolved_now, warnings = _resolve_now(now, env)
    active_rules = [
        rule for rule in config.deploy_windows if _is_window_active(rule, resolved_now, warnings)
    ]
    warnings_tuple = tuple(dict.fromkeys(warnings))
    if not active_rules:
        return GuardResult.allow(GUARD_NAME, warnings=warnings_tuple)

    commands = extract_commands(invocation.command)
    if not commands:
        return GuardResult.allow(GUARD_NAME, warnings=warnings_tuple)

    effective_cwd = invocation.cwd

    for cmd in commands:
        if not cmd.argv:
            continue
        prog = os.path.basename(cmd.argv[0])
        if prog == "cd":
            effective_cwd = _update_effective_cwd(cmd, effective_cwd)
            continue
        if prog in _SAFE_PROGS:
            continue
        if any(flag in _HELP_FLAGS for flag in cmd.argv[1:]):
            continue

        for rule in active_rules:
            verbs_lower = {v.strip().lower() for v in rule.cli_verbs if v and v.strip()}

            reason = _check_deploy_script(cmd, effective_cwd, rule, verbs_lower)
            if reason:
                return GuardResult.deny(GUARD_NAME, reason, warnings=warnings_tuple)

            reason = _check_rest_deploy(cmd, rule, verbs_lower)
            if reason:
                return GuardResult.deny(GUARD_NAME, reason, warnings=warnings_tuple)

            handled_bundle, bundle_reason = _check_bundle_command(cmd, effective_cwd, rule, verbs_lower)
            if bundle_reason:
                return GuardResult.deny(GUARD_NAME, bundle_reason, warnings=warnings_tuple)
            if handled_bundle:
                continue

            reason = _check_cli_verb_command(cmd, rule, verbs_lower)
            if reason:
                return GuardResult.deny(GUARD_NAME, reason, warnings=warnings_tuple)

    return GuardResult.allow(GUARD_NAME, warnings=warnings_tuple)
