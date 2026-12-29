"""Configuration, blocklist, and allowlist loaders for agent-guard."""
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Tuple, Union

from agent_guard.types import DeployWindowRule, GuardConfig

VALID_DAYS = frozenset({"mon", "tue", "wed", "thu", "fri", "sat", "sun"})
KNOWN_TOP_KEYS = frozenset(
    {
        "block_public_repos",
        "block_destructive_ops",
        "block_file_exfiltration",
        "scan_secrets",
        "scan_blocklist",
        "blocklist_path",
        "deploy_windows",
        "extra_secret_patterns",
        "extra",
    }
)


def _effective_env(env: Optional[Mapping[str, str]]) -> Mapping[str, str]:
    if env is None:
        return os.environ
    return env


def config_dir(env: Optional[Mapping[str, str]] = None) -> Path:
    """Return the active agent-guard configuration directory."""
    eff = _effective_env(env)
    override = eff.get("AGENT_GUARD_CONFIG_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    home = eff.get("HOME", "").strip()
    if home:
        return Path(home).expanduser() / ".config" / "agent-guard"
    return Path.home() / ".config" / "agent-guard"


def _resolve_config_path(
    config_path: Optional[Union[str, Path]],
    env: Optional[Mapping[str, str]],
) -> Path:
    eff = _effective_env(env)
    if config_path is not None and str(config_path).strip():
        return Path(config_path).expanduser()
    env_cfg = eff.get("AGENT_GUARD_CONFIG", "").strip()
    if env_cfg:
        return Path(env_cfg).expanduser()
    return config_dir(eff) / "config.json"


def _require_bool(data: Mapping[str, object], key: str, default: bool) -> bool:
    if key not in data:
        return default
    val = data[key]
    if not isinstance(val, bool):
        raise ValueError(f"Expected boolean for '{key}', got {type(val).__name__}")
    return val


def _require_str_tuple(
    data: Mapping[str, object],
    key: str,
    default: Tuple[str, ...] = (),
) -> Tuple[str, ...]:
    if key not in data or data[key] is None:
        return default
    raw = data[key]
    if not isinstance(raw, list) or any(not isinstance(item, str) for item in raw):
        raise ValueError(f"Expected list of strings for '{key}'")
    return tuple(raw)


def _parse_deploy_window(raw: object, index: int) -> DeployWindowRule:
    if not isinstance(raw, dict):
        raise ValueError(f"deploy_windows[{index}] must be a JSON object")

    name_raw = raw.get("name", f"window-{index + 1}")
    if not isinstance(name_raw, str) or not name_raw.strip():
        raise ValueError(f"deploy_windows[{index}].name must be a non-empty string")

    tz_raw = raw.get("timezone")
    if not isinstance(tz_raw, str) or not tz_raw.strip():
        raise ValueError(f"deploy_windows[{index}].timezone must be a non-empty string")

    start_raw = raw.get("start")
    end_raw = raw.get("end")
    if not isinstance(start_raw, str) or not start_raw.strip():
        raise ValueError(f"deploy_windows[{index}].start must be a non-empty HH:MM string")
    if not isinstance(end_raw, str) or not end_raw.strip():
        raise ValueError(f"deploy_windows[{index}].end must be a non-empty HH:MM string")

    raw_days = _require_str_tuple(
        raw,
        "days",
        ("mon", "tue", "wed", "thu", "fri", "sat", "sun"),
    )
    days: List[str] = []
    for day in raw_days:
        norm = day.strip().lower()[:3]
        if norm not in VALID_DAYS:
            raise ValueError(f"Invalid day name '{day}' in deploy_windows[{index}].days")
        days.append(norm)

    return DeployWindowRule(
        name=name_raw.strip(),
        timezone=tz_raw.strip(),
        start=start_raw.strip(),
        end=end_raw.strip(),
        days=tuple(days),
        app_patterns=_require_str_tuple(raw, "app_patterns", ()),
        exact_apps=_require_str_tuple(raw, "exact_apps", ()),
        bundle_keys=_require_str_tuple(raw, "bundle_keys", ()),
        repo_dirs=_require_str_tuple(raw, "repo_dirs", ()),
        cli_verbs=_require_str_tuple(
            raw,
            "cli_verbs",
            ("deploy", "start", "apply", "release"),
        ),
        block_unnamed_targets=_require_bool(raw, "block_unnamed_targets", True),
    )


def _parse_extra_secret_patterns(raw: object) -> Tuple[Tuple[str, str], ...]:
    if raw is None:
        return ()
    pairs: List[Tuple[str, str]] = []
    if isinstance(raw, dict):
        for rule_id, pattern in raw.items():
            if not isinstance(rule_id, str) or not isinstance(pattern, str):
                raise ValueError("extra_secret_patterns mapping must have string keys and values")
            pairs.append((rule_id, pattern))
    elif isinstance(raw, list):
        for idx, item in enumerate(raw):
            if isinstance(item, (list, tuple)) and len(item) == 2:
                rule_id, pattern = item[0], item[1]
            elif isinstance(item, dict):
                rule_id = item.get("rule_id", item.get("id"))
                pattern = item.get("pattern")
            else:
                raise ValueError(f"Invalid entry at extra_secret_patterns[{idx}]")
            if not isinstance(rule_id, str) or not isinstance(pattern, str):
                raise ValueError(f"extra_secret_patterns[{idx}] requires string rule_id and pattern")
            pairs.append((rule_id, pattern))
    else:
        raise ValueError("extra_secret_patterns must be a list or object")

    for rule_id, pattern in pairs:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"Invalid regex for secret pattern '{rule_id}': {exc}") from exc
    return tuple(pairs)


def parse_config_dict(data: object) -> GuardConfig:
    """Validate and convert a parsed JSON object into a GuardConfig."""
    if not isinstance(data, dict):
        raise ValueError("Root of config JSON must be an object")

    blocklist_path_raw = data.get("blocklist_path")
    if blocklist_path_raw is not None and not isinstance(blocklist_path_raw, str):
        raise ValueError("Expected string or null for 'blocklist_path'")

    windows_raw = data.get("deploy_windows", [])
    if windows_raw is None:
        windows_raw = []
    if not isinstance(windows_raw, list):
        raise ValueError("Expected list for 'deploy_windows'")
    deploy_windows = tuple(_parse_deploy_window(item, idx) for idx, item in enumerate(windows_raw))

    extra_patterns = _parse_extra_secret_patterns(data.get("extra_secret_patterns"))

    extra_dict: Dict[str, object] = {}
    if isinstance(data.get("extra"), dict):
        extra_dict.update(data["extra"])  # type: ignore[arg-type]
    elif "extra" in data and data["extra"] is not None:
        raise ValueError("Expected object for 'extra'")

    for key, val in data.items():
        if key not in KNOWN_TOP_KEYS:
            extra_dict[key] = val

    return GuardConfig(
        block_public_repos=_require_bool(data, "block_public_repos", True),
        block_destructive_ops=_require_bool(data, "block_destructive_ops", True),
        block_file_exfiltration=_require_bool(data, "block_file_exfiltration", True),
        scan_secrets=_require_bool(data, "scan_secrets", True),
        scan_blocklist=_require_bool(data, "scan_blocklist", True),
        blocklist_path=blocklist_path_raw,
        deploy_windows=deploy_windows,
        extra_secret_patterns=extra_patterns,
        extra=extra_dict,
    )


def load_config(
    config_path: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> GuardConfig:
    """Load GuardConfig from JSON, returning defaults if the file is absent.

    Raises ValueError if the file exists and contains invalid JSON or schema errors.
    """
    path = _resolve_config_path(config_path, env)
    if not path.exists():
        return GuardConfig()
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Unable to read config file {path}: {exc}") from exc

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed JSON in config file {path}: {exc}") from exc

    return parse_config_dict(parsed)


def load_config_safe(
    config_path: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[GuardConfig, Optional[str]]:
    """Load GuardConfig without raising, degrading to safe defaults with a warning."""
    try:
        return load_config(config_path=config_path, env=env), None
    except ValueError as exc:
        return GuardConfig(), str(exc)


def _strip_line_comment(line: str) -> str:
    cleaned = re.sub(r"(?<!\\)#.*$", "", line)
    return cleaned.replace(r"\#", "#").strip()


def _parse_term_lines(text: str, split_commas: bool = False) -> List[str]:
    terms: List[str] = []
    seen = set()
    for raw_line in text.splitlines():
        cleaned = _strip_line_comment(raw_line)
        if not cleaned:
            continue
        chunks = cleaned.split(",") if split_commas else [cleaned]
        for chunk in chunks:
            term = chunk.strip()
            if term and term not in seen:
                seen.add(term)
                terms.append(term)
    return terms


def load_blocklist(
    config: GuardConfig,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[List[str], Optional[str]]:
    """Load blocked terms from environment override, configured file, or default path."""
    eff = _effective_env(env)
    inline_text = eff.get("AGENT_GUARD_BLOCKLIST_TEXT", "")
    if inline_text and inline_text.strip():
        return _parse_term_lines(inline_text, split_commas=False), None

    env_path = eff.get("AGENT_GUARD_BLOCKLIST", "").strip()
    if env_path:
        path = Path(env_path).expanduser()
        is_explicit = True
    elif config.blocklist_path and config.blocklist_path.strip():
        path = Path(config.blocklist_path).expanduser()
        is_explicit = True
    else:
        path = config_dir(eff) / "blocklist.txt"
        is_explicit = False

    if not path.exists():
        if is_explicit:
            return [], f"Configured blocklist file not found: {path}"
        return [], None

    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [], f"Unable to read blocklist file {path}: {exc}"

    return _parse_term_lines(content, split_commas=False), None


def _nearest_existing_dir(cwd: str) -> Path:
    if not cwd or not cwd.strip():
        return Path.cwd()
    candidate = Path(cwd).expanduser()
    if candidate.is_file():
        return candidate.parent
    while not candidate.exists() and candidate.parent != candidate:
        candidate = candidate.parent
    if candidate.exists() and candidate.is_dir():
        return candidate
    return Path.cwd()


def _is_inside_git_repo(directory: Path) -> bool:
    try:
        proc = subprocess.run(
            ["git", "-C", str(directory), "rev-parse", "--git-dir"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def load_allowed_terms(cwd: str) -> List[str]:
    """Load per-project allowed terms from git config or ancestor .agent-guard-allow files."""
    start_dir = _nearest_existing_dir(cwd)

    if _is_inside_git_repo(start_dir):
        try:
            proc = subprocess.run(
                ["git", "-C", str(start_dir), "config", "--get-all", "agent-guard.allowTerms"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return []
        if proc.returncode != 0 or not proc.stdout:
            return []
        return _parse_term_lines(proc.stdout, split_commas=True)

    terms: List[str] = []
    seen = set()
    for ancestor in (start_dir, *start_dir.parents):
        allow_file = ancestor / ".agent-guard-allow"
        if not allow_file.is_file():
            continue
        try:
            text = allow_file.read_text(encoding="utf-8")
        except OSError:
            continue
        for term in _parse_term_lines(text, split_commas=True):
            if term not in seen:
                seen.add(term)
                terms.append(term)
    return terms
