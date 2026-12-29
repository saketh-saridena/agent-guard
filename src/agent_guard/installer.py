"""Configuration initializer, multi-harness installer, and health check doctor."""
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from agent_guard.adapters.claude_code import CLAUDE_PRETOOLUSE_MATCHER
from agent_guard.adapters.codex import CODEX_PRETOOLUSE_MATCHER
from agent_guard.config import _resolve_config_path, config_dir, load_config
from agent_guard.engine import evaluate
from agent_guard.types import Decision, GuardConfig, ToolInvocation

SUPPORTED_TARGETS = ("claude", "antigravity", "grok-build", "codex", "git")
_TARGET_ALIASES = {"cursor": "grok-build"}

_CLIENT_GIT_HOOKS = (
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "post-rewrite",
)

STARTER_BLOCKLIST_HEADER = """# agent-guard sensitive term blocklist
# Add one sensitive term or phrase per line (case-insensitive).
# Lines starting with # are comments.
# Allow a term inside a specific git repository with:
#   git config --add agent-guard.allowTerms "Example Term"
"""


def _effective_env(env: Optional[Mapping[str, str]]) -> Mapping[str, str]:
    return os.environ if env is None else env


def _subprocess_env(env: Optional[Mapping[str, str]]) -> Dict[str, str]:
    merged = dict(os.environ)
    if env is not None:
        merged.update(env)
        if "HOME" in env and "XDG_CONFIG_HOME" not in env:
            merged["XDG_CONFIG_HOME"] = str(Path(env["HOME"]).expanduser() / ".config")
    return merged


def _home_dir(env: Optional[Mapping[str, str]]) -> Path:
    eff = _effective_env(env)
    raw = eff.get("HOME", "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home()


def _claude_config_dir(env: Optional[Mapping[str, str]]) -> Path:
    eff = _effective_env(env)
    override = eff.get("CLAUDE_CONFIG_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return _home_dir(eff) / ".claude"


def _agy_config_dir(env: Optional[Mapping[str, str]]) -> Path:
    eff = _effective_env(env)
    override = eff.get("AGY_CONFIG_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return _home_dir(eff) / ".gemini" / "config"


def _cursor_config_dir(env: Optional[Mapping[str, str]]) -> Path:
    eff = _effective_env(env)
    for var in ("GROK_BUILD_CONFIG_DIR", "CURSOR_CONFIG_DIR"):
        override = eff.get(var, "").strip()
        if override:
            return Path(override).expanduser()
    home = _home_dir(eff)
    cursor_path = home / ".cursor"
    grok_path = home / ".grok"
    if not cursor_path.exists() and grok_path.exists():
        return grok_path
    return cursor_path


def _codex_config_dir(env: Optional[Mapping[str, str]]) -> Path:
    eff = _effective_env(env)
    override = eff.get("CODEX_HOME", "").strip()
    if override:
        return Path(override).expanduser()
    return _home_dir(eff) / ".codex"


def _git_hooks_dir(env: Optional[Mapping[str, str]]) -> Path:
    return _home_dir(env) / ".config" / "git" / "agent-guard-hooks"


def _package_src_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _starter_config_dict() -> Dict[str, object]:
    return {
        "block_public_repos": True,
        "block_destructive_ops": True,
        "block_file_exfiltration": True,
        "scan_secrets": True,
        "scan_blocklist": True,
        "blocklist_path": None,
        "deploy_windows": [],
        "extra_secret_patterns": [],
        "extra": {
            "deploy_window_example": {
                "name": "business-hours-freeze",
                "timezone": "America/New_York",
                "start": "08:00",
                "end": "17:00",
                "days": ["mon", "tue", "wed", "thu", "fri"],
                "app_patterns": ["prod-*"],
                "exact_apps": [],
                "bundle_keys": [],
                "repo_dirs": [],
                "cli_verbs": ["deploy", "start", "apply", "release"],
                "block_unnamed_targets": True,
            }
        },
    }


def _write_secure_file(path: Path, content: str, mode: int) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    os.chmod(path, mode)


def init_config(
    env: Optional[Mapping[str, str]] = None,
    force: bool = False,
) -> List[str]:
    """Initialize agent-guard configuration directory (0700), config.json, and blocklist.txt (0600)."""
    messages: List[str] = []
    cfg_dir = config_dir(env)
    cfg_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg_dir, 0o700)
    messages.append(f"Ensured config directory {cfg_dir} (mode 0700)")

    cfg_file = cfg_dir / "config.json"
    if cfg_file.exists() and not force:
        messages.append(f"Kept existing {cfg_file}")
    else:
        raw_json = json.dumps(_starter_config_dict(), indent=2) + "\n"
        _write_secure_file(cfg_file, raw_json, 0o600)
        messages.append(f"Wrote starter {cfg_file}")

    bl_file = cfg_dir / "blocklist.txt"
    if bl_file.exists() and not force:
        messages.append(f"Kept existing {bl_file}")
    else:
        _write_secure_file(bl_file, STARTER_BLOCKLIST_HEADER, 0o600)
        messages.append(f"Wrote starter {bl_file} (mode 0600)")

    return messages


def _render_python_hook_wrapper(cli_args: Sequence[str], fail_open: bool) -> str:
    src_root_literal = json.dumps(str(_package_src_root()))
    args_literal = json.dumps(list(cli_args))
    fallback_rc = 0 if fail_open else 1
    return (
        "#!/usr/bin/env python3\n"
        '"""Self-locating agent-guard hook entrypoint."""\n'
        "from pathlib import Path\n"
        "import sys\n\n"
        f"FALLBACK_SRC = {src_root_literal}\n"
        f"CLI_ARGS = {args_literal}\n\n"
        "def _load_main():\n"
        "    try:\n"
        "        from agent_guard.cli import main\n"
        "        return main\n"
        "    except ImportError:\n"
        "        if FALLBACK_SRC and Path(FALLBACK_SRC).is_dir() and FALLBACK_SRC not in sys.path:\n"
        "            sys.path.insert(0, FALLBACK_SRC)\n"
        "        try:\n"
        "            from agent_guard.cli import main\n"
        "            return main\n"
        "        except ImportError:\n"
        "            return None\n\n"
        'if __name__ == "__main__":\n'
        "    entry = _load_main()\n"
        "    if entry is None:\n"
        '        if "antigravity" in CLI_ARGS:\n'
        '            sys.stdout.write("{}\\n")\n'
        '        elif "grok-build" in CLI_ARGS or "cursor" in CLI_ARGS:\n'
        '            sys.stdout.write(\'{"permission": "allow"}\\n\')\n'
        f"        sys.exit({fallback_rc})\n"
        "    sys.exit(entry(CLI_ARGS))\n"
    )


def _is_agent_guard_claude_group(group: object) -> bool:
    if not isinstance(group, dict):
        return False
    hooks = group.get("hooks")
    if not isinstance(hooks, list):
        return False
    for handler in hooks:
        if not isinstance(handler, dict):
            continue
        cmd = handler.get("command")
        if isinstance(cmd, str) and (
            "agent-guard-hook.py" in cmd or ("agent_guard" in cmd and "check" in cmd)
        ):
            return True
    return False


def _install_claude(dry_run: bool, env: Optional[Mapping[str, str]]) -> List[str]:
    messages: List[str] = []
    claude_dir = _claude_config_dir(env)
    hook_script = claude_dir / "hooks" / "agent-guard-hook.py"
    settings_path = claude_dir / "settings.json"
    backup_path = claude_dir / "settings.json.bak"

    py_bin = sys.executable or "python3"
    hook_cmd = f"{shlex.quote(py_bin)} {shlex.quote(str(hook_script))}"
    desired_group = {
        "matcher": CLAUDE_PRETOOLUSE_MATCHER,
        "hooks": [
            {
                "type": "command",
                "command": hook_cmd,
            }
        ],
    }

    if dry_run:
        messages.append(f"[dry-run] Claude Code: would write wrapper {hook_script}")
        messages.append(f"[dry-run] Claude Code: would merge PreToolUse hook into {settings_path}")
        return messages

    hook_script.parent.mkdir(parents=True, exist_ok=True)
    wrapper_code = _render_python_hook_wrapper(["check", "--harness", "claude"], fail_open=True)
    _write_secure_file(hook_script, wrapper_code, 0o755)
    messages.append(f"Claude Code: installed wrapper {hook_script}")

    existing_raw: Optional[str] = None
    if settings_path.exists():
        existing_raw = settings_path.read_text(encoding="utf-8")
        try:
            settings_data = json.loads(existing_raw) if existing_raw.strip() else {}
        except json.JSONDecodeError as exc:
            raise ValueError(f"Refusing to modify malformed JSON in {settings_path}: {exc}") from exc
        if not isinstance(settings_data, dict):
            raise ValueError(f"Expected JSON object at root of {settings_path}")
    else:
        settings_data = {}

    hooks_section = settings_data.get("hooks")
    if hooks_section is None:
        hooks_section = {}
        settings_data["hooks"] = hooks_section
    elif not isinstance(hooks_section, dict):
        raise ValueError(f"Expected 'hooks' in {settings_path} to be a JSON object")

    pre_list = hooks_section.get("PreToolUse")
    if pre_list is None:
        pre_list = []
        hooks_section["PreToolUse"] = pre_list
    elif not isinstance(pre_list, list):
        raise ValueError(f"Expected 'hooks.PreToolUse' in {settings_path} to be a list")

    replaced = False
    new_pre_list: List[object] = []
    for item in pre_list:
        if _is_agent_guard_claude_group(item):
            if not replaced:
                new_pre_list.append(desired_group)
                replaced = True
        else:
            new_pre_list.append(item)
    if not replaced:
        new_pre_list.append(desired_group)
    hooks_section["PreToolUse"] = new_pre_list

    new_raw = json.dumps(settings_data, indent=2) + "\n"
    if existing_raw == new_raw:
        messages.append(f"Claude Code: {settings_path} already up to date")
    else:
        if existing_raw is not None:
            shutil.copy2(settings_path, backup_path)
            messages.append(f"Claude Code: backed up {settings_path} to {backup_path}")
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        settings_path.write_text(new_raw, encoding="utf-8")
        messages.append(f"Claude Code: merged PreToolUse hook into {settings_path}")

    return messages


def _install_antigravity(dry_run: bool, env: Optional[Mapping[str, str]]) -> List[str]:
    messages: List[str] = []
    agy_dir = _agy_config_dir(env)
    plugin_dir = agy_dir / "plugins" / "agent-guard"
    plugin_json_path = plugin_dir / "plugin.json"
    hooks_json_path = plugin_dir / "hooks.json"
    runner_path = plugin_dir / "hooks" / "run.py"

    if dry_run:
        messages.append(f"[dry-run] Antigravity: would install native plugin at {plugin_dir}")
        return messages

    (plugin_dir / "hooks").mkdir(parents=True, exist_ok=True)

    plugin_manifest = {"name": "agent-guard"}
    plugin_json_path.write_text(json.dumps(plugin_manifest, indent=2) + "\n", encoding="utf-8")

    hooks_manifest = {
        "agent-guard": {
            "PreToolUse": [
                {
                    "matcher": "run_command",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "python3 -I ./hooks/run.py",
                            "timeout": 15,
                        }
                    ],
                }
            ]
        }
    }
    hooks_json_path.write_text(json.dumps(hooks_manifest, indent=2) + "\n", encoding="utf-8")

    runner_code = _render_python_hook_wrapper(["check", "--harness", "antigravity"], fail_open=True)
    _write_secure_file(runner_path, runner_code, 0o755)
    messages.append(f"Antigravity: installed plugin at {plugin_dir}")
    return messages


def _is_agent_guard_cursor_entry(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    cmd = entry.get("command")
    return isinstance(cmd, str) and (
        "agent-guard-cursor.py" in cmd or ("agent_guard" in cmd and "check" in cmd)
    )


def _install_cursor(dry_run: bool, env: Optional[Mapping[str, str]]) -> List[str]:
    messages: List[str] = []
    cursor_dir = _cursor_config_dir(env)
    hook_script = cursor_dir / "hooks" / "agent-guard-cursor.py"
    hooks_path = cursor_dir / "hooks.json"
    backup_path = cursor_dir / "hooks.json.bak"

    hook_cmd = f"python3 -I {shlex.quote(str(hook_script))}"
    desired_entry: Dict[str, object] = {"command": hook_cmd}

    if dry_run:
        messages.append(f"[dry-run] Grok Build (Cursor): would write wrapper {hook_script}")
        messages.append(f"[dry-run] Grok Build (Cursor): would merge beforeShellExecution hook into {hooks_path}")
        return messages

    hook_script.parent.mkdir(parents=True, exist_ok=True)
    wrapper_code = _render_python_hook_wrapper(["check", "--harness", "grok-build"], fail_open=True)
    _write_secure_file(hook_script, wrapper_code, 0o755)
    messages.append(f"Grok Build (Cursor): installed wrapper {hook_script}")

    existing_raw: Optional[str] = None
    if hooks_path.exists():
        existing_raw = hooks_path.read_text(encoding="utf-8")
        try:
            hooks_data = json.loads(existing_raw) if existing_raw.strip() else {}
        except json.JSONDecodeError as exc:
            raise ValueError(f"Refusing to modify malformed JSON in {hooks_path}: {exc}") from exc
        if not isinstance(hooks_data, dict):
            raise ValueError(f"Expected JSON object at root of {hooks_path}")
    else:
        hooks_data = {}

    if not hooks_data:
        hooks_data = {"version": 1}
    elif "version" not in hooks_data:
        hooks_data["version"] = 1

    hooks_section = hooks_data.get("hooks")
    if hooks_section is None:
        hooks_section = {}
        hooks_data["hooks"] = hooks_section
    elif not isinstance(hooks_section, dict):
        raise ValueError(f"Expected 'hooks' in {hooks_path} to be a JSON object")

    bse_list = hooks_section.get("beforeShellExecution")
    if bse_list is None:
        bse_list = []
        hooks_section["beforeShellExecution"] = bse_list
    elif not isinstance(bse_list, list):
        raise ValueError(f"Expected 'hooks.beforeShellExecution' in {hooks_path} to be a list")

    replaced = False
    new_bse_list: List[object] = []
    for item in bse_list:
        if _is_agent_guard_cursor_entry(item):
            if not replaced:
                new_bse_list.append(desired_entry)
                replaced = True
        else:
            new_bse_list.append(item)
    if not replaced:
        new_bse_list.append(desired_entry)
    hooks_section["beforeShellExecution"] = new_bse_list

    new_raw = json.dumps(hooks_data, indent=2) + "\n"
    if existing_raw == new_raw:
        messages.append(f"Grok Build (Cursor): {hooks_path} already up to date")
    else:
        if existing_raw is not None:
            shutil.copy2(hooks_path, backup_path)
            messages.append(f"Grok Build (Cursor): backed up {hooks_path} to {backup_path}")
        hooks_path.parent.mkdir(parents=True, exist_ok=True)
        hooks_path.write_text(new_raw, encoding="utf-8")
        messages.append(f"Grok Build (Cursor): merged beforeShellExecution hook into {hooks_path}")

    return messages


def _is_agent_guard_codex_group(group: object) -> bool:
    if not isinstance(group, dict):
        return False
    hooks = group.get("hooks")
    if not isinstance(hooks, list):
        return False
    for handler in hooks:
        if not isinstance(handler, dict):
            continue
        cmd = handler.get("command")
        if isinstance(cmd, str) and (
            "agent-guard-codex.py" in cmd or ("agent_guard" in cmd and "check" in cmd)
        ):
            return True
    return False


def _install_codex(dry_run: bool, env: Optional[Mapping[str, str]]) -> List[str]:
    messages: List[str] = []
    codex_dir = _codex_config_dir(env)
    hook_script = codex_dir / "hooks" / "agent-guard-codex.py"
    hooks_path = codex_dir / "hooks.json"
    backup_path = codex_dir / "hooks.json.bak"

    hook_cmd = f"python3 -I {shlex.quote(str(hook_script))}"
    desired_group: Dict[str, object] = {
        "matcher": CODEX_PRETOOLUSE_MATCHER,
        "hooks": [
            {
                "type": "command",
                "command": hook_cmd,
                "timeout": 30,
            }
        ],
    }

    if dry_run:
        messages.append(f"[dry-run] Codex: would write wrapper {hook_script}")
        messages.append(f"[dry-run] Codex: would merge PreToolUse hook into {hooks_path}")
        return messages

    hook_script.parent.mkdir(parents=True, exist_ok=True)
    wrapper_code = _render_python_hook_wrapper(["check", "--harness", "codex"], fail_open=True)
    _write_secure_file(hook_script, wrapper_code, 0o755)
    messages.append(f"Codex: installed wrapper {hook_script}")

    existing_raw: Optional[str] = None
    if hooks_path.exists():
        existing_raw = hooks_path.read_text(encoding="utf-8")
        try:
            hooks_data = json.loads(existing_raw) if existing_raw.strip() else {}
        except json.JSONDecodeError as exc:
            raise ValueError(f"Refusing to modify malformed JSON in {hooks_path}: {exc}") from exc
        if not isinstance(hooks_data, dict):
            raise ValueError(f"Expected JSON object at root of {hooks_path}")
    else:
        hooks_data = {}

    hooks_section = hooks_data.get("hooks")
    if hooks_section is None:
        hooks_section = {}
        hooks_data["hooks"] = hooks_section
    elif not isinstance(hooks_section, dict):
        raise ValueError(f"Expected 'hooks' in {hooks_path} to be a JSON object")

    pre_list = hooks_section.get("PreToolUse")
    if pre_list is None:
        pre_list = []
        hooks_section["PreToolUse"] = pre_list
    elif not isinstance(pre_list, list):
        raise ValueError(f"Expected 'hooks.PreToolUse' in {hooks_path} to be a list")

    replaced = False
    new_pre_list: List[object] = []
    for item in pre_list:
        if _is_agent_guard_codex_group(item):
            if not replaced:
                new_pre_list.append(desired_group)
                replaced = True
        else:
            new_pre_list.append(item)
    if not replaced:
        new_pre_list.append(desired_group)
    hooks_section["PreToolUse"] = new_pre_list

    new_raw = json.dumps(hooks_data, indent=2) + "\n"
    if existing_raw == new_raw:
        messages.append(f"Codex: {hooks_path} already up to date")
    else:
        if existing_raw is not None:
            shutil.copy2(hooks_path, backup_path)
            messages.append(f"Codex: backed up {hooks_path} to {backup_path}")
        hooks_path.parent.mkdir(parents=True, exist_ok=True)
        hooks_path.write_text(new_raw, encoding="utf-8")
        messages.append(f"Codex: merged PreToolUse hook into {hooks_path}")

    return messages


_CHAIN_SCRIPT = """#!/bin/sh
if [ "$(basename "$0")" = "_chain" ]; then
    HOOK_NAME="$1"
    shift
else
    HOOK_NAME="$(basename "$0")"
fi
if [ -z "$HOOK_NAME" ]; then
    exit 0
fi
GIT_COMMON_DIR="$(git rev-parse --git-common-dir 2>/dev/null || git rev-parse --git-dir 2>/dev/null || true)"
if [ -z "$GIT_COMMON_DIR" ]; then
    exit 0
fi
LOCAL_HOOK="$GIT_COMMON_DIR/hooks/$HOOK_NAME"
SELF_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
if [ -x "$LOCAL_HOOK" ]; then
    LOCAL_DIR="$(CDPATH= cd -- "$(dirname -- "$LOCAL_HOOK")" && pwd)"
    if [ "$LOCAL_DIR" != "$SELF_DIR" ]; then
        exec "$LOCAL_HOOK" "$@"
    fi
fi
exit 0
"""

def _render_pre_push_script() -> str:
    py_quoted = shlex.quote(sys.executable or "python3")
    return (
        "#!/bin/sh\n"
        "set -e\n"
        'HOOK_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"\n'
        'TMP_STDIN="$(mktemp "${TMPDIR:-/tmp}/agent-guard-prepush.XXXXXX")"\n'
        "trap 'rm -f \"$TMP_STDIN\"' EXIT INT TERM\n"
        'cat > "$TMP_STDIN"\n'
        f"PYTHON_BIN={py_quoted}\n"
        'if [ ! -x "$PYTHON_BIN" ]; then\n'
        '    PYTHON_BIN="python3"\n'
        "fi\n"
        '"$PYTHON_BIN" -I "$HOOK_DIR/_run_pre_push.py" < "$TMP_STDIN"\n'
        '"$HOOK_DIR/_chain" pre-push "$@" < "$TMP_STDIN"\n'
    )


def _read_global_hooks_path(sub_env: Mapping[str, str]) -> Optional[str]:
    proc = subprocess.run(
        ["git", "config", "--global", "--get", "core.hooksPath"],
        capture_output=True,
        text=True,
        env=sub_env,
        check=False,
    )
    if proc.returncode != 0:
        return None
    val = proc.stdout.strip()
    return val if val else None


def _paths_match(raw_configured: str, target: Path, env: Optional[Mapping[str, str]]) -> bool:
    expanded = raw_configured
    if expanded.startswith("~/"):
        expanded = str(_home_dir(env) / expanded[2:])
    cand = Path(expanded).expanduser()
    try:
        return cand.resolve() == target.resolve()
    except OSError:
        return cand == target


def _install_git(dry_run: bool, env: Optional[Mapping[str, str]]) -> List[str]:
    messages: List[str] = []
    sub_env = _subprocess_env(env)
    hooks_dir = _git_hooks_dir(env)
    current_hooks_path = _read_global_hooks_path(sub_env)

    if current_hooks_path is not None and not _paths_match(current_hooks_path, hooks_dir, env):
        messages.append(
            f"Git: WARNING refused to overwrite global core.hooksPath because it is already set to '{current_hooks_path}'"
        )
        return messages

    if dry_run:
        messages.append(f"[dry-run] Git: would install pre-push and _chain hooks into {hooks_dir}")
        if current_hooks_path is None:
            messages.append(f"[dry-run] Git: would set global core.hooksPath to {hooks_dir}")
        else:
            messages.append(f"[dry-run] Git: global core.hooksPath already points to {hooks_dir}")
        return messages

    hooks_dir.mkdir(parents=True, exist_ok=True)
    _write_secure_file(hooks_dir / "_chain", _CHAIN_SCRIPT, 0o755)
    _write_secure_file(
        hooks_dir / "_run_pre_push.py",
        _render_python_hook_wrapper(["pre-push"], fail_open=False),
        0o755,
    )
    _write_secure_file(hooks_dir / "pre-push", _render_pre_push_script(), 0o755)

    for hook_name in _CLIENT_GIT_HOOKS:
        link_path = hooks_dir / hook_name
        if link_path.is_symlink() or link_path.exists():
            link_path.unlink()
        os.symlink("_chain", link_path)

    if current_hooks_path is None:
        subprocess.run(
            ["git", "config", "--global", "core.hooksPath", str(hooks_dir)],
            env=sub_env,
            check=True,
        )
        messages.append(f"Git: installed global hooks and set core.hooksPath to {hooks_dir}")
    else:
        messages.append(f"Git: updated global hooks in {hooks_dir} (core.hooksPath unchanged)")

    return messages


def _detect_targets(env: Optional[Mapping[str, str]]) -> List[str]:
    detected: List[str] = []
    if _claude_config_dir(env).exists():
        detected.append("claude")
    if _agy_config_dir(env).exists():
        detected.append("antigravity")
    if _cursor_config_dir(env).exists():
        detected.append("grok-build")
    if _codex_config_dir(env).exists():
        detected.append("codex")
    detected.append("git")
    return detected


def install_targets(
    targets: Sequence[str] = (),
    dry_run: bool = False,
    env: Optional[Mapping[str, str]] = None,
) -> List[str]:
    """Install agent-guard hooks into requested or auto-detected targets."""
    if targets:
        selected: List[str] = []
        for raw in targets:
            norm = raw.strip().lower()
            if not norm:
                continue
            norm = _TARGET_ALIASES.get(norm, norm)
            if norm not in SUPPORTED_TARGETS:
                raise ValueError(
                    f"Unsupported install target '{raw}'. Choose from: {', '.join(SUPPORTED_TARGETS)}"
                )
            if norm not in selected:
                selected.append(norm)
    else:
        selected = _detect_targets(env)

    messages: List[str] = []
    cfg_dir = config_dir(env)
    if dry_run:
        messages.append(f"[dry-run] Would ensure config directory and starter files in {cfg_dir}")
    else:
        messages.extend(init_config(env=env, force=False))

    for target in selected:
        if target == "claude":
            messages.extend(_install_claude(dry_run=dry_run, env=env))
        elif target == "antigravity":
            messages.extend(_install_antigravity(dry_run=dry_run, env=env))
        elif target == "grok-build":
            messages.extend(_install_cursor(dry_run=dry_run, env=env))
        elif target == "codex":
            messages.extend(_install_codex(dry_run=dry_run, env=env))
        elif target == "git":
            messages.extend(_install_git(dry_run=dry_run, env=env))

    return messages


def doctor(env: Optional[Mapping[str, str]] = None) -> Tuple[bool, List[str]]:
    """Inspect agent-guard configuration, permissions, hook installations, and live guard evaluation."""
    eff = _effective_env(env)
    sub_env = _subprocess_env(env)
    lines: List[str] = []
    healthy = True

    cfg_dir = config_dir(eff)
    cfg_path = _resolve_config_path(None, eff)
    loaded_cfg = GuardConfig()

    if cfg_dir.is_dir():
        lines.append(f"[OK] Config directory exists: {cfg_dir}")
    else:
        lines.append(f"[WARN] Config directory not initialized: {cfg_dir} (run 'agent-guard init')")

    if cfg_path.is_file():
        try:
            loaded_cfg = load_config(config_path=cfg_path, env=eff)
            lines.append(f"[OK] Configuration valid: {cfg_path}")
        except ValueError as exc:
            healthy = False
            lines.append(f"[FAIL] Configuration error in {cfg_path}: {exc}")
    else:
        lines.append(f"[INFO] No config.json at {cfg_path}; using default guard settings")

    env_bl = eff.get("AGENT_GUARD_BLOCKLIST", "").strip()
    if env_bl:
        bl_path = Path(env_bl).expanduser()
    elif loaded_cfg.blocklist_path and loaded_cfg.blocklist_path.strip():
        bl_path = Path(loaded_cfg.blocklist_path).expanduser()
    else:
        bl_path = cfg_dir / "blocklist.txt"

    if bl_path.is_file():
        mode = stat.S_IMODE(bl_path.stat().st_mode)
        if mode & 0o077:
            lines.append(
                f"[WARN] Blocklist file {bl_path} has mode {oct(mode)} (group/world accessible); recommended 0600"
            )
        else:
            lines.append(f"[OK] Blocklist file permissions secure (0600): {bl_path}")
    else:
        lines.append(f"[INFO] Blocklist file not present at {bl_path}")

    # Claude Code status
    claude_dir = _claude_config_dir(eff)
    if claude_dir.is_dir():
        settings_path = claude_dir / "settings.json"
        wrapper_path = claude_dir / "hooks" / "agent-guard-hook.py"
        hook_installed = False
        if settings_path.is_file():
            try:
                s_data = json.loads(settings_path.read_text(encoding="utf-8"))
                pre = s_data.get("hooks", {}).get("PreToolUse", []) if isinstance(s_data, dict) else []
                hook_installed = isinstance(pre, list) and any(
                    _is_agent_guard_claude_group(item) for item in pre
                )
            except json.JSONDecodeError:
                healthy = False
                lines.append(f"[FAIL] Claude Code settings.json contains invalid JSON: {settings_path}")
        if hook_installed and wrapper_path.is_file():
            lines.append(f"[OK] Claude Code PreToolUse hook installed in {settings_path}")
        elif hook_installed and not wrapper_path.is_file():
            healthy = False
            lines.append(f"[FAIL] Claude Code hook wrapper missing at {wrapper_path}")
        else:
            lines.append(f"[WARN] Claude Code directory found at {claude_dir} without agent-guard hook")
    else:
        lines.append(f"[INFO] Claude Code directory not present ({claude_dir})")

    # Antigravity status
    agy_dir = _agy_config_dir(eff)
    if agy_dir.is_dir():
        plugin_dir = agy_dir / "plugins" / "agent-guard"
        p_json = plugin_dir / "plugin.json"
        h_json = plugin_dir / "hooks.json"
        runner = plugin_dir / "hooks" / "run.py"
        if p_json.is_file() and h_json.is_file() and runner.is_file():
            lines.append(f"[OK] Antigravity plugin installed at {plugin_dir}")
        elif plugin_dir.exists():
            healthy = False
            lines.append(f"[FAIL] Antigravity plugin incomplete at {plugin_dir}")
        else:
            lines.append(f"[WARN] Antigravity config found at {agy_dir} without agent-guard plugin")
    else:
        lines.append(f"[INFO] Antigravity config directory not present ({agy_dir})")

    # Cursor status
    cursor_dir = _cursor_config_dir(eff)
    if cursor_dir.is_dir():
        cursor_hooks_path = cursor_dir / "hooks.json"
        cursor_wrapper = cursor_dir / "hooks" / "agent-guard-cursor.py"
        cursor_hook_installed = False
        cursor_json_ok = True
        if cursor_hooks_path.is_file():
            try:
                c_data = json.loads(cursor_hooks_path.read_text(encoding="utf-8"))
                c_hooks = c_data.get("hooks", {}) if isinstance(c_data, dict) else {}
                bse = c_hooks.get("beforeShellExecution", []) if isinstance(c_hooks, dict) else []
                cursor_hook_installed = isinstance(bse, list) and any(
                    _is_agent_guard_cursor_entry(item) for item in bse
                )
            except json.JSONDecodeError:
                cursor_json_ok = False
                healthy = False
                lines.append(f"[FAIL] Grok Build (Cursor) hooks.json contains invalid JSON: {cursor_hooks_path}")
        if cursor_hook_installed and cursor_wrapper.is_file():
            lines.append(f"[OK] Grok Build (Cursor) beforeShellExecution hook installed in {cursor_hooks_path}")
        elif cursor_hook_installed and not cursor_wrapper.is_file():
            healthy = False
            lines.append(f"[FAIL] Grok Build (Cursor) hook wrapper missing at {cursor_wrapper}")
        elif cursor_json_ok:
            lines.append(f"[WARN] Grok Build (Cursor) directory found at {cursor_dir} without agent-guard hook")
    else:
        lines.append(f"[INFO] Grok Build (Cursor) directory not present ({cursor_dir})")

    # Codex status
    codex_dir = _codex_config_dir(eff)
    if codex_dir.is_dir():
        codex_hooks_path = codex_dir / "hooks.json"
        codex_wrapper = codex_dir / "hooks" / "agent-guard-codex.py"
        codex_hook_installed = False
        codex_json_ok = True
        if codex_hooks_path.is_file():
            try:
                x_data = json.loads(codex_hooks_path.read_text(encoding="utf-8"))
                x_hooks = x_data.get("hooks", {}) if isinstance(x_data, dict) else {}
                x_pre = x_hooks.get("PreToolUse", []) if isinstance(x_hooks, dict) else []
                codex_hook_installed = isinstance(x_pre, list) and any(
                    _is_agent_guard_codex_group(item) for item in x_pre
                )
            except json.JSONDecodeError:
                codex_json_ok = False
                healthy = False
                lines.append(f"[FAIL] Codex hooks.json contains invalid JSON: {codex_hooks_path}")
        if codex_hook_installed and codex_wrapper.is_file():
            lines.append(f"[OK] Codex PreToolUse hook installed in {codex_hooks_path}")
        elif codex_hook_installed and not codex_wrapper.is_file():
            healthy = False
            lines.append(f"[FAIL] Codex hook wrapper missing at {codex_wrapper}")
        elif codex_json_ok:
            lines.append(f"[WARN] Codex directory found at {codex_dir} without agent-guard hook")
    else:
        lines.append(f"[INFO] Codex directory not present ({codex_dir})")

    # Global git hooks status
    hooks_dir = _git_hooks_dir(eff)
    configured_hooks = _read_global_hooks_path(sub_env)
    if configured_hooks is None:
        lines.append("[WARN] Global git core.hooksPath is not configured")
    elif _paths_match(configured_hooks, hooks_dir, eff):
        pre_push = hooks_dir / "pre-push"
        chain = hooks_dir / "_chain"
        if pre_push.is_file() and os.access(pre_push, os.X_OK) and chain.is_file() and os.access(chain, os.X_OK):
            lines.append(f"[OK] Global git pre-push and _chain hooks active at {hooks_dir}")
        else:
            healthy = False
            lines.append(f"[FAIL] Global git hooks missing or not executable in {hooks_dir}")
    else:
        lines.append(f"[WARN] Global git core.hooksPath points to third-party directory: {configured_hooks}")

    # Live self-test
    probe = ToolInvocation(
        harness="doctor",
        tool_name="Bash",
        command="gh repo create probe --public",
    )
    probe_res = evaluate(probe, GuardConfig(block_public_repos=True), env=eff)
    if probe_res.decision == Decision.DENY:
        lines.append("[OK] Self-test passed ('gh repo create probe --public' -> DENY)")
    else:
        healthy = False
        lines.append(f"[FAIL] Self-test expected DENY, got {probe_res.decision.value}")

    return healthy, lines
