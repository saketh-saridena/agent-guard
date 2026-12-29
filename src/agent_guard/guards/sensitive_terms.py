"""Secret scanner, blocklist matcher, and outward sensitive-terms guard."""
from dataclasses import dataclass
import html
import os
from pathlib import Path
import re
from typing import List, Mapping, Optional, Pattern, Sequence, Set, Tuple

from agent_guard.config import load_allowed_terms, load_blocklist
from agent_guard.shell_parser import (
    ParsedCommand,
    extract_commands,
    extract_heredocs,
    extract_input_redirections,
)
from agent_guard.types import GuardConfig, GuardResult, ToolInvocation

GUARD_NAME = "sensitive_terms"
MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024

BUILTIN_SECRET_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("aws-access-key", r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])"),
    ("github-token", r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9_]{36,}(?![A-Za-z0-9_])"),
    ("github-fine-grained-token", r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,}(?![A-Za-z0-9_])"),
    ("anthropic-api-key", r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ("openai-api-key", r"(?<![A-Za-z0-9_-])sk-proj-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ("slack-token", r"(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])"),
    ("private-key-header", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("stripe-live-key", r"(?<![A-Za-z0-9_])sk_live_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
)

_GH_GLOBAL_VALUE_FLAGS = frozenset({"-R", "--repo", "--hostname"})
_GIST_CREATE_VALUE_FLAGS = frozenset({"-d", "--desc", "-f", "--filename"})
_GIST_EDIT_VALUE_FLAGS = frozenset({"-d", "--desc", "-f", "--filename", "-r", "--remove"})
_PIPE_READER_CMDS = frozenset({"cat", "head", "tail", "bat"})
_PIPE_READER_VALUE_FLAGS = frozenset({"-n", "-c", "--lines", "--bytes"})


@dataclass(frozen=True)
class Finding:
    kind: str
    rule_id: str
    location: str
    line: int


def _normalize_term_key(term: str) -> str:
    tokens = [tok for tok in re.split(r"[\s_-]+", term.strip().lower()) if tok]
    if tokens:
        return " ".join(tokens)
    return term.strip().lower()


def _compile_blocklist_regex(term: str) -> Optional[Pattern[str]]:
    stripped = term.strip()
    if not stripped:
        return None
    words = [w for w in re.split(r"[\s_-]+", stripped) if w]
    if not words:
        return None
    body = r"[\s_-]*".join(re.escape(w) for w in words)
    prefix = r"(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z]))" if stripped[0].isalnum() else ""
    suffix = r"(?:(?![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z]))" if stripped[-1].isalnum() else ""
    return re.compile(f"{prefix}(?i:{body}){suffix}")


def _decode_preserving_lines(text: str) -> str:
    if "&" not in text:
        return text
    decoded_lines: List[str] = []
    for raw_line in text.split("\n"):
        unescaped = html.unescape(raw_line)
        unescaped = unescaped.replace("\r", " ").replace("\n", " ").replace("\xa0", " ")
        decoded_lines.append(unescaped)
    return "\n".join(decoded_lines)


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def scan_text(
    text: str,
    blocklist: Sequence[str],
    allowed_terms: Sequence[str] = (),
    extra_secret_patterns: Sequence[Tuple[str, str]] = (),
    scan_secrets: bool = True,
    scan_blocklist: bool = True,
    location: str = "input",
) -> List[Finding]:
    """Scan text for high-precision secret patterns and blocklist terms.

    Never records raw secret values in returned Finding objects.
    """
    if not text or (not scan_secrets and not scan_blocklist):
        return []

    findings: List[Finding] = []
    seen: Set[Tuple[str, str, str, int]] = set()
    decoded_text = _decode_preserving_lines(text)
    variants = [text] if decoded_text == text else [text, decoded_text]

    if scan_secrets:
        all_secret_patterns = list(BUILTIN_SECRET_PATTERNS) + list(extra_secret_patterns)
        compiled_secrets: List[Tuple[str, Pattern[str]]] = []
        for rule_id, raw_pat in all_secret_patterns:
            try:
                compiled_secrets.append((rule_id, re.compile(raw_pat)))
            except re.error:
                continue

        for candidate_text in variants:
            for rule_id, regex in compiled_secrets:
                for match in regex.finditer(candidate_text):
                    line_no = _line_number_at(candidate_text, match.start())
                    key = ("secret", rule_id, location, line_no)
                    if key not in seen:
                        seen.add(key)
                        findings.append(
                            Finding(kind="secret", rule_id=rule_id, location=location, line=line_no)
                        )

    if scan_blocklist and blocklist:
        allowed_keys = {_normalize_term_key(t) for t in allowed_terms if t and t.strip()}
        active_terms = [
            t.strip()
            for t in blocklist
            if t and t.strip() and _normalize_term_key(t) not in allowed_keys
        ]
        compiled_terms: List[Tuple[str, Pattern[str]]] = []
        for term_label in active_terms:
            compiled = _compile_blocklist_regex(term_label)
            if compiled is not None:
                compiled_terms.append((term_label, compiled))

        for term_label, regex in compiled_terms:
            for match in regex.finditer(decoded_text):
                line_no = _line_number_at(decoded_text, match.start())
                key = ("blocklist", term_label, location, line_no)
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        Finding(kind="blocklist", rule_id=term_label, location=location, line=line_no)
                    )

    findings.sort(key=lambda f: (f.line, 0 if f.kind == "secret" else 1, f.rule_id))
    return findings


def _resolve_file_path(raw_path: str, cwd: str) -> Path:
    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute() and cwd:
        candidate = Path(cwd).expanduser() / candidate
    return candidate


def _scan_file(
    raw_path: str,
    cwd: str,
    blocklist: Sequence[str],
    allowed_terms: Sequence[str],
    config: GuardConfig,
    findings: List[Finding],
    ask_notes: List[str],
    warnings: List[str],
) -> None:
    resolved = _resolve_file_path(raw_path, cwd)
    try:
        if not resolved.exists() or not resolved.is_file():
            ask_notes.append(f"referenced outward file is missing or unreadable: {raw_path}")
            return
        size = resolved.stat().st_size
        with resolved.open("rb") as fh:
            raw_bytes = fh.read(MAX_SCAN_FILE_BYTES)
        if size > MAX_SCAN_FILE_BYTES:
            warnings.append(f"Truncated sensitive-terms scan at 2 MB for {raw_path}")
    except OSError:
        ask_notes.append(f"referenced outward file is missing or unreadable: {raw_path}")
        return

    content = raw_bytes.decode("utf-8", errors="replace")
    findings.extend(
        scan_text(
            content,
            blocklist=blocklist,
            allowed_terms=allowed_terms,
            extra_secret_patterns=config.extra_secret_patterns,
            scan_secrets=config.scan_secrets,
            scan_blocklist=config.scan_blocklist,
            location=raw_path,
        )
    )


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


def _extract_gist_targets(
    commands: Sequence[ParsedCommand],
    full_script: str,
    cwd: str,
) -> Tuple[bool, List[str]]:
    """Detect gh gist create/edit and return (is_gist_publish, referenced_local_files)."""
    has_gist_publish = False
    files: List[str] = []
    seen_files: Set[str] = set()

    def add_file(path_str: str) -> None:
        if path_str and path_str != "-" and path_str not in seen_files:
            seen_files.add(path_str)
            files.append(path_str)

    gist_indices: List[int] = []
    for idx, cmd in enumerate(commands):
        if not cmd.argv or os.path.basename(cmd.argv[0]) != "gh":
            continue
        subcmd, rest = _split_gh_subcommand(cmd.argv)
        if subcmd != "gist" or not rest:
            continue
        action = rest[0]
        if action not in ("create", "edit"):
            continue

        has_gist_publish = True
        gist_indices.append(idx)
        action_args = rest[1:]

        if action == "create":
            i = 0
            while i < len(action_args):
                tok = action_args[i]
                if tok == "--":
                    for tail in action_args[i + 1 :]:
                        add_file(tail)
                    break
                if tok in _GIST_CREATE_VALUE_FLAGS:
                    i += 2
                    continue
                if tok.startswith(("--desc=", "--filename=")):
                    i += 1
                    continue
                if tok.startswith("-") and tok != "-":
                    i += 1
                    continue
                add_file(tok)
                i += 1

        elif action == "edit":
            positionals: List[str] = []
            i = 0
            while i < len(action_args):
                tok = action_args[i]
                if tok == "--":
                    positionals.extend(action_args[i + 1 :])
                    break
                if tok in ("-a", "--add") and i + 1 < len(action_args):
                    add_file(action_args[i + 1])
                    i += 2
                    continue
                if tok.startswith("--add="):
                    add_file(tok.split("=", 1)[1])
                    i += 1
                    continue
                if tok in _GIST_EDIT_VALUE_FLAGS:
                    i += 2
                    continue
                if tok.startswith(("--desc=", "--filename=", "--remove=")):
                    i += 1
                    continue
                if tok.startswith("-") and tok != "-":
                    i += 1
                    continue
                positionals.append(tok)
                i += 1
            # positionals[0] is the gist ID or URL; optional positionals[1] may exist locally.
            if len(positionals) >= 2 and positionals[1] != "-":
                candidate = _resolve_file_path(positionals[1], cwd)
                if candidate.is_file():
                    add_file(positionals[1])

    if not has_gist_publish:
        return False, []

    for idx, cmd in enumerate(commands):
        if not cmd.argv:
            continue
        prog = os.path.basename(cmd.argv[0])
        if prog in _PIPE_READER_CMDS and any(g_idx > idx for g_idx in gist_indices):
            i = 1
            while i < len(cmd.argv):
                tok = cmd.argv[i]
                if tok == "--":
                    for tail in cmd.argv[i + 1 :]:
                        add_file(tail)
                    break
                if tok in _PIPE_READER_VALUE_FLAGS:
                    i += 2
                    continue
                if tok.startswith(("--lines=", "--bytes=")):
                    i += 1
                    continue
                if tok.startswith("-") and tok != "-":
                    i += 1
                    continue
                add_file(tok)
                i += 1

    for redir_file in extract_input_redirections(full_script):
        add_file(redir_file)

    return True, files


def _format_findings(findings: Sequence[Finding], ask_notes: Sequence[str]) -> str:
    parts: List[str] = []
    seen: Set[str] = set()
    for f in findings:
        if f.kind == "secret":
            msg = f"secret pattern '{f.rule_id}' matched in {f.location} (line {f.line})"
        else:
            msg = f"blocked term '{f.rule_id}' matched in {f.location} (line {f.line})"
        if msg not in seen:
            seen.add(msg)
            parts.append(msg)
    for note in ask_notes:
        if note not in seen:
            seen.add(note)
            parts.append(note)
    return "Sensitive content requires confirmation before outward action: " + "; ".join(parts)


def check_sensitive_terms(
    invocation: ToolInvocation,
    config: GuardConfig,
    env: Optional[Mapping[str, str]] = None,
) -> GuardResult:
    """Inspect outward tool payloads, files, and gh gist commands for secrets or blocked terms."""
    if not config.scan_secrets and not config.scan_blocklist:
        return GuardResult.allow(GUARD_NAME)

    commands: List[ParsedCommand] = []
    is_gist_publish = False
    gist_files: List[str] = []
    if invocation.command and invocation.command.strip():
        commands = extract_commands(invocation.command)
        is_gist_publish, gist_files = _extract_gist_targets(
            commands,
            invocation.command,
            invocation.cwd,
        )

    if not invocation.text_fields and not invocation.file_paths and not is_gist_publish:
        return GuardResult.allow(GUARD_NAME)

    warnings: List[str] = []
    blocklist: List[str] = []
    allowed_terms: List[str] = []
    if config.scan_blocklist:
        blocklist, bl_warning = load_blocklist(config, env=env)
        if bl_warning:
            warnings.append(bl_warning)
        if blocklist:
            allowed_terms = load_allowed_terms(invocation.cwd)

    findings: List[Finding] = []
    ask_notes: List[str] = []

    for field_name, field_val in invocation.text_fields:
        if not field_val:
            continue
        findings.extend(
            scan_text(
                field_val,
                blocklist=blocklist,
                allowed_terms=allowed_terms,
                extra_secret_patterns=config.extra_secret_patterns,
                scan_secrets=config.scan_secrets,
                scan_blocklist=config.scan_blocklist,
                location=field_name or "text",
            )
        )

    for raw_path in invocation.file_paths:
        _scan_file(raw_path, invocation.cwd, blocklist, allowed_terms, config, findings, ask_notes, warnings)

    if is_gist_publish:
        for cmd in commands:
            if cmd.raw:
                findings.extend(
                    scan_text(
                        cmd.raw,
                        blocklist=blocklist,
                        allowed_terms=allowed_terms,
                        extra_secret_patterns=config.extra_secret_patterns,
                        scan_secrets=config.scan_secrets,
                        scan_blocklist=config.scan_blocklist,
                        location="command",
                    )
                )
        for hd_body in extract_heredocs(invocation.command):
            findings.extend(
                scan_text(
                    hd_body,
                    blocklist=blocklist,
                    allowed_terms=allowed_terms,
                    extra_secret_patterns=config.extra_secret_patterns,
                    scan_secrets=config.scan_secrets,
                    scan_blocklist=config.scan_blocklist,
                    location="heredoc",
                )
            )
        for gist_file in gist_files:
            _scan_file(
                gist_file,
                invocation.cwd,
                blocklist,
                allowed_terms,
                config,
                findings,
                ask_notes,
                warnings,
            )

    warnings_tuple = tuple(dict.fromkeys(warnings))
    if findings or ask_notes:
        return GuardResult.ask(
            GUARD_NAME,
            _format_findings(findings, ask_notes),
            warnings=warnings_tuple,
        )
    return GuardResult.allow(GUARD_NAME, warnings=warnings_tuple)
