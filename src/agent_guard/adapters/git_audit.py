"""Git repository full-history auditor and pre-push commit scanner."""
import os
from pathlib import Path
import re
import subprocess
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple

from agent_guard.config import _parse_term_lines, load_blocklist
from agent_guard.guards.sensitive_terms import Finding, MAX_SCAN_FILE_BYTES, scan_text
from agent_guard.types import GuardConfig

_ZERO_SHA_RE = re.compile(r"^0{40,64}$")
_COMMIT_BATCH_SIZE = 200


def _subprocess_env(env: Optional[Mapping[str, str]]) -> Dict[str, str]:
    merged = dict(os.environ)
    if env is not None:
        merged.update(env)
        if "HOME" in env and "XDG_CONFIG_HOME" not in env:
            merged["XDG_CONFIG_HOME"] = str(Path(env["HOME"]).expanduser() / ".config")
    return merged


def _is_zero_sha(sha: str) -> bool:
    return bool(_ZERO_SHA_RE.match(sha.strip()))


def _verify_git_repo(repo_path: str, sub_env: Mapping[str, str]) -> str:
    resolved = str(Path(repo_path).expanduser())
    try:
        proc = subprocess.run(
            ["git", "-C", resolved, "rev-parse", "--git-dir"],
            capture_output=True,
            text=True,
            env=sub_env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"Unable to invoke git for {resolved}: {exc}") from exc
    if proc.returncode != 0:
        raise ValueError(f"Not a git repository: {resolved}")
    return resolved


def _load_repo_allowed_terms(repo_path: str, sub_env: Mapping[str, str]) -> List[str]:
    try:
        proc = subprocess.run(
            ["git", "-C", repo_path, "config", "--get-all", "agent-guard.allowTerms"],
            capture_output=True,
            text=True,
            env=sub_env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0 or not proc.stdout:
        return []
    return _parse_term_lines(proc.stdout, split_commas=True)


def _unquote_git_path(raw_path: str) -> str:
    text = raw_path.strip()
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        inner = text[1:-1]
        try:
            return inner.encode("latin-1").decode("unicode_escape").encode("latin-1").decode("utf-8", errors="replace")
        except Exception:
            return inner
    return text


def _path_contains_secret(path_str: str, config: GuardConfig) -> bool:
    if not path_str:
        return False
    return bool(
        scan_text(
            path_str,
            blocklist=(),
            allowed_terms=(),
            extra_secret_patterns=config.extra_secret_patterns,
            scan_secrets=True,
            scan_blocklist=False,
            location="path:<redacted>",
        )
    )


def _scan_path_entry(
    path_str: str,
    blocklist: Sequence[str],
    allowed_terms: Sequence[str],
    config: GuardConfig,
    findings: List[Finding],
    secret_paths: Set[str],
) -> None:
    raw_hits = scan_text(
        path_str,
        blocklist=blocklist,
        allowed_terms=allowed_terms,
        extra_secret_patterns=config.extra_secret_patterns,
        scan_secrets=config.scan_secrets,
        scan_blocklist=config.scan_blocklist,
        location=f"path:{path_str}",
    )
    if not raw_hits:
        return
    has_secret = any(h.kind == "secret" for h in raw_hits) or _path_contains_secret(path_str, config)
    if has_secret:
        secret_paths.add(path_str)
        for hit in raw_hits:
            findings.append(
                Finding(
                    kind=hit.kind,
                    rule_id=hit.rule_id,
                    location="path:<redacted>",
                    line=hit.line,
                )
            )
    else:
        findings.extend(raw_hits)


def _dedupe_findings(findings: Sequence[Finding]) -> List[Finding]:
    unique: List[Finding] = []
    seen: Set[Tuple[str, str, str, int]] = set()
    for item in findings:
        key = (item.kind, item.rule_id, item.location, item.line)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def _scan_commit_messages_raw(
    raw_log: str,
    blocklist: Sequence[str],
    allowed_terms: Sequence[str],
    config: GuardConfig,
    findings: List[Finding],
) -> None:
    for record in raw_log.split("\x1e"):
        if not record or "\x1f" not in record:
            continue
        sha_raw, message = record.split("\x1f", 1)
        sha = sha_raw.strip()
        if not sha or not message:
            continue
        findings.extend(
            scan_text(
                message,
                blocklist=blocklist,
                allowed_terms=allowed_terms,
                extra_secret_patterns=config.extra_secret_patterns,
                scan_secrets=config.scan_secrets,
                scan_blocklist=config.scan_blocklist,
                location=f"commit:{sha[:12]}:message",
            )
        )


def _scan_blobs(
    repo_path: str,
    blob_paths: Sequence[Tuple[str, str]],
    blocklist: Sequence[str],
    allowed_terms: Sequence[str],
    config: GuardConfig,
    sub_env: Mapping[str, str],
    findings: List[Finding],
    warnings: List[str],
    secret_paths: Optional[Set[str]] = None,
) -> None:
    if not blob_paths:
        return

    path_map: Dict[str, str] = {}
    ordered_oids: List[str] = []
    for oid, path_hint in blob_paths:
        if not oid or _is_zero_sha(oid):
            continue
        if oid not in path_map:
            path_map[oid] = path_hint
            ordered_oids.append(oid)
        elif not path_map[oid] and path_hint:
            path_map[oid] = path_hint

    if not ordered_oids:
        return

    check_input = ("\n".join(ordered_oids) + "\n").encode("ascii")
    check_proc = subprocess.run(
        [
            "git",
            "-C",
            repo_path,
            "cat-file",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
        ],
        input=check_input,
        capture_output=True,
        env=sub_env,
        check=True,
    )

    scannable_oids: List[str] = []
    skipped_large = 0
    for raw_line in check_proc.stdout.decode("ascii", errors="replace").splitlines():
        parts = raw_line.split()
        if len(parts) != 3:
            continue
        oid, obj_type, size_str = parts
        if obj_type != "blob":
            continue
        try:
            size = int(size_str)
        except ValueError:
            continue
        if size > MAX_SCAN_FILE_BYTES:
            skipped_large += 1
            continue
        scannable_oids.append(oid)

    skipped_binary = 0
    for start in range(0, len(scannable_oids), _COMMIT_BATCH_SIZE):
        chunk = scannable_oids[start : start + _COMMIT_BATCH_SIZE]
        batch_in = ("\n".join(chunk) + "\n").encode("ascii")
        batch_proc = subprocess.run(
            ["git", "-C", repo_path, "cat-file", "--batch"],
            input=batch_in,
            capture_output=True,
            env=sub_env,
            check=True,
        )
        out = batch_proc.stdout
        pos = 0
        total = len(out)
        while pos < total:
            nl = out.find(b"\n", pos)
            if nl == -1:
                break
            header = out[pos:nl].decode("ascii", errors="replace")
            pos = nl + 1
            h_parts = header.split()
            if len(h_parts) < 3 or h_parts[1] == "missing":
                continue
            oid = h_parts[0]
            try:
                size = int(h_parts[2])
            except ValueError:
                break
            raw_bytes = out[pos : pos + size]
            pos += size + 1

            if b"\x00" in raw_bytes:
                skipped_binary += 1
                continue

            content = raw_bytes.decode("utf-8", errors="replace")
            hint = path_map.get(oid, "")
            if hint and ((secret_paths is not None and hint in secret_paths) or _path_contains_secret(hint, config)):
                safe_hint = "<redacted>"
            else:
                safe_hint = hint
            loc = f"blob:{oid[:12]}:{safe_hint}" if safe_hint else f"blob:{oid[:12]}"
            findings.extend(
                scan_text(
                    content,
                    blocklist=blocklist,
                    allowed_terms=allowed_terms,
                    extra_secret_patterns=config.extra_secret_patterns,
                    scan_secrets=config.scan_secrets,
                    scan_blocklist=config.scan_blocklist,
                    location=loc,
                )
            )

    if skipped_binary > 0:
        warnings.append(f"Skipped {skipped_binary} binary blob(s) containing null bytes")
    if skipped_large > 0:
        warnings.append(f"Skipped {skipped_large} blob(s) larger than 2 MB")


def audit_repo(
    repo_path: str,
    config: GuardConfig,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[List[Finding], int, List[str]]:
    """Audit every reachable commit, path, and unique blob across all refs in a git repository."""
    sub_env = _subprocess_env(env)
    resolved_repo = _verify_git_repo(repo_path, sub_env)

    rev_proc = subprocess.run(
        ["git", "-C", resolved_repo, "rev-list", "--all"],
        capture_output=True,
        text=True,
        env=sub_env,
        check=True,
    )
    commits = [line.strip() for line in rev_proc.stdout.splitlines() if line.strip()]
    commits_scanned = len(commits)
    if commits_scanned == 0 or (not config.scan_secrets and not config.scan_blocklist):
        return [], commits_scanned, []

    warnings: List[str] = []
    blocklist: List[str] = []
    allowed_terms: List[str] = []
    if config.scan_blocklist:
        blocklist, bl_warn = load_blocklist(config, env=env)
        if bl_warn:
            warnings.append(bl_warn)
        if blocklist:
            allowed_terms = _load_repo_allowed_terms(resolved_repo, sub_env)

    findings: List[Finding] = []

    msg_proc = subprocess.run(
        ["git", "-C", resolved_repo, "log", "--all", "--format=%x1e%H%x1f%B"],
        capture_output=True,
        text=True,
        errors="replace",
        env=sub_env,
        check=True,
    )
    _scan_commit_messages_raw(msg_proc.stdout, blocklist, allowed_terms, config, findings)

    paths_proc = subprocess.run(
        ["git", "-C", resolved_repo, "log", "--all", "-z", "--root", "-m", "--name-only", "--format="],
        capture_output=True,
        env=sub_env,
        check=True,
    )
    seen_paths: Set[str] = set()
    secret_paths: Set[str] = set()
    for raw_chunk in paths_proc.stdout.split(b"\x00"):
        path_str = raw_chunk.decode("utf-8", errors="replace").lstrip("\r\n").strip()
        if not path_str or path_str in seen_paths:
            continue
        seen_paths.add(path_str)
        _scan_path_entry(path_str, blocklist, allowed_terms, config, findings, secret_paths)

    obj_proc = subprocess.run(
        ["git", "-C", resolved_repo, "rev-list", "--objects", "--all"],
        capture_output=True,
        text=True,
        errors="replace",
        env=sub_env,
        check=True,
    )
    blob_candidates: List[Tuple[str, str]] = []
    for raw_line in obj_proc.stdout.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        parts = stripped.split(" ", 1)
        oid = parts[0]
        path_hint = parts[1].strip() if len(parts) > 1 else ""
        blob_candidates.append((oid, path_hint))

    _scan_blobs(
        resolved_repo,
        blob_candidates,
        blocklist,
        allowed_terms,
        config,
        sub_env,
        findings,
        warnings,
        secret_paths=secret_paths,
    )

    return _dedupe_findings(findings), commits_scanned, warnings


def _commit_exists(repo_path: str, sha: str, sub_env: Mapping[str, str]) -> bool:
    proc = subprocess.run(
        ["git", "-C", repo_path, "cat-file", "-e", f"{sha}^{{commit}}"],
        capture_output=True,
        env=sub_env,
        check=False,
    )
    return proc.returncode == 0


def scan_push_stdin(
    repo_path: str,
    stdin_lines: Sequence[str],
    config: GuardConfig,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[List[Finding], List[str]]:
    """Scan commits queued for git push via pre-push hook stdin ref lines."""
    sub_env = _subprocess_env(env)
    resolved_repo = _verify_git_repo(repo_path, sub_env)
    if not config.scan_secrets and not config.scan_blocklist:
        return [], []

    warnings: List[str] = []
    new_commits: List[str] = []
    seen_commits: Set[str] = set()

    for raw_line in stdin_lines:
        stripped = raw_line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) != 4:
            warnings.append(f"Skipping malformed pre-push ref line: {stripped}")
            continue
        _local_ref, local_sha, _remote_ref, remote_sha = parts

        if _is_zero_sha(local_sha):
            continue

        if not _is_zero_sha(remote_sha) and _commit_exists(resolved_repo, remote_sha, sub_env):
            rev_args = ["git", "-C", resolved_repo, "rev-list", f"{remote_sha}..{local_sha}"]
        else:
            rev_args = ["git", "-C", resolved_repo, "rev-list", local_sha, "--not", "--remotes"]

        rev_proc = subprocess.run(
            rev_args,
            capture_output=True,
            text=True,
            env=sub_env,
            check=True,
        )
        for sha_line in rev_proc.stdout.splitlines():
            sha = sha_line.strip()
            if sha and sha not in seen_commits:
                seen_commits.add(sha)
                new_commits.append(sha)

    if not new_commits:
        return [], warnings

    blocklist: List[str] = []
    allowed_terms: List[str] = []
    if config.scan_blocklist:
        blocklist, bl_warn = load_blocklist(config, env=env)
        if bl_warn:
            warnings.append(bl_warn)
        if blocklist:
            allowed_terms = _load_repo_allowed_terms(resolved_repo, sub_env)

    findings: List[Finding] = []
    seen_paths: Set[str] = set()
    secret_paths: Set[str] = set()
    blob_candidates: List[Tuple[str, str]] = []

    for start in range(0, len(new_commits), _COMMIT_BATCH_SIZE):
        chunk = new_commits[start : start + _COMMIT_BATCH_SIZE]

        msg_proc = subprocess.run(
            ["git", "-C", resolved_repo, "show", "-s", "--format=%x1e%H%x1f%B", *chunk],
            capture_output=True,
            text=True,
            errors="replace",
            env=sub_env,
            check=True,
        )
        _scan_commit_messages_raw(msg_proc.stdout, blocklist, allowed_terms, config, findings)

        diff_proc = subprocess.run(
            [
                "git",
                "-C",
                resolved_repo,
                "log",
                "--no-walk",
                "--raw",
                "--root",
                "-c",
                "--no-abbrev",
                "--format=%x1e%H",
                *chunk,
            ],
            capture_output=True,
            text=True,
            errors="replace",
            env=sub_env,
            check=True,
        )
        for line in diff_proc.stdout.splitlines():
            if not line.startswith(":") or "\t" not in line:
                continue
            meta_part, raw_paths_part = line.split("\t", 1)
            tokens = meta_part.lstrip(":").split()
            if len(tokens) < 5:
                continue
            status = tokens[-1]
            new_oid = tokens[-2]
            n_modes = (len(tokens) - 1) // 2
            new_mode = tokens[n_modes - 1]

            path_segments = [_unquote_git_path(seg) for seg in raw_paths_part.split("\t") if seg.strip()]
            if not path_segments:
                continue
            target_path = path_segments[-1]

            for seg in path_segments:
                if seg not in seen_paths:
                    seen_paths.add(seg)
                    _scan_path_entry(seg, blocklist, allowed_terms, config, findings, secret_paths)

            if not status.startswith("D") and new_mode != "160000" and not _is_zero_sha(new_oid):
                blob_candidates.append((new_oid, target_path))

    _scan_blobs(
        resolved_repo,
        blob_candidates,
        blocklist,
        allowed_terms,
        config,
        sub_env,
        findings,
        warnings,
        secret_paths=secret_paths,
    )

    return _dedupe_findings(findings), warnings
