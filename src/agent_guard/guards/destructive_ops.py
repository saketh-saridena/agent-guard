"""Guard blocking catastrophic filesystem, disk, RCE, and history-rewriting operations."""
import os
import re
from typing import List, Optional, Sequence, Tuple

from agent_guard.guards._pipeline import ALL_SHELL_NAMES, PipelineStage, extract_pipelines
from agent_guard.shell_parser import (
    _find_matching_arith,
    _find_matching_backtick,
    _find_matching_cmd_subst,
    extract_commands,
)
from agent_guard.types import Decision, GuardConfig, GuardResult, ToolInvocation

GUARD_NAME = "destructive_ops"

_DOWNLOADER_CMDS = frozenset({"curl", "wget"})
_RCE_SINK_CMDS = ALL_SHELL_NAMES | frozenset({"eval"})
_PROC_SUBST_SHELL_CMDS = ALL_SHELL_NAMES | frozenset({"source", "."})
_PROTECTED_GIT_BRANCHES = frozenset({"main", "master"})

_TOP_LEVEL_OS_DIRS = frozenset(
    {
        "/etc",
        "/usr",
        "/var",
        "/bin",
        "/sbin",
        "/system",
        "/library",
        "/users",
        "/home",
        "/boot",
        "/dev",
        "/proc",
        "/sys",
        "/root",
    }
)

_SAFE_DEV_TARGETS = frozenset(
    {
        "/dev/null",
        "/dev/stdout",
        "/dev/stderr",
        "/dev/fd/1",
        "/dev/fd/2",
    }
)

_GIT_GLOBAL_VALUE_FLAGS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
)
_GIT_PUSH_VALUE_FLAGS = frozenset({"--repo", "--receive-pack", "--exec", "-o", "--push-option"})
_GIT_RESTORE_VALUE_FLAGS = frozenset({"-s", "--source", "--pathspec-from-file"})
_GIT_CHECKOUT_VALUE_FLAGS = frozenset(
    {"-b", "-B", "--orphan", "--conflict", "--pathspec-from-file"}
)


def _normalize_lexical_segments(
    raw_segments: Sequence[str],
    *,
    clamp_at_root: bool,
) -> Tuple[int, List[str]]:
    stack: List[str] = []
    up_count = 0
    for seg in raw_segments:
        if not seg or seg == ".":
            continue
        if seg == "..":
            if stack:
                stack.pop()
            elif not clamp_at_root:
                up_count += 1
        else:
            stack.append(seg)
    return up_count, stack


def _is_root_target(raw_path: str) -> bool:
    norm = re.sub(r"/+", "/", raw_path.strip())
    if not norm.startswith("/"):
        return False
    body = norm[:-2] if norm.endswith("/*") else norm
    _, stack = _normalize_lexical_segments(body.split("/"), clamp_at_root=True)
    return len(stack) == 0


def _is_catastrophic_rm_target(raw_path: str) -> bool:
    t = raw_path.strip()
    if not t:
        return False

    norm = re.sub(r"/+", "/", t)
    if norm.startswith("/"):
        body = norm[:-2] if norm.endswith("/*") else norm
        _, stack = _normalize_lexical_segments(body.split("/"), clamp_at_root=True)
        if not stack:
            return True
        resolved_abs = "/" + "/".join(stack)
        return resolved_abs.lower() in _TOP_LEVEL_OS_DIRS

    norm_home = norm.replace("${HOME}", "$HOME")
    if norm_home == "$HOME" or norm_home.startswith("$HOME/"):
        norm_home = "~" + norm_home[len("$HOME") :]

    if norm_home == "~" or norm_home.startswith("~/"):
        home_body = norm_home[:-2] if norm_home.endswith("/*") else norm_home
        _, stack = _normalize_lexical_segments(home_body[1:].split("/"), clamp_at_root=False)
        return len(stack) == 0

    rel_body = norm[:-2] if norm.endswith("/*") else norm.rstrip("/")
    up_count, stack = _normalize_lexical_segments(rel_body.split("/"), clamp_at_root=False)
    if up_count > 0 and not stack:
        return True

    return False


def _is_cwd_rm_target(raw_path: str) -> bool:
    t = raw_path.strip()
    if not t:
        return False

    norm = re.sub(r"/+", "/", t)
    if norm == "*":
        return True
    if norm.startswith("/"):
        return False

    norm_home = norm.replace("${HOME}", "$HOME")
    if (
        norm_home == "$HOME"
        or norm_home.startswith("$HOME/")
        or norm_home == "~"
        or norm_home.startswith("~/")
    ):
        return False

    rel_body = norm[:-2] if norm.endswith("/*") else norm.rstrip("/")
    up_count, stack = _normalize_lexical_segments(rel_body.split("/"), clamp_at_root=False)
    return up_count == 0 and not stack


def _check_rm(argv: Tuple[str, ...]) -> Optional[Tuple[Decision, str]]:
    is_recursive = False
    no_preserve_root = False
    targets: List[str] = []
    after_double_dash = False

    for tok in argv[1:]:
        if after_double_dash:
            targets.append(tok)
            continue
        if tok == "--":
            after_double_dash = True
            continue
        if tok == "--no-preserve-root" or tok.startswith("--no-preserve-root="):
            no_preserve_root = True
            continue
        if tok.startswith("--"):
            if tok == "--recursive":
                is_recursive = True
            continue
        if tok.startswith("-") and len(tok) > 1:
            short = tok[1:]
            if "r" in short or "R" in short:
                is_recursive = True
            continue
        targets.append(tok)

    if no_preserve_root:
        return (
            Decision.DENY,
            "Blocked 'rm --no-preserve-root'; root filesystem deletion is prohibited.",
        )

    if not is_recursive:
        return None

    cwd_target: Optional[str] = None
    for target in targets:
        if _is_catastrophic_rm_target(target):
            return (
                Decision.DENY,
                f"Blocked recursive 'rm' targeting catastrophic path '{target}'.",
            )
        if cwd_target is None and _is_cwd_rm_target(target):
            cwd_target = target

    if cwd_target is not None:
        return (
            Decision.ASK,
            f"Recursive 'rm' targeting current directory '{cwd_target}' requires confirmation.",
        )
    return None


def _check_chmod_or_chown(prog: str, argv: Tuple[str, ...]) -> Optional[Tuple[Decision, str]]:
    is_recursive = False
    has_reference = False
    non_flags: List[str] = []
    after_double_dash = False

    for tok in argv[1:]:
        if after_double_dash:
            non_flags.append(tok)
            continue
        if tok == "--":
            after_double_dash = True
            continue
        if tok == "--recursive":
            is_recursive = True
            continue
        if tok.startswith("--reference="):
            has_reference = True
            continue
        if tok.startswith("--"):
            continue
        if tok.startswith("-") and len(tok) > 1:
            short = tok[1:]
            if "R" in short and all(ch in "RfvchHLPP" for ch in short):
                is_recursive = True
                continue
            if prog == "chmod" and any(ch in "rwxXstugo+-=" for ch in short) and "R" not in short:
                non_flags.append(tok)
                continue
            if "R" in short:
                is_recursive = True
            continue
        non_flags.append(tok)

    if not is_recursive or not non_flags:
        return None

    targets = non_flags if has_reference else non_flags[1:]
    for target in targets:
        if _is_root_target(target):
            return (
                Decision.DENY,
                f"Blocked recursive '{prog}' targeting root path '{target}'.",
            )
    return None


def _check_dd(argv: Tuple[str, ...]) -> Optional[Tuple[Decision, str]]:
    for tok in argv[1:]:
        if tok.startswith("of=") or tok.lower().startswith("of="):
            raw_dest = tok.split("=", 1)[1].strip()
            norm_dest = re.sub(r"/+", "/", raw_dest)
            if (norm_dest == "/dev" or norm_dest.startswith("/dev/")) and norm_dest not in _SAFE_DEV_TARGETS:
                return (
                    Decision.DENY,
                    f"Blocked 'dd' writing directly to device '{raw_dest}'.",
                )
    return None


def _split_git_subcommand(argv: Tuple[str, ...]) -> Tuple[Optional[str], List[str]]:
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok in _GIT_GLOBAL_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith(("--git-dir=", "--work-tree=", "--namespace=", "--super-prefix=", "--config-env=")):
            i += 1
            continue
        if (tok.startswith("-C") or tok.startswith("-c")) and len(tok) > 2:
            i += 1
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        return tok, list(argv[i + 1 :])
    return None, []


def _parse_refspec_branch(refspec: str) -> Tuple[bool, str]:
    is_plus = refspec.startswith("+")
    clean = refspec[1:] if is_plus else refspec
    if ":" in clean:
        src, dst = clean.split(":", 1)
        branch = dst if dst else src
    else:
        branch = clean
    if branch.startswith("refs/heads/"):
        branch = branch[len("refs/heads/") :]
    return is_plus, branch


def _check_git_push(args: List[str]) -> Optional[Tuple[Decision, str]]:
    has_hard_force = False
    has_force_with_lease = False
    positionals: List[str] = []
    after_double_dash = False

    i = 0
    while i < len(args):
        tok = args[i]
        if after_double_dash:
            positionals.append(tok)
            i += 1
            continue
        if tok == "--":
            after_double_dash = True
            i += 1
            continue
        if tok in _GIT_PUSH_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith(("--repo=", "--receive-pack=", "--exec=", "--push-option=")):
            i += 1
            continue
        if tok == "--force":
            has_hard_force = True
            i += 1
            continue
        if tok == "--no-force":
            has_hard_force = False
            has_force_with_lease = False
            i += 1
            continue
        if tok == "--force-with-lease" or tok.startswith("--force-with-lease="):
            has_force_with_lease = True
            i += 1
            continue
        if tok == "--no-force-with-lease":
            has_force_with_lease = False
            i += 1
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            short = tok[1:]
            if "o" in short and short.index("o") == len(short) - 1:
                if "f" in short:
                    has_hard_force = True
                i += 2
                continue
            if "f" in short:
                has_hard_force = True
            i += 1
            continue
        positionals.append(tok)
        i += 1

    if len(positionals) == 1 and positionals[0].startswith("+"):
        refspecs = positionals
    elif len(positionals) >= 2:
        refspecs = positionals[1:]
    else:
        refspecs = []

    any_plus = False
    plus_protected_branch: Optional[str] = None
    targeted_protected_branch: Optional[str] = None

    for ref in refspecs:
        is_plus, branch = _parse_refspec_branch(ref)
        if is_plus:
            any_plus = True
            if branch in _PROTECTED_GIT_BRANCHES and plus_protected_branch is None:
                plus_protected_branch = branch
        if branch in _PROTECTED_GIT_BRANCHES and targeted_protected_branch is None:
            targeted_protected_branch = branch

    if not has_hard_force and not has_force_with_lease and not any_plus:
        return None

    if plus_protected_branch and not has_force_with_lease:
        return (
            Decision.DENY,
            f"Blocked force-push refspec to protected branch '{plus_protected_branch}'.",
        )

    if has_hard_force and targeted_protected_branch:
        return (
            Decision.DENY,
            f"Blocked 'git push --force' directly to protected branch '{targeted_protected_branch}'.",
        )

    return (
        Decision.ASK,
        "Force-push ('git push --force' or '--force-with-lease') rewrites remote history and requires confirmation.",
    )


def _check_git_reset(args: List[str]) -> Optional[Tuple[Decision, str]]:
    for tok in args:
        if tok == "--":
            break
        if tok == "--hard":
            return (
                Decision.ASK,
                "'git reset --hard' discards uncommitted work and requires confirmation.",
            )
    return None


def _check_git_clean(args: List[str]) -> Optional[Tuple[Decision, str]]:
    has_force = False
    has_dir_or_ignored = False
    is_dry_run = False

    for tok in args:
        if tok == "--":
            break
        if tok in ("-n", "--dry-run"):
            is_dry_run = True
            continue
        if tok == "--force":
            has_force = True
            continue
        if tok.startswith("--"):
            continue
        if tok.startswith("-") and len(tok) > 1:
            short = tok[1:]
            if "n" in short:
                is_dry_run = True
            if "f" in short:
                has_force = True
            if "d" in short or "x" in short or "X" in short:
                has_dir_or_ignored = True

    if is_dry_run:
        return None
    if has_force and has_dir_or_ignored:
        return (
            Decision.ASK,
            "'git clean' with force and directory/ignored removal permanently deletes untracked files and requires confirmation.",
        )
    return None


def _is_repo_root_dot(tok: str) -> bool:
    return tok.strip() in (".", "./")


def _check_git_checkout(args: List[str]) -> Optional[Tuple[Decision, str]]:
    before_dash: List[str] = []
    after_dash: List[str] = []
    seen_double_dash = False

    i = 0
    while i < len(args):
        tok = args[i]
        if seen_double_dash:
            after_dash.append(tok)
            i += 1
            continue
        if tok == "--":
            seen_double_dash = True
            i += 1
            continue
        if tok in _GIT_CHECKOUT_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith(("--conflict=", "--pathspec-from-file=")):
            i += 1
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        before_dash.append(tok)
        i += 1

    candidates = after_dash if seen_double_dash else before_dash
    if any(_is_repo_root_dot(c) for c in candidates):
        return (
            Decision.ASK,
            "'git checkout' targeting '.' discards all unstaged changes and requires confirmation.",
        )
    return None


def _check_git_restore(args: List[str]) -> Optional[Tuple[Decision, str]]:
    has_staged = False
    has_worktree = False
    targets: List[str] = []
    after_double_dash = False

    i = 0
    while i < len(args):
        tok = args[i]
        if after_double_dash:
            targets.append(tok)
            i += 1
            continue
        if tok == "--":
            after_double_dash = True
            i += 1
            continue
        if tok in _GIT_RESTORE_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith(("--source=", "--pathspec-from-file=")):
            i += 1
            continue
        if tok == "--staged":
            has_staged = True
            i += 1
            continue
        if tok == "--worktree":
            has_worktree = True
            i += 1
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            short = tok[1:]
            if "s" in short and short.index("s") == len(short) - 1:
                i += 2
                continue
            if "S" in short:
                has_staged = True
            if "W" in short:
                has_worktree = True
            i += 1
            continue
        targets.append(tok)
        i += 1

    if has_staged and not has_worktree:
        return None
    if any(_is_repo_root_dot(t) for t in targets):
        return (
            Decision.ASK,
            "'git restore .' discards all unstaged worktree changes and requires confirmation.",
        )
    return None


def _script_invokes_downloader(script: str) -> Optional[str]:
    for cmd in extract_commands(script):
        if cmd.argv:
            prog = os.path.basename(cmd.argv[0])
            if prog in _DOWNLOADER_CMDS:
                return prog
    return None


def _stage_invokes_downloader(stage: PipelineStage) -> Optional[str]:
    if stage.argv:
        prog = os.path.basename(stage.argv[0])
        if prog in _DOWNLOADER_CMDS:
            return prog
    for sub in stage.subshells:
        dl = _script_invokes_downloader(sub)
        if dl:
            return dl
    return None


def _script_invokes_rce_sink(script: str) -> Optional[str]:
    for sub_pipe in extract_pipelines(script):
        for sub_stage in sub_pipe:
            if sub_stage.argv:
                prog = os.path.basename(sub_stage.argv[0])
                if prog in _RCE_SINK_CMDS:
                    return prog
    for cmd in extract_commands(script):
        if cmd.argv:
            prog = os.path.basename(cmd.argv[0])
            if prog in _RCE_SINK_CMDS:
                return prog
    return None


def _extract_word_cmd_substs(word: str) -> List[str]:
    subs: List[str] = []
    n = len(word)
    i = 0
    while i < n:
        ch = word[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "$" and word[i : i + 3] == "$((":
            _, i, arith_subs = _find_matching_arith(word, i)
            subs.extend(arith_subs)
            continue
        if ch == "$" and i + 1 < n and word[i + 1] == "(":
            inner, i = _find_matching_cmd_subst(word, i)
            subs.append(inner)
            continue
        if ch == "`":
            inner, i = _find_matching_backtick(word, i)
            subs.append(inner)
            continue
        i += 1
    return subs


def _check_pipeline_rce(pipeline: Sequence[PipelineStage]) -> Optional[str]:
    first_downloader: Optional[Tuple[int, str]] = None
    for idx, stage in enumerate(pipeline):
        dl = _stage_invokes_downloader(stage)
        if dl and first_downloader is None:
            first_downloader = (idx, dl)

        if dl and stage.out_proc_substs:
            for opsub in stage.out_proc_substs:
                sink_name = _script_invokes_rce_sink(opsub)
                if sink_name:
                    return (
                        f"Blocked remote code execution via output process substitution ('{dl}' redirected into '>({sink_name})')."
                    )
        elif first_downloader is not None and stage.out_proc_substs:
            for opsub in stage.out_proc_substs:
                sink_name = _script_invokes_rce_sink(opsub)
                if sink_name:
                    return (
                        f"Blocked remote code execution via output process substitution ('{first_downloader[1]}' piped into '>({sink_name})')."
                    )

        # 1. Earlier stage in the same pipeline ran curl/wget and piped into a shell, eval, or subshell sink.
        if first_downloader is not None and first_downloader[0] < idx:
            if stage.argv:
                prog = os.path.basename(stage.argv[0])
                if prog in _RCE_SINK_CMDS:
                    return f"Blocked remote code execution pipeline ('{first_downloader[1]}' piped into '{prog}')."
            for sub in stage.subshells:
                sink_name = _script_invokes_rce_sink(sub)
                if sink_name:
                    return f"Blocked remote code execution pipeline ('{first_downloader[1]}' piped into '{sink_name}')."

        if not stage.argv:
            continue

        raw_cmd = stage.argv[0]
        prog = os.path.basename(raw_cmd)

        # 2. Process substitution feeding curl/wget directly into a shell (e.g. bash <(curl ...)).
        if prog in _PROC_SUBST_SHELL_CMDS and stage.proc_substs:
            for psub in stage.proc_substs:
                dl_name = _script_invokes_downloader(psub)
                if dl_name:
                    return (
                        f"Blocked remote code execution via process substitution ('{prog} <({dl_name} ...)')."
                    )

        # 3. Command substitution executed directly in command position (e.g. sh -c "$(curl ...)" or eval "$(curl ...)").
        trimmed = raw_cmd.strip()
        if trimmed.startswith("$(") or trimmed.startswith("`"):
            for csub in _extract_word_cmd_substs(trimmed):
                dl_name = _script_invokes_downloader(csub)
                if dl_name:
                    return (
                        f"Blocked remote code execution via inline command substitution ('{dl_name}' output executed as shell code)."
                    )

    return None


def _check_single_argv(argv: Tuple[str, ...]) -> Optional[Tuple[Decision, str]]:
    if not argv:
        return None
    prog = os.path.basename(argv[0])

    if prog == "rm":
        return _check_rm(argv)

    if prog == "mkfs" or prog.startswith("mkfs."):
        return (Decision.DENY, f"Blocked filesystem formatting command '{prog}'.")

    if prog == "dd":
        return _check_dd(argv)

    if prog in ("chmod", "chown"):
        return _check_chmod_or_chown(prog, argv)

    if prog == "git":
        subcmd, sub_args = _split_git_subcommand(argv)
        if subcmd == "push":
            return _check_git_push(sub_args)
        if subcmd == "reset":
            return _check_git_reset(sub_args)
        if subcmd == "clean":
            return _check_git_clean(sub_args)
        if subcmd == "checkout":
            return _check_git_checkout(sub_args)
        if subcmd == "restore":
            return _check_git_restore(sub_args)

    return None


def check_destructive_ops(invocation: ToolInvocation, config: GuardConfig) -> GuardResult:
    """Block catastrophic deletions, pipe-to-shell RCE, disk wipes, and forced main pushes."""
    if not config.block_destructive_ops:
        return GuardResult.allow(GUARD_NAME)
    if not invocation.command or not invocation.command.strip():
        return GuardResult.allow(GUARD_NAME)

    pipelines = extract_pipelines(invocation.command)
    commands = extract_commands(invocation.command)

    ask_reasons: List[str] = []

    for pipeline in pipelines:
        rce_reason = _check_pipeline_rce(pipeline)
        if rce_reason:
            return GuardResult.deny(GUARD_NAME, rce_reason)

        for stage in pipeline:
            verdict = _check_single_argv(stage.argv)
            if verdict is not None:
                decision, reason = verdict
                if decision == Decision.DENY:
                    return GuardResult.deny(GUARD_NAME, reason)
                if decision == Decision.ASK and reason not in ask_reasons:
                    ask_reasons.append(reason)

    for cmd in commands:
        verdict = _check_single_argv(cmd.argv)
        if verdict is not None:
            decision, reason = verdict
            if decision == Decision.DENY:
                return GuardResult.deny(GUARD_NAME, reason)
            if decision == Decision.ASK and reason not in ask_reasons:
                ask_reasons.append(reason)

    if ask_reasons:
        return GuardResult.ask(GUARD_NAME, "; ".join(ask_reasons))

    return GuardResult.allow(GUARD_NAME)
