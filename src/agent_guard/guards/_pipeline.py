"""Quote-aware POSIX shell pipeline extractor for multi-stage guard analysis."""
from dataclasses import dataclass
import os
from typing import Dict, List, Optional, Tuple

from agent_guard.shell_parser import (
    _ASSIGN_RE,
    _CLOSING_KEYWORDS,
    _ENV_ARG_FLAGS,
    _EXPORT_BUILTINS,
    _LEADING_KEYWORDS,
    _SUDO_ARG_FLAGS,
    _TIMEOUT_ARG_FLAGS,
    _VAR_NAME_RE,
    _XARGS_ARG_FLAGS,
    _append_unquoted_expansion,
    _consume_ansi_c_quote,
    _consume_var_token,
    _extract_inline_shell_script,
    _find_matching_arith,
    _find_matching_backtick,
    _find_matching_cmd_subst,
    _has_non_flag_arg,
    _read_heredoc_delimiter,
    _read_simple_word,
)

ALL_SHELL_NAMES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})
_MAX_PIPELINE_DEPTH = 8


@dataclass(frozen=True)
class PipelineStage:
    argv: Tuple[str, ...]
    raw: str
    input_redirects: Tuple[str, ...] = ()
    proc_substs: Tuple[str, ...] = ()
    out_proc_substs: Tuple[str, ...] = ()
    cmd_substs: Tuple[str, ...] = ()
    subshells: Tuple[str, ...] = ()
    heredocs: Tuple[str, ...] = ()


@dataclass
class _DraftStage:
    words: List[str]
    raw: str
    input_redirects: List[str]
    proc_substs: List[str]
    out_proc_substs: List[str]
    cmd_substs: List[str]
    subshells: List[str]
    heredocs: List[str]


def _find_matching_subshell(script: str, open_paren_idx: int) -> Tuple[str, int]:
    """Given open_paren_idx pointing at '(', return (inner_script, index_after_close_paren)."""
    n = len(script)
    i = open_paren_idx + 1
    depth = 1
    in_single = False
    in_double = False
    while i < n and depth > 0:
        ch = script[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n and script[i + 1] in ('"', "\\", "$", "`", "\n"):
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            if ch == "$" and script[i : i + 3] == "$((":
                _, i, _ = _find_matching_arith(script, i)
                continue
            if ch == "$" and i + 1 < n and script[i + 1] == "(":
                _, i = _find_matching_cmd_subst(script, i)
                continue
            if ch == "`":
                _, i = _find_matching_backtick(script, i)
                continue
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "$" and i + 1 < n and script[i + 1] == "'":
            _, i = _consume_ansi_c_quote(script, i)
            continue
        if ch == "$" and i + 1 < n and script[i + 1] == '"':
            i += 1
            continue
        if ch == "$" and script[i : i + 3] == "$((":
            _, i, _ = _find_matching_arith(script, i)
            continue
        if ch == "$" and i + 1 < n and script[i + 1] == "(":
            _, i = _find_matching_cmd_subst(script, i)
            continue
        if ch == "`":
            _, i = _find_matching_backtick(script, i)
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "#":
            nl = script.find("\n", i)
            if nl == -1:
                i = n
                break
            i = nl + 1
            continue
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return script[open_paren_idx + 1 : i], i + 1
        i += 1
    return script[open_paren_idx + 1 : i], i


def _skip_param_expansion(script: str, start_idx: int) -> int:
    """Given start_idx pointing at '${', return index after matching '}'."""
    n = len(script)
    i = start_idx + 2
    depth = 1
    in_single = False
    in_double = False
    while i < n and depth > 0:
        ch = script[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if in_double:
            if ch == '"':
                in_double = False
            elif ch == "$" and i + 1 < n and script[i + 1] == "{":
                i = _skip_param_expansion(script, i)
                continue
            i += 1
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return i


def _find_matching_brace_group(script: str, open_brace_idx: int) -> Tuple[str, int]:
    """Given open_brace_idx pointing at command-position '{', return (inner_script, index_after_close_brace)."""
    n = len(script)
    i = open_brace_idx + 1
    depth = 1
    in_single = False
    in_double = False
    while i < n and depth > 0:
        ch = script[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n and script[i + 1] in ('"', "\\", "$", "`", "\n"):
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            if ch == "$" and script[i : i + 3] == "$((":
                _, i, _ = _find_matching_arith(script, i)
                continue
            if ch == "$" and i + 1 < n and script[i + 1] == "(":
                _, i = _find_matching_cmd_subst(script, i)
                continue
            if ch == "$" and i + 1 < n and script[i + 1] == "{":
                i = _skip_param_expansion(script, i)
                continue
            if ch == "`":
                _, i = _find_matching_backtick(script, i)
                continue
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "$" and i + 1 < n and script[i + 1] == "'":
            _, i = _consume_ansi_c_quote(script, i)
            continue
        if ch == "$" and i + 1 < n and script[i + 1] == '"':
            i += 1
            continue
        if ch == "$" and script[i : i + 3] == "$((":
            _, i, _ = _find_matching_arith(script, i)
            continue
        if ch == "$" and i + 1 < n and script[i + 1] == "(":
            _, i = _find_matching_cmd_subst(script, i)
            continue
        if ch == "$" and i + 1 < n and script[i + 1] == "{":
            i = _skip_param_expansion(script, i)
            continue
        if ch == "`":
            _, i = _find_matching_backtick(script, i)
            continue
        if ch == "(":
            _, i = _find_matching_subshell(script, i)
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "#" and (i == 0 or script[i - 1] in (" ", "\t", "\r", "\n", ";", "&", "|", "(")):
            nl = script.find("\n", i)
            if nl == -1:
                i = n
                break
            i = nl + 1
            continue
        if (
            ch == "{"
            and script[i - 1] in (" ", "\t", "\r", "\n", ";", "&", "|", "(")
            and i + 1 < n
            and script[i + 1] in (" ", "\t", "\r", "\n")
        ):
            depth += 1
            i += 1
            continue
        if (
            ch == "}"
            and script[i - 1] in (" ", "\t", "\r", "\n", ";", "&", ")")
            and (
                i + 1 >= n
                or script[i + 1] in (" ", "\t", "\r", "\n", ";", "&", "|", ")", "<", ">", "#")
            )
        ):
            depth -= 1
            if depth == 0:
                return script[open_brace_idx + 1 : i], i + 1
        i += 1
    return script[open_brace_idx + 1 : i], i


def _consume_stage_heredocs(
    script: str,
    idx_after_newline: int,
    pending: List[Tuple[str, bool, _DraftStage]],
) -> int:
    n = len(script)
    cursor = idx_after_newline
    for delim, strip_tabs, target_stage in pending:
        body_lines: List[str] = []
        while cursor < n:
            nl = script.find("\n", cursor)
            if nl == -1:
                raw_line = script[cursor:]
                next_cursor = n
            else:
                raw_line = script[cursor:nl]
                next_cursor = nl + 1
            clean_line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
            compare_line = clean_line.lstrip("\t") if strip_tabs else clean_line
            cursor = next_cursor
            if delim and compare_line == delim:
                break
            body_lines.append(compare_line if strip_tabs else clean_line)
        target_stage.heredocs.append("\n".join(body_lines))
    return cursor


def _unwrap_stage_argv(words: List[str]) -> Tuple[List[str], Dict[str, str], Optional[str]]:
    """Unwrap command wrappers without discarding shells or eval."""
    collected_env: Dict[str, str] = {}
    cur = list(words)

    for _ in range(12):
        if not cur:
            break
        prog = os.path.basename(cur[0])

        if prog == "nohup":
            nxt = cur[1:]
            if nxt and nxt[0] == "--":
                nxt = nxt[1:]
            if not nxt:
                break
            cur = nxt
            continue

        if prog == "exec":
            idx = 1
            while idx < len(cur):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok == "-a":
                    idx += 2
                    continue
                if tok.startswith("-") and len(tok) > 1:
                    short = tok[1:]
                    if "a" in short and short.index("a") == len(short) - 1:
                        idx += 2
                        continue
                    idx += 1
                    continue
                break
            if idx >= len(cur):
                break
            cur = cur[idx:]
            continue

        if prog == "command":
            if len(cur) > 1 and (cur[1] in ("-v", "-V") or "v" in cur[1][1:] or "V" in cur[1][1:]):
                break
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                if cur[idx] == "--":
                    idx += 1
                    break
                idx += 1
            if idx >= len(cur):
                break
            cur = cur[idx:]
            continue

        if prog == "env":
            idx = 1
            split_str: Optional[str] = None
            while idx < len(cur):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in ("-S", "--split-string") and idx + 1 < len(cur):
                    split_str = cur[idx + 1]
                    idx += 2
                    break
                if tok.startswith("--split-string="):
                    split_str = tok.split("=", 1)[1]
                    idx += 1
                    break
                if tok in _ENV_ARG_FLAGS:
                    idx += 2
                    continue
                if tok.startswith(("--unset=", "--chdir=")):
                    idx += 1
                    continue
                if tok.startswith("-") and tok != "-":
                    idx += 1
                    continue
                match = _ASSIGN_RE.match(tok)
                if match:
                    collected_env[match.group(1)] = match.group(2)
                    idx += 1
                    continue
                break
            if split_str is not None:
                extra_tail = " ".join(cur[idx:])
                combined = f"{split_str} {extra_tail}".strip()
                return [], collected_env, combined
            if idx >= len(cur):
                break
            cur = cur[idx:]
            continue

        if prog == "sudo":
            idx = 1
            while idx < len(cur):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in _SUDO_ARG_FLAGS:
                    idx += 2
                    continue
                if tok.startswith(("--user=", "--group=", "--chdir=")):
                    idx += 1
                    continue
                if tok.startswith("-") and len(tok) > 2 and f"-{tok[-1]}" in _SUDO_ARG_FLAGS:
                    idx += 2
                    continue
                if tok.startswith("-") and tok != "-":
                    idx += 1
                    continue
                match = _ASSIGN_RE.match(tok)
                if match:
                    collected_env[match.group(1)] = match.group(2)
                    idx += 1
                    continue
                break
            if idx >= len(cur):
                break
            cur = cur[idx:]
            continue

        if prog == "timeout":
            idx = 1
            while idx < len(cur):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in _TIMEOUT_ARG_FLAGS:
                    idx += 2
                    continue
                if tok.startswith(("--kill-after=", "--signal=")):
                    idx += 1
                    continue
                if tok.startswith("-") and tok != "-":
                    idx += 1
                    continue
                break
            if idx + 1 >= len(cur):
                break
            cur = cur[idx + 1 :]
            continue

        if prog == "xargs":
            idx = 1
            while idx < len(cur):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in _XARGS_ARG_FLAGS:
                    idx += 2
                    continue
                if tok.startswith(
                    ("--arg-file=", "--delimiter=", "--max-args=", "--max-procs=", "--max-chars=")
                ):
                    idx += 1
                    continue
                if tok.startswith(("-I", "-L", "-n", "-P", "-s", "-a", "-d", "-E", "-J")) and len(tok) > 2:
                    idx += 1
                    continue
                if tok.startswith("-") and tok != "-":
                    idx += 1
                    continue
                break
            if idx >= len(cur):
                break
            cur = cur[idx:]
            continue

        if prog == "nice":
            idx = 1
            while idx < len(cur):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in ("-n", "--adjustment"):
                    idx += 2
                    continue
                if tok.startswith("--adjustment="):
                    idx += 1
                    continue
                if tok.startswith("-") and tok != "-":
                    idx += 1
                    continue
                break
            if idx >= len(cur):
                break
            cur = cur[idx:]
            continue

        break

    return cur, collected_env, None


def _finalize_draft_stage(
    draft: _DraftStage,
    known_vars: Dict[str, str],
    nested_pipelines: List[Tuple[PipelineStage, ...]],
    depth: int,
) -> Optional[PipelineStage]:
    for sub in draft.cmd_substs:
        _collect_pipelines(sub, dict(known_vars), nested_pipelines, depth + 1)
    for psub in draft.proc_substs:
        _collect_pipelines(psub, dict(known_vars), nested_pipelines, depth + 1)
    for opsub in draft.out_proc_substs:
        _collect_pipelines(opsub, dict(known_vars), nested_pipelines, depth + 1)
    for ssub in draft.subshells:
        _collect_pipelines(ssub, dict(known_vars), nested_pipelines, depth + 1)

    words = list(draft.words)
    while words and words[0] in _LEADING_KEYWORDS:
        words.pop(0)

    if not words:
        if draft.input_redirects or draft.proc_substs or draft.out_proc_substs or draft.subshells:
            return PipelineStage(
                argv=(),
                raw=draft.raw,
                input_redirects=tuple(draft.input_redirects),
                proc_substs=tuple(draft.proc_substs),
                out_proc_substs=tuple(draft.out_proc_substs),
                cmd_substs=tuple(draft.cmd_substs),
                subshells=tuple(draft.subshells),
                heredocs=tuple(draft.heredocs),
            )
        return None

    if words[0] in _CLOSING_KEYWORDS:
        return None

    if words[0] == "for" and len(words) >= 2:
        loop_var = words[1]
        if _VAR_NAME_RE.fullmatch(loop_var):
            known_vars.pop(loop_var, None)
        return None

    if words[0] in ("case", "select"):
        return None

    if words[0] in ("if", "while", "until") and len(words) > 1:
        words = words[1:]

    assign_vars: Dict[str, str] = {}
    idx = 0
    while idx < len(words):
        match = _ASSIGN_RE.match(words[idx])
        if not match:
            break
        assign_vars[match.group(1)] = match.group(2)
        idx += 1

    if idx == len(words):
        known_vars.update(assign_vars)
        return None

    words = words[idx:]

    if words[0] in _EXPORT_BUILTINS:
        for arg in words[1:]:
            if arg.startswith("-"):
                continue
            match = _ASSIGN_RE.match(arg)
            if match:
                known_vars[match.group(1)] = match.group(2)
        return None

    stage_subshells = list(draft.subshells)
    unwrapped, extra_env, env_split_script = _unwrap_stage_argv(words)
    if env_split_script is not None:
        child_vars = dict(known_vars)
        child_vars.update(assign_vars)
        child_vars.update(extra_env)
        _collect_pipelines(env_split_script, child_vars, nested_pipelines, depth + 1)
        stage_subshells.append(env_split_script)
        return PipelineStage(
            argv=(),
            raw=draft.raw,
            input_redirects=tuple(draft.input_redirects),
            proc_substs=tuple(draft.proc_substs),
            out_proc_substs=tuple(draft.out_proc_substs),
            cmd_substs=tuple(draft.cmd_substs),
            subshells=tuple(stage_subshells),
            heredocs=tuple(draft.heredocs),
        )

    if not unwrapped:
        return None

    prog = os.path.basename(unwrapped[0])
    if prog == "eval" and len(unwrapped) > 1:
        eval_script = " ".join(unwrapped[1:])
        _collect_pipelines(eval_script, dict(known_vars), nested_pipelines, depth + 1)
        stage_subshells.append(eval_script)
    elif prog in ALL_SHELL_NAMES:
        inline_res = _extract_inline_shell_script(unwrapped[1:])
        if inline_res is not None:
            inner_script, pos_args = inline_res
            child_vars = dict(known_vars)
            for p_idx, p_val in enumerate(pos_args):
                child_vars[str(p_idx)] = p_val
            _collect_pipelines(inner_script, child_vars, nested_pipelines, depth + 1)
            stage_subshells.append(inner_script)
        elif not _has_non_flag_arg(unwrapped[1:]) and draft.heredocs:
            for body in draft.heredocs:
                _collect_pipelines(body, dict(known_vars), nested_pipelines, depth + 1)
                stage_subshells.append(body)

    return PipelineStage(
        argv=tuple(unwrapped),
        raw=draft.raw,
        input_redirects=tuple(draft.input_redirects),
        proc_substs=tuple(draft.proc_substs),
        out_proc_substs=tuple(draft.out_proc_substs),
        cmd_substs=tuple(draft.cmd_substs),
        subshells=tuple(stage_subshells),
        heredocs=tuple(draft.heredocs),
    )


def _collect_pipelines(
    script: str,
    known_vars: Dict[str, str],
    out_pipelines: List[Tuple[PipelineStage, ...]],
    depth: int,
) -> None:
    if depth > _MAX_PIPELINE_DEPTH or not script:
        return

    n = len(script)
    i = 0
    cur_words: List[str] = []
    cur_buf: List[str] = []
    in_word = False
    seg_start = 0

    cur_draft = _DraftStage(
        words=[],
        raw="",
        input_redirects=[],
        proc_substs=[],
        out_proc_substs=[],
        cmd_substs=[],
        subshells=[],
        heredocs=[],
    )
    pending_heredocs: List[Tuple[str, bool, _DraftStage]] = []
    ready_pipelines: List[List[_DraftStage]] = []
    cur_pipeline_drafts: List[_DraftStage] = []

    def flush_word() -> None:
        nonlocal cur_buf, in_word
        if in_word:
            cur_words.append("".join(cur_buf))
            cur_buf = []
            in_word = False

    def snapshot_stage(end_pos: int, ended_by_pipe: bool) -> None:
        nonlocal cur_words, cur_draft
        flush_word()
        draft = cur_draft
        draft.words = cur_words
        draft.raw = script[seg_start:end_pos].strip()

        cur_words = []
        cur_draft = _DraftStage(
            words=[],
            raw="",
            input_redirects=[],
            proc_substs=[],
            out_proc_substs=[],
            cmd_substs=[],
            subshells=[],
            heredocs=[],
        )

        has_content = bool(
            draft.words
            or draft.input_redirects
            or draft.proc_substs
            or draft.out_proc_substs
            or draft.cmd_substs
            or draft.subshells
            or draft.heredocs
        )
        if has_content:
            cur_pipeline_drafts.append(draft)

        if not ended_by_pipe and cur_pipeline_drafts:
            ready_pipelines.append(list(cur_pipeline_drafts))
            cur_pipeline_drafts.clear()

    def drain_ready_pipelines() -> None:
        while ready_pipelines:
            draft_list = ready_pipelines.pop(0)
            nested: List[Tuple[PipelineStage, ...]] = []
            built_stages: List[PipelineStage] = []
            for d in draft_list:
                st = _finalize_draft_stage(d, known_vars, nested, depth)
                if st is not None:
                    built_stages.append(st)
            if built_stages:
                out_pipelines.append(tuple(built_stages))
            out_pipelines.extend(nested)

    while i < n:
        ch = script[i]

        if ch in (" ", "\t", "\r"):
            flush_word()
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            if script[i + 1] == "\n":
                i += 2
                continue
            cur_buf.append(script[i + 1])
            in_word = True
            i += 2
            continue

        if ch == "#" and not in_word:
            nl = script.find("\n", i)
            if nl == -1:
                i = n
                break
            i = nl
            continue

        if ch == "\n":
            snapshot_stage(i, ended_by_pipe=False)
            i += 1
            if pending_heredocs:
                i = _consume_stage_heredocs(script, i, pending_heredocs)
                pending_heredocs = []
            seg_start = i
            drain_ready_pipelines()
            continue

        if (
            ch == "{"
            and not in_word
            and all(w in _LEADING_KEYWORDS for w in cur_words)
            and i + 1 < n
            and script[i + 1] in (" ", "\t", "\r", "\n")
        ):
            inner_brace, i = _find_matching_brace_group(script, i)
            cur_draft.subshells.append(inner_brace)
            continue

        if ch == "(":
            flush_word()
            inner_sub, i = _find_matching_subshell(script, i)
            cur_draft.subshells.append(inner_sub)
            continue

        if ch in (";", ")"):
            op_len = 2 if ch == ";" and i + 1 < n and script[i + 1] == ";" else 1
            snapshot_stage(i, ended_by_pipe=False)
            i += op_len
            seg_start = i
            if not pending_heredocs:
                drain_ready_pipelines()
            continue

        if ch == "|" and not (i > 0 and script[i - 1] == ">"):
            is_or = i + 1 < n and script[i + 1] == "|"
            op_len = 2 if i + 1 < n and script[i + 1] in ("|", "&") else 1
            snapshot_stage(i, ended_by_pipe=not is_or)
            i += op_len
            seg_start = i
            if not is_or and not pending_heredocs:
                drain_ready_pipelines()
            continue

        if ch == "&":
            if i + 1 < n and script[i + 1] == ">":
                flush_word()
                op_len = 3 if i + 2 < n and script[i + 2] == ">" else 2
                _, i, rsubs = _read_simple_word(script, i + op_len, known_vars)
                cur_draft.cmd_substs.extend(rsubs)
                continue
            op_len = 2 if i + 1 < n and script[i + 1] == "&" else 1
            snapshot_stage(i, ended_by_pipe=False)
            i += op_len
            seg_start = i
            if not pending_heredocs:
                drain_ready_pipelines()
            continue

        if ch in ("<", ">") and i + 1 < n and script[i + 1] == "(":
            flush_word()
            inner_psub, i = _find_matching_cmd_subst(script, i)
            if ch == "<":
                cur_draft.proc_substs.append(inner_psub)
            else:
                cur_draft.out_proc_substs.append(inner_psub)
            continue

        if ch in ("<", ">"):
            if in_word and "".join(cur_buf).isdigit():
                cur_buf = []
                in_word = False
            else:
                flush_word()

            if script[i : i + 3] == "<<<":
                _, i, rsubs = _read_simple_word(script, i + 3, known_vars)
                cur_draft.cmd_substs.extend(rsubs)
                continue

            if script[i : i + 2] == "<<":
                strip_tabs = script[i : i + 3] == "<<-"
                op_end = i + (3 if strip_tabs else 2)
                delim, i = _read_heredoc_delimiter(script, op_end)
                pending_heredocs.append((delim, strip_tabs, cur_draft))
                continue

            is_input_file = ch == "<" and not (i + 1 < n and script[i + 1] in ("&", ">"))
            if i + 1 < n and script[i + 1] in (">", "&", "|") and not (ch == "<" and script[i + 1] == "|"):
                i += 2
            else:
                i += 1
            target_word, i, rsubs = _read_simple_word(script, i, known_vars)
            cur_draft.cmd_substs.extend(rsubs)
            if is_input_file and target_word:
                cur_draft.input_redirects.append(target_word)
            continue

        if ch == "'":
            in_word = True
            end = script.find("'", i + 1)
            if end == -1:
                cur_buf.append(script[i + 1 :])
                i = n
                break
            cur_buf.append(script[i + 1 : end])
            i = end + 1
            continue

        if ch == '"':
            in_word = True
            i += 1
            while i < n and script[i] != '"':
                c2 = script[i]
                if c2 == "\\" and i + 1 < n and script[i + 1] in ('"', "\\", "$", "`", "\n"):
                    if script[i + 1] != "\n":
                        cur_buf.append(script[i + 1])
                    i += 2
                elif c2 == "$" and script[i : i + 3] == "$((":
                    arith_raw, i, arith_subs = _find_matching_arith(script, i)
                    cur_draft.cmd_substs.extend(arith_subs)
                    cur_buf.append(arith_raw)
                elif c2 == "$" and i + 1 < n and script[i + 1] == "(":
                    inner_c, i = _find_matching_cmd_subst(script, i)
                    cur_draft.cmd_substs.append(inner_c)
                    cur_buf.append(f"$({inner_c})")
                elif c2 == "`":
                    inner_b, i = _find_matching_backtick(script, i)
                    cur_draft.cmd_substs.append(inner_b)
                    cur_buf.append(f"`{inner_b}`")
                elif c2 == "$":
                    vname, nxt = _consume_var_token(script, i)
                    if vname is not None and vname in known_vars:
                        cur_buf.append(known_vars[vname])
                        i = nxt
                    else:
                        cur_buf.append("$")
                        i += 1
                else:
                    cur_buf.append(c2)
                    i += 1
            if i < n and script[i] == '"':
                i += 1
            continue

        if ch == "$" and i + 1 < n and script[i + 1] == "'":
            decoded, i = _consume_ansi_c_quote(script, i)
            cur_buf.append(decoded)
            in_word = True
            continue

        if ch == "$" and i + 1 < n and script[i + 1] == '"':
            i += 1
            continue

        if ch == "$" and script[i : i + 3] == "$((":
            arith_raw, i, arith_subs = _find_matching_arith(script, i)
            cur_draft.cmd_substs.extend(arith_subs)
            cur_buf.append(arith_raw)
            in_word = True
            continue

        if ch == "$" and i + 1 < n and script[i + 1] == "(":
            inner_c, i = _find_matching_cmd_subst(script, i)
            cur_draft.cmd_substs.append(inner_c)
            cur_buf.append(f"$({inner_c})")
            in_word = True
            continue

        if ch == "`":
            inner_b, i = _find_matching_backtick(script, i)
            cur_draft.cmd_substs.append(inner_b)
            cur_buf.append(f"`{inner_b}`")
            in_word = True
            continue

        if ch == "$":
            vname, nxt = _consume_var_token(script, i)
            if vname is not None and vname in known_vars:
                cur_buf, in_word = _append_unquoted_expansion(
                    known_vars[vname],
                    cur_words,
                    cur_buf,
                    in_word,
                )
                i = nxt
                continue
            cur_buf.append("$")
            in_word = True
            i += 1
            continue

        cur_buf.append(ch)
        in_word = True
        i += 1

    snapshot_stage(n, ended_by_pipe=False)
    drain_ready_pipelines()


def extract_pipelines(script: str) -> List[Tuple[PipelineStage, ...]]:
    """Extract quote-aware pipelines (including nested inline shells and substitutions)."""
    if not script or not script.strip():
        return []
    pipelines: List[Tuple[PipelineStage, ...]] = []
    _collect_pipelines(script, {}, pipelines, depth=0)
    return pipelines
