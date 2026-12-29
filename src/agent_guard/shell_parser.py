"""Clean-room quote-aware POSIX shell parser and heredoc extractor."""
from dataclasses import dataclass, field
import os
import re
from typing import Dict, List, Optional, Tuple

_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_VAR_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

_LEADING_KEYWORDS = frozenset({"then", "else", "elif", "do", "{", "!", "time", "coproc"})
_CLOSING_KEYWORDS = frozenset({"done", "fi", "}", "esac"})
_EXPORT_BUILTINS = frozenset({"export", "local", "readonly", "declare", "typeset"})
_SHELL_NAMES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})

_SUDO_ARG_FLAGS = frozenset(
    {"-u", "-g", "-C", "-D", "-R", "-T", "-h", "-p", "-r", "-t", "-U", "--user", "--group", "--chdir"}
)
_ENV_ARG_FLAGS = frozenset({"-u", "-C", "-S", "--unset", "--chdir", "--split-string"})
_TIMEOUT_ARG_FLAGS = frozenset({"-k", "-s", "--kill-after", "--signal"})
_XARGS_ARG_FLAGS = frozenset(
    {"-a", "-d", "-E", "-I", "-J", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars"}
)
_MAX_RECURSION_DEPTH = 8
_MAX_SUBST_NESTING = 64
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_OCT_DIGITS = frozenset("01234567")
_ANSI_SIMPLE_ESCAPES: Dict[str, str] = {
    "'": "'",
    '"': '"',
    "?": "?",
    "\\": "\\",
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
}


@dataclass(frozen=True)
class ParsedCommand:
    argv: Tuple[str, ...]
    raw: str
    env_vars: Dict[str, str] = field(default_factory=dict)


@dataclass
class _RawSegment:
    words: List[str]
    raw: str
    subscripts: List[str]
    heredocs: List[str]
    input_redirects: List[str]


def _consume_var_token(script: str, idx: int) -> Tuple[Optional[str], int]:
    """Read $VAR or ${VAR} starting at index of '$'. Return (var_name_or_None, next_idx)."""
    n = len(script)
    if idx + 1 >= n:
        return None, idx + 1
    nxt = script[idx + 1]
    if nxt == "{":
        close = script.find("}", idx + 2)
        if close == -1:
            return None, idx + 1
        inner = script[idx + 2 : close]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+", inner):
            return inner, close + 1
        return None, idx + 1
    if nxt.isdigit():
        return nxt, idx + 2
    match = _VAR_NAME_RE.match(script, idx + 1)
    if match:
        return match.group(0), match.end()
    return None, idx + 1


def _consume_ansi_c_quote(script: str, start_idx: int) -> Tuple[str, int]:
    """Given start_idx pointing at "$'", decode ANSI-C escapes until unescaped closing "'"."""
    n = len(script)
    i = start_idx + 2
    buf: List[str] = []
    while i < n:
        ch = script[i]
        if ch == "'":
            return "".join(buf), i + 1
        if ch == "\\" and i + 1 < n:
            esc = script[i + 1]
            if esc in _ANSI_SIMPLE_ESCAPES:
                buf.append(_ANSI_SIMPLE_ESCAPES[esc])
                i += 2
                continue
            if esc == "x":
                j = i + 2
                while j < min(n, i + 4) and script[j] in _HEX_DIGITS:
                    j += 1
                if j > i + 2:
                    buf.append(chr(int(script[i + 2 : j], 16)))
                    i = j
                else:
                    buf.append("\\x")
                    i += 2
                continue
            if esc in _OCT_DIGITS:
                j = i + 1
                while j < min(n, i + 4) and script[j] in _OCT_DIGITS:
                    j += 1
                buf.append(chr(int(script[i + 1 : j], 8) & 0xFF))
                i = j
                continue
            if esc in ("u", "U"):
                max_digits = 4 if esc == "u" else 8
                j = i + 2
                while j < min(n, i + 2 + max_digits) and script[j] in _HEX_DIGITS:
                    j += 1
                if j > i + 2:
                    cp = int(script[i + 2 : j], 16)
                    if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
                        buf.append(chr(cp))
                    else:
                        buf.append("\ufffd")
                    i = j
                else:
                    buf.append("\\" + esc)
                    i += 2
                continue
            if esc == "c" and i + 2 < n:
                buf.append(chr(ord(script[i + 2]) & 0x1F))
                i += 3
                continue
            buf.append("\\" + esc)
            i += 2
            continue
        buf.append(ch)
        i += 1
    return "".join(buf), i


def _find_matching_arith(
    script: str,
    start_idx: int,
    _rec_depth: int = 0,
) -> Tuple[str, int, List[str]]:
    """Given start_idx pointing at '$((', return (full_slice, index_after_close, nested_subscripts)."""
    n = len(script)
    i = start_idx + 3
    depth = 2
    in_single = False
    in_double = False
    subs: List[str] = []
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
            if _rec_depth < _MAX_SUBST_NESTING and ch == "$" and script[i : i + 3] == "$((":
                _, i, inner_subs = _find_matching_arith(script, i, _rec_depth + 1)
                subs.extend(inner_subs)
                continue
            if _rec_depth < _MAX_SUBST_NESTING and ch == "$" and i + 1 < n and script[i + 1] == "(":
                sub_s, i = _find_matching_cmd_subst(script, i, _rec_depth + 1)
                subs.append(sub_s)
                continue
            if ch == "`":
                sub_s, i = _find_matching_backtick(script, i)
                subs.append(sub_s)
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
        if _rec_depth < _MAX_SUBST_NESTING and ch == "$" and script[i : i + 3] == "$((":
            _, i, inner_subs = _find_matching_arith(script, i, _rec_depth + 1)
            subs.extend(inner_subs)
            continue
        if _rec_depth < _MAX_SUBST_NESTING and ch == "$" and i + 1 < n and script[i + 1] == "(":
            sub_s, i = _find_matching_cmd_subst(script, i, _rec_depth + 1)
            subs.append(sub_s)
            continue
        if ch == "`":
            sub_s, i = _find_matching_backtick(script, i)
            subs.append(sub_s)
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return script[start_idx : i + 1], i + 1, subs
        i += 1
    return script[start_idx:i], i, subs


def _find_matching_cmd_subst(
    script: str,
    start_idx: int,
    _rec_depth: int = 0,
) -> Tuple[str, int]:
    """Given start_idx pointing at '$(' (not '$(('), return (inner_script, index_after_close_paren)."""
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
        if in_double:
            if ch == "\\" and i + 1 < n and script[i + 1] in ('"', "\\", "$", "`", "\n"):
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            if _rec_depth < _MAX_SUBST_NESTING and ch == "$" and script[i : i + 3] == "$((":
                _, i, _ = _find_matching_arith(script, i, _rec_depth + 1)
                continue
            if _rec_depth < _MAX_SUBST_NESTING and ch == "$" and i + 1 < n and script[i + 1] == "(":
                _, i = _find_matching_cmd_subst(script, i, _rec_depth + 1)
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
        if _rec_depth < _MAX_SUBST_NESTING and ch == "$" and script[i : i + 3] == "$((":
            _, i, _ = _find_matching_arith(script, i, _rec_depth + 1)
            continue
        if _rec_depth < _MAX_SUBST_NESTING and ch == "$" and i + 1 < n and script[i + 1] == "(":
            _, i = _find_matching_cmd_subst(script, i, _rec_depth + 1)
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
                return script[start_idx + 2 : i], i + 1
        i += 1
    return script[start_idx + 2 : i], i


def _find_matching_backtick(script: str, start_idx: int) -> Tuple[str, int]:
    """Given start_idx pointing at '`', return (inner_script, index_after_closing_backtick)."""
    n = len(script)
    i = start_idx + 1
    buf: List[str] = []
    while i < n:
        ch = script[i]
        if ch == "\\" and i + 1 < n and script[i + 1] in ("\\", "`", "$", "\n"):
            if script[i + 1] != "\n":
                buf.append(script[i + 1])
            i += 2
            continue
        if ch == "`":
            return "".join(buf), i + 1
        buf.append(ch)
        i += 1
    return "".join(buf), i


def _read_heredoc_delimiter(script: str, idx: int) -> Tuple[str, int]:
    """Read heredoc delimiter token starting at idx, stripping any quotes or escapes."""
    n = len(script)
    while idx < n and script[idx] in (" ", "\t"):
        idx += 1
    buf: List[str] = []
    while idx < n:
        ch = script[idx]
        if ch in (" ", "\t", "\n", "\r", ";", "&", "|", "<", ">", "(", ")"):
            break
        if ch == "'":
            end = script.find("'", idx + 1)
            if end == -1:
                buf.append(script[idx + 1 :])
                idx = n
                break
            buf.append(script[idx + 1 : end])
            idx = end + 1
        elif ch == '"':
            idx += 1
            while idx < n and script[idx] != '"':
                if script[idx] == "\\" and idx + 1 < n and script[idx + 1] in ('"', "\\", "$", "`"):
                    buf.append(script[idx + 1])
                    idx += 2
                else:
                    buf.append(script[idx])
                    idx += 1
            if idx < n and script[idx] == '"':
                idx += 1
        elif ch == "\\" and idx + 1 < n:
            if script[idx + 1] == "\n":
                idx += 2
            else:
                buf.append(script[idx + 1])
                idx += 2
        else:
            buf.append(ch)
            idx += 1
    return "".join(buf), idx


def _consume_heredoc_bodies(
    script: str,
    idx_after_newline: int,
    pending: List[Tuple[str, bool, _RawSegment]],
    all_heredocs: List[str],
) -> int:
    """Consume queued heredoc bodies starting at idx_after_newline. Return new cursor index."""
    n = len(script)
    cursor = idx_after_newline
    for delim, strip_tabs, target_seg in pending:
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
        body = "\n".join(body_lines)
        all_heredocs.append(body)
        target_seg.heredocs.append(body)
    return cursor


def _read_simple_word(script: str, idx: int, known_vars: Dict[str, str]) -> Tuple[str, int, List[str]]:
    """Read a single shell word (used for redirection targets) starting after whitespace."""
    n = len(script)
    while idx < n and script[idx] in (" ", "\t"):
        idx += 1
    buf: List[str] = []
    subs: List[str] = []
    while idx < n:
        ch = script[idx]
        if ch in (" ", "\t", "\n", "\r", ";", "&", "|", "<", ">", "(", ")"):
            break
        if ch == "\\" and idx + 1 < n:
            if script[idx + 1] == "\n":
                idx += 2
            else:
                buf.append(script[idx + 1])
                idx += 2
        elif ch == "'":
            end = script.find("'", idx + 1)
            if end == -1:
                buf.append(script[idx + 1 :])
                idx = n
                break
            buf.append(script[idx + 1 : end])
            idx = end + 1
        elif ch == '"':
            idx += 1
            while idx < n and script[idx] != '"':
                c2 = script[idx]
                if c2 == "\\" and idx + 1 < n and script[idx + 1] in ('"', "\\", "$", "`", "\n"):
                    if script[idx + 1] != "\n":
                        buf.append(script[idx + 1])
                    idx += 2
                elif c2 == "$" and script[idx : idx + 3] == "$((":
                    arith_raw, idx, arith_subs = _find_matching_arith(script, idx)
                    subs.extend(arith_subs)
                    buf.append(arith_raw)
                elif c2 == "$" and idx + 1 < n and script[idx + 1] == "(":
                    inner, idx = _find_matching_cmd_subst(script, idx)
                    subs.append(inner)
                    buf.append(f"$({inner})")
                elif c2 == "$":
                    vname, nxt = _consume_var_token(script, idx)
                    if vname is not None and vname in known_vars:
                        buf.append(known_vars[vname])
                        idx = nxt
                    else:
                        buf.append("$")
                        idx += 1
                else:
                    buf.append(c2)
                    idx += 1
            if idx < n and script[idx] == '"':
                idx += 1
        elif ch == "$" and idx + 1 < n and script[idx + 1] == "'":
            decoded, idx = _consume_ansi_c_quote(script, idx)
            buf.append(decoded)
        elif ch == "$" and idx + 1 < n and script[idx + 1] == '"':
            idx += 1
        elif ch == "$" and script[idx : idx + 3] == "$((":
            arith_raw, idx, arith_subs = _find_matching_arith(script, idx)
            subs.extend(arith_subs)
            buf.append(arith_raw)
        elif ch == "$" and idx + 1 < n and script[idx + 1] == "(":
            inner, idx = _find_matching_cmd_subst(script, idx)
            subs.append(inner)
            buf.append(f"$({inner})")
        elif ch == "$":
            vname, nxt = _consume_var_token(script, idx)
            if vname is not None and vname in known_vars:
                buf.append(known_vars[vname])
                idx = nxt
            else:
                buf.append("$")
                idx += 1
        else:
            buf.append(ch)
            idx += 1
    return "".join(buf), idx, subs


def _append_unquoted_expansion(
    val: str,
    words: List[str],
    cur_buf: List[str],
    in_word: bool,
) -> Tuple[List[str], bool]:
    parts = val.split()
    if not parts:
        if val and in_word:
            words.append("".join(cur_buf))
            return [], False
        return cur_buf, in_word

    leading_space = val[0].isspace()
    trailing_space = val[-1].isspace()

    if len(parts) == 1:
        if leading_space and in_word:
            words.append("".join(cur_buf))
            cur_buf = []
            in_word = False
        cur_buf.append(parts[0])
        in_word = True
        if trailing_space:
            words.append("".join(cur_buf))
            return [], False
        return cur_buf, True

    if leading_space:
        if in_word:
            words.append("".join(cur_buf))
        words.append(parts[0])
    else:
        cur_buf.append(parts[0])
        words.append("".join(cur_buf))

    for mid in parts[1:-1]:
        words.append(mid)

    if trailing_space:
        words.append(parts[-1])
        return [], False
    return [parts[-1]], True


def _parse_stream(
    script: str,
    known_vars: Dict[str, str],
    all_heredocs: List[str],
    depth: int,
) -> List[ParsedCommand]:
    if depth > _MAX_RECURSION_DEPTH or not script:
        return []

    results: List[ParsedCommand] = []
    n = len(script)
    i = 0

    cur_words: List[str] = []
    cur_buf: List[str] = []
    in_word = False
    seg_start = 0
    cur_subs: List[str] = []
    cur_seg_obj = _RawSegment(words=[], raw="", subscripts=[], heredocs=[], input_redirects=[])
    pending_heredocs: List[Tuple[str, bool, _RawSegment]] = []

    def flush_word() -> None:
        nonlocal cur_buf, in_word
        if in_word:
            cur_words.append("".join(cur_buf))
            cur_buf = []
            in_word = False

    def finalize_segment(end_pos: int) -> Optional[_RawSegment]:
        nonlocal cur_words, cur_subs, cur_seg_obj, seg_start
        flush_word()
        raw_slice = script[seg_start:end_pos].strip()
        seg = cur_seg_obj
        seg.words = cur_words
        seg.raw = raw_slice
        seg.subscripts = cur_subs

        cur_words = []
        cur_subs = []
        cur_seg_obj = _RawSegment(words=[], raw="", subscripts=[], heredocs=[], input_redirects=[])
        if not seg.words and not seg.subscripts and not seg.heredocs:
            return None
        return seg

    ready_segments: List[_RawSegment] = []

    def drain_ready_segments() -> None:
        while ready_segments:
            seg = ready_segments.pop(0)
            _process_segment(seg, known_vars, all_heredocs, results, depth)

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
            seg = finalize_segment(i)
            if seg is not None:
                ready_segments.append(seg)
            i += 1
            if pending_heredocs:
                i = _consume_heredoc_bodies(script, i, pending_heredocs, all_heredocs)
                pending_heredocs = []
            seg_start = i
            drain_ready_segments()
            continue

        if ch in (";", "(", ")"):
            op_len = 2 if ch == ";" and i + 1 < n and script[i + 1] == ";" else 1
            seg = finalize_segment(i)
            if seg is not None:
                ready_segments.append(seg)
            i += op_len
            seg_start = i
            if not pending_heredocs:
                drain_ready_segments()
            continue

        if ch == "|" and not (i > 0 and script[i - 1] == ">"):
            op_len = 2 if i + 1 < n and script[i + 1] in ("|", "&") else 1
            seg = finalize_segment(i)
            if seg is not None:
                ready_segments.append(seg)
            i += op_len
            seg_start = i
            if not pending_heredocs:
                drain_ready_segments()
            continue

        if ch == "&":
            if i + 1 < n and script[i + 1] == ">":
                flush_word()
                op_len = 3 if i + 2 < n and script[i + 2] == ">" else 2
                _, i, rsubs = _read_simple_word(script, i + op_len, known_vars)
                cur_subs.extend(rsubs)
                continue
            op_len = 2 if i + 1 < n and script[i + 1] == "&" else 1
            seg = finalize_segment(i)
            if seg is not None:
                ready_segments.append(seg)
            i += op_len
            seg_start = i
            if not pending_heredocs:
                drain_ready_segments()
            continue

        if ch in ("<", ">"):
            if in_word and "".join(cur_buf).isdigit():
                cur_buf = []
                in_word = False
            else:
                flush_word()

            if script[i : i + 3] == "<<<":
                _, i, rsubs = _read_simple_word(script, i + 3, known_vars)
                cur_subs.extend(rsubs)
                continue

            if script[i : i + 2] == "<<":
                strip_tabs = script[i : i + 3] == "<<-"
                op_end = i + (3 if strip_tabs else 2)
                delim, i = _read_heredoc_delimiter(script, op_end)
                pending_heredocs.append((delim, strip_tabs, cur_seg_obj))
                continue

            is_input_file = ch == "<" and not (i + 1 < n and script[i + 1] in ("&", ">"))
            if i + 1 < n and script[i + 1] in (">", "&", "|") and not (ch == "<" and script[i + 1] == "|"):
                i += 2
            else:
                i += 1
            target_word, i, rsubs = _read_simple_word(script, i, known_vars)
            cur_subs.extend(rsubs)
            if is_input_file and target_word:
                cur_seg_obj.input_redirects.append(target_word)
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
                    cur_subs.extend(arith_subs)
                    cur_buf.append(arith_raw)
                elif c2 == "$" and i + 1 < n and script[i + 1] == "(":
                    inner, i = _find_matching_cmd_subst(script, i)
                    cur_subs.append(inner)
                    cur_buf.append(f"$({inner})")
                elif c2 == "`":
                    inner, i = _find_matching_backtick(script, i)
                    cur_subs.append(inner)
                    cur_buf.append(f"`{inner}`")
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
            cur_subs.extend(arith_subs)
            cur_buf.append(arith_raw)
            in_word = True
            continue

        if ch == "$" and i + 1 < n and script[i + 1] == "(":
            inner, i = _find_matching_cmd_subst(script, i)
            cur_subs.append(inner)
            cur_buf.append(f"$({inner})")
            in_word = True
            continue

        if ch == "`":
            inner, i = _find_matching_backtick(script, i)
            cur_subs.append(inner)
            cur_buf.append(f"`{inner}`")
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

    last_seg = finalize_segment(n)
    if last_seg is not None:
        ready_segments.append(last_seg)
    drain_ready_segments()
    return results


def _process_segment(
    seg: _RawSegment,
    known_vars: Dict[str, str],
    all_heredocs: List[str],
    results: List[ParsedCommand],
    depth: int,
) -> None:
    for sub in seg.subscripts:
        sub_vars = dict(known_vars)
        results.extend(_parse_stream(sub, sub_vars, all_heredocs, depth + 1))

    words = list(seg.words)
    while words and words[0] in _LEADING_KEYWORDS:
        words.pop(0)

    if not words:
        return

    if words[0] in _CLOSING_KEYWORDS:
        return

    if words[0] == "for" and len(words) >= 2:
        loop_var = words[1]
        if _VAR_NAME_RE.fullmatch(loop_var):
            known_vars.pop(loop_var, None)
        return

    if words[0] in ("case", "select"):
        return

    if words[0] in ("if", "while", "until") and len(words) > 1:
        words = words[1:]

    env_vars: Dict[str, str] = {}
    idx = 0
    while idx < len(words):
        match = _ASSIGN_RE.match(words[idx])
        if not match:
            break
        env_vars[match.group(1)] = match.group(2)
        idx += 1

    if idx == len(words):
        known_vars.update(env_vars)
        return

    words = words[idx:]

    if words[0] in _EXPORT_BUILTINS:
        for arg in words[1:]:
            if arg.startswith("-"):
                continue
            match = _ASSIGN_RE.match(arg)
            if match:
                known_vars[match.group(1)] = match.group(2)
        return

    words, extra_env = _unwrap_wrappers(words, known_vars, all_heredocs, results, depth)
    env_vars.update(extra_env)
    if not words:
        return

    prog = os.path.basename(words[0])

    if prog == "eval":
        if len(words) > 1:
            eval_script = " ".join(words[1:])
            results.extend(_parse_stream(eval_script, known_vars, all_heredocs, depth + 1))
        return

    if prog in _SHELL_NAMES:
        inline_result = _extract_inline_shell_script(words[1:])
        if inline_result is not None:
            inner_script, pos_args = inline_result
            child_vars = dict(known_vars)
            for p_idx, p_val in enumerate(pos_args):
                child_vars[str(p_idx)] = p_val
            results.extend(_parse_stream(inner_script, child_vars, all_heredocs, depth + 1))
            return
        if not _has_non_flag_arg(words[1:]) and seg.heredocs:
            child_vars = dict(known_vars)
            for body in seg.heredocs:
                results.extend(_parse_stream(body, child_vars, all_heredocs, depth + 1))
            return

    results.append(ParsedCommand(argv=tuple(words), raw=seg.raw, env_vars=env_vars))


def _has_non_flag_arg(args: List[str]) -> bool:
    for idx, arg in enumerate(args):
        if arg == "--":
            return idx + 1 < len(args)
        if not arg.startswith("-") or arg == "-":
            return True
    return False


def _extract_inline_shell_script(args: List[str]) -> Optional[Tuple[str, List[str]]]:
    """If shell args contain -c, return (script_string, positional_args)."""
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return None
        if arg in ("-o", "+o", "--rcfile", "--init-file"):
            i += 2
            continue
        if arg.startswith("--"):
            i += 1
            continue
        if arg.startswith("-") and len(arg) > 1:
            short_flags = arg[1:]
            if "o" in short_flags and not short_flags.endswith("c"):
                i += 2
                continue
            if "c" in short_flags:
                c_pos = short_flags.index("c")
                if c_pos == len(short_flags) - 1:
                    if i + 1 < len(args):
                        return args[i + 1], args[i + 2 :]
                    return None
                return short_flags[c_pos + 1 :], args[i + 1 :]
            i += 1
            continue
        return None
    return None


def _unwrap_wrappers(
    words: List[str],
    known_vars: Dict[str, str],
    all_heredocs: List[str],
    results: List[ParsedCommand],
    depth: int,
) -> Tuple[List[str], Dict[str, str]]:
    """Peel common command wrappers (env, sudo, command, nohup, timeout, xargs, nice)."""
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
                    if "a" in short:
                        if short.index("a") == len(short) - 1:
                            idx += 2
                        else:
                            idx += 1
                        continue
                    if all(flag_ch in ("c", "l") for flag_ch in short):
                        idx += 1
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
                child_vars = dict(known_vars)
                child_vars.update(collected_env)
                results.extend(_parse_stream(combined, child_vars, all_heredocs, depth + 1))
                return [], collected_env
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
            # Skip the mandatory DURATION positional argument before the wrapped command.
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
                if tok.startswith(("--arg-file=", "--delimiter=", "--max-args=", "--max-procs=", "--max-chars=")):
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

    return cur, collected_env


def extract_commands(script: str) -> List[ParsedCommand]:
    """Extract simple commands from a POSIX shell script, unwrapping wrappers and inline shells."""
    if not script or not script.strip():
        return []
    known_vars: Dict[str, str] = {}
    heredocs: List[str] = []
    return _parse_stream(script, known_vars, heredocs, depth=0)


def extract_heredocs(script: str) -> List[str]:
    """Extract all heredoc payload bodies from a POSIX shell script."""
    if not script or "<<" not in script:
        return []
    known_vars: Dict[str, str] = {}
    heredocs: List[str] = []
    _parse_stream(script, known_vars, heredocs, depth=0)
    return heredocs


def extract_input_redirections(script: str) -> List[str]:
    """Extract file targets from '< file' input redirections in a shell snippet."""
    if not script or "<" not in script:
        return []
    files: List[str] = []
    n = len(script)
    i = 0
    in_single = False
    in_double = False
    while i < n:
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
            i += 1
            continue
        if ch == "$" and i + 1 < n and script[i + 1] == "'":
            _, i = _consume_ansi_c_quote(script, i)
            continue
        if ch == "$" and i + 1 < n and script[i + 1] == '"':
            in_double = True
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "#":
            nl = script.find("\n", i)
            if nl == -1:
                break
            i = nl + 1
            continue
        if ch == "<":
            if script[i : i + 2] in ("<<", "<&", "<>"):
                if script[i : i + 3] == "<<<":
                    i += 3
                else:
                    i += 2
                continue
            target, i, _ = _read_simple_word(script, i + 1, {})
            if target:
                files.append(target)
            continue
        i += 1
    return files
