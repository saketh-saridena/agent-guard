"""Guard preventing exfiltration of critical host credentials and local secret files."""
import os
import re
from typing import List, Optional, Sequence, Tuple

from agent_guard.guards._pipeline import PipelineStage, extract_pipelines
from agent_guard.shell_parser import extract_commands, extract_input_redirections
from agent_guard.types import Decision, GuardConfig, GuardResult, ToolInvocation

GUARD_NAME = "file_exfiltration"

_SAFE_DOTENV_NAMES = frozenset(
    {
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.dist",
        ".env.schema",
    }
)
_SAFE_DOTENV_SUFFIXES = (".example", ".sample", ".template", ".dist", ".schema")

_SSH_PRIVATE_KEY_NAMES = frozenset(
    {
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "id_ed25519_sk",
        "id_ecdsa_sk",
    }
)

_OUTBOUND_SINK_PROGS = frozenset(
    {
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "telnet",
        "http",
        "https",
        "xh",
        "ssh",
    }
)

_READER_PROGS = frozenset(
    {
        "cat",
        "head",
        "tail",
        "bat",
        "nl",
        "tac",
        "od",
        "xxd",
        "hexdump",
        "strings",
        "base64",
        "base32",
        "tar",
        "zip",
        "gzip",
        "bzip2",
        "xz",
        "zstd",
        "7z",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "awk",
        "sed",
        "cut",
        "sort",
        "uniq",
        "tr",
        "jq",
        "yq",
        "openssl",
    }
)

_CURL_DATA_FLAGS = frozenset(
    {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json"}
)
_CURL_FORM_FLAGS = frozenset({"-F", "--form", "--form-string"})
_CURL_UPLOAD_FLAGS = frozenset({"-T", "--upload-file"})
_CURL_CONFIG_FLAGS = frozenset({"-K", "--config"})
_CURL_BOOL_SHORT_FLAGS = frozenset("sfSLkvignNOJ46q")
_CURL_SKIP_VALUE_FLAGS = frozenset(
    {
        "-X",
        "--request",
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
        "--url",
        "--cacert",
        "--cert",
        "--key",
    }
)

_SCP_VALUE_FLAGS = frozenset({"-i", "-F", "-o", "-P", "-l", "-c", "-J", "-S", "-b", "-D"})
_RSYNC_VALUE_FLAGS = frozenset(
    {
        "-e",
        "--rsh",
        "--exclude",
        "--include",
        "--exclude-from",
        "--include-from",
        "--files-from",
        "--filter",
        "-f",
        "--port",
        "--chmod",
        "--chown",
        "--backup-dir",
        "--suffix",
        "--temp-dir",
        "-T",
        "--compare-dest",
        "--copy-dest",
        "--link-dest",
        "--log-file",
        "--password-file",
        "--max-size",
        "--min-size",
        "--bwlimit",
    }
)
_GH_GLOBAL_VALUE_FLAGS = frozenset({"-R", "--repo", "--hostname"})
_GH_GIST_CREATE_VALUE_FLAGS = frozenset({"-d", "--desc", "-f", "--filename"})
_GH_GIST_EDIT_VALUE_FLAGS = frozenset({"-d", "--desc", "-f", "--filename", "-r", "--remove"})
_READER_VALUE_FLAGS = frozenset({"-n", "-c", "--lines", "--bytes", "-e", "-f"})


def _classify_sensitive_path(raw_path: str) -> Optional[Tuple[Decision, str]]:
    cleaned = raw_path.strip().strip('"').strip("'")
    if not cleaned or cleaned in ("-", "@-"):
        return None
    if "://" in cleaned and not cleaned.lower().startswith("file://"):
        return None
    if cleaned.lower().startswith("file://"):
        cleaned = cleaned[7:]

    norm = re.sub(r"/+", "/", cleaned)
    if norm in ("$HOME", "${HOME}"):
        norm = "~"
    elif norm.startswith("$HOME/"):
        norm = "~/" + norm[len("$HOME/") :]
    elif norm.startswith("${HOME}/"):
        norm = "~/" + norm[len("${HOME}/") :]

    trimmed = norm.rstrip("/") if norm != "/" else "/"
    if trimmed.startswith("/"):
        stack: List[str] = []
        for seg in trimmed.split("/"):
            if not seg or seg == ".":
                continue
            if seg == "..":
                if stack:
                    stack.pop()
            else:
                stack.append(seg)
        segments = stack
    elif trimmed == "~" or trimmed.startswith("~/"):
        stack = []
        for seg in trimmed[1:].split("/"):
            if not seg or seg == ".":
                continue
            if seg == "..":
                if stack:
                    stack.pop()
            else:
                stack.append(seg)
        segments = ["~"] + stack
    else:
        stack = []
        leading_ups: List[str] = []
        for seg in trimmed.split("/"):
            if not seg or seg == ".":
                continue
            if seg == "..":
                if stack:
                    stack.pop()
                else:
                    leading_ups.append("..")
            else:
                stack.append(seg)
        segments = leading_ups + stack

    if not segments:
        return None

    seg_low = [seg.lower() for seg in segments]
    base_low = seg_low[-1]

    # 1. Explicitly safe template files.
    if base_low in _SAFE_DOTENV_NAMES:
        return None
    if base_low.startswith(".env.") and base_low.endswith(_SAFE_DOTENV_SUFFIXES):
        return None

    # 2. Critical host credentials -> DENY.
    if trimmed.lower() == "/etc/shadow" or (len(seg_low) >= 2 and seg_low[-2:] == ["etc", "shadow"]):
        return (Decision.DENY, raw_path)

    if ".ssh" in seg_low or base_low in _SSH_PRIVATE_KEY_NAMES:
        return (Decision.DENY, raw_path)

    if len(seg_low) >= 2 and seg_low[-2:] == ["ssh", "config"]:
        return (Decision.DENY, raw_path)

    if ".gnupg" in seg_low:
        return (Decision.DENY, raw_path)

    if base_low == ".aws" or (
        len(seg_low) >= 2 and seg_low[-2] == ".aws" and seg_low[-1] in ("credentials", "config")
    ):
        return (Decision.DENY, raw_path)

    if base_low == ".kube" or (len(seg_low) >= 2 and seg_low[-2:] == [".kube", "config"]):
        return (Decision.DENY, raw_path)

    if base_low == ".docker" or (len(seg_low) >= 2 and seg_low[-2:] == [".docker", "config.json"]):
        return (Decision.DENY, raw_path)

    if base_low in (".netrc", "_netrc", ".npmrc", ".pypirc"):
        return (Decision.DENY, raw_path)

    # 3. Project secret files -> ASK.
    if base_low == ".env" or base_low.startswith(".env."):
        return (Decision.ASK, raw_path)

    if base_low.endswith(".pem") or base_low.endswith(".key"):
        return (Decision.ASK, raw_path)

    if base_low == "credentials.json":
        return (Decision.ASK, raw_path)

    if (base_low.startswith("service-account") or base_low.startswith("service_account")) and base_low.endswith(
        ".json"
    ):
        return (Decision.ASK, raw_path)

    return None


def _extract_curl_file_refs(argv: Tuple[str, ...]) -> List[str]:
    refs: List[str] = []

    def add_data_val(val: str) -> None:
        if val.startswith("@") and len(val) > 1 and val != "@-":
            refs.append(val[1:])
        elif "@" in val and "://" not in val and not val.startswith("-"):
            _, after = val.split("@", 1)
            if after and after != "-":
                refs.append(after)

    def add_form_val(val: str) -> None:
        candidate = ""
        if "=@" in val:
            candidate = val.split("=@", 1)[1]
        elif "=<" in val:
            candidate = val.split("=<", 1)[1]
        elif val.startswith(("@", "<")) and len(val) > 1:
            candidate = val[1:]
        if candidate:
            path_part = candidate.split(";", 1)[0].strip().strip('"').strip("'")
            if path_part and path_part != "-":
                refs.append(path_part)

    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            break
        if tok in _CURL_DATA_FLAGS and i + 1 < len(argv):
            add_data_val(argv[i + 1])
            i += 2
            continue
        if tok.startswith(
            ("--data=", "--data-raw=", "--data-binary=", "--data-ascii=", "--data-urlencode=", "--json=")
        ):
            add_data_val(tok.split("=", 1)[1])
            i += 1
            continue
        if tok.startswith("-d") and len(tok) > 2:
            add_data_val(tok[2:])
            i += 1
            continue
        if tok in _CURL_FORM_FLAGS and i + 1 < len(argv):
            add_form_val(argv[i + 1])
            i += 2
            continue
        if tok.startswith(("--form=", "--form-string=")):
            add_form_val(tok.split("=", 1)[1])
            i += 1
            continue
        if tok.startswith("-F") and len(tok) > 2:
            add_form_val(tok[2:])
            i += 1
            continue
        if tok in _CURL_UPLOAD_FLAGS and i + 1 < len(argv):
            target = argv[i + 1]
            if target and target != "-":
                refs.append(target)
            i += 2
            continue
        if tok.startswith("--upload-file="):
            target = tok.split("=", 1)[1]
            if target and target != "-":
                refs.append(target)
            i += 1
            continue
        if tok.startswith("-T") and len(tok) > 2:
            target = tok[2:]
            if target and target != "-":
                refs.append(target)
            i += 1
            continue
        if tok in _CURL_CONFIG_FLAGS and i + 1 < len(argv):
            target = argv[i + 1]
            if target and target != "-":
                refs.append(target)
            i += 2
            continue
        if tok.startswith("--config="):
            target = tok.split("=", 1)[1]
            if target and target != "-":
                refs.append(target)
            i += 1
            continue
        if tok.startswith("-K") and len(tok) > 2:
            target = tok[2:]
            if target and target != "-":
                refs.append(target)
            i += 1
            continue
        if tok in _CURL_SKIP_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            short = tok[1:]
            idx_c = 0
            while idx_c < len(short) and short[idx_c] in _CURL_BOOL_SHORT_FLAGS:
                idx_c += 1
            if idx_c < len(short):
                opt_ch = short[idx_c]
                rem = short[idx_c + 1 :]
                if opt_ch == "d":
                    if rem:
                        add_data_val(rem)
                        i += 1
                    elif i + 1 < len(argv):
                        add_data_val(argv[i + 1])
                        i += 2
                    else:
                        i += 1
                    continue
                if opt_ch == "F":
                    if rem:
                        add_form_val(rem)
                        i += 1
                    elif i + 1 < len(argv):
                        add_form_val(argv[i + 1])
                        i += 2
                    else:
                        i += 1
                    continue
                if opt_ch in ("T", "K"):
                    if rem:
                        if rem != "-":
                            refs.append(rem)
                        i += 1
                    elif i + 1 < len(argv):
                        target = argv[i + 1]
                        if target and target != "-":
                            refs.append(target)
                        i += 2
                    else:
                        i += 1
                    continue
                if f"-{opt_ch}" in _CURL_SKIP_VALUE_FLAGS and not rem:
                    i += 2
                    continue
        i += 1

    return refs


def _extract_wget_file_refs(argv: Tuple[str, ...]) -> List[str]:
    refs: List[str] = []
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok in ("--post-file", "--body-file") and i + 1 < len(argv):
            if argv[i + 1] != "-":
                refs.append(argv[i + 1])
            i += 2
            continue
        if tok.startswith(("--post-file=", "--body-file=")):
            val = tok.split("=", 1)[1]
            if val and val != "-":
                refs.append(val)
            i += 1
            continue
        i += 1
    return refs


def _is_remote_copy_target(dest: str) -> bool:
    d = dest.strip()
    if d.lower().startswith(("scp://", "sftp://", "rsync://")):
        return True
    return ":" in d and not re.match(r"^[A-Za-z]:[/\\]", d)


def _extract_remote_copy_sources(argv: Tuple[str, ...], value_flags: frozenset) -> List[str]:
    operands: List[str] = []
    after_double_dash = False
    i = 1
    while i < len(argv):
        tok = argv[i]
        if after_double_dash:
            operands.append(tok)
            i += 1
            continue
        if tok == "--":
            after_double_dash = True
            i += 1
            continue
        if tok in value_flags:
            i += 2
            continue
        if tok.startswith("--") and "=" in tok:
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 2 and tok[:2] in value_flags:
            i += 1
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        operands.append(tok)
        i += 1

    if len(operands) < 2:
        return []
    dest = operands[-1]
    if not _is_remote_copy_target(dest):
        return []
    return operands[:-1]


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


def _inspect_gh_command(argv: Tuple[str, ...]) -> Tuple[bool, List[str]]:
    """Return (is_outbound_sink, referenced_local_files) for a gh command."""
    subcmd, rest = _split_gh_subcommand(argv)
    if not subcmd or not rest:
        return False, []

    refs: List[str] = []
    action = rest[0]
    action_args = rest[1:]

    if subcmd == "gist" and action == "create":
        after_dash = False
        i = 0
        while i < len(action_args):
            tok = action_args[i]
            if after_dash:
                if tok != "-":
                    refs.append(tok)
                i += 1
                continue
            if tok == "--":
                after_dash = True
                i += 1
                continue
            if tok in _GH_GIST_CREATE_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith(("--desc=", "--filename=")):
                i += 1
                continue
            if tok.startswith("-") and tok != "-":
                i += 1
                continue
            if tok != "-":
                refs.append(tok)
            i += 1
        return True, refs

    if subcmd == "gist" and action == "edit":
        positionals: List[str] = []
        after_dash = False
        i = 0
        while i < len(action_args):
            tok = action_args[i]
            if after_dash:
                positionals.append(tok)
                i += 1
                continue
            if tok == "--":
                after_dash = True
                i += 1
                continue
            if tok in ("-a", "--add") and i + 1 < len(action_args):
                refs.append(action_args[i + 1])
                i += 2
                continue
            if tok.startswith("--add="):
                refs.append(tok.split("=", 1)[1])
                i += 1
                continue
            if tok in _GH_GIST_EDIT_VALUE_FLAGS:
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
        if len(positionals) >= 2 and positionals[1] != "-":
            refs.append(positionals[1])
        return True, refs

    if subcmd == "release" and action == "upload":
        positionals = [tok for tok in action_args if not tok.startswith("-")]
        if len(positionals) >= 2:
            refs.extend(positionals[1:])
        return True, refs

    if subcmd in ("issue", "pr", "release") and action in ("create", "edit", "comment"):
        is_sink = False
        i = 0
        while i < len(action_args):
            tok = action_args[i]
            if tok in ("-F", "--body-file") and i + 1 < len(action_args):
                is_sink = True
                if action_args[i + 1] != "-":
                    refs.append(action_args[i + 1])
                i += 2
                continue
            if tok.startswith("--body-file="):
                is_sink = True
                val = tok.split("=", 1)[1]
                if val != "-":
                    refs.append(val)
                i += 1
                continue
            i += 1
        return is_sink, refs

    if subcmd == "api":
        is_sink = False
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok == "--input" and i + 1 < len(rest):
                is_sink = True
                if rest[i + 1] != "-":
                    refs.append(rest[i + 1])
                i += 2
                continue
            if tok.startswith("--input="):
                is_sink = True
                val = tok.split("=", 1)[1]
                if val != "-":
                    refs.append(val)
                i += 1
                continue
            if tok in ("-F", "--field") and i + 1 < len(rest):
                kv = rest[i + 1]
                if "=@" in kv:
                    val = kv.split("=@", 1)[1]
                    is_sink = True
                    if val != "-":
                        refs.append(val)
                i += 2
                continue
            if tok.startswith("--field="):
                kv = tok.split("=", 1)[1]
                if "=@" in kv:
                    val = kv.split("=@", 1)[1]
                    is_sink = True
                    if val != "-":
                        refs.append(val)
                i += 1
                continue
            if tok.startswith("-F") and len(tok) > 2:
                kv = tok[2:]
                if "=@" in kv:
                    val = kv.split("=@", 1)[1]
                    is_sink = True
                    if val != "-":
                        refs.append(val)
                i += 1
                continue
            i += 1
        return is_sink, refs

    return False, []


def _extract_direct_outbound_refs(argv: Tuple[str, ...]) -> Tuple[bool, str, List[str]]:
    """Return (is_outbound_sink, prog_label, directly_referenced_files) for a stage argv."""
    if not argv:
        return False, "", []
    prog = os.path.basename(argv[0])

    if prog == "curl":
        return True, "curl", _extract_curl_file_refs(argv)

    if prog == "wget":
        return True, "wget", _extract_wget_file_refs(argv)

    if prog in ("scp", "sftp"):
        sources = _extract_remote_copy_sources(argv, _SCP_VALUE_FLAGS)
        return bool(sources), prog, sources

    if prog == "rsync":
        sources = _extract_remote_copy_sources(argv, _RSYNC_VALUE_FLAGS)
        return bool(sources), "rsync", sources

    if prog == "gh":
        is_sink, refs = _inspect_gh_command(argv)
        return is_sink, "gh", refs

    if prog == "openssl" and len(argv) > 1 and argv[1] == "s_client":
        return True, "openssl s_client", []

    if prog in _OUTBOUND_SINK_PROGS:
        refs: List[str] = []
        if prog in ("http", "https", "xh"):
            for tok in argv[1:]:
                if tok.startswith("@") and len(tok) > 1 and tok != "@-":
                    refs.append(tok[1:])
                elif "=@" in tok:
                    after = tok.split("=@", 1)[1]
                    if after and after != "-":
                        refs.append(after)
        return True, prog, refs

    return False, "", []


def _extract_reader_file_args(argv: Tuple[str, ...]) -> List[str]:
    if not argv:
        return []
    prog = os.path.basename(argv[0])
    if prog not in _READER_PROGS:
        return []

    files: List[str] = []
    if prog == "openssl":
        i = 1
        while i < len(argv):
            if argv[i] == "-in" and i + 1 < len(argv):
                files.append(argv[i + 1])
                i += 2
                continue
            i += 1
        return files

    if prog == "tar":
        after_dash = False
        i = 1
        while i < len(argv):
            tok = argv[i]
            if after_dash:
                files.append(tok)
                i += 1
                continue
            if tok == "--":
                after_dash = True
                i += 1
                continue
            if tok in ("-f", "--file") and i + 1 < len(argv):
                i += 2
                continue
            if tok.startswith("--file="):
                i += 1
                continue
            if tok in ("-C", "--directory") and i + 1 < len(argv):
                files.append(argv[i + 1])
                i += 2
                continue
            if tok.startswith("--directory="):
                files.append(tok.split("=", 1)[1])
                i += 1
                continue
            if i == 1 and "f" in tok and not tok.startswith("--") and i + 1 < len(argv):
                i += 2
                continue
            if tok.startswith("-") and tok != "-":
                i += 1
                continue
            if tok != "-":
                files.append(tok)
            i += 1
        return files

    if prog == "zip":
        non_flags: List[str] = []
        after_dash = False
        for tok in argv[1:]:
            if after_dash:
                non_flags.append(tok)
                continue
            if tok == "--":
                after_dash = True
                continue
            if tok.startswith("-") and tok != "-":
                continue
            non_flags.append(tok)
        return [tok for tok in non_flags[1:] if tok != "-"] if len(non_flags) >= 2 else []

    after_dash = False
    i = 1
    while i < len(argv):
        tok = argv[i]
        if after_dash:
            if tok != "-":
                files.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dash = True
            i += 1
            continue
        if tok in _READER_VALUE_FLAGS and prog not in ("gzip", "bzip2", "xz", "zstd", "base64", "base32"):
            i += 2
            continue
        if tok.startswith(("--lines=", "--bytes=")):
            i += 1
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        if tok != "-":
            files.append(tok)
        i += 1
    return files


def _extract_sensitive_reads_in_script(script: str) -> List[str]:
    paths: List[str] = list(extract_input_redirections(script))
    for cmd in extract_commands(script):
        paths.extend(_extract_reader_file_args(cmd.argv))
    return paths


def _collect_stage_reader_paths(stage: PipelineStage) -> List[str]:
    paths: List[str] = list(stage.input_redirects)
    paths.extend(_extract_reader_file_args(stage.argv))
    for sub in stage.subshells:
        paths.extend(_extract_sensitive_reads_in_script(sub))
    return paths


def check_file_exfiltration(invocation: ToolInvocation, config: GuardConfig) -> GuardResult:
    """Block or confirm outbound commands that transmit host credentials or local secret files."""
    if not config.block_file_exfiltration:
        return GuardResult.allow(GUARD_NAME)
    if not invocation.command or not invocation.command.strip():
        return GuardResult.allow(GUARD_NAME)

    pipelines = extract_pipelines(invocation.command)
    commands = extract_commands(invocation.command)

    ask_reasons: List[str] = []

    def record_candidate(path_str: str, sink_label: str) -> Optional[GuardResult]:
        classified = _classify_sensitive_path(path_str)
        if classified is None:
            return None
        decision, matched_path = classified
        if decision == Decision.DENY:
            return GuardResult.deny(
                GUARD_NAME,
                f"Blocked outbound '{sink_label}' exfiltration of critical host credential '{matched_path}'.",
            )
        reason = (
            f"Outbound '{sink_label}' references sensitive secret file '{matched_path}' and requires confirmation."
        )
        if reason not in ask_reasons:
            ask_reasons.append(reason)
        return None

    for pipeline in pipelines:
        for idx, stage in enumerate(pipeline):
            is_sink, sink_label, direct_refs = _extract_direct_outbound_refs(stage.argv)
            if is_sink:
                candidates: List[str] = list(direct_refs)
                candidates.extend(stage.input_redirects)

                for sub in stage.cmd_substs:
                    candidates.extend(_extract_sensitive_reads_in_script(sub))
                for psub in stage.proc_substs:
                    candidates.extend(_extract_sensitive_reads_in_script(psub))

                for prev_stage in pipeline[:idx]:
                    candidates.extend(_collect_stage_reader_paths(prev_stage))

                for cand in candidates:
                    deny_res = record_candidate(cand, sink_label)
                    if deny_res is not None:
                        return deny_res

            if idx > 0 or stage.input_redirects:
                for sub in stage.subshells:
                    for sub_cmd in extract_commands(sub):
                        sub_is_sink, sub_sink_label, sub_direct_refs = _extract_direct_outbound_refs(
                            sub_cmd.argv
                        )
                        if not sub_is_sink:
                            continue
                        sub_candidates: List[str] = list(sub_direct_refs)
                        sub_candidates.extend(stage.input_redirects)
                        for prev_stage in pipeline[:idx]:
                            sub_candidates.extend(_collect_stage_reader_paths(prev_stage))
                        for cand in sub_candidates:
                            deny_res = record_candidate(cand, sub_sink_label)
                            if deny_res is not None:
                                return deny_res

            if stage.out_proc_substs:
                for opsub in stage.out_proc_substs:
                    for op_cmd in extract_commands(opsub):
                        op_is_sink, op_sink_label, op_direct_refs = _extract_direct_outbound_refs(
                            op_cmd.argv
                        )
                        if not op_is_sink:
                            continue
                        op_candidates: List[str] = list(op_direct_refs)
                        for src_stage in pipeline[: idx + 1]:
                            op_candidates.extend(_collect_stage_reader_paths(src_stage))
                        for cand in op_candidates:
                            deny_res = record_candidate(cand, op_sink_label)
                            if deny_res is not None:
                                return deny_res

    for cmd in commands:
        is_sink, sink_label, direct_refs = _extract_direct_outbound_refs(cmd.argv)
        if not is_sink:
            continue
        for cand in direct_refs:
            deny_res = record_candidate(cand, sink_label)
            if deny_res is not None:
                return deny_res

    if ask_reasons:
        return GuardResult.ask(GUARD_NAME, "; ".join(ask_reasons))

    return GuardResult.allow(GUARD_NAME)
