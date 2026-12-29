"""Core data models shared across all guards and harness adapters."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple


class Decision(str, Enum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


@dataclass(frozen=True)
class GuardResult:
    decision: Decision
    guard: str
    reason: str = ""
    warnings: Tuple[str, ...] = ()

    @classmethod
    def allow(cls, guard: str = "agent-guard", warnings: Tuple[str, ...] = ()) -> "GuardResult":
        return cls(decision=Decision.ALLOW, guard=guard, reason="", warnings=warnings)

    @classmethod
    def ask(cls, guard: str, reason: str, warnings: Tuple[str, ...] = ()) -> "GuardResult":
        return cls(decision=Decision.ASK, guard=guard, reason=reason, warnings=warnings)

    @classmethod
    def deny(cls, guard: str, reason: str, warnings: Tuple[str, ...] = ()) -> "GuardResult":
        return cls(decision=Decision.DENY, guard=guard, reason=reason, warnings=warnings)


@dataclass(frozen=True)
class ToolInvocation:
    harness: str
    tool_name: str
    command: str = ""
    cwd: str = ""
    text_fields: Tuple[Tuple[str, str], ...] = ()
    file_paths: Tuple[str, ...] = ()


@dataclass(frozen=True)
class DeployWindowRule:
    name: str
    timezone: str
    start: str
    end: str
    days: Tuple[str, ...] = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
    app_patterns: Tuple[str, ...] = ()
    exact_apps: Tuple[str, ...] = ()
    bundle_keys: Tuple[str, ...] = ()
    repo_dirs: Tuple[str, ...] = ()
    cli_verbs: Tuple[str, ...] = ("deploy", "start", "apply", "release")
    block_unnamed_targets: bool = True


@dataclass(frozen=True)
class GuardConfig:
    block_public_repos: bool = True
    block_destructive_ops: bool = True
    block_file_exfiltration: bool = True
    scan_secrets: bool = True
    scan_blocklist: bool = True
    blocklist_path: Optional[str] = None
    deploy_windows: Tuple[DeployWindowRule, ...] = ()
    extra_secret_patterns: Tuple[Tuple[str, str], ...] = ()
    extra: Dict[str, object] = field(default_factory=dict)
