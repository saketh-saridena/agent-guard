"""Core evaluation pipeline coordinating all configured security guards."""
from datetime import datetime
from typing import List, Mapping, Optional

from agent_guard.guards.deploy_window import check_deploy_window
from agent_guard.guards.destructive_ops import check_destructive_ops
from agent_guard.guards.file_exfiltration import check_file_exfiltration
from agent_guard.guards.public_repo import check_public_repo
from agent_guard.guards.sensitive_terms import check_sensitive_terms
from agent_guard.types import Decision, GuardConfig, GuardResult, ToolInvocation


def _extend_unique(target: List[str], items: tuple) -> None:
    for item in items:
        if item and item not in target:
            target.append(item)


def evaluate(
    invocation: ToolInvocation,
    config: GuardConfig,
    now: Optional[datetime] = None,
    env: Optional[Mapping[str, str]] = None,
) -> GuardResult:
    """Evaluate a ToolInvocation across all configured guards."""
    warnings: List[str] = []
    asks: List[GuardResult] = []

    checks = (
        lambda: check_public_repo(invocation, config),
        lambda: check_destructive_ops(invocation, config),
        lambda: check_file_exfiltration(invocation, config),
        lambda: check_deploy_window(invocation, config, now=now, env=env),
        lambda: check_sensitive_terms(invocation, config, env=env),
    )

    for run_check in checks:
        res = run_check()
        _extend_unique(warnings, res.warnings)
        if res.decision == Decision.DENY:
            return GuardResult.deny(
                guard=res.guard,
                reason=res.reason,
                warnings=tuple(warnings),
            )
        if res.decision == Decision.ASK:
            asks.append(res)

    if asks:
        guard_names = ",".join(dict.fromkeys(r.guard for r in asks))
        combined_reason = "; ".join(r.reason for r in asks if r.reason)
        return GuardResult.ask(
            guard=guard_names,
            reason=combined_reason,
            warnings=tuple(warnings),
        )

    return GuardResult.allow(guard="agent-guard", warnings=tuple(warnings))
