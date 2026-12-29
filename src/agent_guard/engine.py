"""Core evaluation pipeline coordinating all configured security guards."""
from datetime import datetime
from typing import List, Mapping, Optional

from agent_guard.guards.deploy_window import check_deploy_window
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
    """Evaluate a ToolInvocation through public_repo, deploy_window, and sensitive_terms."""
    warnings: List[str] = []
    asks: List[GuardResult] = []

    res_public = check_public_repo(invocation, config)
    _extend_unique(warnings, res_public.warnings)
    if res_public.decision == Decision.DENY:
        return GuardResult.deny(
            guard=res_public.guard,
            reason=res_public.reason,
            warnings=tuple(warnings),
        )
    if res_public.decision == Decision.ASK:
        asks.append(res_public)

    res_deploy = check_deploy_window(invocation, config, now=now, env=env)
    _extend_unique(warnings, res_deploy.warnings)
    if res_deploy.decision == Decision.DENY:
        return GuardResult.deny(
            guard=res_deploy.guard,
            reason=res_deploy.reason,
            warnings=tuple(warnings),
        )
    if res_deploy.decision == Decision.ASK:
        asks.append(res_deploy)

    res_sensitive = check_sensitive_terms(invocation, config, env=env)
    _extend_unique(warnings, res_sensitive.warnings)
    if res_sensitive.decision == Decision.DENY:
        return GuardResult.deny(
            guard=res_sensitive.guard,
            reason=res_sensitive.reason,
            warnings=tuple(warnings),
        )
    if res_sensitive.decision == Decision.ASK:
        asks.append(res_sensitive)

    if asks:
        guard_names = ",".join(dict.fromkeys(r.guard for r in asks))
        combined_reason = "; ".join(r.reason for r in asks if r.reason)
        return GuardResult.ask(
            guard=guard_names,
            reason=combined_reason,
            warnings=tuple(warnings),
        )

    return GuardResult.allow(guard="agent-guard", warnings=tuple(warnings))
