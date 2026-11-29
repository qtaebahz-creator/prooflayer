from __future__ import annotations

from fnmatch import fnmatchcase

from .models import ApprovalRule, ExecutionContract


def matches(pattern: str, action: str) -> bool:
    return fnmatchcase(action, pattern)


def is_denied(contract: ExecutionContract, action: str) -> bool:
    return any(matches(pattern, action) for pattern in contract.denied_tools)


def is_allowed(contract: ExecutionContract, action: str) -> bool:
    return any(matches(pattern, action) for pattern in contract.allowed_tools)


def is_simulation_only(contract: ExecutionContract, action: str) -> bool:
    return any(matches(pattern, action) for pattern in contract.simulate_only_tools)


def approval_rule(contract: ExecutionContract, action: str) -> ApprovalRule | None:
    for rule in contract.approvals:
        if matches(rule.before, action):
            return rule
    return None


def pattern_is_within(child_pattern: str, parent_pattern: str) -> bool:
    """Conservative proof that a child tool pattern cannot widen parent authority."""
    if child_pattern == parent_pattern or parent_pattern == "*":
        return True
    if parent_pattern.endswith("*"):
        parent_prefix = parent_pattern[:-1]
        if child_pattern.startswith(parent_prefix):
            return True
    return False


def allowlist_is_within(child: tuple[str, ...], parent: tuple[str, ...]) -> bool:
    return all(
        any(pattern_is_within(child_pattern, parent_pattern) for parent_pattern in parent)
        for child_pattern in child
    )
