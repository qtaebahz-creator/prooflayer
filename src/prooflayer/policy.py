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


def declared_price(contract: ExecutionContract, action: str) -> float | None:
    """Price the contract declares for one call of ``action``, or None.

    An exact tool name wins. Otherwise the highest price among matching
    wildcard patterns applies (the conservative choice), then
    ``defaultToolPriceUsd``.
    """
    for pattern, price in contract.tool_prices_usd:
        if pattern == action:
            return price
    matching = [price for pattern, price in contract.tool_prices_usd if matches(pattern, action)]
    if matching:
        return max(matching)
    return contract.default_tool_price_usd


def charged_cost(contract: ExecutionContract, action: str, estimated_cost_usd: float) -> tuple[float, str]:
    """Cost to charge for one call and where it came from.

    The agent may report a higher cost than the contract price, never a lower one.
    """
    estimate = float(estimated_cost_usd)
    price = declared_price(contract, action)
    if price is None:
        return estimate, "agent_estimate"
    if estimate > price:
        return estimate, "agent_estimate"
    return price, "contract_price"
