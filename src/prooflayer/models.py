from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from .errors import ContractError


class ContractStatus(StrEnum):
    DRAFT = "draft"
    APPROVED = "approved"
    ACTIVE = "active"
    PAUSED = "paused"
    FULFILLED = "fulfilled"
    FAILED = "failed"
    COMPENSATED = "compensated"
    DISPUTED = "disputed"
    EXPIRED = "expired"
    REVOKED = "revoked"
    RECOVERING = "recovering"


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"
    SIMULATE_ONLY = "simulate_only"


@dataclass(frozen=True, slots=True)
class SuccessCriterion:
    id: str
    type: str
    description: str
    required: bool
    check: str | None
    evidence_from: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ApprovalRule:
    before: str
    required_role: str
    mode: str


@dataclass(frozen=True, slots=True)
class RecoveryAction:
    id: str
    tool: str
    action_class: str
    required_role: str


@dataclass(frozen=True, slots=True)
class ExecutionContract:
    spec_version: str
    contract_id: str
    document: dict[str, Any]
    allowed_tools: tuple[str, ...]
    denied_tools: tuple[str, ...]
    simulate_only_tools: tuple[str, ...]
    maximum_cost_usd: float
    maximum_tool_calls: int
    maximum_delegation_depth: int
    maximum_recovery_cost_usd: float
    maximum_recovery_tool_calls: int
    deadline: datetime | None
    criteria: tuple[SuccessCriterion, ...]
    approvals: tuple[ApprovalRule, ...]
    parent_contract_id: str | None
    delegated_by: str | None
    recovery_strategy: str
    recovery_actions: tuple[RecoveryAction, ...]
    tool_prices_usd: tuple[tuple[str, float], ...] = ()
    default_tool_price_usd: float | None = None

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "ExecutionContract":
        if not isinstance(value, dict):
            raise ContractError("contract must be a JSON object")

        required = {
            "specVersion",
            "contractId",
            "issuer",
            "goal",
            "permissions",
            "constraints",
            "successCriteria",
            "recovery",
        }
        missing = sorted(required.difference(value))
        if missing:
            raise ContractError(f"missing required fields: {', '.join(missing)}")
        if value["specVersion"] not in {"0.1.0", "0.2.0"}:
            raise ContractError("only specVersion 0.1.0 and 0.2.0 are supported")
        if not isinstance(value["contractId"], str) or not value["contractId"].strip():
            raise ContractError("contractId must be a non-empty string")

        issuer = value["issuer"]
        if not isinstance(issuer, dict) or not issuer.get("id") or not issuer.get("type"):
            raise ContractError("issuer requires type and id")
        goal = value["goal"]
        if not isinstance(goal, dict) or not str(goal.get("description", "")).strip():
            raise ContractError("goal.description must be non-empty")

        permissions = value["permissions"]
        if not isinstance(permissions, dict):
            raise ContractError("permissions must be an object")
        allowed = _string_list(permissions.get("allowedTools"), "permissions.allowedTools", nonempty=True)
        denied = _string_list(permissions.get("deniedTools"), "permissions.deniedTools")
        simulate = _string_list(permissions.get("simulateOnlyTools", []), "permissions.simulateOnlyTools")

        constraints = value["constraints"]
        if not isinstance(constraints, dict):
            raise ContractError("constraints must be an object")
        max_cost = constraints.get("maximumCostUsd")
        max_calls = constraints.get("maximumToolCalls")
        max_depth = constraints.get("maximumDelegationDepth", 0)
        if not isinstance(max_cost, (int, float)) or isinstance(max_cost, bool) or max_cost < 0:
            raise ContractError("constraints.maximumCostUsd must be a non-negative number")
        if not isinstance(max_calls, int) or isinstance(max_calls, bool) or max_calls < 1:
            raise ContractError("constraints.maximumToolCalls must be a positive integer")
        if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 0:
            raise ContractError("constraints.maximumDelegationDepth must be a non-negative integer")
        deadline = _parse_datetime(constraints.get("deadline"))
        tool_prices, default_tool_price = _parse_tool_prices(constraints)

        raw_criteria = value["successCriteria"]
        if not isinstance(raw_criteria, list) or not raw_criteria:
            raise ContractError("successCriteria must be a non-empty array")
        criteria: list[SuccessCriterion] = []
        criterion_ids: set[str] = set()
        allowed_types = {"deterministic", "external_attestation", "human", "semantic"}
        for raw in raw_criteria:
            if not isinstance(raw, dict):
                raise ContractError("each success criterion must be an object")
            criterion_id = str(raw.get("id", "")).strip()
            if not criterion_id or criterion_id in criterion_ids:
                raise ContractError("success criterion ids must be non-empty and unique")
            criterion_ids.add(criterion_id)
            criterion_type = raw.get("type")
            if criterion_type not in allowed_types:
                raise ContractError(f"unsupported criterion type: {criterion_type}")
            if not isinstance(raw.get("required"), bool):
                raise ContractError(f"criterion {criterion_id} requires a boolean required field")
            description = str(raw.get("description", "")).strip()
            if not description:
                raise ContractError(f"criterion {criterion_id} requires a description")
            criteria.append(
                SuccessCriterion(
                    id=criterion_id,
                    type=criterion_type,
                    description=description,
                    required=raw["required"],
                    check=raw.get("check"),
                    evidence_from=tuple(
                        _string_list(raw.get("evidenceFrom", []), f"criterion {criterion_id}.evidenceFrom")
                    ),
                )
            )

        approvals: list[ApprovalRule] = []
        for raw in value.get("approvals", []):
            if not isinstance(raw, dict) or not raw.get("before") or not raw.get("requiredRole"):
                raise ContractError("approval rules require before and requiredRole")
            mode = raw.get("mode", "once")
            if mode not in {"once", "every_time"}:
                raise ContractError("approval mode must be once or every_time")
            approvals.append(
                ApprovalRule(
                    before=str(raw["before"]),
                    required_role=str(raw["requiredRole"]),
                    mode=mode,
                )
            )

        delegation = value.get("delegation")
        parent_contract_id: str | None = None
        delegated_by: str | None = None
        if delegation is not None:
            if not isinstance(delegation, dict):
                raise ContractError("delegation must be an object")
            parent_contract_id = str(delegation.get("parentContractId", "")).strip()
            delegated_by = str(delegation.get("delegatedBy", "")).strip()
            if not parent_contract_id or not delegated_by:
                raise ContractError("delegation requires parentContractId and delegatedBy")

        recovery = value["recovery"]
        if not isinstance(recovery, dict) or recovery.get("strategy") not in {
            "none",
            "inverse",
            "compensate",
            "manual",
        }:
            raise ContractError("recovery.strategy is invalid")
        raw_recovery_actions = recovery.get("actions")
        if not isinstance(raw_recovery_actions, list):
            raise ContractError("recovery.actions must be an array")
        recovery_actions: list[RecoveryAction] = []
        recovery_ids: set[str] = set()
        for index, raw in enumerate(raw_recovery_actions):
            if isinstance(raw, str) and raw:
                action_id = raw
                tool = raw
                action_class = "compensating" if recovery["strategy"] == "compensate" else recovery["strategy"]
                required_role = "contract_issuer"
            elif isinstance(raw, dict):
                action_id = str(raw.get("id", "")).strip()
                tool = str(raw.get("tool", "")).strip()
                action_class = str(raw.get("class", "")).strip()
                required_role = str(raw.get("requiredRole", "contract_issuer")).strip()
                if action_class not in {"inverse", "compensating", "manual"}:
                    raise ContractError(f"recovery action {index} has an invalid class")
            else:
                raise ContractError("recovery actions must be strings or typed action objects")
            if not action_id or not tool or not required_role or action_id in recovery_ids:
                raise ContractError("recovery action ids, tools, and roles must be non-empty; ids must be unique")
            recovery_ids.add(action_id)
            recovery_actions.append(
                RecoveryAction(
                    id=action_id,
                    tool=tool,
                    action_class=action_class,
                    required_role=required_role,
                )
            )
        max_recovery_cost = constraints.get("maximumRecoveryCostUsd", 0.0)
        max_recovery_calls = constraints.get("maximumRecoveryToolCalls", len(recovery_actions))
        if (
            not isinstance(max_recovery_cost, (int, float))
            or isinstance(max_recovery_cost, bool)
            or max_recovery_cost < 0
        ):
            raise ContractError("constraints.maximumRecoveryCostUsd must be a non-negative number")
        if (
            not isinstance(max_recovery_calls, int)
            or isinstance(max_recovery_calls, bool)
            or max_recovery_calls < 0
        ):
            raise ContractError("constraints.maximumRecoveryToolCalls must be a non-negative integer")
        if recovery_actions and max_recovery_calls < len(recovery_actions):
            raise ContractError("maximumRecoveryToolCalls must cover every declared recovery action")

        return cls(
            spec_version=value["specVersion"],
            contract_id=value["contractId"],
            document=deepcopy(value),
            allowed_tools=tuple(allowed),
            denied_tools=tuple(denied),
            simulate_only_tools=tuple(simulate),
            maximum_cost_usd=float(max_cost),
            maximum_tool_calls=max_calls,
            maximum_delegation_depth=max_depth,
            maximum_recovery_cost_usd=float(max_recovery_cost),
            maximum_recovery_tool_calls=max_recovery_calls,
            deadline=deadline,
            criteria=tuple(criteria),
            approvals=tuple(approvals),
            parent_contract_id=parent_contract_id,
            delegated_by=delegated_by,
            recovery_strategy=str(recovery["strategy"]),
            recovery_actions=tuple(recovery_actions),
            tool_prices_usd=tool_prices,
            default_tool_price_usd=default_tool_price,
        )

    def criterion(self, criterion_id: str) -> SuccessCriterion:
        for criterion in self.criteria:
            if criterion.id == criterion_id:
                return criterion
        raise ContractError(f"unknown success criterion: {criterion_id}")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat().replace("+00:00", "Z")


def _string_list(value: Any, field: str, *, nonempty: bool = False) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise ContractError(f"{field} must be an array of non-empty strings")
    if nonempty and not value:
        raise ContractError(f"{field} must not be empty")
    return list(value)


def _parse_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ContractError("constraints.deadline must be an ISO 8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ContractError("constraints.deadline must be a valid ISO 8601 date-time") from exc
    if parsed.tzinfo is None:
        raise ContractError("constraints.deadline must include a timezone")
    return parsed.astimezone(timezone.utc)


def _parse_tool_prices(constraints: dict[str, Any]) -> tuple[tuple[tuple[str, float], ...], float | None]:
    """Contract-declared prices per tool (Phase 227).

    The price an agent reports for its own call cannot be trusted: a real MCP
    client such as Claude Code sends no cost at all. The human who writes the
    contract therefore declares what each tool costs, and the gateway charges
    at least that price.
    """
    raw_prices = constraints.get("toolPricesUsd", {})
    if not isinstance(raw_prices, dict):
        raise ContractError("constraints.toolPricesUsd must be an object")
    prices: list[tuple[str, float]] = []
    for pattern, price in raw_prices.items():
        if not isinstance(pattern, str) or not pattern.strip():
            raise ContractError("constraints.toolPricesUsd keys must be non-empty strings")
        if not isinstance(price, (int, float)) or isinstance(price, bool) or price < 0 or price != price:
            raise ContractError(f"constraints.toolPricesUsd[{pattern!r}] must be a non-negative number")
        prices.append((pattern, float(price)))
    default_price = constraints.get("defaultToolPriceUsd")
    if default_price is not None:
        if (
            not isinstance(default_price, (int, float))
            or isinstance(default_price, bool)
            or default_price < 0
            or default_price != default_price
        ):
            raise ContractError("constraints.defaultToolPriceUsd must be a non-negative number")
        default_price = float(default_price)
    return tuple(prices), default_price
