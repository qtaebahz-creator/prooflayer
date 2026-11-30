from __future__ import annotations

import uuid
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from threading import RLock
from typing import Any

from .errors import ContractError, ContractNotFound, InvalidTransition
from .ledger import EventLedger, sha256_json
from .models import ContractStatus, Decision, ExecutionContract, iso_now, utc_now
from .policy import (
    allowlist_is_within,
    approval_rule,
    charged_cost,
    is_allowed,
    is_denied,
    is_simulation_only,
    matches,
)
from .signing import HMACSigner, Signer


_SECRET_FIELD_MARKERS = (
    "password",
    "passwd",
    "passphrase",
    "privatekey",
    "private_key",
    "secret",
    "token",
    "apikey",
    "api_key",
    "accesskey",
    "access_key",
    "credential",
    "bearer",
    "cookie",
    "connectionstring",
)


def _assert_no_embedded_secrets(value: Any, path: str = "contract") -> None:
    """Keep credentials out of wizard-authored durable documents and bundles."""
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = str(key).replace("-", "_").lower()
            compact = normalized.replace("_", "")
            if any(marker.replace("_", "") in compact for marker in _SECRET_FIELD_MARKERS):
                raise ContractError(
                    f"{path}.{key} looks like a secret field; store credentials outside the contract"
                )
            _assert_no_embedded_secrets(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _assert_no_embedded_secrets(child, f"{path}[{index}]")


def _authorization_is_live(value: dict[str, Any]) -> bool:
    if value.get("revokedAt"):
        return False
    try:
        expires_at = datetime.fromisoformat(
            str(value["expiresAt"]).replace("Z", "+00:00")
        ).astimezone(timezone.utc)
    except (KeyError, TypeError, ValueError):
        return False
    return utc_now() < expires_at


@dataclass(slots=True)
class ContractRuntime:
    contract: ExecutionContract
    status: ContractStatus = ContractStatus.DRAFT
    tool_calls: int = 0
    cost_usd: float = 0.0
    approvals: list[dict[str, Any]] = field(default_factory=list)
    pending_approvals: list[dict[str, Any]] = field(default_factory=list)
    evidence: dict[str, dict[str, Any]] = field(default_factory=dict)
    idempotent_decisions: dict[str, dict[str, Any]] = field(default_factory=dict)
    issued_authorizations: dict[str, dict[str, Any]] = field(default_factory=dict)
    parent_contract_id: str | None = None
    child_contract_ids: list[str] = field(default_factory=list)
    delegation_depth: int = 0
    revocation: dict[str, Any] | None = None
    recovery_plan: list[dict[str, Any]] = field(default_factory=list)
    recovery_tool_calls: int = 0
    recovery_cost_usd: float = 0.0
    receipt: dict[str, Any] | None = None


class ProofLayerGateway:
    """Reference policy-enforcement and evidence-closure runtime."""

    def __init__(
        self,
        signer: Signer | None = None,
        ledger: EventLedger | Any | None = None,
        state_store: Any | None = None,
    ) -> None:
        self.signer = signer or HMACSigner(b"prooflayer-development-secret")
        self.ledger = ledger or EventLedger()
        self.state_store = state_store
        self._contracts: dict[str, ContractRuntime] = {}
        self._lock = RLock()
        self.recovered_contract_count = 0
        if self.state_store is not None:
            self._restore_runtimes()

    def register_contract(self, document: dict[str, Any]) -> dict[str, Any]:
        # Phase 220 (F1): the API path must enforce the same no-secrets rule
        # as the wizard preview, so credentials never reach the ledger/store.
        _assert_no_embedded_secrets(document)
        contract = ExecutionContract.from_dict(document)
        with self._lock:
            if contract.contract_id in self._contracts:
                raise ContractError(f"contract already exists: {contract.contract_id}")
            self._contracts[contract.contract_id] = ContractRuntime(contract=contract)
            self.ledger.append(
                contract.contract_id,
                "contract.registered",
                {
                    "specVersion": contract.spec_version,
                    "contractHash": sha256_json(contract.document),
                    "issuerId": contract.document["issuer"]["id"],
                },
            )
            self._persist(self._contracts[contract.contract_id])
            return self.get_state(contract.contract_id)

    def preview_contract(
        self,
        document: dict[str, Any],
        *,
        parent_contract_id: str | None = None,
        delegated_by: str = "",
    ) -> dict[str, Any]:
        """Validate a UI-authored contract without changing durable state.

        The preview uses the same delegation and budget checks as registration,
        so the operator sees the effective inherited authority before saving.
        """
        _assert_no_embedded_secrets(document)
        with self._lock:
            if parent_contract_id:
                parent = self._runtime(parent_contract_id)
                child, child_depth = self._prepare_subcontract(
                    parent_contract_id,
                    parent,
                    document,
                    delegated_by=delegated_by,
                )
                return self._preview_summary(
                    child,
                    mode="delegated",
                    parent=parent,
                    delegation_depth=child_depth,
                )

            contract = ExecutionContract.from_dict(deepcopy(document))
            if contract.parent_contract_id:
                raise ContractError(
                    "a root contract preview may not contain a delegation block"
                )
            if contract.contract_id in self._contracts:
                raise ContractError(f"contract already exists: {contract.contract_id}")
            return self._preview_summary(contract, mode="root")

    def register_subcontract(
        self,
        parent_contract_id: str,
        document: dict[str, Any],
        *,
        delegated_by: str,
    ) -> dict[str, Any]:
        """Register a child contract whose authority is provably no wider than its parent."""
        _assert_no_embedded_secrets(document)
        with self._lock:
            parent = self._runtime(parent_contract_id)
            child, child_depth = self._prepare_subcontract(
                parent_contract_id,
                parent,
                document,
                delegated_by=delegated_by,
            )

            runtime = ContractRuntime(
                contract=child,
                parent_contract_id=parent_contract_id,
                delegation_depth=child_depth,
            )
            self._contracts[child.contract_id] = runtime
            parent.child_contract_ids.append(child.contract_id)
            self.ledger.append(
                child.contract_id,
                "contract.delegated",
                {
                    "parentContractId": parent_contract_id,
                    "delegatedBy": delegated_by,
                    "delegationDepth": child_depth,
                    "costBudgetUsd": child.maximum_cost_usd,
                    "toolCallBudget": child.maximum_tool_calls,
                    "contractHash": sha256_json(child.document),
                },
            )
            self.ledger.append(
                parent_contract_id,
                "delegation.reserved",
                {
                    "childContractId": child.contract_id,
                    "costBudgetUsd": child.maximum_cost_usd,
                    "toolCallBudget": child.maximum_tool_calls,
                },
            )
            self._persist(parent)
            self._persist(runtime)
            return self.get_state(child.contract_id)

    def _prepare_subcontract(
        self,
        parent_contract_id: str,
        parent: ContractRuntime,
        document: dict[str, Any],
        *,
        delegated_by: str,
    ) -> tuple[ExecutionContract, int]:
        self._require_status(parent, ContractStatus.ACTIVE)
        if delegated_by != parent.contract.document["issuer"]["id"]:
            raise ContractError("only the parent issuer may delegate authority")

        child_document = deepcopy(document)
        child_document["delegation"] = {
            "parentContractId": parent_contract_id,
            "delegatedBy": delegated_by,
        }
        permissions = child_document.setdefault("permissions", {})
        inherited_denials = list(parent.contract.denied_tools)
        permissions["deniedTools"] = list(
            dict.fromkeys(inherited_denials + list(permissions.get("deniedTools", [])))
        )
        inherited_simulation = list(parent.contract.simulate_only_tools)
        permissions["simulateOnlyTools"] = list(
            dict.fromkeys(
                inherited_simulation + list(permissions.get("simulateOnlyTools", []))
            )
        )
        approvals = list(child_document.get("approvals", []))
        inherited_approval_keys = {
            (str(item.get("before")), str(item.get("requiredRole")))
            for item in approvals
            if isinstance(item, dict)
        }
        for rule in parent.contract.approvals:
            if (rule.before, rule.required_role) not in inherited_approval_keys:
                approvals.append(
                    {
                        "before": rule.before,
                        "requiredRole": rule.required_role,
                        "mode": rule.mode,
                    }
                )
        child_document["approvals"] = approvals
        child = ExecutionContract.from_dict(child_document)
        if child.contract_id in self._contracts:
            raise ContractError(f"contract already exists: {child.contract_id}")
        if not allowlist_is_within(child.allowed_tools, parent.contract.allowed_tools):
            raise ContractError("subcontract allowlist would widen parent authority")

        child_depth = parent.delegation_depth + 1
        if child_depth > parent.contract.maximum_delegation_depth:
            raise ContractError("parent delegation depth limit would be exceeded")
        remaining_depth = parent.contract.maximum_delegation_depth - child_depth
        if child.maximum_delegation_depth > remaining_depth:
            raise ContractError("subcontract may not delegate deeper than its parent permits")
        if parent.contract.deadline:
            if child.deadline is None or child.deadline > parent.contract.deadline:
                raise ContractError("subcontract deadline may not exceed the parent deadline")

        usage = self._aggregate_budget(parent)
        if usage["costUsd"] + child.maximum_cost_usd > parent.contract.maximum_cost_usd:
            raise ContractError("subcontract cost budget exceeds parent remaining authority")
        if usage["toolCalls"] + child.maximum_tool_calls > parent.contract.maximum_tool_calls:
            raise ContractError("subcontract tool-call budget exceeds parent remaining authority")
        return child, child_depth

    def _preview_summary(
        self,
        contract: ExecutionContract,
        *,
        mode: str,
        parent: ContractRuntime | None = None,
        delegation_depth: int = 0,
    ) -> dict[str, Any]:
        parent_id = parent.contract.contract_id if parent else None
        return {
            "valid": True,
            "mode": mode,
            "contractId": contract.contract_id,
            "issuer": deepcopy(contract.document["issuer"]),
            "goal": deepcopy(contract.document["goal"]),
            "effectiveDocument": deepcopy(contract.document),
            "authority": {
                "parentContractId": parent_id,
                "delegationDepth": delegation_depth,
                "allowedTools": list(contract.allowed_tools),
                "deniedTools": list(contract.denied_tools),
                "simulateOnlyTools": list(contract.simulate_only_tools),
                "maximumCostUsd": contract.maximum_cost_usd,
                "maximumToolCalls": contract.maximum_tool_calls,
                "maximumDelegationDepth": contract.maximum_delegation_depth,
                "deadline": (
                    contract.deadline.isoformat().replace("+00:00", "Z")
                    if contract.deadline
                    else None
                ),
                "criteriaCount": len(contract.criteria),
                "approvalRuleCount": len(contract.approvals),
                "recoveryActionCount": len(contract.recovery_actions),
            },
        }

    def approve_contract(self, contract_id: str, actor_id: str) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime(contract_id)
            self._require_status(runtime, ContractStatus.DRAFT)
            issuer_id = runtime.contract.document["issuer"]["id"]
            if actor_id != issuer_id:
                raise ContractError("only the declared issuer may approve this release-candidate contract")
            runtime.status = ContractStatus.APPROVED
            self.ledger.append(contract_id, "contract.approved", {"actorId": actor_id})
            self._persist(runtime)
            return self.get_state(contract_id)

    def activate_contract(self, contract_id: str) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime(contract_id)
            self._require_status(runtime, ContractStatus.APPROVED)
            ancestor_reason = self._ancestor_block_reason(runtime)
            if ancestor_reason:
                raise InvalidTransition(ancestor_reason)
            if runtime.contract.deadline and utc_now() >= runtime.contract.deadline:
                runtime.status = ContractStatus.EXPIRED
                self.ledger.append(contract_id, "contract.expired", {"reason": "deadline_passed"})
                self._persist(runtime)
                raise InvalidTransition("contract deadline has passed")
            runtime.status = ContractStatus.ACTIVE
            self.ledger.append(contract_id, "contract.activated", {})
            self._persist(runtime)
            return self.get_state(contract_id)

    def pause_contract(self, contract_id: str, actor_id: str) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime(contract_id)
            self._require_status(runtime, ContractStatus.ACTIVE)
            runtime.status = ContractStatus.PAUSED
            self.ledger.append(contract_id, "contract.paused", {"actorId": actor_id})
            self._persist(runtime)
            return self.get_state(contract_id)

    def resume_contract(self, contract_id: str, actor_id: str) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime(contract_id)
            self._require_status(runtime, ContractStatus.PAUSED)
            ancestor_reason = self._ancestor_block_reason(runtime)
            if ancestor_reason:
                raise InvalidTransition(ancestor_reason)
            runtime.status = ContractStatus.ACTIVE
            self.ledger.append(contract_id, "contract.resumed", {"actorId": actor_id})
            self._persist(runtime)
            return self.get_state(contract_id)

    def revoke_authority(
        self,
        contract_id: str,
        *,
        actor_id: str,
        reason: str,
        cascade: bool = True,
    ) -> dict[str, Any]:
        if not actor_id or not reason:
            raise ContractError("revocation requires actorId and reason")
        with self._lock:
            runtime = self._runtime(contract_id)
            if runtime.status in {
                ContractStatus.FULFILLED,
                ContractStatus.COMPENSATED,
                ContractStatus.DISPUTED,
            }:
                raise InvalidTransition(f"cannot revoke authority from {runtime.status}")
            allowed_actors = {runtime.contract.document["issuer"]["id"]}
            if runtime.parent_contract_id:
                allowed_actors.add(
                    self._runtime(runtime.parent_contract_id).contract.document["issuer"]["id"]
                )
            if actor_id not in allowed_actors:
                raise ContractError("actor is not authorized to revoke this contract")
            self._revoke_runtime(runtime, actor_id=actor_id, reason=reason, cascade=cascade)
            return self.get_state(contract_id)

    def dispute_contract(self, contract_id: str, *, actor_id: str, reason: str) -> dict[str, Any]:
        if not actor_id or not reason:
            raise ContractError("dispute requires actorId and reason")
        with self._lock:
            runtime = self._runtime(contract_id)
            if runtime.status not in {
                ContractStatus.FULFILLED,
                ContractStatus.FAILED,
                ContractStatus.COMPENSATED,
                ContractStatus.REVOKED,
            }:
                raise InvalidTransition(f"cannot dispute contract from {runtime.status}")
            runtime.status = ContractStatus.DISPUTED
            self.ledger.append(
                contract_id,
                "contract.disputed",
                {"actorId": actor_id, "reason": reason},
            )
            self._persist(runtime)
            return self.get_state(contract_id)

    def preview_recovery(self, contract_id: str) -> dict[str, Any]:
        """Return a read-only recovery plan without changing state or the ledger."""
        effect_by_class = {
            "inverse": "Attempt to reverse the original side effect.",
            "compensating": "Apply a compensating action while preserving the audit trail.",
            "manual": "Require a bounded operator action and independent completion evidence.",
            "fallback": "Move the work to the contract's declared safe fallback.",
        }
        with self._lock:
            runtime = self._runtime(contract_id)
            actions = [
                {
                    "id": action.id,
                    "tool": action.tool,
                    "class": action.action_class,
                    "requiredRole": action.required_role,
                    "expectedEffect": effect_by_class.get(
                        action.action_class,
                        "Run the declared bounded recovery action.",
                    ),
                    "gates": [
                        f"Explicit approval from role {action.required_role}",
                        "One-time recovery authorization",
                        "Execution through the governed adapter",
                        "Verified completion evidence",
                    ],
                }
                for action in runtime.contract.recovery_actions
            ]
            blockers: list[str] = []
            if runtime.status not in {ContractStatus.FAILED, ContractStatus.REVOKED}:
                blockers.append("Recovery may start only after failure or revocation.")
            if runtime.contract.recovery_strategy == "none" or not actions:
                blockers.append("The contract has no executable recovery plan.")
            if len(actions) > runtime.contract.maximum_recovery_tool_calls:
                blockers.append(
                    "The recovery tool-call limit is lower than the number of declared actions."
                )
            return {
                "contractId": contract_id,
                "dryRun": True,
                "currentStatus": str(runtime.status),
                "eligibleToStart": not blockers,
                "strategy": runtime.contract.recovery_strategy,
                "issuerId": runtime.contract.document["issuer"]["id"],
                "actions": actions,
                "limits": {
                    "maximumToolCalls": runtime.contract.maximum_recovery_tool_calls,
                    "maximumCostUsd": runtime.contract.maximum_recovery_cost_usd,
                },
                "currentUsage": {
                    "toolCalls": runtime.recovery_tool_calls,
                    "costUsd": runtime.recovery_cost_usd,
                },
                "blockers": blockers,
                "willChangeState": False,
                "willExecuteTools": False,
            }

    def start_recovery(self, contract_id: str, *, actor_id: str) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime(contract_id)
            if runtime.status not in {ContractStatus.FAILED, ContractStatus.REVOKED}:
                raise InvalidTransition("recovery may start only after failure or revocation")
            if runtime.contract.recovery_strategy == "none" or not runtime.contract.recovery_actions:
                raise ContractError("this contract has no executable recovery plan")
            issuer_id = runtime.contract.document["issuer"]["id"]
            if actor_id != issuer_id:
                raise ContractError("only the contract issuer may start recovery")
            if not runtime.recovery_plan:
                runtime.recovery_plan = [
                    {
                        "id": action.id,
                        "tool": action.tool,
                        "class": action.action_class,
                        "requiredRole": action.required_role,
                        "status": "pending_approval",
                    }
                    for action in runtime.contract.recovery_actions
                ]
            runtime.status = ContractStatus.RECOVERING
            self.ledger.append(
                contract_id,
                "recovery.started",
                {
                    "actorId": actor_id,
                    "strategy": runtime.contract.recovery_strategy,
                    "actionCount": len(runtime.recovery_plan),
                },
            )
            self._persist(runtime)
            return self.get_state(contract_id)

    def approve_recovery_action(
        self,
        contract_id: str,
        *,
        action_id: str,
        role: str,
        approver_id: str,
    ) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime(contract_id)
            self._require_status(runtime, ContractStatus.RECOVERING)
            action = self._recovery_action(runtime, action_id)
            if action["status"] != "pending_approval":
                raise InvalidTransition("recovery action is not waiting for approval")
            if role != action["requiredRole"]:
                raise ContractError(f"recovery approval requires role: {action['requiredRole']}")
            if role == "contract_issuer" and approver_id != runtime.contract.document["issuer"]["id"]:
                raise ContractError("contract_issuer approval must come from the declared issuer")
            action["status"] = "approved"
            action["approvalId"] = f"rapr_{uuid.uuid4().hex}"
            action["approverId"] = approver_id
            action["approvedAt"] = iso_now()
            self.ledger.append(
                contract_id,
                "recovery.action_approved",
                {
                    "actionId": action_id,
                    "tool": action["tool"],
                    "approvalId": action["approvalId"],
                    "role": role,
                    "approverId": approver_id,
                },
            )
            self._persist(runtime)
            return deepcopy(action)

    def authorize_recovery_action(
        self,
        contract_id: str,
        *,
        action_id: str,
        arguments: dict[str, Any] | None = None,
        estimated_cost_usd: float = 0.0,
    ) -> dict[str, Any]:
        if arguments is not None and not isinstance(arguments, dict):
            raise ContractError("arguments must be an object")
        if (
            not isinstance(estimated_cost_usd, (int, float))
            or isinstance(estimated_cost_usd, bool)
            or estimated_cost_usd < 0
        ):
            raise ContractError("estimatedCostUsd must be a non-negative number")
        with self._lock:
            runtime = self._runtime(contract_id)
            self._require_status(runtime, ContractStatus.RECOVERING)
            action = self._recovery_action(runtime, action_id)
            if action["status"] != "approved":
                raise ContractError("recovery action requires explicit human approval")
            if runtime.recovery_tool_calls + 1 > runtime.contract.maximum_recovery_tool_calls:
                raise ContractError("recovery tool-call budget exceeded")
            if (
                runtime.recovery_cost_usd + float(estimated_cost_usd)
                > runtime.contract.maximum_recovery_cost_usd
            ):
                raise ContractError("recovery cost budget exceeded")
            runtime.recovery_tool_calls += 1
            runtime.recovery_cost_usd = round(
                runtime.recovery_cost_usd + float(estimated_cost_usd), 8
            )
            action["status"] = "authorized"
            action["authorizationId"] = f"rauth_{uuid.uuid4().hex}"
            action["authorizedAt"] = iso_now()
            self.ledger.append(
                contract_id,
                "recovery.action_authorized",
                {
                    "actionId": action_id,
                    "tool": action["tool"],
                    "authorizationId": action["authorizationId"],
                    "argumentsHash": sha256_json(arguments or {}),
                    "estimatedCostUsd": float(estimated_cost_usd),
                },
            )
            self._persist(runtime)
            return deepcopy(action)

    def complete_recovery_action(
        self,
        contract_id: str,
        *,
        action_id: str,
        verified: bool,
        evidence: Any,
    ) -> dict[str, Any]:
        if not isinstance(verified, bool):
            raise ContractError("verified must be a boolean")
        with self._lock:
            runtime = self._runtime(contract_id)
            self._require_status(runtime, ContractStatus.RECOVERING)
            action = self._recovery_action(runtime, action_id)
            if action["status"] != "authorized":
                raise InvalidTransition("recovery action has not been authorized")
            action["status"] = "completed" if verified else "failed"
            action["verified"] = verified
            action["evidenceHash"] = sha256_json(evidence)
            action["completedAt"] = iso_now()
            self.ledger.append(
                contract_id,
                "recovery.action_completed",
                {
                    "actionId": action_id,
                    "verified": verified,
                    "evidenceHash": action["evidenceHash"],
                },
            )
            if verified and all(item["status"] == "completed" for item in runtime.recovery_plan):
                runtime.status = ContractStatus.COMPENSATED
                self.ledger.append(
                    contract_id,
                    "contract.compensated",
                    {"completedRecoveryActions": [item["id"] for item in runtime.recovery_plan]},
                )
                runtime.receipt = self._issue_recovery_receipt(runtime)
            self._persist(runtime)
            return self.get_state(contract_id)

    def record_approval(
        self,
        contract_id: str,
        *,
        action: str,
        role: str,
        approver_id: str,
    ) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime(contract_id)
            self._require_status(runtime, ContractStatus.ACTIVE)
            ancestor_reason = self._ancestor_block_reason(runtime)
            if ancestor_reason:
                raise InvalidTransition(ancestor_reason)
            rule = approval_rule(runtime.contract, action)
            if not rule:
                raise ContractError(f"no approval rule applies to action: {action}")
            if role != rule.required_role:
                raise ContractError(f"approval requires role: {rule.required_role}")
            record = {
                "approvalId": f"apr_{uuid.uuid4().hex}",
                "action": action,
                "rulePattern": rule.before,
                "role": role,
                "approverId": approver_id,
                "mode": rule.mode,
                "used": False,
                "recordedAt": iso_now(),
            }
            runtime.approvals.append(record)
            runtime.pending_approvals = [
                item
                for item in runtime.pending_approvals
                if not (item["action"] == action and item["requiredRole"] == role)
            ]
            self.ledger.append(
                contract_id,
                "approval.recorded",
                {key: value for key, value in record.items() if key != "used"},
            )
            self._persist(runtime)
            return deepcopy(record)

    def authorize_action(
        self,
        contract_id: str,
        *,
        action: str,
        arguments: dict[str, Any] | None = None,
        estimated_cost_usd: float = 0.0,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if not action:
            raise ContractError("action must be non-empty")
        if not isinstance(estimated_cost_usd, (int, float)) or isinstance(estimated_cost_usd, bool):
            raise ContractError("estimatedCostUsd must be a number")
        if estimated_cost_usd < 0:
            raise ContractError("estimatedCostUsd must be non-negative")
        if arguments is not None and not isinstance(arguments, dict):
            raise ContractError("arguments must be an object")

        with self._lock:
            runtime = self._runtime(contract_id)
            if runtime.status != ContractStatus.ACTIVE:
                return self._decision(runtime, action, Decision.DENY, f"contract_is_{runtime.status}")
            ancestor_reason = self._ancestor_block_reason(runtime)
            if ancestor_reason:
                return self._decision(runtime, action, Decision.DENY, ancestor_reason)
            if idempotency_key and idempotency_key in runtime.idempotent_decisions:
                cached = runtime.idempotent_decisions[idempotency_key]
                if cached.get("decision") == Decision.ALLOW:
                    authorization_id = cached.get("authorizationId", "")
                    if not self.validate_authorization(contract_id, authorization_id)["valid"]:
                        return self._decision(
                            runtime,
                            action,
                            Decision.DENY,
                            "idempotent_authorization_inactive",
                        )
                return deepcopy(cached)

            if runtime.contract.deadline and utc_now() >= runtime.contract.deadline:
                runtime.status = ContractStatus.EXPIRED
                self.ledger.append(contract_id, "contract.expired", {"reason": "deadline_passed"})
                decision = self._decision(runtime, action, Decision.DENY, "deadline_passed")
                self._persist(runtime)
                return decision

            if is_denied(runtime.contract, action):
                decision = self._decision(runtime, action, Decision.DENY, "explicitly_denied")
                return self._remember(runtime, idempotency_key, decision)
            if not is_allowed(runtime.contract, action):
                decision = self._decision(runtime, action, Decision.DENY, "not_in_allowlist")
                return self._remember(runtime, idempotency_key, decision)
            aggregate = self._aggregate_budget(runtime)
            if aggregate["toolCalls"] + 1 > runtime.contract.maximum_tool_calls:
                decision = self._decision(runtime, action, Decision.DENY, "tool_call_limit_exceeded")
                return self._remember(runtime, idempotency_key, decision)
            cost_usd, cost_source = charged_cost(runtime.contract, action, estimated_cost_usd)
            if aggregate["costUsd"] + cost_usd > runtime.contract.maximum_cost_usd:
                decision = self._decision(runtime, action, Decision.DENY, "cost_limit_exceeded")
                return self._remember(runtime, idempotency_key, decision)

            rule = approval_rule(runtime.contract, action)
            approval: dict[str, Any] | None = None
            if rule:
                approval = self._find_approval(runtime, action, rule.before, rule.required_role, rule.mode)
                if not approval:
                    decision = self._decision(
                        runtime,
                        action,
                        Decision.REQUIRE_APPROVAL,
                        "human_approval_required",
                        required_role=rule.required_role,
                    )
                    pending = self._register_pending_approval(runtime, action, rule.required_role)
                    decision["approvalRequestId"] = pending["requestId"]
                    self._persist(runtime)
                    return decision

            if is_simulation_only(runtime.contract, action):
                decision = self._decision(runtime, action, Decision.SIMULATE_ONLY, "simulation_required")
                return self._remember(runtime, idempotency_key, decision)

            runtime.tool_calls += 1
            runtime.cost_usd = round(runtime.cost_usd + cost_usd, 8)
            if approval and approval["mode"] == "every_time":
                approval["used"] = True
            decision = self._decision(runtime, action, Decision.ALLOW, "contract_allows_action")
            if runtime.contract.tool_prices_usd or runtime.contract.default_tool_price_usd is not None:
                decision["chargedCostUsd"] = cost_usd
                decision["costSource"] = cost_source
            decision["authorizationId"] = f"auth_{uuid.uuid4().hex}"
            decision["expiresAt"] = (utc_now() + timedelta(seconds=60)).isoformat().replace("+00:00", "Z")
            runtime.issued_authorizations[decision["authorizationId"]] = {
                "authorizationId": decision["authorizationId"],
                "action": action,
                "issuedAt": iso_now(),
                "expiresAt": decision["expiresAt"],
                "revokedAt": None,
            }
            self.ledger.append(
                contract_id,
                "action.authorized",
                {
                    "action": action,
                    "authorizationId": decision["authorizationId"],
                    "argumentsHash": sha256_json(arguments or {}),
                    "estimatedCostUsd": float(estimated_cost_usd),
                    **(
                        {"chargedCostUsd": cost_usd, "costSource": cost_source}
                        if runtime.contract.tool_prices_usd or runtime.contract.default_tool_price_usd is not None
                        else {}
                    ),
                    "idempotencyKeyHash": sha256_json(idempotency_key) if idempotency_key else None,
                },
            )
            return self._remember(runtime, idempotency_key, decision)

    def record_evidence(
        self,
        contract_id: str,
        *,
        criterion_id: str,
        verified: bool,
        source: str,
        evidence: Any,
    ) -> dict[str, Any]:
        if not isinstance(verified, bool):
            raise ContractError("verified must be a boolean")
        if not source:
            raise ContractError("source must be non-empty")
        with self._lock:
            runtime = self._runtime(contract_id)
            if runtime.status not in {ContractStatus.ACTIVE, ContractStatus.PAUSED}:
                raise InvalidTransition("evidence may only be recorded for active or paused contracts")
            criterion = runtime.contract.criterion(criterion_id)
            if criterion.evidence_from and source not in criterion.evidence_from:
                allowed = ", ".join(criterion.evidence_from)
                raise ContractError(f"criterion {criterion_id} accepts evidence only from: {allowed}")
            record = {
                "criterionId": criterion_id,
                "verified": verified,
                "source": source,
                "evidenceHash": sha256_json(evidence),
                "recordedAt": iso_now(),
            }
            runtime.evidence[criterion_id] = record
            self.ledger.append(contract_id, "evidence.recorded", deepcopy(record))
            self._persist(runtime)
            return deepcopy(record)

    def fulfill_contract(self, contract_id: str) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime(contract_id)
            self._require_status(runtime, ContractStatus.ACTIVE)
            missing = [
                criterion.id
                for criterion in runtime.contract.criteria
                if criterion.required
                and not runtime.evidence.get(criterion.id, {}).get("verified", False)
            ]
            if missing:
                raise ContractError(f"required criteria are not verified: {', '.join(missing)}")
            unfinished_children = [
                child_id
                for child_id in runtime.child_contract_ids
                if self._runtime(child_id).status
                not in {
                    ContractStatus.FULFILLED,
                    ContractStatus.COMPENSATED,
                    ContractStatus.REVOKED,
                }
            ]
            if unfinished_children:
                raise ContractError(
                    "subcontracts must close before parent fulfillment: "
                    + ", ".join(unfinished_children)
                )

            runtime.status = ContractStatus.FULFILLED
            self.ledger.append(
                contract_id,
                "contract.fulfilled",
                {"verifiedCriteria": sorted(runtime.evidence)},
            )
            unsigned = {
                "specVersion": runtime.contract.spec_version,
                "receiptId": f"rcpt_{uuid.uuid4().hex}",
                "contractId": contract_id,
                "issuedAt": iso_now(),
                "finalStatus": "fulfilled",
                "eventsRootHash": self.ledger.root_hash,
                "criteria": [
                    {
                        "id": criterion_id,
                        "verified": record["verified"],
                        "evidenceHash": record["evidenceHash"],
                        "source": record["source"],
                    }
                    for criterion_id, record in sorted(runtime.evidence.items())
                ],
                "usage": self._receipt_usage(runtime),
                "delegation": {
                    "parentContractId": runtime.parent_contract_id,
                    "childContractIds": list(runtime.child_contract_ids),
                    "depth": runtime.delegation_depth,
                },
            }
            receipt = {**unsigned, "signature": self.signer.sign(unsigned)}
            runtime.receipt = receipt
            self.ledger.append(
                contract_id,
                "receipt.issued",
                {"receiptId": receipt["receiptId"], "receiptHash": sha256_json(receipt)},
            )
            self._persist(runtime)
            return deepcopy(receipt)

    def fail_contract(self, contract_id: str, reason: str) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime(contract_id)
            if runtime.status not in {ContractStatus.ACTIVE, ContractStatus.PAUSED, ContractStatus.EXPIRED}:
                raise InvalidTransition(f"cannot fail contract from {runtime.status}")
            runtime.status = ContractStatus.FAILED
            self.ledger.append(contract_id, "contract.failed", {"reason": reason})
            self._persist(runtime)
            return self.get_state(contract_id)

    def compensate_contract(self, contract_id: str, details: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime(contract_id)
            self._require_status(runtime, ContractStatus.FAILED)
            runtime.status = ContractStatus.COMPENSATED
            self.ledger.append(
                contract_id,
                "contract.compensated",
                {"detailsHash": sha256_json(details)},
            )
            self._persist(runtime)
            return self.get_state(contract_id)

    def get_state(self, contract_id: str) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime(contract_id)
            return {
                "contractId": contract_id,
                "specVersion": runtime.contract.spec_version,
                "issuerId": runtime.contract.document["issuer"]["id"],
                "goal": deepcopy(runtime.contract.document.get("goal", {})),
                "input": deepcopy(
                    runtime.contract.document.get("goal", {}).get(
                        "input", runtime.contract.document.get("input", {})
                    )
                ),
                "status": runtime.status.value,
                "toolCalls": runtime.tool_calls,
                "costUsd": runtime.cost_usd,
                "budget": {
                    "maximumCostUsd": runtime.contract.maximum_cost_usd,
                    "maximumToolCalls": runtime.contract.maximum_tool_calls,
                    "aggregate": self._aggregate_budget(runtime),
                    "maximumDelegationDepth": runtime.contract.maximum_delegation_depth,
                },
                "delegation": {
                    "parentContractId": runtime.parent_contract_id,
                    "childContractIds": list(runtime.child_contract_ids),
                    "depth": runtime.delegation_depth,
                    "delegatedBy": runtime.contract.delegated_by,
                },
                "authority": {
                    "revoked": runtime.status == ContractStatus.REVOKED,
                    "revocation": deepcopy(runtime.revocation),
                    "activeAuthorizationCount": sum(
                        _authorization_is_live(item)
                        for item in runtime.issued_authorizations.values()
                    ),
                },
                "recovery": {
                    "strategy": runtime.contract.recovery_strategy,
                    "declaredActions": [
                        {
                            "id": item.id,
                            "tool": item.tool,
                            "class": item.action_class,
                            "requiredRole": item.required_role,
                        }
                        for item in runtime.contract.recovery_actions
                    ],
                    "actions": deepcopy(runtime.recovery_plan),
                    "usage": {
                        "toolCalls": runtime.recovery_tool_calls,
                        "costUsd": runtime.recovery_cost_usd,
                    },
                    "limits": {
                        "maximumToolCalls": runtime.contract.maximum_recovery_tool_calls,
                        "maximumCostUsd": runtime.contract.maximum_recovery_cost_usd,
                    },
                },
                "criteria": [
                    {
                        "id": criterion.id,
                        "type": criterion.type,
                        "description": criterion.description,
                        "required": criterion.required,
                        "evidenceFrom": list(criterion.evidence_from),
                    }
                    for criterion in runtime.contract.criteria
                ],
                "approvals": [
                    {
                        "approvalId": item["approvalId"],
                        "action": item["action"],
                        "role": item["role"],
                        "mode": item["mode"],
                        "used": item["used"],
                    }
                    for item in runtime.approvals
                ],
                "pendingApprovals": deepcopy(runtime.pending_approvals),
                "evidence": deepcopy(runtime.evidence),
                "receipt": deepcopy(runtime.receipt),
                "ledgerRootHash": self.ledger.root_hash,
            }

    def validate_authorization(self, contract_id: str, authorization_id: str) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime(contract_id)
            authorization = runtime.issued_authorizations.get(authorization_id)
            if not authorization:
                return {"valid": False, "reason": "authorization_not_found"}
            if runtime.status != ContractStatus.ACTIVE:
                return {"valid": False, "reason": f"contract_is_{runtime.status}"}
            ancestor_reason = self._ancestor_block_reason(runtime)
            if ancestor_reason:
                return {"valid": False, "reason": ancestor_reason}
            if authorization.get("revokedAt"):
                return {"valid": False, "reason": "authorization_revoked"}
            expires_at = datetime.fromisoformat(
                str(authorization["expiresAt"]).replace("Z", "+00:00")
            ).astimezone(timezone.utc)
            if utc_now() >= expires_at:
                return {"valid": False, "reason": "authorization_expired"}
            return {
                "valid": True,
                "reason": "authorization_active",
                "authorization": deepcopy(authorization),
            }

    def list_states(self) -> list[dict[str, Any]]:
        """Return stable summaries for local control-center discovery."""
        with self._lock:
            contract_ids = sorted(self._contracts)
            return [self.get_state(contract_id) for contract_id in contract_ids]

    def has_contract(self, contract_id: str) -> bool:
        with self._lock:
            return contract_id in self._contracts

    def contract_document_hash(self, contract_id: str) -> str:
        with self._lock:
            return sha256_json(self._runtime(contract_id).contract.document)

    def get_contract_document(self, contract_id: str) -> dict[str, Any]:
        with self._lock:
            return deepcopy(self._runtime(contract_id).contract.document)

    def get_events(self, contract_id: str) -> list[dict[str, Any]]:
        self._runtime(contract_id)
        return self.ledger.events_for(contract_id)

    def verify_receipt(self, receipt: dict[str, Any]) -> bool:
        signature = receipt.get("signature")
        if not isinstance(signature, dict):
            return False
        unsigned = {key: value for key, value in receipt.items() if key != "signature"}
        return self.signer.verify(unsigned, signature)

    def _aggregate_budget(self, runtime: ContractRuntime) -> dict[str, float | int]:
        cost = runtime.cost_usd
        calls = runtime.tool_calls
        closed = {
            ContractStatus.FULFILLED,
            ContractStatus.COMPENSATED,
            ContractStatus.REVOKED,
            ContractStatus.FAILED,
            ContractStatus.DISPUTED,
            ContractStatus.EXPIRED,
        }
        for child_id in runtime.child_contract_ids:
            child = self._runtime(child_id)
            if child.status in closed:
                actual = self._actual_usage(child)
                cost += float(actual["costUsd"])
                calls += int(actual["toolCalls"])
            else:
                cost += child.contract.maximum_cost_usd
                calls += child.contract.maximum_tool_calls
        return {"costUsd": round(cost, 8), "toolCalls": calls}

    def _actual_usage(self, runtime: ContractRuntime) -> dict[str, float | int]:
        cost = runtime.cost_usd
        calls = runtime.tool_calls
        for child_id in runtime.child_contract_ids:
            child_usage = self._actual_usage(self._runtime(child_id))
            cost += float(child_usage["costUsd"])
            calls += int(child_usage["toolCalls"])
        return {"costUsd": round(cost, 8), "toolCalls": calls}

    def _receipt_usage(self, runtime: ContractRuntime) -> dict[str, float | int]:
        total = self._actual_usage(runtime)
        delegated_cost = float(total["costUsd"]) - runtime.cost_usd
        delegated_calls = int(total["toolCalls"]) - runtime.tool_calls
        return {
            "toolCalls": runtime.tool_calls,
            "costUsd": runtime.cost_usd,
            "delegatedToolCalls": delegated_calls,
            "delegatedCostUsd": round(delegated_cost, 8),
            "recoveryToolCalls": runtime.recovery_tool_calls,
            "recoveryCostUsd": runtime.recovery_cost_usd,
        }

    def _ancestor_block_reason(self, runtime: ContractRuntime) -> str | None:
        parent_id = runtime.parent_contract_id
        while parent_id:
            parent = self._runtime(parent_id)
            if parent.status == ContractStatus.REVOKED:
                return "parent_authority_revoked"
            if parent.status != ContractStatus.ACTIVE:
                return f"parent_contract_is_{parent.status}"
            parent_id = parent.parent_contract_id
        return None

    def _revoke_runtime(
        self,
        runtime: ContractRuntime,
        *,
        actor_id: str,
        reason: str,
        cascade: bool,
    ) -> None:
        if runtime.status == ContractStatus.REVOKED:
            return
        revoked_at = iso_now()
        runtime.status = ContractStatus.REVOKED
        runtime.revocation = {
            "actorId": actor_id,
            "reason": reason,
            "revokedAt": revoked_at,
            "cascade": cascade,
        }
        runtime.pending_approvals.clear()
        for authorization in runtime.issued_authorizations.values():
            if not authorization.get("revokedAt"):
                authorization["revokedAt"] = revoked_at
        self.ledger.append(
            runtime.contract.contract_id,
            "authority.revoked",
            deepcopy(runtime.revocation),
        )
        if self.state_store is not None and hasattr(
            self.state_store, "record_authority_revocation"
        ):
            self.state_store.record_authority_revocation(
                runtime.contract.contract_id,
                revoked_at=revoked_at,
                actor_id=actor_id,
                reason=reason,
                cascade=cascade,
            )
        self._persist(runtime)
        if cascade:
            for child_id in runtime.child_contract_ids:
                child = self._runtime(child_id)
                if child.status not in {
                    ContractStatus.FULFILLED,
                    ContractStatus.COMPENSATED,
                    ContractStatus.DISPUTED,
                }:
                    self._revoke_runtime(
                        child,
                        actor_id=actor_id,
                        reason=f"parent_revoked:{runtime.contract.contract_id}",
                        cascade=True,
                    )

    @staticmethod
    def _recovery_action(runtime: ContractRuntime, action_id: str) -> dict[str, Any]:
        for action in runtime.recovery_plan:
            if action.get("id") == action_id:
                return action
        raise ContractError(f"unknown recovery action: {action_id}")

    def _issue_recovery_receipt(self, runtime: ContractRuntime) -> dict[str, Any]:
        unsigned = {
            "specVersion": runtime.contract.spec_version,
            "receiptId": f"rcpt_{uuid.uuid4().hex}",
            "contractId": runtime.contract.contract_id,
            "issuedAt": iso_now(),
            "finalStatus": "compensated",
            "eventsRootHash": self.ledger.root_hash,
            "criteria": [
                {
                    "id": criterion_id,
                    "verified": record["verified"],
                    "evidenceHash": record["evidenceHash"],
                    "source": record["source"],
                }
                for criterion_id, record in sorted(runtime.evidence.items())
            ],
            "usage": self._receipt_usage(runtime),
            "recovery": {
                "strategy": runtime.contract.recovery_strategy,
                "actions": [
                    {
                        "id": action["id"],
                        "tool": action["tool"],
                        "class": action["class"],
                        "verified": bool(action.get("verified")),
                        "evidenceHash": action.get("evidenceHash"),
                    }
                    for action in runtime.recovery_plan
                ],
            },
            "delegation": {
                "parentContractId": runtime.parent_contract_id,
                "childContractIds": list(runtime.child_contract_ids),
                "depth": runtime.delegation_depth,
            },
        }
        receipt = {**unsigned, "signature": self.signer.sign(unsigned)}
        self.ledger.append(
            runtime.contract.contract_id,
            "receipt.issued",
            {"receiptId": receipt["receiptId"], "receiptHash": sha256_json(receipt)},
        )
        return receipt

    def _runtime(self, contract_id: str) -> ContractRuntime:
        try:
            return self._contracts[contract_id]
        except KeyError as exc:
            raise ContractNotFound(f"contract not found: {contract_id}") from exc

    @staticmethod
    def _require_status(runtime: ContractRuntime, expected: ContractStatus) -> None:
        if runtime.status != expected:
            raise InvalidTransition(f"expected {expected}, found {runtime.status}")

    @staticmethod
    def _find_approval(
        runtime: ContractRuntime,
        action: str,
        rule_pattern: str,
        role: str,
        mode: str,
    ) -> dict[str, Any] | None:
        for item in reversed(runtime.approvals):
            if (
                item["rulePattern"] == rule_pattern
                and item["role"] == role
                and matches(rule_pattern, action)
                and matches(rule_pattern, item["action"])
            ):
                if mode == "once" or not item["used"]:
                    return item
        return None

    def _register_pending_approval(
        self,
        runtime: ContractRuntime,
        action: str,
        required_role: str,
    ) -> dict[str, Any]:
        for item in runtime.pending_approvals:
            if item["action"] == action and item["requiredRole"] == required_role:
                return item
        pending = {
            "requestId": f"areq_{uuid.uuid4().hex}",
            "action": action,
            "requiredRole": required_role,
            "requestedAt": iso_now(),
        }
        runtime.pending_approvals.append(pending)
        self.ledger.append(
            runtime.contract.contract_id,
            "approval.requested",
            deepcopy(pending),
        )
        return pending

    def _decision(
        self,
        runtime: ContractRuntime,
        action: str,
        decision: Decision,
        reason: str,
        *,
        required_role: str | None = None,
    ) -> dict[str, Any]:
        value: dict[str, Any] = {
            "contractId": runtime.contract.contract_id,
            "action": action,
            "decision": decision.value,
            "reason": reason,
            "status": runtime.status.value,
        }
        if required_role:
            value["requiredRole"] = required_role
        if decision != Decision.ALLOW:
            self.ledger.append(
                runtime.contract.contract_id,
                "action.decision",
                {"action": action, "decision": decision.value, "reason": reason},
            )
        return value

    def _remember(
        self,
        runtime: ContractRuntime,
        idempotency_key: str | None,
        decision: dict[str, Any],
    ) -> dict[str, Any]:
        if idempotency_key:
            runtime.idempotent_decisions[idempotency_key] = deepcopy(decision)
        self._persist(runtime)
        return deepcopy(decision)

    def _persist(self, runtime: ContractRuntime) -> None:
        if self.state_store is None:
            return
        snapshot = {
            "document": deepcopy(runtime.contract.document),
            "status": runtime.status.value,
            "toolCalls": runtime.tool_calls,
            "costUsd": runtime.cost_usd,
            "approvals": deepcopy(runtime.approvals),
            "pendingApprovals": deepcopy(runtime.pending_approvals),
            "evidence": deepcopy(runtime.evidence),
            "idempotentDecisions": deepcopy(runtime.idempotent_decisions),
            "issuedAuthorizations": deepcopy(runtime.issued_authorizations),
            "parentContractId": runtime.parent_contract_id,
            "childContractIds": list(runtime.child_contract_ids),
            "delegationDepth": runtime.delegation_depth,
            "revocation": deepcopy(runtime.revocation),
            "recoveryPlan": deepcopy(runtime.recovery_plan),
            "recoveryToolCalls": runtime.recovery_tool_calls,
            "recoveryCostUsd": runtime.recovery_cost_usd,
            "receipt": deepcopy(runtime.receipt),
        }
        self.state_store.save_runtime(runtime.contract.contract_id, snapshot)

    def _restore_runtimes(self) -> None:
        for snapshot in self.state_store.load_runtimes():
            if not isinstance(snapshot, dict) or not isinstance(snapshot.get("document"), dict):
                raise ContractError("stored contract snapshot is invalid")
            contract = ExecutionContract.from_dict(snapshot["document"])
            if contract.contract_id in self._contracts:
                raise ContractError(f"duplicate stored contract: {contract.contract_id}")
            try:
                status = ContractStatus(snapshot.get("status", ContractStatus.DRAFT.value))
            except ValueError as exc:
                raise ContractError(
                    f"stored contract status is invalid: {snapshot.get('status')}"
                ) from exc
            self._contracts[contract.contract_id] = ContractRuntime(
                contract=contract,
                status=status,
                tool_calls=int(snapshot.get("toolCalls", 0)),
                cost_usd=float(snapshot.get("costUsd", 0.0)),
                approvals=deepcopy(snapshot.get("approvals", [])),
                pending_approvals=deepcopy(snapshot.get("pendingApprovals", [])),
                evidence=deepcopy(snapshot.get("evidence", {})),
                idempotent_decisions=deepcopy(snapshot.get("idempotentDecisions", {})),
                issued_authorizations=deepcopy(snapshot.get("issuedAuthorizations", {})),
                parent_contract_id=snapshot.get("parentContractId", contract.parent_contract_id),
                child_contract_ids=list(snapshot.get("childContractIds", [])),
                delegation_depth=int(snapshot.get("delegationDepth", 0)),
                revocation=deepcopy(snapshot.get("revocation")),
                recovery_plan=deepcopy(snapshot.get("recoveryPlan", [])),
                recovery_tool_calls=int(snapshot.get("recoveryToolCalls", 0)),
                recovery_cost_usd=float(snapshot.get("recoveryCostUsd", 0.0)),
                receipt=deepcopy(snapshot.get("receipt")),
            )
        for runtime in self._contracts.values():
            if runtime.parent_contract_id:
                try:
                    parent = self._contracts[runtime.parent_contract_id]
                except KeyError as exc:
                    raise ContractError(
                        f"stored subcontract parent is missing: {runtime.parent_contract_id}"
                    ) from exc
                if runtime.contract.contract_id not in parent.child_contract_ids:
                    parent.child_contract_ids.append(runtime.contract.contract_id)
        self.recovered_contract_count = len(self._contracts)
