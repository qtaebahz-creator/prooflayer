from __future__ import annotations

import html
import hmac
import json
import re
import secrets
from http.cookies import SimpleCookie
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from . import __version__
from .errors import ContractNotFound, ProofLayerError
from .control_center import (
    contract_preview_page,
    contract_wizard_page,
    contract_page,
    dashboard_page,
    error_page,
    login_page,
    maintenance_result_page,
    recovery_dry_run_page,
    result_page,
)
from .evidence_bundle import build_evidence_bundle
from .gateway import ProofLayerGateway


CONTRACT_PATH = re.compile(r"^/v1/contracts/([^/]+)$")
ACTION_PATH = re.compile(r"^/v1/contracts/([^/]+)/actions/authorize$")
AUTHORIZATION_PATH = re.compile(
    r"^/v1/contracts/([^/]+)/authorizations/([^/]+)/validate$"
)
DELEGATE_PATH = re.compile(r"^/v1/contracts/([^/]+)/delegate$")
RECOVERY_PATH = re.compile(
    r"^/v1/contracts/([^/]+)/recovery/(start|approve-action|authorize-action|complete-action)$"
)
RECOVERY_DRY_RUN_PATH = re.compile(r"^/v1/contracts/([^/]+)/recovery/dry-run$")
UI_CONTRACT_PATH = re.compile(r"^/ui/contracts/([^/]+)$")
UI_RECOVERY_DRY_RUN_PATH = re.compile(r"^/ui/contracts/([^/]+)/recovery/dry-run$")
UI_APPROVE_PATH = re.compile(r"^/ui/contracts/([^/]+)/approve-action$")
UI_RECEIPT_PATH = re.compile(r"^/ui/contracts/([^/]+)/receipt\.json$")
UI_EVIDENCE_BUNDLE_PATH = re.compile(r"^/ui/contracts/([^/]+)/evidence-bundle\.zip$")
UI_STORAGE_OPERATION_PATH = re.compile(r"^/ui/storage/(backup|check|restore-latest)$")
UI_RECOVERY_ACTION_PATH = re.compile(
    r"^/ui/contracts/([^/]+)/recovery/([^/]+)/(approve|authorize|complete)$"
)
UI_OPERATION_PATH = re.compile(
    r"^/ui/contracts/([^/]+)/(approve-contract|activate|pause|resume|revoke|start-recovery|dispute|fulfill|record-human-evidence|collect-github-evidence)$"
)
OPERATION_PATH = re.compile(
    r"^/v1/contracts/([^/]+)/(approve|activate|pause|resume|revoke|dispute|approvals|evidence|fulfill|fail|compensate|events)$"
)


def _wizard_list(value: str) -> list[str]:
    return [
        item.strip()
        for line in value.replace(",", "\n").splitlines()
        if (item := line.strip())
    ]


def _wizard_document(form: dict[str, str]) -> dict[str, Any]:
    if form.get("source") == "json":
        document = json.loads(form.get("document", ""))
        if not isinstance(document, dict):
            raise ValueError("imported contract JSON must be an object")
        return document
    try:
        maximum_cost = float(form.get("maximumCostUsd", ""))
        maximum_calls = int(form.get("maximumToolCalls", ""))
        maximum_depth = int(form.get("maximumDelegationDepth", "0"))
    except ValueError as exc:
        raise ValueError("contract budget fields must contain valid numbers") from exc
    constraints: dict[str, Any] = {
        "maximumCostUsd": maximum_cost,
        "maximumToolCalls": maximum_calls,
        "maximumDelegationDepth": maximum_depth,
        "maximumRecoveryCostUsd": 0.0,
        "maximumRecoveryToolCalls": 0,
    }
    deadline = form.get("deadline", "").strip()
    if deadline:
        constraints["deadline"] = deadline
    criterion_type = form.get("criterionType", "human")
    evidence_source = "human" if criterion_type == "human" else "independent"
    return {
        "specVersion": "0.2.0",
        "contractId": form.get("contractId", "").strip(),
        "issuer": {
            "type": form.get("issuerType", "human"),
            "id": form.get("issuerId", "").strip(),
        },
        "goal": {"description": form.get("goalDescription", "").strip()},
        "permissions": {
            "allowedTools": _wizard_list(form.get("allowedTools", "")),
            "deniedTools": _wizard_list(form.get("deniedTools", "")),
            "simulateOnlyTools": _wizard_list(form.get("simulateOnlyTools", "")),
        },
        "constraints": constraints,
        "successCriteria": [
            {
                "id": form.get("criterionId", "").strip(),
                "type": criterion_type,
                "description": form.get("criterionDescription", "").strip(),
                "required": True,
                "evidenceFrom": [evidence_source],
            }
        ],
        "approvals": [],
        "recovery": {"strategy": "none", "actions": []},
    }


class ProofLayerHTTPServer(ThreadingHTTPServer):
    def __init__(
        self,
        address: tuple[str, int],
        gateway: ProofLayerGateway,
        *,
        admin_token: str | None = None,
        github_evidence_collector: Any | None = None,
        storage_info: dict[str, Any] | None = None,
        storage_manager: Any | None = None,
        public_keyring: dict[str, Any] | None = None,
        public_trust_anchor: dict[str, Any] | None = None,
    ) -> None:
        self.gateway = gateway
        self.admin_token = admin_token
        self.github_evidence_collector = github_evidence_collector
        self.storage_info = storage_info or {
            "mode": "memory",
            "databasePath": None,
            "recoveredContracts": 0,
        }
        self.storage_manager = storage_manager
        self.public_keyring = public_keyring
        self.public_trust_anchor = public_trust_anchor
        self.ui_sessions: set[str] = set()
        super().__init__(address, ProofLayerRequestHandler)

    def storage_status(self) -> dict[str, Any]:
        if self.storage_manager is not None:
            status = self.storage_manager.status()
        else:
            status = dict(self.storage_info)
        witness = self.witness_status()
        if witness is not None:
            status["witness"] = witness
        return status

    def witness_status(self) -> dict[str, Any] | None:
        """Phase 221 / C03: status of the external witness, when one is attached."""
        ledger = self.gateway.ledger
        if not hasattr(ledger, "ensure_healthy") or not hasattr(ledger, "status"):
            return None
        ledger.ensure_healthy()
        return ledger.status()

    def public_verification_status(self) -> dict[str, Any] | None:
        if not isinstance(self.public_keyring, dict):
            return None
        keys = self.public_keyring.get("keys", [])
        active_id = self.public_keyring.get("activeKeyId")
        active = next((item for item in keys if item.get("keyId") == active_id), {})
        return {
            "activeKeyId": active_id,
            "fingerprint": active.get("fingerprint", ""),
            "keyCount": len(keys),
            "rotationCount": len(self.public_keyring.get("rotations", [])),
            "revocationCount": len(self.public_keyring.get("revocations", [])),
            "trustAnchorId": (
                self.public_trust_anchor.get("anchorId", "")
                if isinstance(self.public_trust_anchor, dict)
                else ""
            ),
            "trustDomain": (
                self.public_trust_anchor.get("trustDomain", "")
                if isinstance(self.public_trust_anchor, dict)
                else ""
            ),
        }


class ProofLayerRequestHandler(BaseHTTPRequestHandler):
    server: ProofLayerHTTPServer

    def do_GET(self) -> None:  # noqa: N802
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/health":
                health: dict[str, Any] = {
                    "status": "ok",
                    "service": "prooflayer",
                    "version": __version__,
                }
                witness = self.server.witness_status()
                if witness is not None:
                    # Public endpoint: expose only the state, not paths or counts.
                    health["witness"] = {"status": witness["status"]}
                    if witness["status"] != "ok":
                        health["status"] = "degraded"
                self._send(
                    HTTPStatus.SERVICE_UNAVAILABLE
                    if health["status"] != "ok"
                    else HTTPStatus.OK,
                    health,
                )
                return
            query = parse_qs(parsed.query)
            # Phase 220 (F4): contract state, events, dry-run previews and
            # authorization validation are not public when an admin token is set.
            if (
                self.server.admin_token
                and path.startswith("/v1/")
                and not self._admin_authorized(
                    self.headers.get("X-ProofLayer-Admin-Token", "")
                )
            ):
                self._send(HTTPStatus.UNAUTHORIZED, {"error": "admin_token_required"})
                return
            supplied = query.get("token", [""])[0] or self.headers.get(
                "X-ProofLayer-Admin-Token", ""
            )
            if path in {"/ui", "/ui/"}:
                if not self._ui_authorized(supplied):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page())
                    return
                self._send_html(
                    HTTPStatus.OK,
                    dashboard_page(
                        self.server.gateway.list_states(),
                        storage_info=self.server.storage_status(),
                        public_verification=self.server.public_verification_status(),
                    ),
                )
                return
            if path == "/ui/public-keyring.json":
                if not self._ui_authorized(supplied):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page())
                    return
                if not isinstance(self.server.public_keyring, dict):
                    self._send(HTTPStatus.NOT_FOUND, {"error": "public_keyring_unavailable"})
                    return
                self._send_download_json(
                    HTTPStatus.OK,
                    self.server.public_keyring,
                    "prooflayer-receipt-public-keyring.json",
                )
                return
            if path == "/ui/trust-anchor.json":
                if not self._ui_authorized(supplied):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page())
                    return
                if not isinstance(self.server.public_trust_anchor, dict):
                    self._send(HTTPStatus.NOT_FOUND, {"error": "trust_anchor_unavailable"})
                    return
                self._send_download_json(
                    HTTPStatus.OK,
                    self.server.public_trust_anchor,
                    "prooflayer-trust-anchor.json",
                )
                return
            if path == "/ui/contracts/new":
                if not self._ui_authorized(supplied):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page())
                    return
                self._send_html(
                    HTTPStatus.OK,
                    contract_wizard_page(self.server.gateway.list_states()),
                )
                return
            recovery_dry_run = UI_RECOVERY_DRY_RUN_PATH.match(path)
            if recovery_dry_run:
                if not self._ui_authorized(supplied):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page())
                    return
                contract_id = recovery_dry_run.group(1)
                self._send_html(
                    HTTPStatus.OK,
                    recovery_dry_run_page(
                        self.server.gateway.get_state(contract_id),
                        self.server.gateway.preview_recovery(contract_id),
                        token=supplied if self._admin_authorized(supplied) else "",
                    ),
                )
                return
            bundle_match = UI_EVIDENCE_BUNDLE_PATH.match(path)
            if bundle_match:
                if not self._ui_authorized(supplied):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page())
                    return
                contract_id = bundle_match.group(1)
                bundle = build_evidence_bundle(self.server.gateway, contract_id)
                self._send_download_bytes(
                    HTTPStatus.OK,
                    bundle,
                    f"{contract_id}-evidence-bundle.zip",
                    "application/zip",
                )
                return
            receipt_match = UI_RECEIPT_PATH.match(path)
            if receipt_match:
                if not self._ui_authorized(supplied):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page())
                    return
                state = self.server.gateway.get_state(receipt_match.group(1))
                receipt = state.get("receipt")
                if not receipt:
                    self._send(HTTPStatus.NOT_FOUND, {"error": "receipt_not_issued"})
                    return
                self._send_download_json(
                    HTTPStatus.OK,
                    receipt,
                    f"{receipt_match.group(1)}-receipt.json",
                )
                return
            match = UI_CONTRACT_PATH.match(path)
            if match:
                if not self._ui_authorized(supplied):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page())
                    return
                state = self.server.gateway.get_state(match.group(1))
                self._send_html(
                    HTTPStatus.OK,
                    contract_page(
                        state,
                        self.server.gateway.get_events(match.group(1)),
                        token=supplied if self._admin_authorized(supplied) else "",
                    ),
                )
                return
            recovery_dry_run = RECOVERY_DRY_RUN_PATH.match(path)
            if recovery_dry_run:
                self._send(
                    HTTPStatus.OK,
                    self.server.gateway.preview_recovery(recovery_dry_run.group(1)),
                )
                return
            match = CONTRACT_PATH.match(path)
            if match:
                self._send(HTTPStatus.OK, self.server.gateway.get_state(match.group(1)))
                return
            authorization = AUTHORIZATION_PATH.match(path)
            if authorization:
                self._send(
                    HTTPStatus.OK,
                    self.server.gateway.validate_authorization(
                        authorization.group(1), authorization.group(2)
                    ),
                )
                return
            operation = OPERATION_PATH.match(path)
            if operation and operation.group(2) == "events":
                self._send(HTTPStatus.OK, {"events": self.server.gateway.get_events(operation.group(1))})
                return
            self._send(HTTPStatus.NOT_FOUND, {"error": "route_not_found"})
        except Exception as exc:  # reference boundary
            self._send_error(exc)

    def do_POST(self) -> None:  # noqa: N802
        try:
            path = urlparse(self.path).path
            # Phase 221 / C03 (fail-closed): no new events while the witness is degraded.
            if path != "/ui/login":
                witness = self.server.witness_status()
                if witness is not None and witness["status"] != "ok":
                    self._send(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        {"error": "witness_unavailable", "reason": witness.get("reason")},
                    )
                    return
            if path == "/ui/login":
                form = self._read_form()
                if not self._admin_authorized(form.get("token", "")):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page("Invalid admin token"))
                    return
                session_id = secrets.token_urlsafe(32)
                self.server.ui_sessions.add(session_id)
                self._redirect(
                    "/ui",
                    cookie=f"prooflayer_session={session_id}; HttpOnly; SameSite=Strict; Path=/ui",
                )
                return
            if path == "/ui/logout":
                session_id = self._session_id()
                if session_id:
                    self.server.ui_sessions.discard(session_id)
                self._redirect(
                    "/ui",
                    cookie="prooflayer_session=; HttpOnly; SameSite=Strict; Path=/ui; Max-Age=0",
                )
                return
            if path in {
                "/ui/contracts/wizard/preview",
                "/ui/contracts/wizard/create",
            }:
                form = self._read_form()
                if not self._ui_authorized(form.get("token", "")):
                    self._send_html(
                        HTTPStatus.UNAUTHORIZED,
                        login_page("Invalid or expired session"),
                    )
                    return
                document = (
                    _wizard_document(form)
                    if path.endswith("/preview")
                    else json.loads(form.get("document", ""))
                )
                if not isinstance(document, dict):
                    raise ValueError("contract JSON must be an object")
                parent_contract_id = form.get("parentContractId", "").strip() or None
                delegated_by = form.get("delegatedBy", "").strip()
                preview = self.server.gateway.preview_contract(
                    document,
                    parent_contract_id=parent_contract_id,
                    delegated_by=delegated_by,
                )
                if path.endswith("/preview"):
                    self._send_html(HTTPStatus.OK, contract_preview_page(preview))
                    return
                if form.get("confirmAuthority") != "yes":
                    raise ValueError("explicit authority confirmation is required")
                effective_document = preview["effectiveDocument"]
                if parent_contract_id:
                    state = self.server.gateway.register_subcontract(
                        parent_contract_id,
                        effective_document,
                        delegated_by=delegated_by,
                    )
                else:
                    state = self.server.gateway.register_contract(effective_document)
                self._send_html(
                    HTTPStatus.CREATED,
                    result_page(
                        "Draft contract created",
                        "Authority was validated and saved. Approval and activation remain separate human actions.",
                        state["contractId"],
                    ),
                )
                return
            storage_operation = UI_STORAGE_OPERATION_PATH.match(path)
            if storage_operation:
                form = self._read_form()
                if not self._ui_authorized(form.get("token", "")):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page("Invalid or expired session"))
                    return
                manager = self.server.storage_manager
                if manager is None:
                    raise RuntimeError("durable storage maintenance is unavailable")
                operation = storage_operation.group(1)
                if operation == "backup":
                    result = manager.create_backup()
                    title = "Backup created"
                    message = (
                        f"A validated SQLite backup was written to {result['backupPath']}."
                    )
                elif operation == "check":
                    result = manager.integrity_check()
                    title = "Integrity check passed" if result["ok"] else "Integrity check failed"
                    message = (
                        "SQLite, contract snapshots, and the event hash chain are valid."
                        if result["ok"]
                        else "ProofLayer detected a storage integrity problem. Stop execution and restore a validated backup."
                    )
                else:
                    result = manager.stage_latest_restore()
                    title = "Restore staged"
                    message = (
                        "The latest validated backup will replace the database on the next ProofLayer start. "
                        "Press Ctrl+C once in PowerShell, then run start-control-center.ps1 again."
                    )
                self._send_html(
                    HTTPStatus.OK,
                    maintenance_result_page(title, message, okay=bool(result.get("ok", True))),
                )
                return
            ui_match = UI_APPROVE_PATH.match(path)
            if ui_match:
                form = self._read_form()
                if not self._ui_authorized(form.get("token", "")):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page("Invalid or expired session"))
                    return
                result = self.server.gateway.record_approval(
                    ui_match.group(1),
                    action=form.get("action", ""),
                    role=form.get("role", ""),
                    approver_id=form.get("approverId", "local-admin"),
                )
                self._send_html(
                    HTTPStatus.OK,
                    result_page(
                        "Approval recorded",
                        f"Approval {result['approvalId']} is active. The agent may retry the blocked action.",
                        ui_match.group(1),
                    ),
                )
                return

            recovery_ui = UI_RECOVERY_ACTION_PATH.match(path)
            if recovery_ui:
                form = self._read_form()
                if not self._ui_authorized(form.get("token", "")):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page("Invalid or expired session"))
                    return
                contract_id, encoded_action_id, operation = recovery_ui.groups()
                action_id = unquote(encoded_action_id)
                gateway = self.server.gateway
                if operation == "approve":
                    result = gateway.approve_recovery_action(
                        contract_id,
                        action_id=action_id,
                        role=form.get("role", ""),
                        approver_id=form.get("approverId", ""),
                    )
                    title = "Recovery action approved"
                    message = f"{result['tool']} may now receive one recovery authorization."
                elif operation == "authorize":
                    result = gateway.authorize_recovery_action(
                        contract_id,
                        action_id=action_id,
                        arguments={},
                        estimated_cost_usd=0.0,
                    )
                    title = "Recovery action authorized"
                    message = (
                        f"Authorization {result['authorizationId']} permits only {result['tool']}. "
                        "Execute it through the governed adapter, then record independent evidence."
                    )
                else:
                    gateway.complete_recovery_action(
                        contract_id,
                        action_id=action_id,
                        verified=True,
                        evidence={"operatorConfirmation": form.get("confirmation", "confirmed")},
                    )
                    title = "Recovery evidence recorded"
                    message = "The recovery step was closed with hashed operator evidence."
                self._send_html(HTTPStatus.OK, result_page(title, message, contract_id))
                return

            ui_operation = UI_OPERATION_PATH.match(path)
            if ui_operation:
                form = self._read_form()
                if not self._ui_authorized(form.get("token", "")):
                    self._send_html(HTTPStatus.UNAUTHORIZED, login_page("Invalid or expired session"))
                    return
                contract_id, operation = ui_operation.groups()
                gateway = self.server.gateway
                if operation == "approve-contract":
                    gateway.approve_contract(contract_id, form.get("actorId", ""))
                    title, message = "Contract approved", "The declared issuer approved this contract."
                elif operation == "activate":
                    gateway.activate_contract(contract_id)
                    title, message = "Enforcement activated", "Agent actions are now governed by this contract."
                elif operation == "pause":
                    gateway.pause_contract(contract_id, form.get("actorId", "local-operator"))
                    title, message = "Contract paused", "New agent actions are blocked until the contract resumes."
                elif operation == "resume":
                    gateway.resume_contract(contract_id, form.get("actorId", "local-operator"))
                    title, message = "Contract resumed", "Contract enforcement is active again."
                elif operation == "revoke":
                    gateway.revoke_authority(
                        contract_id,
                        actor_id=form.get("actorId", ""),
                        reason=form.get("reason", "operator_revocation"),
                        cascade=True,
                    )
                    title, message = "Authority revoked", "New actions and outstanding authorizations are blocked."
                elif operation == "start-recovery":
                    if form.get("confirmDryRun") != "yes":
                        raise ValueError("recovery dry-run confirmation is required")
                    gateway.start_recovery(
                        contract_id,
                        actor_id=form.get("actorId", ""),
                    )
                    title, message = "Recovery started", "Each declared recovery action now requires a separate human approval."
                elif operation == "dispute":
                    gateway.dispute_contract(
                        contract_id,
                        actor_id=form.get("actorId", ""),
                        reason=form.get("reason", "operator_dispute"),
                    )
                    title, message = "Contract disputed", "A dispute event was appended without rewriting prior evidence or receipts."
                elif operation == "fulfill":
                    receipt = gateway.fulfill_contract(contract_id)
                    title, message = "Signed receipt issued", f"Receipt {receipt['receiptId']} closes the contract."
                elif operation == "record-human-evidence":
                    if form.get("confirmHumanEvidence") != "yes":
                        raise ValueError("explicit human-evidence confirmation is required")
                    reviewer_id = form.get("reviewerId", "").strip()
                    confirmation = form.get("confirmation", "").strip()
                    if not reviewer_id or not confirmation:
                        raise ValueError("reviewer identifier and acceptance note are required")
                    gateway.record_evidence(
                        contract_id,
                        criterion_id=form.get("criterionId", ""),
                        verified=True,
                        source="human",
                        evidence={
                            "reviewerId": reviewer_id,
                            "confirmation": confirmation,
                            "recordedVia": "local-control-center",
                        },
                    )
                    title, message = "Human evidence recorded", "The confirmed criterion is now backed by hashed human evidence."
                else:
                    collector = self.server.github_evidence_collector
                    if collector is None:
                        self._send_html(
                            HTTPStatus.NOT_IMPLEMENTED,
                            error_page("GitHub evidence unavailable", "The GitHub adapter is not configured.", contract_id),
                        )
                        return
                    repository = form.get("repository", "")
                    try:
                        pull_request_number = int(form.get("pullRequestNumber", "0"))
                    except ValueError as exc:
                        raise ValueError("pull request number must be an integer") from exc
                    evidence = collector.collect_coding_contract(
                        contract_id=contract_id,
                        repository=repository,
                        pull_request_number=pull_request_number,
                    )
                    title = "GitHub evidence verified" if evidence.get("verified") else "Evidence needs attention"
                    message = (
                        "Every required GitHub and CI criterion passed."
                        if evidence.get("verified")
                        else "One or more criteria did not pass. Review the evidence cards before fulfillment."
                    )
                self._send_html(HTTPStatus.OK, result_page(title, message, contract_id))
                return

            if self._admin_required(path) and not self._admin_authorized(
                self.headers.get("X-ProofLayer-Admin-Token", "")
            ):
                self._send(HTTPStatus.UNAUTHORIZED, {"error": "admin_token_required"})
                return

            body = self._read_json()
            if path == "/v1/contracts":
                self._send(HTTPStatus.CREATED, self.server.gateway.register_contract(body))
                return
            if path == "/v1/integrations/github/evidence":
                collector = self.server.github_evidence_collector
                if collector is None:
                    self._send(HTTPStatus.NOT_IMPLEMENTED, {"error": "github_evidence_not_configured"})
                    return
                result = collector.collect_coding_contract(
                    contract_id=body.get("contractId", ""),
                    repository=body.get("repository", ""),
                    pull_request_number=body.get("pullRequestNumber", 0),
                    protected_patterns=body.get("protectedPatterns"),
                )
                self._send(HTTPStatus.OK, result)
                return

            delegate = DELEGATE_PATH.match(path)
            if delegate:
                result = self.server.gateway.register_subcontract(
                    delegate.group(1),
                    body.get("contract", {}),
                    delegated_by=body.get("delegatedBy", ""),
                )
                self._send(HTTPStatus.CREATED, result)
                return

            recovery = RECOVERY_PATH.match(path)
            if recovery:
                contract_id, operation = recovery.groups()
                gateway = self.server.gateway
                if operation == "start":
                    result = gateway.start_recovery(
                        contract_id,
                        actor_id=body.get("actorId", ""),
                    )
                elif operation == "approve-action":
                    result = gateway.approve_recovery_action(
                        contract_id,
                        action_id=body.get("actionId", ""),
                        role=body.get("role", ""),
                        approver_id=body.get("approverId", ""),
                    )
                elif operation == "authorize-action":
                    result = gateway.authorize_recovery_action(
                        contract_id,
                        action_id=body.get("actionId", ""),
                        arguments=body.get("arguments", {}),
                        estimated_cost_usd=body.get("estimatedCostUsd", 0.0),
                    )
                else:
                    result = gateway.complete_recovery_action(
                        contract_id,
                        action_id=body.get("actionId", ""),
                        verified=body.get("verified"),
                        evidence=body.get("evidence"),
                    )
                self._send(HTTPStatus.OK, result)
                return

            match = ACTION_PATH.match(path)
            if match:
                result = self.server.gateway.authorize_action(
                    match.group(1),
                    action=body.get("action", ""),
                    arguments=body.get("arguments", {}),
                    estimated_cost_usd=body.get("estimatedCostUsd", 0.0),
                    idempotency_key=body.get("idempotencyKey"),
                )
                self._send(HTTPStatus.OK, result)
                return

            match = OPERATION_PATH.match(path)
            if not match:
                self._send(HTTPStatus.NOT_FOUND, {"error": "route_not_found"})
                return
            contract_id, operation = match.groups()
            gateway = self.server.gateway
            if operation == "approve":
                result = gateway.approve_contract(contract_id, body.get("actorId", ""))
            elif operation == "activate":
                result = gateway.activate_contract(contract_id)
            elif operation == "pause":
                result = gateway.pause_contract(contract_id, body.get("actorId", ""))
            elif operation == "resume":
                result = gateway.resume_contract(contract_id, body.get("actorId", ""))
            elif operation == "revoke":
                result = gateway.revoke_authority(
                    contract_id,
                    actor_id=body.get("actorId", ""),
                    reason=body.get("reason", ""),
                    cascade=body.get("cascade", True),
                )
            elif operation == "dispute":
                result = gateway.dispute_contract(
                    contract_id,
                    actor_id=body.get("actorId", ""),
                    reason=body.get("reason", ""),
                )
            elif operation == "approvals":
                result = gateway.record_approval(
                    contract_id,
                    action=body.get("action", ""),
                    role=body.get("role", ""),
                    approver_id=body.get("approverId", ""),
                )
            elif operation == "evidence":
                result = gateway.record_evidence(
                    contract_id,
                    criterion_id=body.get("criterionId", ""),
                    verified=body.get("verified"),
                    source=body.get("source", ""),
                    evidence=body.get("evidence"),
                )
            elif operation == "fulfill":
                result = gateway.fulfill_contract(contract_id)
            elif operation == "fail":
                result = gateway.fail_contract(contract_id, body.get("reason", "unspecified"))
            elif operation == "compensate":
                result = gateway.compensate_contract(contract_id, body.get("details", {}))
            else:
                self._send(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})
                return
            self._send(HTTPStatus.OK, result)
        except Exception as exc:  # reference boundary
            self._send_error(exc)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length > 1_000_000:
            raise ValueError("request body is too large")
        if length == 0:
            return {}
        value = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("request body must be a JSON object")
        return value

    def _read_form(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return {}
        if length < 0 or length > 100_000:
            raise ValueError("invalid form size")
        parsed = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
        return {key: values[0] for key, values in parsed.items() if values}

    def _admin_authorized(self, supplied: str) -> bool:
        expected = self.server.admin_token
        return bool(expected and supplied and hmac.compare_digest(expected, supplied))

    def _session_id(self) -> str:
        raw = self.headers.get("Cookie", "")
        if not raw:
            return ""
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return ""
        morsel = cookie.get("prooflayer_session")
        return morsel.value if morsel else ""

    def _ui_authorized(self, supplied: str = "") -> bool:
        if self._admin_authorized(supplied):
            return True
        session_id = self._session_id()
        return bool(session_id and session_id in self.server.ui_sessions)

    def _admin_required(self, path: str) -> bool:
        if not self.server.admin_token:
            return False
        return bool(
            path == "/v1/contracts"
            or path == "/v1/integrations/github/evidence"
            or OPERATION_PATH.match(path)
            or DELEGATE_PATH.match(path)
            or RECOVERY_PATH.match(path)
            # Phase 220 (F5): authorize consumes budget, so it is privileged.
            or ACTION_PATH.match(path)
            or path.startswith("/v1/")
        )

    def _send_error(self, exc: Exception) -> None:
        if isinstance(exc, ContractNotFound):
            status = HTTPStatus.NOT_FOUND
        elif isinstance(exc, (ProofLayerError, ValueError, json.JSONDecodeError)):
            status = HTTPStatus.BAD_REQUEST
        else:
            status = HTTPStatus.INTERNAL_SERVER_ERROR
        path = urlparse(self.path).path
        if path.startswith("/ui"):
            match = re.match(r"^/ui/contracts/([^/]+)", path)
            self._send_html(
                status,
                error_page(
                    "ProofLayer blocked this operation",
                    str(exc),
                    match.group(1) if match else None,
                ),
            )
            return
        self._send(status, {"error": exc.__class__.__name__, "message": str(exc)})

    def _send(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        self.send_response(status.value)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_html(self, status: HTTPStatus, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(status.value)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(data)

    def _send_download_json(
        self,
        status: HTTPStatus,
        payload: dict[str, Any],
        filename: str,
    ) -> None:
        data = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
        safe_filename = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
        self.send_response(status.value)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{safe_filename}"')
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _send_download_bytes(
        self,
        status: HTTPStatus,
        data: bytes,
        filename: str,
        content_type: str,
    ) -> None:
        safe_filename = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
        self.send_response(status.value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{safe_filename}"')
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, location: str, *, cookie: str | None = None) -> None:
        self.send_response(HTTPStatus.SEE_OTHER.value)
        self.send_header("Location", location)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        return


def serve(
    gateway: ProofLayerGateway,
    host: str = "127.0.0.1",
    port: int = 8080,
    *,
    admin_token: str | None = None,
    github_evidence_collector: Any | None = None,
    storage_info: dict[str, Any] | None = None,
    storage_manager: Any | None = None,
) -> None:
    server = ProofLayerHTTPServer(
        (host, port),
        gateway,
        admin_token=admin_token,
        github_evidence_collector=github_evidence_collector,
        storage_info=storage_info,
        storage_manager=storage_manager,
    )
    try:
        print(f"ProofLayer reference API listening on http://{host}:{port}")
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
