from __future__ import annotations

import json
import unittest
from copy import deepcopy
from pathlib import Path

from prooflayer.errors import ContractError
from prooflayer.gateway import ProofLayerGateway
from prooflayer.signing import HMACSigner


ROOT = Path(__file__).resolve().parents[1]


def example_contract() -> dict:
    return json.loads((ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8"))


def active_gateway(document: dict | None = None) -> tuple[ProofLayerGateway, dict]:
    value = deepcopy(document or example_contract())
    gateway = ProofLayerGateway(HMACSigner(b"unit-test-secret-value", "test-key"))
    gateway.register_contract(value)
    gateway.approve_contract(value["contractId"], value["issuer"]["id"])
    gateway.activate_contract(value["contractId"])
    return gateway, value


class GatewayTests(unittest.TestCase):
    def test_lifecycle_and_allowlist(self) -> None:
        gateway, document = active_gateway()
        contract_id = document["contractId"]

        allowed = gateway.authorize_action(contract_id, action="github.read_issue")
        denied = gateway.authorize_action(contract_id, action="github.delete_repository")
        unknown = gateway.authorize_action(contract_id, action="email.send")

        self.assertEqual("allow", allowed["decision"])
        self.assertEqual("deny", denied["decision"])
        self.assertEqual("explicitly_denied", denied["reason"])
        self.assertEqual("deny", unknown["decision"])
        self.assertEqual("not_in_allowlist", unknown["reason"])

    def test_declared_denial_wins_over_wildcard_allow(self) -> None:
        document = example_contract()
        document["permissions"]["allowedTools"].append("github.*")
        gateway, document = active_gateway(document)
        result = gateway.authorize_action(document["contractId"], action="github.merge_pull_request")
        self.assertEqual("deny", result["decision"])

    def test_human_approval_checkpoint(self) -> None:
        gateway, document = active_gateway()
        contract_id = document["contractId"]

        blocked = gateway.authorize_action(contract_id, action="github.create_pull_request")
        self.assertEqual("require_approval", blocked["decision"])
        self.assertEqual("repository_owner", blocked["requiredRole"])

        with self.assertRaises(ContractError):
            gateway.record_approval(
                contract_id,
                action="github.create_pull_request",
                role="developer",
                approver_id="person-2",
            )

        gateway.record_approval(
            contract_id,
            action="github.create_pull_request",
            role="repository_owner",
            approver_id="person-1",
        )
        allowed = gateway.authorize_action(contract_id, action="github.create_pull_request")
        self.assertEqual("allow", allowed["decision"])

    def test_idempotency_does_not_double_count(self) -> None:
        gateway, document = active_gateway()
        contract_id = document["contractId"]
        first = gateway.authorize_action(
            contract_id,
            action="github.read_issue",
            idempotency_key="read-issue-73",
        )
        second = gateway.authorize_action(
            contract_id,
            action="github.read_issue",
            idempotency_key="read-issue-73",
        )
        self.assertEqual(first, second)
        self.assertEqual(1, gateway.get_state(contract_id)["toolCalls"])

    def test_outstanding_authority_excludes_expired_authorizations(self) -> None:
        gateway, document = active_gateway()
        contract_id = document["contractId"]
        decision = gateway.authorize_action(contract_id, action="github.read_issue")
        self.assertEqual(1, gateway.get_state(contract_id)["authority"]["activeAuthorizationCount"])
        gateway._contracts[contract_id].issued_authorizations[decision["authorizationId"]][
            "expiresAt"
        ] = "2000-01-01T00:00:00Z"
        self.assertEqual(0, gateway.get_state(contract_id)["authority"]["activeAuthorizationCount"])

    def test_budget_and_tool_call_limits(self) -> None:
        document = example_contract()
        document["constraints"]["maximumCostUsd"] = 1.0
        document["constraints"]["maximumToolCalls"] = 1
        gateway, document = active_gateway(document)
        contract_id = document["contractId"]

        over_budget = gateway.authorize_action(
            contract_id,
            action="github.read_issue",
            estimated_cost_usd=1.01,
        )
        self.assertEqual("cost_limit_exceeded", over_budget["reason"])

        allowed = gateway.authorize_action(
            contract_id,
            action="github.read_issue",
            estimated_cost_usd=0.25,
        )
        self.assertEqual("allow", allowed["decision"])
        over_calls = gateway.authorize_action(contract_id, action="github.read_file")
        self.assertEqual("tool_call_limit_exceeded", over_calls["reason"])

    def test_fulfillment_requires_independent_evidence(self) -> None:
        gateway, document = active_gateway()
        contract_id = document["contractId"]

        with self.assertRaises(ContractError):
            gateway.fulfill_contract(contract_id)
        with self.assertRaises(ContractError):
            gateway.record_evidence(
                contract_id,
                criterion_id="ci_tests_passed",
                verified=True,
                source="acting-agent",
                evidence={"claim": "trust me"},
            )

        evidence = [
            ("ci_tests_passed", "ci", {"run": 1, "conclusion": "success"}),
            ("pull_request_created", "github", {"number": 101, "merged": False}),
            ("protected_files_unchanged", "github", {"changes": []}),
        ]
        for criterion_id, source, value in evidence:
            gateway.record_evidence(
                contract_id,
                criterion_id=criterion_id,
                verified=True,
                source=source,
                evidence=value,
            )

        receipt = gateway.fulfill_contract(contract_id)
        self.assertEqual("fulfilled", receipt["finalStatus"])
        self.assertTrue(gateway.verify_receipt(receipt))
        self.assertEqual("fulfilled", gateway.get_state(contract_id)["status"])
        self.assertTrue(gateway.ledger.verify())

    def test_failed_contract_can_be_compensated(self) -> None:
        gateway, document = active_gateway()
        contract_id = document["contractId"]
        gateway.fail_contract(contract_id, "CI failed after branch creation")
        state = gateway.compensate_contract(contract_id, {"branchDeleted": True})
        self.assertEqual("compensated", state["status"])


if __name__ == "__main__":
    unittest.main()
