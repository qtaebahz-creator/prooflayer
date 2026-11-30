"""Phase 227 — the contract, not the agent, decides what a tool call costs.

Found with a real agent: Claude Code sends no cost in its MCP requests, so a
budget computed from agent-reported costs never moves. These tests pin the fix.
"""

from __future__ import annotations

import json
import unittest
from copy import deepcopy
from pathlib import Path

from prooflayer.errors import ContractError
from prooflayer.gateway import ProofLayerGateway
from prooflayer.models import ExecutionContract
from prooflayer.policy import charged_cost, declared_price

ROOT = Path(__file__).resolve().parents[1]
BASE = json.loads((ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8"))


def contract_doc(**constraints) -> dict:
    document = deepcopy(BASE)
    document["contractId"] = "aec.phase227.prices"
    document["approvals"] = []
    document["constraints"].update(constraints)
    return document


def gateway_with(document: dict) -> tuple[ProofLayerGateway, str]:
    gateway = ProofLayerGateway()
    contract_id = document["contractId"]
    gateway.register_contract(document)
    gateway.approve_contract(contract_id, document["issuer"]["id"])
    gateway.activate_contract(contract_id)
    return gateway, contract_id


class DeclaredPriceTests(unittest.TestCase):
    def test_no_prices_keeps_previous_behaviour(self):
        contract = ExecutionContract.from_dict(contract_doc())
        self.assertIsNone(declared_price(contract, "github.read_issue"))
        self.assertEqual(charged_cost(contract, "github.read_issue", 0.25), (0.25, "agent_estimate"))

    def test_exact_name_wins_over_pattern(self):
        contract = ExecutionContract.from_dict(
            contract_doc(toolPricesUsd={"github.*": 1.0, "github.read_issue": 0.1})
        )
        self.assertEqual(declared_price(contract, "github.read_issue"), 0.1)

    def test_highest_matching_pattern_applies(self):
        contract = ExecutionContract.from_dict(
            contract_doc(toolPricesUsd={"github.*": 0.5, "github.create_*": 2.0})
        )
        self.assertEqual(declared_price(contract, "github.create_branch"), 2.0)

    def test_default_price_for_unlisted_tool(self):
        contract = ExecutionContract.from_dict(
            contract_doc(toolPricesUsd={"github.read_*": 0.1}, defaultToolPriceUsd=0.75)
        )
        self.assertEqual(declared_price(contract, "ci.run_tests"), 0.75)

    def test_agent_cannot_lower_the_price_but_may_raise_it(self):
        contract = ExecutionContract.from_dict(contract_doc(toolPricesUsd={"ci.run_tests": 1.0}))
        self.assertEqual(charged_cost(contract, "ci.run_tests", 0.0), (1.0, "contract_price"))
        self.assertEqual(charged_cost(contract, "ci.run_tests", 3.0), (3.0, "agent_estimate"))

    def test_invalid_price_tables_are_rejected(self):
        for bad in ({"github.*": -1}, {"github.*": "1"}, {"github.*": True}, {"": 1.0}, ["github.*"]):
            with self.subTest(bad=bad), self.assertRaises(ContractError):
                ExecutionContract.from_dict(contract_doc(toolPricesUsd=bad))
        for bad in (-0.5, "1", False, float("nan")):
            with self.subTest(default=bad), self.assertRaises(ContractError):
                ExecutionContract.from_dict(contract_doc(defaultToolPriceUsd=bad))


class GatewayBudgetTests(unittest.TestCase):
    def test_budget_is_enforced_when_the_agent_reports_no_cost(self):
        gateway, contract_id = gateway_with(
            contract_doc(maximumCostUsd=2.5, toolPricesUsd={"github.read_*": 1.0})
        )
        decisions = [
            gateway.authorize_action(contract_id, action="github.read_issue", arguments={"n": i})["decision"]
            for i in range(3)
        ]
        self.assertEqual(decisions[:2], ["allow", "allow"])
        self.assertEqual(decisions[2], "deny")
        third = gateway.authorize_action(contract_id, action="github.read_issue", arguments={"n": 9})
        self.assertEqual(third["reason"], "cost_limit_exceeded")

    def test_allow_decision_reports_charged_cost_and_source(self):
        gateway, contract_id = gateway_with(contract_doc(toolPricesUsd={"github.read_*": 0.4}))
        decision = gateway.authorize_action(contract_id, action="github.read_issue")
        self.assertEqual(decision["decision"], "allow")
        self.assertEqual(decision["chargedCostUsd"], 0.4)
        self.assertEqual(decision["costSource"], "contract_price")

    def test_ledger_records_charged_cost(self):
        gateway, contract_id = gateway_with(contract_doc(toolPricesUsd={"github.read_*": 0.4}))
        gateway.authorize_action(contract_id, action="github.read_issue")
        events = [e for e in gateway.ledger.events_for(contract_id) if e["type"] == "action.authorized"]
        self.assertEqual(len(events), 1)
        payload = events[0]["payload"]
        self.assertEqual(payload["estimatedCostUsd"], 0.0)
        self.assertEqual(payload["chargedCostUsd"], 0.4)
        self.assertEqual(payload["costSource"], "contract_price")

    def test_unpriced_contract_ledger_payload_is_unchanged(self):
        gateway, contract_id = gateway_with(contract_doc())
        gateway.authorize_action(contract_id, action="github.read_issue", estimated_cost_usd=0.2)
        events = [e for e in gateway.ledger.events_for(contract_id) if e["type"] == "action.authorized"]
        self.assertNotIn("chargedCostUsd", events[0]["payload"])
        self.assertNotIn("costSource", events[0]["payload"])

    def test_denied_calls_still_cost_nothing(self):
        gateway, contract_id = gateway_with(
            contract_doc(maximumCostUsd=1.0, toolPricesUsd={"*": 1.0})
        )
        denied = gateway.authorize_action(contract_id, action="github.merge_pull_request")
        self.assertEqual(denied["decision"], "deny")
        allowed = gateway.authorize_action(contract_id, action="github.read_issue")
        self.assertEqual(allowed["decision"], "allow")


class SchemaTests(unittest.TestCase):
    def test_schema_documents_the_new_fields(self):
        schema = json.loads((ROOT / "spec" / "contract.schema.json").read_text(encoding="utf-8"))
        constraints = schema["properties"]["constraints"]["properties"]
        self.assertIn("toolPricesUsd", constraints)
        self.assertIn("defaultToolPriceUsd", constraints)


if __name__ == "__main__":
    unittest.main()
