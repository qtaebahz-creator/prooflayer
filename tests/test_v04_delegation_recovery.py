from __future__ import annotations

import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from prooflayer.errors import ContractError
from prooflayer.gateway import ProofLayerGateway
from prooflayer.signing import HMACSigner
from prooflayer.storage import SQLiteEventLedger, SQLiteMaintenance, SQLiteStateStore


ROOT = Path(__file__).resolve().parents[1]


def load_example(name: str) -> dict:
    return json.loads((ROOT / "examples" / name).read_text(encoding="utf-8"))


def active_parent(gateway: ProofLayerGateway) -> dict:
    parent = load_example("delegation-parent-contract.json")
    gateway.register_contract(parent)
    gateway.approve_contract(parent["contractId"], parent["issuer"]["id"])
    gateway.activate_contract(parent["contractId"])
    return parent


class DelegationAndRecoveryTests(unittest.TestCase):
    def test_subcontract_inherits_denials_and_parent_pause_blocks_it(self) -> None:
        gateway = ProofLayerGateway()
        parent = active_parent(gateway)
        child = load_example("delegation-child-contract.json")
        state = gateway.register_subcontract(
            parent["contractId"], child, delegated_by=parent["issuer"]["id"]
        )
        self.assertEqual(parent["contractId"], state["delegation"]["parentContractId"])
        stored_child = gateway.get_contract_document(child["contractId"])
        self.assertIn("github.delete_*", stored_child["permissions"]["deniedTools"])

        gateway.approve_contract(child["contractId"], child["issuer"]["id"])
        gateway.activate_contract(child["contractId"])
        allowed = gateway.authorize_action(child["contractId"], action="github.read_issue")
        self.assertEqual("allow", allowed["decision"])

        gateway.pause_contract(parent["contractId"], parent["issuer"]["id"])
        blocked = gateway.authorize_action(child["contractId"], action="github.read_file")
        self.assertEqual("deny", blocked["decision"])
        self.assertEqual("parent_contract_is_paused", blocked["reason"])

    def test_subcontract_cannot_widen_tools_depth_deadline_or_budget(self) -> None:
        gateway = ProofLayerGateway()
        parent = active_parent(gateway)
        child = load_example("delegation-child-contract.json")

        widened = deepcopy(child)
        widened["contractId"] = "child.widened"
        widened["permissions"]["allowedTools"] = ["github.write_file"]
        with self.assertRaises(ContractError):
            gateway.register_subcontract(
                parent["contractId"], widened, delegated_by=parent["issuer"]["id"]
            )

        too_deep = deepcopy(child)
        too_deep["contractId"] = "child.too-deep"
        too_deep["constraints"]["maximumDelegationDepth"] = 1
        with self.assertRaises(ContractError):
            gateway.register_subcontract(
                parent["contractId"], too_deep, delegated_by=parent["issuer"]["id"]
            )

        too_late = deepcopy(child)
        too_late["contractId"] = "child.too-late"
        too_late["constraints"]["deadline"] = "2028-01-01T00:00:00Z"
        with self.assertRaises(ContractError):
            gateway.register_subcontract(
                parent["contractId"], too_late, delegated_by=parent["issuer"]["id"]
            )

        too_expensive = deepcopy(child)
        too_expensive["contractId"] = "child.too-expensive"
        too_expensive["constraints"]["maximumCostUsd"] = 5.01
        with self.assertRaises(ContractError):
            gateway.register_subcontract(
                parent["contractId"], too_expensive, delegated_by=parent["issuer"]["id"]
            )

    def test_parent_budget_is_conserved_after_delegation(self) -> None:
        gateway = ProofLayerGateway()
        parent = load_example("delegation-parent-contract.json")
        parent["constraints"]["maximumToolCalls"] = 6
        gateway.register_contract(parent)
        gateway.approve_contract(parent["contractId"], parent["issuer"]["id"])
        gateway.activate_contract(parent["contractId"])
        child = load_example("delegation-child-contract.json")
        gateway.register_subcontract(
            parent["contractId"], child, delegated_by=parent["issuer"]["id"]
        )
        first = gateway.authorize_action(parent["contractId"], action="github.read_issue")
        second = gateway.authorize_action(parent["contractId"], action="github.read_issue")
        self.assertEqual("allow", first["decision"])
        self.assertEqual("tool_call_limit_exceeded", second["reason"])

    def test_revocation_invalidates_authorizations_and_cascades(self) -> None:
        gateway = ProofLayerGateway()
        parent = active_parent(gateway)
        child = load_example("delegation-child-contract.json")
        gateway.register_subcontract(
            parent["contractId"], child, delegated_by=parent["issuer"]["id"]
        )
        gateway.approve_contract(child["contractId"], child["issuer"]["id"])
        gateway.activate_contract(child["contractId"])
        decision = gateway.authorize_action(
            child["contractId"], action="github.read_issue", idempotency_key="stable"
        )
        self.assertTrue(
            gateway.validate_authorization(
                child["contractId"], decision["authorizationId"]
            )["valid"]
        )
        gateway.revoke_authority(
            parent["contractId"],
            actor_id=parent["issuer"]["id"],
            reason="operator_stop",
        )
        self.assertEqual("revoked", gateway.get_state(child["contractId"])["status"])
        self.assertFalse(
            gateway.validate_authorization(
                child["contractId"], decision["authorizationId"]
            )["valid"]
        )
        retried = gateway.authorize_action(
            child["contractId"], action="github.read_issue", idempotency_key="stable"
        )
        self.assertEqual("deny", retried["decision"])

    def test_typed_recovery_requires_approval_and_issues_receipt(self) -> None:
        gateway = ProofLayerGateway(HMACSigner(b"v04-recovery-test-secret"))
        document = load_example("delegation-parent-contract.json")
        contract_id = document["contractId"]
        gateway.register_contract(document)
        gateway.approve_contract(contract_id, document["issuer"]["id"])
        gateway.activate_contract(contract_id)
        gateway.fail_contract(contract_id, "created branch must be removed")
        state = gateway.start_recovery(contract_id, actor_id=document["issuer"]["id"])
        action_id = state["recovery"]["actions"][0]["id"]
        with self.assertRaises(ContractError):
            gateway.authorize_recovery_action(contract_id, action_id=action_id)
        gateway.approve_recovery_action(
            contract_id,
            action_id=action_id,
            role="contract_issuer",
            approver_id=document["issuer"]["id"],
        )
        gateway.authorize_recovery_action(contract_id, action_id=action_id)
        state = gateway.complete_recovery_action(
            contract_id,
            action_id=action_id,
            verified=True,
            evidence={"branchDeleted": True},
        )
        self.assertEqual("compensated", state["status"])
        self.assertEqual("compensated", state["receipt"]["finalStatus"])
        self.assertTrue(gateway.verify_receipt(state["receipt"]))

    def test_recovery_dry_run_is_read_only_and_exposes_every_gate(self) -> None:
        gateway = ProofLayerGateway(HMACSigner(b"v041-recovery-preview-secret"))
        document = load_example("delegation-parent-contract.json")
        contract_id = document["contractId"]
        gateway.register_contract(document)
        gateway.approve_contract(contract_id, document["issuer"]["id"])
        gateway.activate_contract(contract_id)
        gateway.fail_contract(contract_id, "preview recovery safely")

        state_before = gateway.get_state(contract_id)
        events_before = gateway.get_events(contract_id)
        preview = gateway.preview_recovery(contract_id)

        self.assertTrue(preview["dryRun"])
        self.assertTrue(preview["eligibleToStart"])
        self.assertFalse(preview["willChangeState"])
        self.assertFalse(preview["willExecuteTools"])
        self.assertEqual("delete_created_branch", preview["actions"][0]["id"])
        self.assertEqual(4, len(preview["actions"][0]["gates"]))
        self.assertEqual(state_before, gateway.get_state(contract_id))
        self.assertEqual(events_before, gateway.get_events(contract_id))

    def test_delegation_and_revocation_survive_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "prooflayer.db"
            store = SQLiteStateStore(database)
            gateway = ProofLayerGateway(
                ledger=SQLiteEventLedger(store), state_store=store
            )
            parent = active_parent(gateway)
            child = load_example("delegation-child-contract.json")
            gateway.register_subcontract(
                parent["contractId"], child, delegated_by=parent["issuer"]["id"]
            )
            gateway.revoke_authority(
                child["contractId"],
                actor_id=parent["issuer"]["id"],
                reason="test_restart",
            )
            store.close()

            restored_store = SQLiteStateStore(database)
            restored = ProofLayerGateway(
                ledger=SQLiteEventLedger(restored_store), state_store=restored_store
            )
            child_state = restored.get_state(child["contractId"])
            self.assertEqual("revoked", child_state["status"])
            self.assertEqual(parent["contractId"], child_state["delegation"]["parentContractId"])
            self.assertIn(
                child["contractId"],
                restored.get_state(parent["contractId"])["delegation"]["childContractIds"],
            )
            maintenance = SQLiteMaintenance(restored_store, Path(directory) / "backups")
            self.assertEqual(2, maintenance.integrity_check()["schemaVersion"])
            restored_store.close()


if __name__ == "__main__":
    unittest.main()
