from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from prooflayer.gateway import ProofLayerGateway
from prooflayer.signing import HMACSigner
from prooflayer.storage import (
    SQLiteEventLedger,
    SQLiteMaintenance,
    SQLiteStateStore,
    apply_staged_restore,
)


ROOT = Path(__file__).resolve().parents[1]


class DurableStorageTests(unittest.TestCase):
    def _document(self) -> dict:
        return json.loads(
            (ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8")
        )

    def test_fulfilled_contract_and_receipt_survive_restart(self) -> None:
        document = json.loads(
            (ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8")
        )
        contract_id = document["contractId"]
        secret = b"durable-unit-test-signing-secret"

        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "prooflayer.db"
            store = SQLiteStateStore(database)
            ledger = SQLiteEventLedger(store)
            gateway = ProofLayerGateway(
                HMACSigner(secret, "durable-test-key"),
                ledger=ledger,
                state_store=store,
            )

            gateway.register_contract(document)
            gateway.approve_contract(contract_id, document["issuer"]["id"])
            gateway.activate_contract(contract_id)
            gateway.authorize_action(
                contract_id,
                action="github.read_issue",
                idempotency_key="restart-safe-read",
            )
            blocked = gateway.authorize_action(
                contract_id,
                action="github.create_pull_request",
            )
            self.assertEqual("require_approval", blocked["decision"])
            gateway.record_approval(
                contract_id,
                action="github.create_pull_request",
                role="repository_owner",
                approver_id=document["issuer"]["id"],
            )
            gateway.authorize_action(
                contract_id,
                action="github.create_pull_request",
                idempotency_key="restart-safe-pr",
            )

            for criterion_id, source, evidence in (
                ("ci_tests_passed", "ci", {"conclusion": "success"}),
                ("pull_request_created", "github", {"number": 2, "merged": False}),
                ("protected_files_unchanged", "github", {"changes": []}),
            ):
                gateway.record_evidence(
                    contract_id,
                    criterion_id=criterion_id,
                    verified=True,
                    source=source,
                    evidence=evidence,
                )
            receipt = gateway.fulfill_contract(contract_id)
            root_hash = ledger.root_hash
            event_count = len(ledger.export())
            self.assertTrue(ledger.verify())
            store.close()

            restored_store = SQLiteStateStore(database)
            restored_ledger = SQLiteEventLedger(restored_store)
            restored = ProofLayerGateway(
                HMACSigner(secret, "durable-test-key"),
                ledger=restored_ledger,
                state_store=restored_store,
            )

            state = restored.get_state(contract_id)
            self.assertEqual(1, restored.recovered_contract_count)
            self.assertEqual("fulfilled", state["status"])
            self.assertEqual(receipt, state["receipt"])
            self.assertTrue(restored.verify_receipt(state["receipt"]))
            self.assertEqual(root_hash, restored_ledger.root_hash)
            self.assertEqual(event_count, len(restored_ledger.export()))
            self.assertTrue(restored_ledger.verify())
            self.assertNotIn(secret, database.read_bytes())
            restored_store.close()

    def test_live_backup_is_valid_and_status_reports_it(self) -> None:
        document = self._document()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = SQLiteStateStore(root / "data" / "prooflayer.db")
            ledger = SQLiteEventLedger(store)
            gateway = ProofLayerGateway(ledger=ledger, state_store=store)
            gateway.register_contract(document)
            maintenance = SQLiteMaintenance(store, root / "backups")

            backup = maintenance.create_backup()
            status = maintenance.status()

            self.assertTrue(Path(backup["backupPath"]).is_file())
            self.assertTrue(backup["integrity"]["ok"])
            self.assertEqual(1, status["backupCount"])
            self.assertTrue(status["integrity"]["ok"])
            self.assertGreater(status["databaseSizeBytes"], 0)
            store.close()

    def test_latest_backup_can_be_staged_and_restored_on_next_start(self) -> None:
        document = self._document()
        contract_id = document["contractId"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "data" / "prooflayer.db"
            backups = root / "backups"
            store = SQLiteStateStore(database)
            ledger = SQLiteEventLedger(store)
            gateway = ProofLayerGateway(ledger=ledger, state_store=store)
            gateway.register_contract(document)
            gateway.approve_contract(contract_id, document["issuer"]["id"])
            maintenance = SQLiteMaintenance(store, backups)
            maintenance.create_backup()
            gateway.activate_contract(contract_id)
            self.assertEqual("active", gateway.get_state(contract_id)["status"])

            staged = maintenance.stage_latest_restore()
            self.assertTrue(staged["restartRequired"])
            store.close()
            applied = apply_staged_restore(database, backups)
            self.assertTrue(applied and applied["applied"])
            self.assertTrue(Path(applied["safetyBackupPath"]).is_file())

            restored_store = SQLiteStateStore(database)
            restored = ProofLayerGateway(
                ledger=SQLiteEventLedger(restored_store),
                state_store=restored_store,
            )
            self.assertEqual("approved", restored.get_state(contract_id)["status"])
            restored_store.close()

    def test_integrity_check_detects_tampered_event_payload(self) -> None:
        document = self._document()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = SQLiteStateStore(root / "prooflayer.db")
            gateway = ProofLayerGateway(
                ledger=SQLiteEventLedger(store),
                state_store=store,
            )
            gateway.register_contract(document)
            with store._lock:
                store._connection.execute(
                    "UPDATE events SET payload_json = ? WHERE sequence = 1",
                    ('{"tampered":true}',),
                )
            result = SQLiteMaintenance(store, root / "backups").integrity_check()
            self.assertFalse(result["ok"])
            self.assertFalse(result["ledgerValid"])
            store.close()

    def test_v03_schema_migrates_in_place_without_losing_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "prooflayer.db"
            connection = sqlite3.connect(database)
            connection.executescript(
                """
                CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO metadata(key, value) VALUES ('schema_version', '1');
                CREATE TABLE contract_snapshots (
                    contract_id TEXT PRIMARY KEY,
                    snapshot_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE events (
                    sequence INTEGER PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    hash TEXT NOT NULL UNIQUE
                );
                """
            )
            connection.close()

            store = SQLiteStateStore(database)
            with store._lock:
                version = store._connection.execute(
                    "SELECT value FROM metadata WHERE key = 'schema_version'"
                ).fetchone()[0]
                table = store._connection.execute(
                    "SELECT name FROM sqlite_master WHERE name = 'authority_revocations'"
                ).fetchone()
            self.assertEqual("2", version)
            self.assertIsNotNone(table)
            store.close()


if __name__ == "__main__":
    unittest.main()
