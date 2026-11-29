"""Phase 221 — control C03: external witness against ledger rollback (closes F3 locally)."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from prooflayer.api import ProofLayerHTTPServer
from prooflayer.gateway import ProofLayerGateway
from prooflayer.ledger import sha256_json
from prooflayer.pilot import witness_settings_from_environment
from prooflayer.signing import HMACSigner
from prooflayer.storage import SQLiteEventLedger, SQLiteStateStore
from prooflayer.witness import (
    FileWitnessStore,
    WitnessError,
    attach_witness,
    generate_witness_key,
    load_witness_private_key,
    load_witness_public_key,
    sign_receipt,
)


ROOT = Path(__file__).resolve().parents[1]
TOKEN = "phase221-admin-token-value"


def _example(suffix: str = "") -> dict:
    document = json.loads((ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8"))
    document["contractId"] = document["contractId"] + suffix
    return document


class WitnessTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="pl221-"))
        self.db_path = self.tmp / "data" / "prooflayer.sqlite3"
        self.witness_dir = self.tmp / "witness"
        self.keys = self.tmp / "keys"
        generate_witness_key(self.keys / "witness.pem", self.keys / "witness.pub.json")
        self.private_key = load_witness_private_key(self.keys / "witness.pem")
        self.public_key = load_witness_public_key(self.keys / "witness.pub.json")
        self._open: list[SQLiteStateStore] = []

    def tearDown(self) -> None:
        for store in self._open:
            try:
                store.close()
            except Exception:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def start(self, minimum_event_count: int = 0):
        store = SQLiteStateStore(self.db_path)
        self._open.append(store)
        gateway = ProofLayerGateway(
            HMACSigner(b"phase221-test-secret", "phase221-key"),
            ledger=SQLiteEventLedger(store),
            state_store=store,
        )
        witness = attach_witness(
            gateway,
            FileWitnessStore(self.witness_dir),
            private_key=self.private_key,
            trusted_public_key=self.public_key,
            minimum_event_count=minimum_event_count,
        )
        return gateway, witness, store

    def stop(self, store: SQLiteStateStore) -> None:
        store.close()
        self._open.remove(store)

    def sql(self, statement: str, *params) -> None:
        connection = sqlite3.connect(self.db_path)
        try:
            connection.execute(statement, params)
            connection.commit()
        finally:
            connection.close()

    def event_count(self) -> int:
        connection = sqlite3.connect(self.db_path)
        try:
            return connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            connection.close()


class Phase221WitnessLedgerTests(WitnessTestBase):
    def test_every_event_gets_a_receipt_and_restart_is_clean(self) -> None:
        gateway, witness, store = self.start()
        gateway.register_contract(_example("-a"))
        gateway.register_contract(_example("-b"))
        count = self.event_count()
        self.assertGreaterEqual(count, 2)
        self.assertEqual(count, witness.status()["witnessedEventCount"])
        self.assertTrue(gateway.ledger.verify())
        self.stop(store)
        _, witness2, _ = self.start()
        self.assertEqual("ok", witness2.status()["status"])
        self.assertEqual(count, witness2.status()["witnessedEventCount"])

    def test_f3_deleting_last_event_is_rejected_at_startup(self) -> None:
        gateway, _, store = self.start()
        gateway.register_contract(_example("-a"))
        gateway.register_contract(_example("-b"))
        self.stop(store)
        self.sql("DELETE FROM events WHERE sequence = (SELECT MAX(sequence) FROM events)")
        # The truncated chain on its own is still valid — this is exactly F3.
        check = SQLiteStateStore(self.db_path)
        self.assertTrue(SQLiteEventLedger(check).verify())
        check.close()
        with self.assertRaises(WitnessError) as context:
            self.start()
        self.assertEqual("ledger_rollback", context.exception.reason)

    def test_restoring_an_older_database_copy_is_rejected(self) -> None:
        gateway, _, store = self.start()
        gateway.register_contract(_example("-a"))
        self.stop(store)
        old_copy = self.tmp / "old.sqlite3"
        shutil.copy2(self.db_path, old_copy)
        gateway, _, store = self.start()
        gateway.register_contract(_example("-b"))
        self.stop(store)
        for suffix in ("", "-wal", "-shm"):
            Path(str(self.db_path) + suffix).unlink(missing_ok=True)
        shutil.copy2(old_copy, self.db_path)
        with self.assertRaises(WitnessError) as context:
            self.start()
        self.assertEqual("ledger_rollback", context.exception.reason)

    def test_rewritten_history_with_recomputed_chain_is_rejected(self) -> None:
        gateway, _, store = self.start()
        gateway.register_contract(_example("-a"))
        gateway.register_contract(_example("-b"))
        self.stop(store)
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        rows = connection.execute("SELECT * FROM events ORDER BY sequence").fetchall()
        previous = "0" * 64
        for row in rows:
            payload = json.loads(row["payload_json"])
            if row["sequence"] == 1:
                payload["tampered"] = True
            event = {
                "sequence": row["sequence"],
                "timestamp": row["timestamp"],
                "contractId": row["contract_id"],
                "type": row["event_type"],
                "payload": payload,
                "previousHash": previous,
            }
            digest = sha256_json(event)
            connection.execute(
                "UPDATE events SET payload_json=?, previous_hash=?, hash=? WHERE sequence=?",
                (json.dumps(payload), previous, "pending-" + str(row["sequence"]), row["sequence"]),
            )
            connection.execute("UPDATE events SET hash=? WHERE sequence=?", (digest, row["sequence"]))
            previous = digest
        connection.commit()
        connection.close()
        check = SQLiteStateStore(self.db_path)
        self.assertTrue(SQLiteEventLedger(check).verify())  # internally consistent forgery
        check.close()
        with self.assertRaises(WitnessError) as context:
            self.start()
        self.assertEqual("witness_root_mismatch", context.exception.reason)

    def test_forged_receipt_is_rejected(self) -> None:
        gateway, witness, store = self.start()
        gateway.register_contract(_example("-a"))
        latest = witness._latest
        forged_body = dict(latest)
        forged_body["witnessSequence"] += 1
        forged_body["eventCount"] = 0
        forged = sign_receipt(Ed25519PrivateKey.generate(), forged_body)
        FileWitnessStore(self.witness_dir).append_receipt(forged)
        self.stop(store)
        with self.assertRaises(WitnessError) as context:
            self.start()
        self.assertEqual("receipt_signature_invalid", context.exception.reason)

    def test_removed_middle_receipt_is_rejected(self) -> None:
        gateway, _, store = self.start()
        gateway.register_contract(_example("-a"))
        gateway.register_contract(_example("-b"))
        self.stop(store)
        log = self.witness_dir / "witness.jsonl"
        lines = log.read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(lines), 3)
        del lines[1]
        log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(WitnessError) as context:
            self.start()
        self.assertEqual("receipt_sequence_gap", context.exception.reason)

    def test_witness_log_rolled_back_below_pinned_minimum_is_rejected(self) -> None:
        gateway, _, store = self.start()
        gateway.register_contract(_example("-a"))
        gateway.register_contract(_example("-b"))
        pinned = self.event_count()
        self.stop(store)
        (self.witness_dir / "witness.jsonl").unlink()
        self.sql("DELETE FROM events WHERE sequence = (SELECT MAX(sequence) FROM events)")
        with self.assertRaises(WitnessError) as context:
            self.start(minimum_event_count=pinned)
        self.assertEqual("witness_rollback", context.exception.reason)

    def test_database_ahead_of_witness_is_accepted_and_caught_up(self) -> None:
        gateway, witness, store = self.start()
        gateway.register_contract(_example("-a"))
        witness.inner.append("crash-test", "test.unwitnessed", {"note": "crash between writes"})
        self.stop(store)
        _, witness2, _ = self.start()
        self.assertEqual(self.event_count(), witness2.status()["witnessedEventCount"])
        self.assertEqual(0, witness2.last_verification["lagEvents"] - 1)

    def test_fail_closed_when_witness_cannot_be_written_then_recovers(self) -> None:
        gateway, witness, _ = self.start()
        with mock.patch.object(FileWitnessStore, "append_receipt", side_effect=OSError("disk full")):
            gateway.register_contract(_example("-a"))  # event is durable, witness lags
            self.assertEqual("degraded", witness.status()["status"])
            with self.assertRaises(WitnessError):
                gateway.register_contract(_example("-b"))
        self.assertTrue(witness.ensure_healthy())
        self.assertEqual("ok", witness.status()["status"])
        self.assertEqual(self.event_count(), witness.status()["witnessedEventCount"])

    def test_degraded_witness_does_not_bless_a_rollback(self) -> None:
        gateway, witness, _ = self.start()
        gateway.register_contract(_example("-a"))
        witness.degraded_reason = "store_write_failed"
        with witness.inner.store._lock:
            witness.inner.store._connection.execute(
                "DELETE FROM events WHERE sequence = (SELECT MAX(sequence) FROM events)"
            )
        self.assertFalse(witness.ensure_healthy())
        self.assertEqual("ledger_rollback", witness.status()["reason"])

    def test_private_key_must_match_trusted_public_key(self) -> None:
        store = SQLiteStateStore(self.db_path)
        self._open.append(store)
        gateway = ProofLayerGateway(
            HMACSigner(b"phase221-test-secret", "phase221-key"),
            ledger=SQLiteEventLedger(store),
            state_store=store,
        )
        with self.assertRaises(WitnessError) as context:
            attach_witness(
                gateway,
                FileWitnessStore(self.witness_dir),
                private_key=Ed25519PrivateKey.generate(),
                trusted_public_key=self.public_key,
            )
        self.assertEqual("key_mismatch", context.exception.reason)

    def test_witness_init_refuses_to_overwrite(self) -> None:
        with self.assertRaises(FileExistsError):
            generate_witness_key(self.keys / "witness.pem", self.keys / "other.pub.json")


class Phase221PilotSettingsTests(unittest.TestCase):
    def test_disabled_when_not_configured(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(witness_settings_from_environment("/tmp/x/db.sqlite3"))

    def test_witness_dir_inside_database_directory_is_refused(self) -> None:
        env = {
            "PROOFLAYER_WITNESS_DIR": "/tmp/pl221/data/witness",
            "PROOFLAYER_WITNESS_PRIVATE_KEY_PATH": "/tmp/k.pem",
            "PROOFLAYER_WITNESS_PUBLIC_KEY_PATH": "/tmp/k.pub.json",
        }
        with mock.patch.dict(os.environ, env, clear=True), self.assertRaises(RuntimeError):
            witness_settings_from_environment("/tmp/pl221/data/prooflayer.sqlite3")

    def test_requires_keys_and_database(self) -> None:
        with mock.patch.dict(os.environ, {"PROOFLAYER_WITNESS_DIR": "/tmp/w"}, clear=True):
            with self.assertRaises(RuntimeError):
                witness_settings_from_environment("/tmp/pl221/data/db.sqlite3")
            with self.assertRaises(RuntimeError):
                witness_settings_from_environment(None)


class Phase221APITests(WitnessTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.gateway, self.witness, _ = self.start()
        self.server = ProofLayerHTTPServer(("127.0.0.1", 0), self.gateway, admin_token=TOKEN)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        super().tearDown()

    def _call(self, method: str, path: str, body: dict | None = None):
        headers = {"Content-Type": "application/json", "X-ProofLayer-Admin-Token": TOKEN}
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read() or b"{}")

    def test_health_reports_witness_without_leaking_details(self) -> None:
        status, payload = self._call("GET", "/health")
        self.assertEqual(200, status)
        self.assertEqual({"status": "ok"}, payload["witness"])

    def test_mutations_blocked_with_503_while_degraded(self) -> None:
        with mock.patch.object(FileWitnessStore, "append_receipt", side_effect=OSError("disk full")):
            status, _ = self._call("POST", "/v1/contracts", _example("-a"))
            self.assertEqual(201, status)
            status, payload = self._call("POST", "/v1/contracts", _example("-b"))
            self.assertEqual(503, status)
            self.assertEqual("witness_unavailable", payload["error"])
            status, payload = self._call("GET", "/health")
            self.assertEqual(503, status)
            self.assertEqual("degraded", payload["status"])
        status, _ = self._call("POST", "/v1/contracts", _example("-b"))
        self.assertEqual(201, status)


if __name__ == "__main__":
    unittest.main()
