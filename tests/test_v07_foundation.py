from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from prooflayer.storage import SQLiteEventLedger, SQLiteStateStore
from prooflayer.foundation.auth import AuthService, AuthenticationError, InMemoryAuthStore
from prooflayer.foundation.migration import (
    MigrationValidationError,
    export_sqlite_read_only,
    plan_import,
)
from prooflayer.foundation.object_storage import (
    LocalFilesystemObjectStorage,
    ObjectStorageError,
)
from prooflayer.foundation.queue import InMemoryQueue
from prooflayer.foundation.repositories import RepositoryScopeError
from prooflayer.foundation.tenant import TenantContext


TENANT_A = TenantContext("11111111-1111-4111-8111-111111111111")
TENANT_B = TenantContext("22222222-2222-4222-8222-222222222222")


class V07FoundationTests(unittest.TestCase):
    def test_tenant_context_normalizes_and_requires_uuid(self) -> None:
        self.assertEqual("11111111-1111-4111-8111-111111111111", TENANT_A.tenant_id)
        with self.assertRaises(ValueError):
            TenantContext("not-a-uuid")
        with self.assertRaises(RepositoryScopeError):
            from prooflayer.foundation.repositories import TenantScopedRepository

            TenantScopedRepository(object(), None)

    def test_sqlite_export_is_read_only_and_preserves_source_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "prooflayer.db"
            store = SQLiteStateStore(database)
            store.save_runtime("contract-1", {"contractId": "contract-1", "status": "active"})
            ledger = SQLiteEventLedger(store)
            ledger.append("contract-1", "registered", {"source": "test"})
            store.close()
            before = database.read_bytes()
            before_hash = hashlib.sha256(before).hexdigest()

            bundle = export_sqlite_read_only(database)

            self.assertTrue(bundle["source"]["readOnly"])
            self.assertEqual(before_hash, bundle["source"]["sha256"])
            self.assertEqual(before, database.read_bytes())
            self.assertEqual(1, len(bundle["contracts"]))
            self.assertEqual(1, len(bundle["events"]))

    def test_import_plan_requires_explicit_tenant_and_valid_source(self) -> None:
        bundle = {
            "format": "prooflayer.sqlite-export/v1",
            "source": {"sha256": "a" * 64, "readOnly": True},
            "contracts": [{"contractId": "c1", "snapshot": {}, "updatedAt": "now"}],
            "events": [],
            "authorityRevocations": [],
        }
        plan = plan_import(bundle, TENANT_A)
        self.assertEqual(TENANT_A.tenant_id, plan.tenant_id)
        self.assertEqual(0, plan.events)

        bundle["source"]["readOnly"] = False
        with self.assertRaises(MigrationValidationError):
            plan_import(bundle, TENANT_A)

    def test_object_storage_is_tenant_scoped(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            storage = LocalFilesystemObjectStorage(directory)
            stored = storage.put(TENANT_A, "bundles/evidence.zip", b"proof")
            self.assertEqual(5, stored.size_bytes)
            self.assertEqual(b"proof", storage.get(TENANT_A, "bundles/evidence.zip"))
            self.assertIsNone(storage.head(TENANT_B, "bundles/evidence.zip"))
            with self.assertRaises(ObjectStorageError):
                storage.put(TENANT_A, "../outside.txt", b"blocked")

    def test_queue_does_not_cross_tenants_and_is_idempotent(self) -> None:
        queue = InMemoryQueue()
        first = queue.enqueue(TENANT_A, "evidence", {"id": 1}, idempotency_key="same")
        again = queue.enqueue(TENANT_A, "evidence", {"id": 2}, idempotency_key="same")
        self.assertEqual(first.job_id, again.job_id)
        self.assertEqual([], queue.receive(TENANT_B))
        received = queue.receive(TENANT_A)
        self.assertEqual([first.job_id], [item.job_id for item in received])
        queue.ack(TENANT_A, first.job_id)

    def test_auth_is_tenant_scoped_and_explicitly_not_cross_tenant(self) -> None:
        service = AuthService(InMemoryAuthStore())
        principal = service.register_local_user(
            TENANT_A, "Owner@Example.com", "a-long-development-password"
        )
        session = service.authenticate(TENANT_A, "owner@example.com", "a-long-development-password")
        self.assertEqual(principal, service.authenticate_session(TENANT_A, session.token))
        with self.assertRaises(AuthenticationError):
            service.authenticate(TENANT_B, "owner@example.com", "a-long-development-password")


if __name__ == "__main__":
    unittest.main()
