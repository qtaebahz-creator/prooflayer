from __future__ import annotations

import json
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from ..ledger import sha256_json
from .tenant import TenantContext, require_tenant


class RepositoryScopeError(RuntimeError):
    """Raised when a repository would operate outside a tenant boundary."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


class TenantScopedRepository:
    def __init__(self, connection: Any, tenant: TenantContext | None) -> None:
        self.connection = connection
        if tenant is None:
            raise RepositoryScopeError("tenant-scoped repositories require tenant context")
        self.tenant = require_tenant(tenant)


class ContractRepository(TenantScopedRepository):
    """Repository for the v0.6 contract snapshot shape in PostgreSQL."""

    def save_snapshot(self, contract_id: str, snapshot: dict[str, Any]) -> None:
        if not contract_id.strip():
            raise ValueError("contract_id must not be empty")
        with self.connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO contracts(
                    tenant_id, contract_id, snapshot_json, updated_at
                ) VALUES (%s, %s, %s::jsonb, %s)
                ON CONFLICT (tenant_id, contract_id) DO UPDATE SET
                    snapshot_json = EXCLUDED.snapshot_json,
                    updated_at = EXCLUDED.updated_at,
                    version = contracts.version + 1
                """,
                (
                    self.tenant.tenant_id,
                    contract_id,
                    json.dumps(snapshot, ensure_ascii=False, sort_keys=True),
                    _now(),
                ),
            )

    def get_snapshot(self, contract_id: str) -> dict[str, Any] | None:
        with self.connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT snapshot_json
                FROM contracts
                WHERE tenant_id = %s AND contract_id = %s
                """,
                (self.tenant.tenant_id, contract_id),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        value = row[0] if not isinstance(row, dict) else row["snapshot_json"]
        return deepcopy(value if isinstance(value, dict) else json.loads(value))

    def list_contract_ids(self) -> list[str]:
        with self.connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT contract_id FROM contracts
                WHERE tenant_id = %s ORDER BY contract_id
                """,
                (self.tenant.tenant_id,),
            )
            return [str(row[0]) for row in cursor.fetchall()]


class EventRepository(TenantScopedRepository):
    """Tenant-local hash chain compatible with v0.6 event material."""

    def append(self, contract_id: str, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Append within the caller's transaction, using READ COMMITTED for concurrent writes."""
        with self.connection.cursor() as cursor:
            # Serialize writers even when the tenant has no events yet. Read
            # the tip in a separate statement so READ COMMITTED sees the
            # previous writer's committed event after the lock is acquired.
            cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                (f"prooflayer.events:{self.tenant.tenant_id}",),
            )
            cursor.execute(
                """
                SELECT sequence, hash
                FROM events
                WHERE tenant_id = %s
                ORDER BY sequence DESC
                LIMIT 1
                """,
                (self.tenant.tenant_id,),
            )
            previous = cursor.fetchone()
            sequence = int(previous[0]) + 1 if previous else 1
            previous_hash = str(previous[1]) if previous else "0" * 64
            event = {
                "sequence": sequence,
                "timestamp": _now().isoformat().replace("+00:00", "Z"),
                "contractId": contract_id,
                "type": event_type,
                "payload": deepcopy(payload),
                "previousHash": previous_hash,
            }
            event["hash"] = sha256_json(event)
            cursor.execute(
                """
                INSERT INTO events(
                    event_id, tenant_id, sequence, contract_id, event_type,
                    timestamp, payload_json, previous_hash, hash
                ) VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                """,
                (
                    str(uuid4()),
                    self.tenant.tenant_id,
                    sequence,
                    contract_id,
                    event_type,
                    event["timestamp"],
                    json.dumps(payload, ensure_ascii=False, sort_keys=True),
                    previous_hash,
                    event["hash"],
                ),
            )
            return deepcopy(event)

    def events_for(self, contract_id: str) -> list[dict[str, Any]]:
        with self.connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT sequence, timestamp, contract_id, event_type,
                       payload_json, previous_hash, hash
                FROM events
                WHERE tenant_id = %s AND contract_id = %s
                ORDER BY sequence
                """,
                (self.tenant.tenant_id, contract_id),
            )
            rows = cursor.fetchall()
        events: list[dict[str, Any]] = []
        for row in rows:
            values = row if not isinstance(row, dict) else (
                row["sequence"], row["timestamp"], row["contract_id"],
                row["event_type"], row["payload_json"], row["previous_hash"], row["hash"]
            )
            payload = values[4] if isinstance(values[4], dict) else json.loads(values[4])
            events.append({
                "sequence": int(values[0]),
                "timestamp": str(values[1]),
                "contractId": str(values[2]),
                "type": str(values[3]),
                "payload": payload,
                "previousHash": str(values[5]),
                "hash": str(values[6]),
            })
        return events


class TenantRepository(TenantScopedRepository):
    """Tenant control-plane reads that still require an explicit scope."""

    def get(self) -> dict[str, Any] | None:
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, slug, display_name, status FROM tenants WHERE id = %s",
                (self.tenant.tenant_id,),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        if isinstance(row, dict):
            return dict(row)
        return {"id": str(row[0]), "slug": row[1], "display_name": row[2], "status": row[3]}
