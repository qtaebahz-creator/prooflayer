from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote
from uuid import NAMESPACE_URL, uuid5

from ..ledger import ZERO_HASH, sha256_json
from .tenant import TenantContext, require_tenant


EXPORT_FORMAT = "prooflayer.sqlite-export/v1"


class MigrationValidationError(ValueError):
    """Raised when a source export cannot be safely mapped."""


@dataclass(frozen=True, slots=True)
class ImportPlan:
    tenant_id: str
    source_fingerprint: str
    contracts: int
    events: int
    authority_revocations: int
    warnings: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_only_connection(path: Path) -> sqlite3.Connection:
    # mode=ro prevents SQLite writes at the connection level. query_only is a
    # second guard against accidental writes in future export code.
    uri = f"file:{quote(str(path.resolve()), safe='/:\\\\')}?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only = ON")
    return connection


def _table_exists(connection: sqlite3.Connection, table: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table,),
    ).fetchone()
    return row is not None


def _verify_events(events: list[dict[str, Any]]) -> None:
    previous = ZERO_HASH
    for event in events:
        material = {key: value for key, value in event.items() if key != "hash"}
        expected = sha256_json(material)
        if event.get("previousHash") != previous or event.get("hash") != expected:
            raise MigrationValidationError(
                f"SQLite event chain failed at sequence {event.get('sequence')}"
            )
        previous = expected


def export_sqlite_read_only(database_path: str | Path) -> dict[str, Any]:
    """Export v0.6 SQLite data without ever opening it read-write."""

    path = Path(database_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(path)
    fingerprint = _file_sha256(path)
    connection = _read_only_connection(path)
    try:
        required = {"contract_snapshots", "events"}
        missing = sorted(table for table in required if not _table_exists(connection, table))
        if missing:
            raise MigrationValidationError(f"SQLite source is missing tables: {', '.join(missing)}")

        contracts: list[dict[str, Any]] = []
        for row in connection.execute(
            "SELECT contract_id, snapshot_json, updated_at FROM contract_snapshots ORDER BY contract_id"
        ):
            envelope = json.loads(row["snapshot_json"])
            if not isinstance(envelope, dict) or not isinstance(envelope.get("snapshot"), dict):
                raise MigrationValidationError(
                    f"invalid contract snapshot envelope: {row['contract_id']}"
                )
            contracts.append({
                "contractId": str(row["contract_id"]),
                "snapshot": envelope["snapshot"],
                "updatedAt": str(row["updated_at"]),
            })

        events: list[dict[str, Any]] = []
        for row in connection.execute("SELECT * FROM events ORDER BY sequence"):
            events.append({
                "sequence": int(row["sequence"]),
                "timestamp": str(row["timestamp"]),
                "contractId": str(row["contract_id"]),
                "type": str(row["event_type"]),
                "payload": json.loads(row["payload_json"]),
                "previousHash": str(row["previous_hash"]),
                "hash": str(row["hash"]),
            })
        _verify_events(events)

        revocations: list[dict[str, Any]] = []
        if _table_exists(connection, "authority_revocations"):
            for row in connection.execute(
                "SELECT contract_id, revoked_at, actor_id, reason, cascade "
                "FROM authority_revocations ORDER BY contract_id"
            ):
                revocations.append({
                    "contractId": str(row["contract_id"]),
                    "revokedAt": str(row["revoked_at"]),
                    "actorId": str(row["actor_id"]),
                    "reason": str(row["reason"]),
                    "cascade": bool(row["cascade"]),
                })

        return {
            "format": EXPORT_FORMAT,
            "source": {
                "kind": "sqlite",
                "pathName": path.name,
                "sha256": fingerprint,
                "readOnly": True,
            },
            "contracts": contracts,
            "events": events,
            "authorityRevocations": revocations,
        }
    finally:
        connection.close()


def plan_import(bundle: dict[str, Any], tenant: TenantContext | None) -> ImportPlan:
    """Validate a bundle and produce a no-write import plan."""

    context = require_tenant(tenant)
    if bundle.get("format") != EXPORT_FORMAT:
        raise MigrationValidationError("unsupported SQLite export format")
    source = bundle.get("source")
    if not isinstance(source, dict) or source.get("readOnly") is not True:
        raise MigrationValidationError("source must be marked readOnly=true")
    fingerprint = str(source.get("sha256", ""))
    if len(fingerprint) != 64:
        raise MigrationValidationError("source fingerprint must be a SHA-256 value")
    contracts = bundle.get("contracts", [])
    events = bundle.get("events", [])
    revocations = bundle.get("authorityRevocations", [])
    if not all(isinstance(item, dict) for item in (*contracts, *events, *revocations)):
        raise MigrationValidationError("export collections must contain JSON objects")
    contract_ids = {str(item.get("contractId", "")) for item in contracts}
    missing_contracts = sorted(
        {str(item.get("contractId", "")) for item in events} - contract_ids
    )
    if missing_contracts:
        raise MigrationValidationError(
            "events reference contracts absent from the export: " + ", ".join(missing_contracts)
        )
    return ImportPlan(
        tenant_id=context.tenant_id,
        source_fingerprint=fingerprint,
        contracts=len(contracts),
        events=len(events),
        authority_revocations=len(revocations),
        warnings=(
            "The SQLite source is never written; target writes require apply=False to be changed explicitly.",
            "The target tenant must already exist; no tenant is created implicitly.",
        ),
    )


def import_to_postgres(
    connection: Any,
    bundle: dict[str, Any],
    tenant: TenantContext | None,
    *,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Import into an existing PostgreSQL tenant; source remains read-only.

    ``dry_run=True`` is the safe default. The caller owns the transaction and
    must explicitly pass ``dry_run=False`` in a reviewed deployment step.
    """

    context = require_tenant(tenant)
    plan = plan_import(bundle, context)
    if dry_run:
        return {"dryRun": True, "plan": plan.as_dict(), "writes": 0}

    cursor = connection.cursor()
    try:
        cursor.execute("SELECT 1 FROM tenants WHERE id = %s", (context.tenant_id,))
        if cursor.fetchone() is None:
            raise MigrationValidationError("target tenant does not exist; creation is not implicit")

        for item in bundle["contracts"]:
            cursor.execute(
                """
                INSERT INTO contracts(tenant_id, contract_id, snapshot_json, updated_at)
                VALUES (%s, %s, %s::jsonb, %s)
                ON CONFLICT (tenant_id, contract_id) DO UPDATE SET
                    snapshot_json = EXCLUDED.snapshot_json,
                    updated_at = EXCLUDED.updated_at,
                    version = contracts.version + 1
                """,
                (
                    context.tenant_id,
                    item["contractId"],
                    json.dumps(item["snapshot"], ensure_ascii=False, sort_keys=True),
                    item["updatedAt"],
                ),
            )

        for item in bundle["events"]:
            cursor.execute(
                "SELECT hash FROM events WHERE tenant_id = %s AND sequence = %s",
                (context.tenant_id, item["sequence"]),
            )
            existing = cursor.fetchone()
            if existing is not None:
                if str(existing[0]) != item["hash"]:
                    raise MigrationValidationError(
                        f"target event conflict at sequence {item['sequence']}"
                    )
                continue
            event_id = str(uuid5(
                NAMESPACE_URL,
                f"prooflayer:{context.tenant_id}:{plan.source_fingerprint}:{item['sequence']}",
            ))
            cursor.execute(
                """
                INSERT INTO events(
                    event_id, tenant_id, sequence, contract_id, event_type,
                    timestamp, payload_json, previous_hash, hash
                ) VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                """,
                (
                    event_id, context.tenant_id, item["sequence"], item["contractId"],
                    item["type"], item["timestamp"],
                    json.dumps(item["payload"], ensure_ascii=False, sort_keys=True),
                    item["previousHash"], item["hash"],
                ),
            )

        for item in bundle.get("authorityRevocations", []):
            cursor.execute(
                """
                INSERT INTO authority_revocations(
                    tenant_id, contract_id, revoked_at, actor_id, reason, cascade
                ) VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (tenant_id, contract_id) DO UPDATE SET
                    revoked_at = EXCLUDED.revoked_at,
                    actor_id = EXCLUDED.actor_id,
                    reason = EXCLUDED.reason,
                    cascade = EXCLUDED.cascade
                """,
                (
                    context.tenant_id,
                    item["contractId"],
                    item["revokedAt"],
                    item["actorId"],
                    item["reason"],
                    item["cascade"],
                ),
            )

        cursor.execute(
            """
            INSERT INTO migration_imports(
                import_id, tenant_id, source_fingerprint, source_format,
                status, counts_json
            ) VALUES (%s, %s, %s, %s, 'applied', %s::jsonb)
            ON CONFLICT (tenant_id, source_fingerprint) DO UPDATE SET
                status = 'applied', counts_json = EXCLUDED.counts_json
            """,
            (
                str(uuid5(NAMESPACE_URL, f"prooflayer-import:{context.tenant_id}:{plan.source_fingerprint}")),
                context.tenant_id,
                plan.source_fingerprint,
                EXPORT_FORMAT,
                json.dumps(plan.as_dict(), sort_keys=True),
            ),
        )
        return {"dryRun": False, "plan": plan.as_dict(), "writes": plan.contracts + plan.events}
    finally:
        cursor.close()
