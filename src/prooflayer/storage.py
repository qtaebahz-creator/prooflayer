from __future__ import annotations

import json
import os
import shutil
import sqlite3
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any

from .ledger import ZERO_HASH, sha256_json
from .models import iso_now


def _json_text(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


STAGED_RESTORE_FILENAME = "prooflayer.restore-next-start.db"


def _utc_filename_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")


def _database_integrity(database_path: Path) -> dict[str, Any]:
    """Validate SQLite, snapshot envelopes, and the complete event hash chain."""
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    try:
        quick_rows = connection.execute("PRAGMA quick_check").fetchall()
        quick_check = [str(row[0]) for row in quick_rows]
        quick_ok = quick_check == ["ok"]
        tables = {
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        required_tables = {"metadata", "contract_snapshots", "events"}
        schema_ok = required_tables.issubset(tables)
        schema_version = 0
        if schema_ok:
            row = connection.execute(
                "SELECT value FROM metadata WHERE key = 'schema_version'"
            ).fetchone()
            try:
                schema_version = int(row[0]) if row else 0
            except (TypeError, ValueError):
                schema_version = 0
            schema_ok = schema_version in {1, 2}
            if schema_version >= 2:
                schema_ok = schema_ok and "authority_revocations" in tables

        snapshots_ok = True
        if schema_ok:
            rows = connection.execute(
                "SELECT snapshot_json FROM contract_snapshots ORDER BY contract_id"
            ).fetchall()
            for row in rows:
                envelope = json.loads(row["snapshot_json"])
                if (
                    not isinstance(envelope, dict)
                    or envelope.get("formatVersion") != 1
                    or not isinstance(envelope.get("snapshot"), dict)
                    or envelope.get("snapshotHash") != sha256_json(envelope["snapshot"])
                ):
                    snapshots_ok = False
                    break
        else:
            snapshots_ok = False

        ledger_ok = True
        previous = ZERO_HASH
        if schema_ok:
            rows = connection.execute("SELECT * FROM events ORDER BY sequence").fetchall()
            for expected_sequence, row in enumerate(rows, start=1):
                event = SQLiteEventLedger._event_from_row(row)
                if type(event.get("sequence")) is not int or event["sequence"] != expected_sequence:
                    ledger_ok = False
                    break
                material = {key: value for key, value in event.items() if key != "hash"}
                expected = sha256_json(material)
                if event.get("previousHash") != previous or event.get("hash") != expected:
                    ledger_ok = False
                    break
                previous = expected
        else:
            ledger_ok = False

        ok = quick_ok and schema_ok and snapshots_ok and ledger_ok
        return {
            "ok": ok,
            "quickCheck": quick_check,
            "schemaValid": schema_ok,
            "snapshotsValid": snapshots_ok,
            "ledgerValid": ledger_ok,
            "schemaVersion": schema_version,
        }
    finally:
        connection.close()


def apply_staged_restore(
    database_path: str | Path,
    backup_directory: str | Path,
) -> dict[str, Any] | None:
    """Apply a previously validated restore while the database is still closed."""
    database = Path(database_path).expanduser().resolve()
    backups = Path(backup_directory).expanduser().resolve()
    staged = backups / STAGED_RESTORE_FILENAME
    if not staged.is_file():
        return None

    result = _database_integrity(staged)
    if not result["ok"]:
        raise RuntimeError("staged restore failed its integrity check; startup stopped")

    backups.mkdir(parents=True, exist_ok=True)
    database.parent.mkdir(parents=True, exist_ok=True)
    safety_backup: Path | None = None
    if database.is_file():
        safety_backup = backups / f"prooflayer-pre-restore-{_utc_filename_timestamp()}.db"
        source = sqlite3.connect(database)
        destination = sqlite3.connect(safety_backup)
        try:
            source.backup(destination)
        finally:
            destination.close()
            source.close()

    Path(f"{database}-wal").unlink(missing_ok=True)
    Path(f"{database}-shm").unlink(missing_ok=True)
    os.replace(staged, database)
    return {
        "applied": True,
        "databasePath": str(database),
        "safetyBackupPath": str(safety_backup) if safety_backup else None,
    }


class SQLiteStateStore:
    """Durable local snapshots and a shared SQLite connection for ProofLayer."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = Path(database_path).expanduser().resolve()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._connection = sqlite3.connect(
            self.database_path,
            check_same_thread=False,
            isolation_level=None,
        )
        self._connection.row_factory = sqlite3.Row
        with self._lock:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                INSERT OR IGNORE INTO metadata(key, value) VALUES ('schema_version', '1');

                CREATE TABLE IF NOT EXISTS contract_snapshots (
                    contract_id TEXT PRIMARY KEY,
                    snapshot_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS events (
                    sequence INTEGER PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    hash TEXT NOT NULL UNIQUE
                );
                CREATE INDEX IF NOT EXISTS events_contract_id_sequence
                    ON events(contract_id, sequence);
                """
            )
            self._migrate_schema()

    def _migrate_schema(self) -> None:
        row = self._connection.execute(
            "SELECT value FROM metadata WHERE key = 'schema_version'"
        ).fetchone()
        try:
            version = int(row["value"]) if row else 1
        except (TypeError, ValueError) as exc:
            raise RuntimeError("unsupported ProofLayer storage schema") from exc
        if version > 2:
            raise RuntimeError(f"database schema {version} is newer than this ProofLayer build")
        if version < 2:
            self._connection.executescript(
                """
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS authority_revocations (
                    contract_id TEXT PRIMARY KEY,
                    revoked_at TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    cascade INTEGER NOT NULL CHECK(cascade IN (0, 1))
                );
                UPDATE metadata SET value = '2' WHERE key = 'schema_version';
                COMMIT;
                """
            )

    def record_authority_revocation(
        self,
        contract_id: str,
        *,
        revoked_at: str,
        actor_id: str,
        reason: str,
        cascade: bool,
    ) -> None:
        with self._lock:
            self._connection.execute(
                """
                INSERT INTO authority_revocations(
                    contract_id, revoked_at, actor_id, reason, cascade
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(contract_id) DO UPDATE SET
                    revoked_at = excluded.revoked_at,
                    actor_id = excluded.actor_id,
                    reason = excluded.reason,
                    cascade = excluded.cascade
                """,
                (contract_id, revoked_at, actor_id, reason, int(cascade)),
            )

    def save_runtime(self, contract_id: str, snapshot: dict[str, Any]) -> None:
        payload = _json_text(
            {
                "formatVersion": 1,
                "snapshot": snapshot,
                "snapshotHash": sha256_json(snapshot),
            }
        )
        with self._lock:
            self._connection.execute(
                """
                INSERT INTO contract_snapshots(contract_id, snapshot_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(contract_id) DO UPDATE SET
                    snapshot_json = excluded.snapshot_json,
                    updated_at = excluded.updated_at
                """,
                (contract_id, payload, iso_now()),
            )

    def load_runtimes(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT snapshot_json FROM contract_snapshots ORDER BY contract_id"
            ).fetchall()
        snapshots = []
        for row in rows:
            envelope = json.loads(row["snapshot_json"])
            if (
                not isinstance(envelope, dict)
                or envelope.get("formatVersion") != 1
                or not isinstance(envelope.get("snapshot"), dict)
                or envelope.get("snapshotHash") != sha256_json(envelope["snapshot"])
            ):
                raise RuntimeError("stored contract snapshot failed its integrity check")
            snapshots.append(envelope["snapshot"])
        return snapshots

    def close(self) -> None:
        with self._lock:
            self._connection.close()


class SQLiteEventLedger:
    """SQLite-backed, globally ordered tamper-evident event chain."""

    def __init__(self, store: SQLiteStateStore) -> None:
        self.store = store

    def append(self, contract_id: str, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self.store._lock:
            row = self.store._connection.execute(
                "SELECT sequence, hash FROM events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            sequence = int(row["sequence"]) + 1 if row else 1
            previous_hash = str(row["hash"]) if row else ZERO_HASH
            event = {
                "sequence": sequence,
                "timestamp": iso_now(),
                "contractId": contract_id,
                "type": event_type,
                "payload": deepcopy(payload),
                "previousHash": previous_hash,
            }
            event["hash"] = sha256_json(event)
            self.store._connection.execute(
                """
                INSERT INTO events(
                    sequence, timestamp, contract_id, event_type,
                    payload_json, previous_hash, hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["sequence"],
                    event["timestamp"],
                    event["contractId"],
                    event["type"],
                    _json_text(event["payload"]),
                    event["previousHash"],
                    event["hash"],
                ),
            )
            return deepcopy(event)

    @property
    def root_hash(self) -> str:
        with self.store._lock:
            row = self.store._connection.execute(
                "SELECT hash FROM events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        return str(row["hash"]) if row else ZERO_HASH

    def events_for(self, contract_id: str) -> list[dict[str, Any]]:
        with self.store._lock:
            rows = self.store._connection.execute(
                "SELECT * FROM events WHERE contract_id = ? ORDER BY sequence",
                (contract_id,),
            ).fetchall()
        return [self._event_from_row(row) for row in rows]

    def export(self) -> list[dict[str, Any]]:
        with self.store._lock:
            rows = self.store._connection.execute(
                "SELECT * FROM events ORDER BY sequence"
            ).fetchall()
        return [self._event_from_row(row) for row in rows]

    def verify(self) -> bool:
        previous = ZERO_HASH
        for expected_sequence, event in enumerate(self.export(), start=1):
            if type(event.get("sequence")) is not int or event["sequence"] != expected_sequence:
                return False
            if event.get("previousHash") != previous:
                return False
            material = {key: value for key, value in event.items() if key != "hash"}
            expected = sha256_json(material)
            if event.get("hash") != expected:
                return False
            previous = expected
        return True

    @staticmethod
    def _event_from_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "sequence": int(row["sequence"]),
            "timestamp": str(row["timestamp"]),
            "contractId": str(row["contract_id"]),
            "type": str(row["event_type"]),
            "payload": json.loads(row["payload_json"]),
            "previousHash": str(row["previous_hash"]),
            "hash": str(row["hash"]),
        }


class SQLiteMaintenance:
    """Safe local maintenance operations for a live ProofLayer database."""

    def __init__(
        self,
        store: SQLiteStateStore,
        backup_directory: str | Path,
        *,
        recovered_contracts: int = 0,
    ) -> None:
        self.store = store
        self.backup_directory = Path(backup_directory).expanduser().resolve()
        self.backup_directory.mkdir(parents=True, exist_ok=True)
        self.recovered_contracts = recovered_contracts

    @property
    def staged_restore_path(self) -> Path:
        return self.backup_directory / STAGED_RESTORE_FILENAME

    def integrity_check(self) -> dict[str, Any]:
        try:
            with self.store._lock:
                result = _database_integrity(self.store.database_path)
        except Exception as exc:
            result = {
                "ok": False,
                "quickCheck": ["error"],
                "schemaValid": False,
                "snapshotsValid": False,
                "ledgerValid": False,
                "error": str(exc),
            }
        result["checkedAt"] = iso_now()
        return result

    def create_backup(self) -> dict[str, Any]:
        target = self.backup_directory / f"prooflayer-backup-{_utc_filename_timestamp()}.db"
        partial = target.with_suffix(".db.partial")
        destination = sqlite3.connect(partial)
        try:
            with self.store._lock:
                self.store._connection.backup(destination)
        finally:
            destination.close()
        validation = _database_integrity(partial)
        if not validation["ok"]:
            partial.unlink(missing_ok=True)
            raise RuntimeError("new backup failed its integrity check")
        os.replace(partial, target)
        return {
            "created": True,
            "backupPath": str(target),
            "sizeBytes": target.stat().st_size,
            "createdAt": datetime.fromtimestamp(
                target.stat().st_mtime, timezone.utc
            ).isoformat().replace("+00:00", "Z"),
            "integrity": validation,
        }

    def list_backups(self) -> list[Path]:
        return sorted(
            self.backup_directory.glob("prooflayer-backup-*.db"),
            key=lambda path: path.stat().st_mtime,
            reverse=True,
        )

    def stage_latest_restore(self) -> dict[str, Any]:
        backups = self.list_backups()
        if not backups:
            raise RuntimeError("no validated ProofLayer backup is available")
        source = backups[0]
        validation = _database_integrity(source)
        if not validation["ok"]:
            raise RuntimeError("latest backup failed its integrity check")
        partial = self.staged_restore_path.with_suffix(".db.partial")
        shutil.copy2(source, partial)
        os.replace(partial, self.staged_restore_path)
        return {
            "staged": True,
            "sourceBackupPath": str(source),
            "stagedPath": str(self.staged_restore_path),
            "restartRequired": True,
        }

    def status(self) -> dict[str, Any]:
        backups = self.list_backups()
        latest = backups[0] if backups else None
        integrity = self.integrity_check()
        return {
            "mode": "sqlite",
            "databasePath": str(self.store.database_path),
            "databaseSizeBytes": (
                self.store.database_path.stat().st_size
                if self.store.database_path.is_file()
                else 0
            ),
            "backupDirectory": str(self.backup_directory),
            "backupCount": len(backups),
            "lastBackupPath": str(latest) if latest else None,
            "lastBackupAt": (
                datetime.fromtimestamp(latest.stat().st_mtime, timezone.utc)
                .isoformat()
                .replace("+00:00", "Z")
                if latest
                else None
            ),
            "restoreStaged": self.staged_restore_path.is_file(),
            "recoveredContracts": self.recovered_contracts,
            "integrity": integrity,
        }
