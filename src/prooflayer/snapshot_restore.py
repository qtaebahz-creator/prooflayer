"""Lab-only isolated SQLite restore to a NEW destination.

This is opt-in and deliberately refuses existing destination files.
It is not a production replacement or disaster-recovery boundary.
"""

import sqlite3
import tempfile
from pathlib import Path

from .storage import (
    STAGED_RESTORE_FILENAME,
    SQLiteEventLedger,
    _database_integrity,
    apply_staged_restore,
)
from .ledger_checkpoint import verify_ledger_checkpoint


class SnapshotRestoreRejected(RuntimeError):
    pass


class _LedgerView:
    def __init__(self, connection):
        self.connection = connection

    def export(self):
        rows = self.connection.execute(
            "SELECT * FROM events ORDER BY sequence"
        ).fetchall()
        return [
            SQLiteEventLedger._event_from_row(row)
            for row in rows
        ]


def restore_verified_snapshot_to_new_database(
    database_path,
    backup_directory,
    *,
    checkpoint,
    trusted_public_key,
    minimum_event_count,
):
    """Copy staged SQLite into private temp storage, verify, restore.

    Destination must be absent. No overwriting live databases.
    Caller supplies an independently trusted key and minimum count.
    """
    database = Path(database_path).expanduser().resolve()
    backups = Path(backup_directory).expanduser().resolve()
    staged = backups / STAGED_RESTORE_FILENAME

    if database.exists() or database.is_symlink():
        raise SnapshotRestoreRejected("destination_exists")

    if not database.parent.is_dir():
        raise SnapshotRestoreRejected("destination_parent_missing")

    if database.parent.is_symlink():
        raise SnapshotRestoreRejected("destination_parent_unsafe")

    if not staged.is_file() or staged.is_symlink():
        raise SnapshotRestoreRejected("staged_missing_or_unsafe")

    if (
        not isinstance(trusted_public_key, bytes)
        or len(trusted_public_key) != 32
        or type(minimum_event_count) is not int
        or minimum_event_count < 0
        or not isinstance(checkpoint, dict)
    ):
        raise SnapshotRestoreRejected("trust_material_invalid")

    # Temp storage is on the destination volume, so the later
    # replacement is on the same filesystem.
    with tempfile.TemporaryDirectory(
        prefix=".prooflayer-snapshot-lab-",
        dir=database.parent,
    ) as temporary:
        private_staged = (
            Path(temporary) / STAGED_RESTORE_FILENAME
        )

        source_connection = None
        destination_connection = None
        try:
            source_connection = sqlite3.connect(
                staged.as_uri() + "?mode=ro",
                uri=True,
                timeout=10,
            )
            destination_connection = sqlite3.connect(
                private_staged,
                timeout=10,
            )
            source_connection.backup(destination_connection)
        except sqlite3.Error as exc:
            raise SnapshotRestoreRejected(
                "snapshot_copy_failed"
            ) from exc
        finally:
            if destination_connection is not None:
                destination_connection.close()
            if source_connection is not None:
                source_connection.close()

        try:
            integrity = _database_integrity(private_staged)
        except Exception as exc:
            raise SnapshotRestoreRejected(
                "snapshot_integrity_unavailable"
            ) from exc

        if integrity.get("ok") is not True:
            raise SnapshotRestoreRejected(
                "snapshot_integrity_failed"
            )

        verifier_connection = None
        try:
            verifier_connection = sqlite3.connect(
                private_staged.as_uri() + "?mode=ro",
                uri=True,
            )
            verifier_connection.row_factory = sqlite3.Row

            verification = verify_ledger_checkpoint(
                _LedgerView(verifier_connection),
                checkpoint,
                trusted_public_key,
                minimum_event_count=minimum_event_count,
            )
        finally:
            if verifier_connection is not None:
                verifier_connection.close()

        if verification.get("status") != "verified":
            raise SnapshotRestoreRejected(
                "checkpoint_rejected:"
                + str(verification.get("reason", "unknown"))
            )

        # The legacy restore will read the PRIVATE snapshot,
        # not the externally supplied staged backup.
        if database.exists() or database.is_symlink():
            raise SnapshotRestoreRejected("destination_exists")

        # This adapter is lab-only and does not eliminate all
        # filesystem races or adversaries with local write access.
        result = apply_staged_restore(database, temporary)

        if not result or result.get("applied") is not True:
            raise SnapshotRestoreRejected("restore_not_applied")

        return {
            "applied": True,
            "destination": str(database),
            "checkpointVerification": verification,
            "isolation": "private_sqlite_snapshot_lab_only",
        }
