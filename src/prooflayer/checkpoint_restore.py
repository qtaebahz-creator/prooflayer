"""Opt-in checkpoint guard for isolated ProofLayer SQLite restores.

This is not enabled in the existing startup/restore path.
The trusted key and minimum count must come from independent policy.
A concurrent file-replacement race is not eliminated by this adapter.
"""

import sqlite3
from pathlib import Path

from .storage import (
    STAGED_RESTORE_FILENAME,
    SQLiteEventLedger,
    _database_integrity,
    apply_staged_restore,
)
from .ledger_checkpoint import verify_ledger_checkpoint


class RestoreCheckpointRejected(RuntimeError):
    pass


class _ReadOnlyLedgerView:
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


def apply_checkpoint_guarded_restore(
    database_path,
    backup_directory,
    *,
    checkpoint,
    trusted_public_key,
    minimum_event_count,
):
    """Validate a signed staged ledger before invoking legacy restore.

    Not sufficient against concurrent mutation of the staged file.
    Must not be exposed as an approved production restore boundary.
    """
    backups = Path(backup_directory).expanduser().resolve()
    staged = backups / STAGED_RESTORE_FILENAME

    if not staged.is_file() or staged.is_symlink():
        raise RestoreCheckpointRejected(
            "staged_backup_missing_or_unsafe"
        )

    if (
        type(minimum_event_count) is not int
        or minimum_event_count < 0
    ):
        raise RestoreCheckpointRejected(
            "invalid_minimum_event_count"
        )

    if not isinstance(trusted_public_key, bytes):
        raise RestoreCheckpointRejected(
            "trusted_public_key_unavailable"
        )

    if not isinstance(checkpoint, dict):
        raise RestoreCheckpointRejected(
            "checkpoint_missing"
        )

    try:
        integrity = _database_integrity(staged)
    except Exception as exc:
        raise RestoreCheckpointRejected(
            "staged_integrity_unavailable"
        ) from exc

    if integrity.get("ok") is not True:
        raise RestoreCheckpointRejected(
            "staged_integrity_failed"
        )

    connection = None
    try:
        # The staged file has already been checked for existence.
        # This connection is closed explicitly for Windows safety.
        connection = sqlite3.connect(staged)
        connection.row_factory = sqlite3.Row

        result = verify_ledger_checkpoint(
            _ReadOnlyLedgerView(connection),
            checkpoint,
            trusted_public_key,
            minimum_event_count=minimum_event_count,
        )
    except Exception as exc:
        raise RestoreCheckpointRejected(
            "checkpoint_verification_unavailable"
        ) from exc
    finally:
        if connection is not None:
            connection.close()

    if result.get("status") != "verified":
        raise RestoreCheckpointRejected(
            "checkpoint_rejected:"
            + str(result.get("reason", "unknown"))
        )

    # Opt-in adapter only. The existing unguarded API still exists.
    # The staged file can change between verification and replacement.
    return apply_staged_restore(
        database_path, backup_directory
    )
