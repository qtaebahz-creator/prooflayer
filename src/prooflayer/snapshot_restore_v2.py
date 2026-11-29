"""Lab-only checkpoint-verified restore into a NEW SQLite destination.

No existing destination is overwritten intentionally. The source
checkpoint is verified independently of the backup. After copying,
the resulting database is verified again.

This does not protect against adversaries able to mutate the private
directory or destination concurrently. Not a production restore API.
"""
import os
import sqlite3
import tempfile
from pathlib import Path

from .storage import (
    STAGED_RESTORE_FILENAME,
    SQLiteEventLedger,
    _database_integrity,
)
from .ledger_checkpoint import verify_ledger_checkpoint


class HardenedRestoreRejected(RuntimeError):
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


def _verify_database(path, checkpoint, trusted_key, minimum):
    integrity = _database_integrity(path)
    if integrity.get("ok") is not True:
        raise HardenedRestoreRejected("database_integrity_failed")

    connection = sqlite3.connect(
        path.as_uri() + "?mode=ro", uri=True
    )
    try:
        connection.row_factory = sqlite3.Row
        result = verify_ledger_checkpoint(
            _LedgerView(connection),
            checkpoint,
            trusted_key,
            minimum_event_count=minimum,
        )
    finally:
        connection.close()

    if result.get("status") != "verified":
        raise HardenedRestoreRejected(
            "checkpoint_rejected:"
            + str(result.get("reason", "unknown"))
        )
    return result


def _copy_to_exclusive_destination(private, destination):
    """Create destination exclusively, then copy SQLite via backup API."""
    flags = os.O_CREAT | os.O_EXCL | os.O_RDWR
    flags |= getattr(os, "O_BINARY", 0)
    fd = os.open(destination, flags, 0o600)
    try:
        identity = os.fstat(fd)
    finally:
        os.close(fd)

    source = None
    target = None
    try:
        source = sqlite3.connect(
            private.as_uri() + "?mode=ro",
            uri=True,
        )
        target = sqlite3.connect(destination)
        source.backup(target)
    finally:
        if target is not None:
            target.close()
        if source is not None:
            source.close()

    return (identity.st_dev, identity.st_ino)


def restore_to_new_database_v2(
    database_path,
    backup_directory,
    *,
    checkpoint,
    trusted_public_key,
    minimum_event_count,
):
    destination = Path(database_path).expanduser().resolve()
    backups = Path(backup_directory).expanduser().resolve()
    staged = backups / STAGED_RESTORE_FILENAME

    if destination.exists() or destination.is_symlink():
        raise HardenedRestoreRejected("destination_exists")
    if not destination.parent.is_dir():
        raise HardenedRestoreRejected("destination_parent_missing")
    if destination.parent.is_symlink():
        raise HardenedRestoreRejected("destination_parent_unsafe")
    if not staged.is_file() or staged.is_symlink():
        raise HardenedRestoreRejected("staged_missing_or_unsafe")

    if (
        not isinstance(checkpoint, dict)
        or not isinstance(trusted_public_key, bytes)
        or len(trusted_public_key) != 32
        or type(minimum_event_count) is not int
        or minimum_event_count < 0
    ):
        raise HardenedRestoreRejected("trust_material_invalid")

    # Lab isolation only. Local filesystem permissions remain relevant.
    with tempfile.TemporaryDirectory(
        prefix=".prooflayer-p140-",
        dir=destination.parent,
    ) as folder:
        private = Path(folder) / "private.db"

        source = None
        target = None
        try:
            source = sqlite3.connect(
                staged.as_uri() + "?mode=ro",
                uri=True,
            )
            target = sqlite3.connect(private)
            source.backup(target)
        except sqlite3.Error as exc:
            raise HardenedRestoreRejected("snapshot_failed") from exc
        finally:
            if target is not None:
                target.close()
            if source is not None:
                source.close()

        _verify_database(
            private, checkpoint,
            trusted_public_key, minimum_event_count
        )

        identity = None
        try:
            identity = _copy_to_exclusive_destination(
                private, destination
            )
            result = _verify_database(
                destination, checkpoint,
                trusted_public_key, minimum_event_count
            )
            return {
                "applied": True,
                "destination": str(destination),
                "verification": result,
                "mode": "lab_only_new_destination",
            }
        except FileExistsError as exc:
            raise HardenedRestoreRejected(
                "destination_created_concurrently"
            ) from exc
        except Exception:
            # Only remove the newly created file if its identity
            # still matches. Never delete a replacement file.
            if identity is not None:
                try:
                    current = destination.stat()
                    if (current.st_dev, current.st_ino) == identity:
                        destination.unlink()
                except OSError:
                    pass
            raise
