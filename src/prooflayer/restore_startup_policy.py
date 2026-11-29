"""Fail-closed pilot startup policy for staged SQLite restores.

Until an independently trusted restore authorization is integrated,
automatic staged restore is not permitted.
This does not disable direct calls to the legacy restore API.
"""

from pathlib import Path

from .storage import STAGED_RESTORE_FILENAME


def enforce_startup_restore_policy(database_path, backup_directory):
    """Return None for normal startup; reject pending staged restore."""
    if database_path is None or backup_directory is None:
        raise RuntimeError("restore startup policy requires explicit paths")

    backups = Path(backup_directory).expanduser().resolve()
    staged = backups / STAGED_RESTORE_FILENAME

    if staged.is_symlink() or staged.exists():
        raise RuntimeError(
            "ProofLayer startup blocked: staged restore requires "
            "independent signed authorization. No database was restored."
        )

    return None
