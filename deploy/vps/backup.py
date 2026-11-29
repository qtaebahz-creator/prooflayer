"""Daily ProofLayer backup: validated SQLite copy + witness log snapshot, keeps the newest 14.

Read-only against the live database (SQLite online backup API through a read-only
connection). Run by prooflayer-backup.timer, or by hand:
    sudo -u prooflayer /opt/prooflayer/venv/bin/python /opt/prooflayer/app/deploy/vps/backup.py

Note: restoring a backup that is OLDER than the witness log is rejected at startup
(ledger_rollback) — by design. Copy backups off the server regularly.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

DATABASE = Path(os.environ.get("PROOFLAYER_DB", "/var/lib/prooflayer/data/prooflayer.sqlite3"))
BACKUPS = Path(os.environ.get("PROOFLAYER_BACKUPS", "/var/lib/prooflayer/backups"))
WITNESS = Path(os.environ.get("PROOFLAYER_WITNESS_LOG", "/var/lib/prooflayer-witness/witness.jsonl"))
KEEP = int(os.environ.get("PROOFLAYER_BACKUP_KEEP", "14"))


def main() -> int:
    if not DATABASE.is_file():
        print(f"no database yet at {DATABASE}; nothing to back up")
        return 0
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target_dir = BACKUPS / f"scheduled-{stamp}"
    target_dir.mkdir(parents=True, exist_ok=False)
    target = target_dir / "prooflayer.sqlite3"
    source = sqlite3.connect(f"file:{DATABASE}?mode=ro", uri=True)
    destination = sqlite3.connect(target)
    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    check = sqlite3.connect(f"file:{target}?mode=ro", uri=True)
    try:
        integrity = check.execute("PRAGMA integrity_check").fetchone()[0]
        events = check.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    finally:
        check.close()
    if integrity != "ok":
        shutil.rmtree(target_dir, ignore_errors=True)
        print(f"backup failed integrity check: {integrity}", file=sys.stderr)
        return 1
    if WITNESS.is_file():
        shutil.copy2(WITNESS, target_dir / "witness.jsonl")
    (target_dir / "manifest.json").write_text(json.dumps({
        "createdUtc": stamp, "events": events, "integrity": integrity,
        "witnessIncluded": WITNESS.is_file(),
    }, indent=2) + "\n", encoding="utf-8")
    scheduled = sorted(p for p in BACKUPS.glob("scheduled-*") if p.is_dir())
    for old in scheduled[:-KEEP]:
        shutil.rmtree(old, ignore_errors=True)
    print(f"backup ok: {target_dir} ({events} events)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
