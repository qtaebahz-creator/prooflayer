# ProofLayer Phase 70 Fix1 — Windows SQLite handle cleanup

## Scope

Fixes the Windows `WinError 32` temporary-directory cleanup failure observed in
`test_audit_tamper`. A `sqlite3.Connection` context manager handles transaction
commit/rollback but does not close the underlying connection. The test now
uses `contextlib.closing(...)` around a transaction context, ensuring the file
handle is released before `TemporaryDirectory` cleanup.

No production code, cryptographic policy, replay ledger schema, or live fencing
capability was changed. All previous project files remain present.

## Windows verification

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase70_lifecycle.py" -v
python scripts/run-phase70-lifecycle.py validate
Get-Content "phase70/local-reports/phase70-decision.json" -Raw
```

Expected: `Ran 39 tests ... OK`, with possible `skipped=1` on Windows if
symlinks are unavailable. `PRODUCTION: BLOCKED` and `HA: NOT_PROVEN` remain.

## Operational boundaries

This is an offline single-host SQLite test. No real distributed consensus,
network access, fencing, or production promotion is performed or proven.
