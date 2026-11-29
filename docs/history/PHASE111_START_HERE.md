# ProofLayer Phase 111 — Full Integration & Acceptance Testing (offline scope)

This is a **candidate**, not a production deployment or runtime end-to-end acceptance. Offline cross-phase contract verification plus integration of test suites Phase67, Phase109, Phase110, Phase111. The suites use disposable fixtures; they do **not** run Docker, connect to remote hosts, decrypt backups, or measure actual RTO/RPO. On Windows, the Phase110 symlink-negative test may be skipped: this is always recorded rather than counted as passed. No other skip is accepted.

All Phase110 ZIP files have been retained byte-for-byte. No legacy containers, volumes, original snapshots, and original files are modified or deleted by this release build. Running Python might create local `__pycache__` unless `PYTHONDONTWRITEBYTECODE=1` is set; commands below set it.

## What the acceptance report checks

- Phase67 readiness tests, Phase109 DR tests, Phase110 security/HA tests, and Phase111 contract tests, in separate processes.
- Source SHA-256 for explicitly allowlisted policy/module/entrypoint files.
- Phase109 and Phase110 policy agree on blocked production, unproven real-world gates.
- Exit nonzero if a suite fails, expected test counts differ, or an unexpected skip occurs.
- Report bound to source hashes; verifier rejects report tampering and report/source changes.
- New report only, outside the source tree. SHA-256 seals detect changes but are **not digital signatures**.

## Windows PowerShell

Extract the ZIP into a NEW directory (do not overwrite Phase110), open PowerShell in `ProofLayer_Phase111`.

```powershell
$env:PYTHONPATH = "."
$env:PYTHONDONTWRITEBYTECODE = "1"
python -B -m unittest discover -s tests -p "test_phase111_acceptance.py" -v
python -B scripts/run-phase111-acceptance.py validate
```

Then with VeraCrypt mounted as P: and an existing encrypted P: directory:

```powershell
$Report111 = "P:\phase111-offline-acceptance-01.json"
Test-Path $Report111   # must be False
python -B scripts/run-phase111-acceptance.py accept --output $Report111
python -B scripts/run-phase111-acceptance.py verify-report --report $Report111
```

If the report path exists, choose a distinct filename. Do not delete/overwrite old reports. `validate` and `accept` each run all four suites (which can take time); `verify-report` rechecks the saved result and hashed sources but **does not rerun suites**. A report is a local offline assessment, not external attestation.

## Production blockers

Actual application end-to-end behavior, live multi-tenant isolation with real database and infrastructure, real certificate/ACL verification, real multi-host HA/quorum/fencing, secure Docker data storage, independent host restore, and independently observed production RTO/RPO all remain NOT_PROVEN. **PRODUCTION: BLOCKED**. Previous Docker Desktop data on Windows `C:` is outside encrypted VeraCrypt `P:`; do not run decrypted real snapshot recovery in Docker.
