# ProofLayer Phase 12 — Offline staging readiness gate

**Status: LOCAL VALIDATION ONLY. Not a production release.**

## Changes
- `src/prooflayer/foundation/staging_readiness.py`: offline readiness gate for a disposable PostgreSQL 16+ fixture. This checks that required audit and migration files exist; verifies the local-only disposable DSN and two distinct UUIDs; requires explicit confirmations of a fixture backup, an independent restore rehearsal and seeded fictional tenant fixtures. **No connections are made.**
- `scripts/check-phase12-readiness.py`: prints a sanitized JSON readiness result and exits 2 when blocked. Its success is only authorization to proceed to separately controlled manual audit, not a passed DB test.
- `tests/test_rebuild_phase12_readiness.py`: ten unit tests for accepted and rejected configuration, fixture readiness and data secrecy.

## Staging workflow (operator-owned, on a separate disposable local database)
1. Preserve protected original files. Never import original user databases, credentials or signing private keys into staging.
2. Provision PostgreSQL 16 locally, using a new `prooflayer_disposable_*` database with a non-superuser, non-BYPASSRLS test role and fictional tenants A/B. **Do not repoint existing application DATABASE_URL.**
3. Review proposed schema, migrations and RLS policies against fixture before executing any migration; do not run unreviewed migration scripts.
4. Back up ONLY the disposable fixture using `pg_dump -Fc` in your locally secured environment, check archive listing with `pg_restore --list`, restore into a SECOND disposable database, and independently verify fixture counts and isolation. These commands were **not** run in this phase. Keep both databases distinct from all original and stable backups.
5. Set the following environment variables locally, without sharing their values:
   - `PROOFLAYER_STAGING_DATABASE_URL` (loopback URL and `prooflayer_disposable_` database)
   - `PROOFLAYER_DISPOSABLE_STAGING=I_ACKNOWLEDGE_DISPOSABLE`
   - `PROOFLAYER_TEST_TENANT_A` and `PROOFLAYER_TEST_TENANT_B` (distinct fictional UUIDs)
   - `PROOFLAYER_BACKUP_VERIFIED=YES`, `PROOFLAYER_RESTORE_REHEARSAL_CONFIRMED=YES`, `PROOFLAYER_FIXTURES_CONFIRMED=YES` ONLY after independent validation
6. With project root as working directory, run `PYTHONPATH=src python scripts/check-phase12-readiness.py`; on Windows PowerShell use `$env:PYTHONPATH='src'; python scripts/check-phase12-readiness.py`.
7. Only if ready, review and invoke existing read-only RLS audits (`scripts/audit-disposable-postgres.py`, `scripts/audit-rls-session-boundaries.py`) against the disposable fixture. Do not enable billing writes automatically.
8. Run additional live tests on *disposable* DB and sessions only: authenticated login -> session survives process restart -> logout invalidates; independent tenant A/B access; two concurrent renewal requests share idempotency key -> one state transition; conflicting payload -> rejection; injected failure between mutation and event insert -> rollback. Collect logs without credentials. **This phase does not implement or run these integration tests.**
9. Stop and review on any failure; do not expose the service publicly until tests and security review pass.

## Test result
- Local command: `PYTHONPATH=src python -m unittest discover -s tests -p 'test_*.py' -q`
- Result: 201 tests passed; no failures. Tests use stubs/mocks and offline components, not PostgreSQL server.
- PostgreSQL and Docker were not available in execution environment. No backup, restore, PostgreSQL migration, real transaction concurrency or live integration run was performed.

## Security limitations
- An offline self-attestation is not evidence that a backup or restore actually succeeded.
- The DSN loopback and naming checks are defense in depth, not proof of database identity; independently check host, role and database.
- No changes to v0.6 stable, v0.5 rollback baseline, protected `%USERPROFILE%\\.prooflayer` or production data.
