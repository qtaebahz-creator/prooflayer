# ProofLayer Phase 22 — Disposable Recovery and Backup Verification

Date: 2026-11-09

## Scope

This phase extends the **Phase 21** disposable HTTPS + PostgreSQL fixture with operational recovery smoke tests. It does **not** change production runtime, billing logic, existing databases, or existing migrations.

New files:
- `scripts/run-phase22-recovery.py`: isolated backup/restore and simulated outage runner.
- `tests/test_phase22_recovery_safety.py`: six pure/static safety tests.

## Evidence gathered in artifact-building environment

`PYTHONPATH=src python -m unittest discover -s tests -q`

Result: `Ran 277 tests ... OK` (23.457s). The existing bootstrap contract warning was emitted, but no failures occurred. The six new guard tests also passed on their own.

**Docker was not available in this artifact-building environment**. The Phase 22 live backup, restore, PostgreSQL pause/unpause and HTTPS session recovery sequence has therefore **not yet been run**. It is a proposed integration fixture pending validation on Windows, not a verified recovery claim.

## Windows execution

From the extracted `ProofLayer_Phase22` directory, with Docker Desktop running:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase22-recovery.py --ack-disposable
```

Success marker:

`PASS PHASE22_OPERATIONAL_RECOVERY_SMOKE`

This script:
1. Creates a fresh randomly named Docker Compose project, using the Phase 21 disposable Compose fixture.
2. Runs PostgreSQL 16.15 on **tmpfs**, with **no database port published to the host** and generated credentials.
3. Verifies HTTPS and PostgreSQL-backed logins for tenants A and B.
4. Exports a custom-format `pg_dump` backup, restores it to a *new* `prooflayer_phase22_restored` database **in the temporary PostgreSQL container**, and checks tenant/contract/session row counts and forced RLS flags.
5. Pauses the disposable database container to simulate unavailability **without discarding tmpfs data**, checks that authenticated requests are not successful, unpauses, and confirms the sessions recover.
6. Restarts the disposable backend and verifies authentication remains available.
7. Removes the newly created Compose containers and networks, regardless of success. No `down -v` is used.

Backup bytes exist only in memory of the test process and are not suitable as durable operational backups. No external backup storage is configured or tested. This is **not** a production disaster recovery demonstration.

## Safety and limitations

- The script requires `--ack-disposable`. Never point it at actual/prod/staging data.
- The Phase 21 Compose project publishes only `127.0.0.1:18443` (HTTPS) and uses a dedicated Docker network for the backend and database.
- Existing Phase 15/16/17 PostgreSQL databases are never targeted.
- `REVIEW_ONLY_0003_billing_lifecycle.sql` is not executed.
- Because PostgreSQL uses tmpfs, **stopping/recreating the database container destroys the test database**; outage injection deliberately uses `pause` / `unpause` instead.
- Integration does not yet measure RPO/RTO, restore on a separate host, backup encryption, audit log forwarding, or real production alerting.
- The HTTPS port `127.0.0.1:18443` must be unused. Close other disposable test services first if necessary.
- If any step fails, inspect the emitted container logs and correct the disposable fixture only; do not alter original data.
