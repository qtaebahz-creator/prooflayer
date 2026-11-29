# ProofLayer Phase 17 — isolated billing lifecycle integration harness

**Date:** 2026-11-09. **Status:** DEVELOPMENT / STAGING-ONLY. **Not production-ready.**

## Why this phase exists

Phase 16's foundation PostgreSQL integration was verified on Windows (9/9). The recovered subscription lifecycle persistence existed only as a staged implementation targeting a **reconstructed billing draft**. The historical migration is unavailable. Phase 17 adds an independently launched real-PostgreSQL suite to evaluate this staged implementation **without applying billing DDL to any existing database**.

## Changes

- `scripts/run-phase17-postgres.py`: explicit opt-in disposable PostgreSQL 16 Docker fixture with randomly generated credentials, loopback-only dynamic port, new database `prooflayer_disposable_phase17`, and cleanup of the new short-lived container. It **does not accept any pre-existing database DSN**, and does not invoke `docker compose down` or alter Phase 15/16 containers/volumes.
- `scripts/run_phase16_shim.py`: reuses Phase 16's local-only Docker-context validation and ephemeral-container management.
- `scripts/phase17_billing_cases.py`: **8 live integration tests** for RLS on both draft tenant-owned tables, restricted app role, cancellation/idempotency/conflicts, renewal/replay, concurrent same-key cancellation, tenant isolation, failed-event-insert rollback, and absence of tenant-context visibility.
- `tests/test_phase17_disposable_guard.py`: **10 offline safety regression tests** for the runner and draft contract boundaries.
- No changes to production HTTP wiring; the `PostgresSubscriptionLifecycleStore` fail-closed behavior remains unchanged.
- No changes to the historical `0001` schema, nor to `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql`.

## Verification

- Local offline regression: **241/241 passed** on Python environment with `PYTHONPATH=src python -m unittest discover -s tests -q`.
- **PostgreSQL billing tests: NOT EXECUTED IN THIS ENVIRONMENT**, because a local Docker/PostgreSQL server was unavailable. They must pass on a fresh Windows Docker fixture before any acceptance decision.

## Windows: run billing tests in a NEW extracted folder

Requirements: Docker Desktop with Linux engine running; Python and `psycopg[binary]` installed.

```powershell
$env:PYTHONPATH = 'src'
python -m pip install 'psycopg[binary]>=3.2'
python scripts/run-phase17-postgres.py --docker --ack-disposable-billing-draft
```

**This command intentionally applies the reconstructed billing DRAFT to a newly-created ephemeral PostgreSQL database for testing only.** The flag is an acknowledgement of a disposable test database, NOT approval of the draft for existing databases or production.

## Acceptance gates before billing activation

1. Confirm all 8 live integration cases pass on an isolated Windows fixture, investigate failures, and retest.
2. Review the reconstructed migration and domain semantics against source requirements, including payment collection, plan upgrades/downgrades, cancellation scheduling, renewal cutovers and any audit requirements.
3. Validate migrations and rollback strategy with backup+restore in a disposable environment.
4. Review least-privilege SQL grants and independent concurrency tests, then audit the HTTP authentication/authorization path.
5. Keep billing lifecycle write endpoints disabled until explicit approval; do not auto-apply the billing draft.

## Safety

Never run `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql` against the existing Phase 15 staging database, the original ProofLayer database, or production. Do not use `docker compose down -v` or expose secrets in logs. The Phase 16 ZIP is an immutable rollback checkpoint.
