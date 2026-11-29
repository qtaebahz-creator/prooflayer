# ProofLayer Recovery — Phase 7 (2026-11-09)

## Scope
Reconstructed a **staging-only, not production ready** PostgreSQL lifecycle transaction adapter in `src/prooflayer/foundation/lifecycle_transaction.py`. The historical lifecycle migration/contract is still missing. It targets the Phase 5 **draft** DDL and is NOT wired to the actual BillingHTTPAPI, application bootstrap, or the default `PostgresSubscriptionLifecycleStore` (which remains fail-closed).

## Design and safety
- Constructor requires `disposable_staging_acknowledged=True`; NO automatic activation or migration.
- Uses a tenant-scoped `PostgresConnectionFactory.session(TenantContext)` with transaction-local RLS parameter.
- Locks per tenant/idempotency key via `pg_advisory_xact_lock`, replays exact previously committed request snapshots, refuses same-key/different-payload requests, and uses `SELECT ... FOR UPDATE OF s` to serialize different-key updates to a subscription.
- Updates subscription version and inserts lifecycle event inside the same transaction; failures roll back in a real psycopg transaction.
- Cancel/renew/past_due/expire transitions use the Phase 6 preview policy (proposal, NOT recovered historical semantics).
- Billing HTTP now requires a real boolean for `atPeriodEnd` and explicit timezone offsets for renewal timestamps. HTTP POST lifecycle commands remain disabled by default.

## Testing performed
`PYTHONPATH=src python -m unittest discover -s tests` -> **153 tests, OK** (local). Phase 7 adds 11 fake-db tests for replay, conflicts, transaction order, tenant isolation, and simulated rollback. Fake DB cannot establish PostgreSQL lock behavior, RLS enforcement, isolation levels, or durable recovery under crashes.

## Critical missing verification
- No PostgreSQL 16 server / Docker / psql present in this environment: **NO actual PostgreSQL integration or concurrent race tests run**.
- Historical v0.9 DDL, role grants and transaction policies unknown. The Phase 5 DDL remains DRAFT; do not apply to real/protected databases.
- No payment provider, real billing integration, or digitally signed integrity-report verification was restored in this phase.
- Signature verification is a separate workstream requiring trusted public keys and original signed report format; never claim unsigned reports are verified.

## Next step
Run isolated PostgreSQL 16 integration with restricted role and disposable tenant data, test cross-tenant RLS with two connections, idempotency concurrent races, rolled-back event insertion and recovery across restart. Review all SQL/grants, then consider explicit opt-in to HTTP only after pass. Preserve original SQLite, `%USERPROFILE%\\.prooflayer`, v0.6 read-only and v0.5 rollback reference.
