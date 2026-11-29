# ProofLayer recovery — Phase 5 (2026-11-09)

## Reconstruction status
This is a partial, UNVERIFIED reconstruction from the Phase 4 archive. It is not the historical v0.9 release and is NOT production ready.

## Implemented
- `PostgresSubscriptionCatalog` supports *read-only* plan listings and per-tenant current-subscription reads. The latter executes within `PostgresConnectionFactory.session(TenantContext)` (transaction-scoped RLS context), uses a parameterized tenant predicate and rejects unexpected cross-tenant result rows.
- `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql` is a fresh DDL design for PostgreSQL 16+, covering global plan metadata, tenant-owned subscriptions, tenant-owned lifecycle event records, scoped idempotency uniqueness and FORCE ROW LEVEL SECURITY. It is **NOT** the original missing `0003_billing_lifecycle.sql` and must not be treated as an already-applied migration.
- Lifecycle modifications (`cancel`, `renew`, `past_due`, `expire`) are still disabled. No billing provider, payments, or database credentials included.
- Added seven isolated catalog contract tests.

## Validation
`PYTHONPATH=src python -m unittest discover -s tests -q` -> **130 tests passed**, zero failures in this environment. Warning: the bootstrap contract on disk differs from durable snapshot; the prior code reports it and refuses the mismatched file. These are local/unit tests only; no live PostgreSQL 16 server or psycopg was available here.

## Critical limitations
- The exact historical v0.9 billing migrations, column names, index rules and event state machine are unavailable. The draft cannot be assumed compatible with an existing v0.9 database.
- RLS SQL has NOT been executed against a live DB or checked with distinct low-privilege tenant connections.
- Live PostgreSQL auth and read-only catalog connections remain unvalidated in this environment.
- Global `billing_plans` is not tenant-sensitive; actual grants require a deployment review.
- API POST endpoints should continue to return `503 billing_lifecycle_unavailable` unless a reviewed, thoroughly tested lifecycle store is installed.

## Next steps before live use
1. Get a disposable PostgreSQL 16 instance and examine `0001_foundation.sql` compatibility and role grants.
2. Review the proposed draft DDL against the unavailable historical migration; choose a *new* migration ID after reconciling against `schema_migrations` in staging.
3. Apply only in a disposable database after explicit approval, test FORCE RLS and cross-tenant access for both tables with app role.
4. Exercise real `PostgresSubscriptionCatalog` and `PostgresAuthService` against the disposable DB, including missing session, revoked session and constrained app role.
5. Recover or re-design and test atomic subscription transitions with request-digest-backed idempotency, replay semantics and concurrent writes. Run migrations only after backup and restore rehearsal.

## Data safety
This archive contains no actual user database or original private keys. Never run setup/upgrade/rotate/revoke on existing user installation or delete `%USERPROFILE%\\.prooflayer`. Stable v0.6.0 is read-only; v0.5.0 is rollback reference.
