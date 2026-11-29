# ProofLayer Recovery — Phase 6 (2026-11-09)

Status: **OFFLINE PREVIEW ONLY, NOT PRODUCTION-READY**.

New: `lifecycle_preview.py` contains immutable, tenant-scoped, deterministic
subscription transition *previews* and request SHA-256 digests. It performs no
writes, transactions, idempotency-key locking, or payments. It is NOT connected
to the HTTP command endpoints. Existing lifecycle POSTs remain unavailable
without a reviewed store (503). Transition policy is a proposed reconstruction,
not confirmed historical v0.9 semantics.

New: 12 focused unit tests for tenant isolation, invalid transitions, timezone
requirements, renewal chronology, cancellations and determinism.

New: `scripts/check-billing-staging-readonly.py` is an OPTIONAL, read-only
preflight that refuses execution without an explicit disposable-staging
acknowledgement. It checks schema presence, RLS flags, version and role.
It does not validate runtime cross-tenant access by itself.

No PostgreSQL server, Docker or psql is available in this execution environment;
therefore NO real PostgreSQL integration tests were run and no SQL was applied.
The Phase 5 DDL under `drafts/` remains review-only and is not an original
historical migration.

Next: obtain an isolated PostgreSQL 16 server, review DDL and deploy to a
DISPOSABLE DB only with explicit approval; test RLS with different tenants,
then build a transaction/row-lock/idempotency-backed PostgreSQL lifecycle
implementation and race tests. Never apply to a production/legacy DB.

Protected: `%USERPROFILE%\.prooflayer`, original SQLite, stable v0.6 read-only,
v0.5 rollback baseline. Do not run setup/upgrade/rotate/revoke.
