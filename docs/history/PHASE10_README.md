# ProofLayer recovery — Phase 10 (2026-11-09)

## Changes implemented

This phase hardens the **optional, read-only, disposable PostgreSQL audit**. It does NOT add production billing capabilities or run a database migration.

- URL validation now rejects all libpq URI query parameters and fragments (including `host`, `hostaddr`, and `service` overrides), requires an explicit local port and explicit test credentials, and validates the database path before establishing a connection.
- The RLS fixture audit now requires nonzero **own-tenant** counts for **both tenants in each of the two billing tables**, rather than any one nonzero row anywhere. This prevents an unseeded tenant from giving a misleading PASS.
- Five additional regression tests verify valid input, query/fragment overrides, implicit credentials and ports, encoded path separators, and empty fixture rows on either side.

## Verification

Executed from this source tree:

`PYTHONPATH=src python -m unittest discover -s tests -q`

**185 tests passed (0 failures),** including the new regression tests. These tests are local/mocked. A separate PostgreSQL server or Docker runtime was unavailable; **no real PostgreSQL RLS, isolation, transaction concurrency, restart, or recovery tests were performed**.

## Safe next action

On a developer-owned workstation, provision a fully independent local PostgreSQL 16+ database with a name beginning `prooflayer_disposable_`, review the schema draft manually, seed two fictional tenants with at least one record EACH in `tenant_subscriptions` and `billing_lifecycle_events`, and run the existing `scripts/audit-disposable-postgres.py` using a non-superuser, non-BYPASSRLS read-only role. Refer to `PHASE9_README.md`. Store all credentials locally and never upload them.

A passing disposable fixture audit is a prerequisite, **not** permission to activate lifecycle writes. The reconstructed SQL draft remains review-only, and further concurrent transaction tests on disposable data are still needed.

## Preservation / warnings

- Original SQLite, PostgreSQL, stable v0.6.0, and rollback v0.5.0 were not accessed or modified.
- No setup, upgrade, rotate, revoke, import apply, or migration was executed.
- This is not an authenticated reproduction of missing historical migrations or signature formats.
