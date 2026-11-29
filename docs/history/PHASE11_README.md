# ProofLayer Phase 11: transaction-boundary RLS preflight (2026-11-09)

## Implemented
- `staging_boundary.py`: additional read-only checks that inspect tenant context before, between and after two test-tenant transactions, with count-only checks for both billing tables.
- `scripts/audit-rls-session-boundaries.py`: opt-in command guarded by the existing disposable local-database URL requirements, PostgreSQL 16+ and base RLS audit.
- Tests for absent tenant context, leaked context, cross-tenant visibility and read-only SQL.

## Critical limitations
No PostgreSQL server or Docker is installed in the current execution environment. **Only mock/local tests were run**, not real transaction-boundary tests. This tool is a preparation step for a separate developer-controlled disposable fixture, not a production release test. It does not test concurrent writes or crash recovery.

## Safe optional execution after separate provisioning
On an independently provisioned LOCAL PostgreSQL 16+ disposable database, seed two fictional tenants with rows in BOTH billing tables. Create a non-superuser/non-BYPASSRLS read-only application role and review RLS policies manually. Set these environment variables LOCALLY (do not share credentials):

- `PROOFLAYER_STAGING_DATABASE_URL=postgresql://<test_role>:<secret>@127.0.0.1:5433/prooflayer_disposable_phase11`
- `PROOFLAYER_DISPOSABLE_STAGING=I_ACKNOWLEDGE_DISPOSABLE`
- `PROOFLAYER_TEST_TENANT_A=<fictional UUID>`
- `PROOFLAYER_TEST_TENANT_B=<another fictional UUID>`

Then run `python scripts/audit-rls-session-boundaries.py` with `PYTHONPATH=src` and psycopg installed. The script refuses remote targets and wrong database names; protection is best effort and operators MUST independently confirm the database is disposable. A PASS does not prove production readiness.

**No source databases, user data, legacy stable releases, private signing keys, migrations, or billing writes were modified or accessed.**
