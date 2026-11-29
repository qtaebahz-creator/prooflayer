# ProofLayer recovery — Phase 9 (2026-11-09)

## Scope and result

Added `src/prooflayer/foundation/staging_audit.py`, `scripts/audit-disposable-postgres.py`, and `tests/test_rebuild_phase9_staging_audit.py`.

The **optional** audit connects **read-only** to an already-provisioned PostgreSQL 16+ disposable fixture and checks:
- explicitly acknowledged localhost target, with a database name beginning `prooflayer_disposable_`;
- distinct UUIDs for two seeded *test* tenants;
- non-superuser/non-`BYPASSRLS` database role;
- forced RLS on tenant-owned foundation and billing tables;
- transaction-local tenant resolution and absence of cross-tenant visible rows in subscription and lifecycle event tables.

Results contain only counts, schema flags and a database role; no tenant row contents, DSNs or credentials are logged. **A PASS relies on correctly seeded fixtures and does not prove real-world confidentiality in all contexts.** An unseeded fixture returns `FAIL / INCONCLUSIVE`, not a false success.

## Tests actually performed

`PYTHONPATH=src python -m unittest discover -s tests -q` -> **180 tests OK** (13 additional phase-9 tests; based on the earlier 167). These include local mock-based audit tests. Full database integration **not performed** because no PostgreSQL, Docker or psycopg is installed in this environment. The audit therefore has **not** shown real PostgreSQL RLS behavior, transaction isolation, concurrency, restart or crash recovery.

## Running the optional audit (on a developer workstation)

1. Provision an **independent disposable PostgreSQL 16+** database with a name `prooflayer_disposable_...` and separate credentials; verify no production data/credentials are present. Review migrations manually. The draft `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql` is **not** an authenticated historical migration.
2. Create two *fictional* tenants with billing fixture rows and an unprivileged, read-only RLS-enforced role. The role must not be a superuser or `BYPASSRLS` role. Verify policies and connection locally.
3. Install PostgreSQL client optional dependency in your isolated Python environment (`pip install '.[postgres]'`).
4. From source root, set the following **locally, not in chat or logs**:

```text
PROOFLAYER_STAGING_DATABASE_URL=postgresql://<readonly_user>:<secret>@127.0.0.1:5433/prooflayer_disposable_phase9
PROOFLAYER_DISPOSABLE_STAGING=I_ACKNOWLEDGE_DISPOSABLE
PROOFLAYER_TEST_TENANT_A=<fixture-tenant-uuid-a>
PROOFLAYER_TEST_TENANT_B=<fixture-tenant-uuid-b>
```

5. Run `PYTHONPATH=src python scripts/audit-disposable-postgres.py` (on Windows, set `PYTHONPATH=src` with PowerShell `$env:PYTHONPATH='src'`, then run `python scripts/audit-disposable-postgres.py`). The tool never creates the schema or tenants.

Exit codes: `0` completed PASS; `1` checks failed/inconclusive; `2` refused/unavailable. The returned `status` is not a readiness certification.

## Restrictions

- Never use this audit against customer, production, original or protected databases. It refuses remote hosts and non-disposable database names; these are protective checks, not sufficient proof of isolation.
- Nothing in Phase 9 enables billing HTTP writes, migration execution or trust-anchor rotation.
- No setup/upgrade/rotate/revoke action was called.
- This does NOT validate historical Ed25519 report formats, PostgreSQL concurrency or replay safety with real transactions.

## Next phase

On a disposable isolated PostgreSQL service, review/provision fixture DDL safely, run this read-only audit, then perform **separately approved** disposable-only atomic transaction tests under two simultaneous sessions with real RLS, timeout/rollback and restart verification. Preserve legacy stable versions and original data.
