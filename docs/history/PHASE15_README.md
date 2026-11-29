# Phase 15 — Disposable PostgreSQL environment blueprint

**STATUS: STATIC TESTS ONLY. No database server, migration, or backup/restore executed. Not deployable to production.**

This phase adds a dedicated `compose.staging.phase15.yml` containing **only** a disposable PostgreSQL 16 server; the main application and historical DB are not attached. The host port is bound to `127.0.0.1:55433`, and the single named volume is separate from original ProofLayer data. The database has a uniquely identifiable disposable name. Startup does **not** apply either the original or reconstructed SQL migration. A separate reviewer must reconcile the schema first.

## Verify offline (no Docker needed)

```powershell
$env:PYTHONPATH = 'src'
python scripts/check-phase15-fixture.py
python -m unittest discover -s tests -q
```

## Optional operator-run Docker staging setup (NOT EXECUTED HERE)

1. Confirm this is a personal disposable test host with Docker Desktop and the `postgres:16` image approved. Review the Compose file. **Never copy original secrets or volumes.**
2. In a **new PowerShell session**, define a fresh strong password that is NOT used in ProofLayer production: `$env:PROOFLAYER_STAGING_ADMIN_PASSWORD = '<new-disposable-only-password>'`.
3. Check rendered Compose configuration, ensuring it binds only `127.0.0.1:55433` and references the fresh volume: `docker compose -f compose.staging.phase15.yml config`.
4. Start only the isolated DB: `docker compose -f compose.staging.phase15.yml up -d postgres-staging`.
5. Check container health: `docker compose -f compose.staging.phase15.yml ps`.
6. **Stop here.** Do not run migrations or staging audit against blank tables: tests require an independently reviewed schema, a restricted non-superuser test role with verified RLS, two fictional tenants and rows, and a completed disposable restore rehearsal. The `POSTGRES_USER` value in this Compose file is a *fixture administrator*, **not** the app's RLS-restricted auditing role.
7. After tests, stop containers with `docker compose -f compose.staging.phase15.yml down` (without `-v`). Only dispose of the new volume intentionally after confirming no testing artifacts are needed. Do not use `docker system prune` or blanket volume removal.

## Why the live gate is still blocked

No PostgreSQL or Docker execution was available in the authoring environment. No historical v0.9 schema has been recovered. The `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql` remains unapproved and MUST NOT be applied to original data. The test harness from phase 13 is intentionally read-only and rejects privileged roles and uninitialized fixtures. Production deployment, subscription writes, and backup/restore certification remain blocked.
