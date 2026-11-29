# ProofLayer Phase 4 — recovered PostgreSQL authentication adapter

**RECONSTRUCTION — NOT PRODUCTION-READY.** The original PostgreSQL authentication module and the v0.9 billing migration are unavailable. This implementation is derived from `migrations/0001_foundation.sql` and has *not* been exercised against a real PostgreSQL instance.

## Scope
- New `src/prooflayer/foundation/postgres_auth.py`: active-tenant slug resolution, tenant-scoped password login, hashed session token persistence, expiry/disabled-user checks, revocation.
- `auth_http_api_from_environment` remains **disabled by default**, and can be enabled only when `PROOFLAYER_EXPERIMENTAL_POSTGRES_AUTH=1` for a throwaway integration environment. This flag does **not** make the full application runnable: billing persistence remains guarded.
- No public signup, tenant provisioning, owner bootstrap, schema modification, or payment actions.
- Unit tests use a fake connection and assert tenant transaction scoping and SQL parameterization; they do NOT simulate PostgreSQL RLS or validate live SQL behavior.

## Required next validation
1. Start a disposable PostgreSQL 16+ instance with the reviewed 0001 schema and non-superuser `app_prooflayer` role (not production).
2. Verify users/sessions RLS with two tenants, real password hashes, session expiry and revocation using live driver.
3. Review and restore billing migrations and lifecycle SQL in independent step; do not run unknown migrations.
4. Review original event canonicalization and signed evidence verifier before claiming certified integrity.
5. Run end-to-end browser login and recovery tests on an isolated fixture database.

Run local tests: `PYTHONPATH=src python -m unittest discover -s tests -v`.
Never use `setup`, `upgrade`, `rotate`, or `revoke` scripts on the user's existing installation. Do not include secrets or databases in this archive.
