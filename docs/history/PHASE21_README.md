# ProofLayer Phase 21 — disposable PostgreSQL authentication behind HTTPS

## Scope
This is a **disposable integration fixture**, not a production-ready deployment. It builds on the Phase 20 TLS smoke-test and uses real PostgreSQL 16.15 persistence for authentication and sessions, with two distinct tenants. The schema is the previously reviewed `migrations/0001_foundation.sql` only. The recovered billing migration is **never applied**, and no live/staging ProofLayer DB is used.

## Isolation and safety
- A *randomly named* Compose project is started for each run; no existing Compose project is targeted.
- PostgreSQL is **not published** to Windows and its data directory is mounted as **tmpfs**; no persistent database volume is created.
- Application role `phase21_app` is login-enabled but `NOSUPERUSER NOBYPASSRLS` with narrowly scoped grants. All eight tenant tables retain ENABLE/FORCE RLS.
- Tenant A and B sample credentials and database passwords are random for each run. The tool does not print the secrets.
- Backend has no published port; HTTPS is restricted to `127.0.0.1:18443` via Caddy. TLS certificate is temporary/self-signed and is **not** installed in the OS trust store.
- On completion the fixture containers and networks are removed by scoped `docker compose down --remove-orphans` **without -v**. No original databases/volumes are changed.

## Windows execution
Extract ZIP to a fresh directory. Open PowerShell from inside `ProofLayer_Phase21` with Docker Desktop running. Ensure port 18443 is available:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase21-https-postgres.py --ack-disposable
```

Expected final line: `PASS PHASE21_POSTGRES_HTTPS_SMOKE`.

## Integration checks
The smoke test: (1) rejects bad passwords, (2) authenticates tenants A/B over TLS, (3) verifies secure cookies and HSTS, (4) verifies per-tenant contract isolation via PostgreSQL RLS, (5) rejects cross-tenant cookie/token substitutions and cross-origin POST, (6) restarts the backend container and confirms persisted sessions work, (7) logs out and confirms revocation, (8) expires a disposable session using the disposable database admin and confirms denial over HTTPS.

## Validation status
Source syntax/static checks and Python tests can run in this assistant environment. **Actual Docker integration on Windows is required** before claiming Phase 21 passed. This does not cover browser-based automation with a real browser, production TLS trust, horizontally scaled rate-limiting, full billing verification, or a production threat model.

## Constraints
Never use this fixture with an existing database or production credentials. Never enable unreconciled billing migration. Do not run `docker compose down -v` on any existing project.
