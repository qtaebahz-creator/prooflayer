ProofLayer — Reconstruction Phase 2 — 2026-11-08
STATUS: TESTABLE LOCAL RECOVERY, NOT DEPLOYABLE

New reconstructed modules:
- src/prooflayer/foundation/auth_http.py: local-only session HTTP API (login, me, logout), secure HttpOnly/SameSite cookies, no public bootstrap or signup; production DB factory refuses startup.
- src/prooflayer/foundation/auth.py: add display name, one-time local owner bootstrap for tests, explicit session revocation.
- src/prooflayer/foundation/billing_persistence.py: exception interfaces and explicit fail-closed stub only; database persistence NOT restored.
- src/prooflayer/foundation_runtime.py: defer unresolved production adapter imports until main startup (does not relax startup fail-closed).
- tests/test_recovered_auth_http_security.py: 4 tests for cookie flags, session revocation, cross-tenant tampering, denied bootstrap, fail-closed DB.

Verification:
PYTHONPATH=src python -m unittest discover -s tests -q
106 tests run; OK (see REPORTS/phase2_fulltest.txt).
No real PostgreSQL tests performed. No migrations run. No database or secrets accessed.

Still missing: contracts_http.py, integrity_http.py, durable PostgresAuthStore wiring, real billing_persistence.py, PostgresSubscriptionCatalog, migration 0002 and 0003 and likely other intermediate changes. Original 0.8/0.9 changes not fully recovered.

IMPORTANT: DO NOT deploy; do not apply these files over an existing installation. v0.6 stable remains read-only and v0.5 rollback baseline. No setup/upgrade/rotate/revoke operation was run.

NEXT: restore contracts/integrity read-only HTTP interfaces from known schema, then reconcile persistent services with reviewed migrations in isolated PostgreSQL environment.
