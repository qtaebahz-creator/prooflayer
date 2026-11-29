# ProofLayer — Phase30 resumed integration-validation candidate (2026-11-10)

## Verified in artifact authoring environment

- Read original `ProofLayer_Rebuild_Phase30_2026-11-10.zip` and resume report.
- Extended `scripts/run-phase30-alpine-https.py` with disposable tenant A/B authentication and contract isolation, anonymous access checks, mixed-tenant cookie rejection, origin enforcement, secure cookie and HSTS, session survival across backend restart, logout revocation and disposable session-expiration test. Existing livez/readyz, database pause/recovery, and sanitized logging checks remain.
- Added static/test-contract assertions to `tests/test_phase30_hardened_config.py`.
- `PYTHONPATH=src python -m unittest discover -s tests -q`: **357 tests, OK**.
- `python -m py_compile scripts/run-phase30-alpine-https.py`: OK.

## NOT yet verified — required on Windows Docker Desktop

No Docker daemon or Trivy command is available in the authoring runtime. Run the real disposable HTTPS/PostgreSQL integration; then scan the exact integrated backend image. Neither zero CVEs nor successful A/B integration is claimed for this new revision until your results confirm it.

```powershell
# In the extracted ProofLayer_Phase30 directory:
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase30-alpine-https.py --ack-disposable
# Only after a successful Docker run:
trivy image --scanners vuln --severity LOW,MEDIUM,HIGH,CRITICAL prooflayer-phase30-backend:local
```

Look for both `PASS PHASE30_DISPOSABLE_TENANT_AUTH_HTTPS` and `PASS PHASE30_ALPINE_CADDY_MONITORING_SMOKE`. If any step fails, keep the complete PowerShell output and share it for diagnosis; do not proceed to production.

**Safety:** only random disposable Compose project, PostgreSQL tmpfs; no original database, no billing migration (`drafts/REVIEW_ONLY_0003_billing_lifecycle.sql`), no `docker compose down -v`. Proxy binds to localhost 18443; ensure that port is free. Build inputs are original six Alpine wheels/lockfile from the Phase30 archive; do not replace them. Images of Caddy and PostgreSQL require independent scanning/risk review.
