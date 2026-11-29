# Phase 23 — Windows HTTPS Monitoring Smoke Fix (2026-11-09)

## Root cause
The Docker test runner tried to JSON-decode the HTML response of `GET /login` through Caddy. The first five checks succeeded and the next probe raised `JSONDecodeError` before PostgreSQL fault injection.

## Change
Only the test runner and its regression tests were changed. `/livez` and `/readyz` bodies are JSON-decoded and validated, while `/login` is treated as an HTML response and checked for status 200. No production server, database migration, secrets, or Docker configuration has changed.

## Windows rerun
From `ProofLayer_Phase23` with Docker Desktop running:

```powershell
$env:PYTHONPATH = 'src'
python scripts/run-phase23-monitoring.py --ack-disposable
```

Expected final marker: `PASS PHASE23_OPERATIONAL_MONITORING_SMOKE`. The Docker smoke test has not been run by the patch author; Windows verification is required.
