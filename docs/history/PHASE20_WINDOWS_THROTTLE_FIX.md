# ProofLayer Phase 20 — Windows HTTPS smoke throttle assertion fix

Date: 2026-11-09. Safe test-only fix; no production migration, original database, or Docker volume changed.

## Windows evidence

The user successfully started both Caddy and the in-memory backend, with `127.0.0.1:18443->8443/tcp`. Every TLS, session, HSTS, origin, logout, and revocation smoke assertion passed. Only the final throttle assertion failed: expected HTTP 429, received HTTP 200.

## Root cause

`LoginThrottle(limit=5)` counts five allowed login requests. The smoke's first successful login already consumes one slot, then the old smoke sent four more legitimate login requests, producing five allowed requests and expected status 200. The cross-origin and missing-Origin probes are rejected by origin policy before consuming a throttle slot. The old assertion incorrectly expected 429 on the fifth request.

## Fix

Keep production/staging throttle implementation unchanged. Explicitly assert 200 for allowed attempts 2–5, send a sixth same-origin login, assert 429 and a positive `Retry-After`. Add a local regression check for the smoke boundary. The final success marker is still `PASS PHASE20_PROXY_SMOKE`.

## Run on Windows

Extract new ZIP to a separate folder, open PowerShell inside `ProofLayer_Phase20` and run:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase20-https.py
```

The smoke works only with the disposable in-memory demo service. No PostgreSQL, original data, billing, or persistent volumes are involved. It stops its own containers/networks on completion and does not run `docker compose down -v`. Docker's proxy certificate is self-signed and temporary.

## Validation limit

This environment has no Docker engine, so the HTTPS smoke remains pending user verification on Windows. No claim is made that HTTPS smoke passed until the user reports it.
