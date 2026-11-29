# ProofLayer Phase 20 — real HTTPS reverse proxy fixture (STAGING ONLY)

Date: 2026-11-09. **NOT PRODUCTION-READY. NEVER USE THIS DEMO IDENTITY IN PRODUCTION.**

## Scope and prior baseline

Derived from the Phase 19 source which the user tested on Windows: `Ran 258 tests; OK (skipped=3)`. Phase 16 PostgreSQL (9/9) and Phase 17 disposable billing (8/8) had previously passed separately on Windows. This archive does **not** modify those databases, run migrations or enable production billing.

Phase 20 adds a real Caddy HTTPS reverse proxy (not simply Python's in-process TLS) in an isolated Docker Compose sandbox:

- `phase20/compose.phase20.yml`: Caddy on **127.0.0.1:18443** and a private, unexposed Python backend, using an internal-only Compose network, read-only containers and no persistent volumes.
- `phase20/Caddyfile`: local TLS endpoint terminated by Caddy, forwarding to backend port 8090 **only inside the Compose network**.
- `src/prooflayer/phase20_demo_backend.py`: disposable, in-memory seeded tenant and demo user; NOT PostgreSQL auth. No real customer accounts or billing.
- `scripts/run-phase20-https.py`: makes a fresh 8-hour self-signed localhost-only certificate, starts both containers, verifies HTTPS with explicitly trusted test certificate, checks a default client rejects the certificate, logs in via proxy, checks Secure/HttpOnly/SameSite=Strict cookies, HSTS, authenticated session and logout revocation, rejects cross-site/missing Origin and tests HTTP 429. Automatically stops **only its own** phase20 Compose project, without `down -v`, and deletes the temporary certificate. `--serve` keeps the demo available to open locally in a browser until Ctrl+C.
- `tests/test_phase20_proxy_configuration.py`: five no-Docker regression tests verifying configuration isolation, security properties and disposable certificate generator.

## Verified here

```
PYTHONPATH=src python -m unittest discover -s tests -q
Ran 263 tests in 20.660s
OK
```

This was a local Linux test execution. **The Caddy/Compose integration smoke was NOT executed here because Docker is unavailable in this execution environment.** Real proxy outcomes remain unverified until the Windows command below runs successfully.

## Windows steps

1. Ensure Docker Desktop `Engine running`, and that port 18443 on loopback is free.
2. Extract the ZIP to a NEW directory containing `src`, `scripts`, `tests`, `phase20`.
3. Run from a PowerShell shell **inside** `ProofLayer_Phase20`:

```powershell
python -m pip install "cryptography>=42"
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase20-https.py
```

Expected output ends with `PASS PHASE20_PROXY_SMOKE`. The runner pulls the official `python:3.12-slim` and `caddy:2.10.2-alpine` images if absent; Docker access to an image registry may be required. If startup fails, the runner reports error and recent Compose logs and attempts cleanup. **Do not run this on a production Docker host**; this fixture is for a disposable developer workstation.

Manual browser (optional; separate command after the first run, to avoid retry limiter from the first smoke):

```powershell
python scripts/run-phase20-https.py --serve
```

Open `https://localhost:18443/login` while that command stays running. A browser warning about the self-signed certificate is expected; do **not** install a test certificate or private key as a globally trusted authority. Only use the known loopback address and this explicitly disposable sandbox. Ctrl+C stops the containers and deletes temporary certificate. Browser inspection is a manual test, not automated Playwright/UI coverage.

The automatic runner uses disposable credentials embedded in `phase20_demo_backend.py` and checks the login/logout API; these are **not** production secrets. The browser UI is only an illustration; a real persistent auth service is not running.

## Boundaries / deployment gates

- No PostgreSQL session persistence is tested here; the Phase 20 backend intentionally uses only in-memory auth. A future phase must place actual PostgreSQL-backed authenticated service behind HTTPS and recheck tenant RLS, expiry and revocation across restarts.
- The proxy-terminated HTTP backend sees the proxy IP, so the current in-process IP-based throttle is not suitable for multiple clients or distributed deployments. Edge-level rate limiting / WAF and account-based shared controls are required.
- The smoke checks origin policy but it is **not a full CSRF defense**. Add and verify session-bound CSRF tokens for all state-changing browser endpoints.
- HTTPS here uses a self-signed, ephemeral **localhost-only** certificate. This does not test public trusted TLS, renewal, OCSP, service DNS, live browser automation or production reverse-proxy settings.
- The rebuilt billing migration remains a review-only draft: **do not apply it to the original PostgreSQL database.**
- `ResourceWarning` cleanup and the remaining Windows security skips still deserve follow-up.

## Troubleshooting

If Docker reports failure to start, restart Docker Desktop and check `docker info --format "{{.ServerVersion}}"`. If port 18443 is already bound, stop whichever local developer fixture owns it (do not touch production services). If `docker compose up` cannot pull images, check local network/registry access. Avoid `docker compose down -v` and avoid applying SQL migrations.
