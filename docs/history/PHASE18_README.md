# ProofLayer Phase 18 — Browser origin and HTTP security boundary

**2026-11-09 — STAGING / EXPERIMENTAL ONLY. NOT production ready.**

## Baseline

Built on `ProofLayer_Rebuild_Phase17_2026-11-09.zip` (Phase 17). User-reported Phase 17 PostgreSQL 16.15 billing integration: 8/8 on Windows. Historical billing migration is still a reconstruction and has **not** been approved for any existing database.

## Changes

- `src/prooflayer/foundation/http_security.py`: an explicit, fixed-public-origin allowlist for state-changing HTTP methods. Rejects absent, null, foreign, ambiguous or duplicated Origin headers, conflicting `Sec-Fetch-Site`, and wildcard/non-HTTPS external origins. Does not trust client-sent `X-Forwarded-Host` / `X-Forwarded-Proto` as authority.
- `src/prooflayer/foundation_runtime.py`: optional origin verification **before reading request bodies** and routing to auth, contract, integrity or billing APIs. Non-loopback startup now refuses to run without `PROOFLAYER_PUBLIC_ORIGIN`. Adds Referrer-Policy and X-Frame-Options to API responses, and an HSTS response header when the explicitly configured public origin uses HTTPS.
- `tests/test_phase18_http_security.py`: 7 new tests (invalid configuration, safe origin values, unsafe-method checks, genuine live-HTTP origin-denied/allowed checks, forwarded-header spoofing, GET login). No application database or existing Docker volume touched.

## Offline validation performed

`PYTHONPATH=src python -m unittest discover -s tests -q`

**248 tests passed; 0 failed (21.198 seconds)** on the test environment. See `REPORTS/phase18_local_test_results.txt`.

## Important deployment boundary

`PROOFLAYER_PUBLIC_ORIGIN` is a mandatory **external URL origin** when binding the HTTP server to a non-loopback interface, e.g. `https://staging.example.org`. It must be exactly the origin the browser uses, with no trailing slash. For local *explicitly bound loopback* development only, `http://127.0.0.1:8090` is accepted. For external browsers, HTTPS is required, as is a **separately configured TLS-terminating reverse proxy**, firewall rules and correct header forwarding. This application HTTP server does NOT terminate TLS and does NOT verify that the reverse proxy is trustworthy; HSTS should be used only in a fully verified HTTPS deployment.

Browser POSTs must send the matching `Origin`; untrusted cross-site requests and non-browser clients without an Origin are rejected when protection is configured. The current browser page makes same-origin fetches. Reverse proxies must be configured independently: do not expose the backend directly to an untrusted network. Never use `X-Forwarded-*` input from the internet to determine the trusted origin.

For *isolated loopback staging only*, an example setting is:

```powershell
$env:PROOFLAYER_FOUNDATION_HOST = '127.0.0.1'
$env:PROOFLAYER_PUBLIC_ORIGIN = 'http://127.0.0.1:8090'
```

This is **not** an instruction to start the full service with production credentials; start-up still depends on verified auth and database configuration.

## Not completed / next gates

1. Browser + proxy HTTPS handshake, TLS certificate verification, secure-cookie handling, HSTS over HTTPS and external port isolation using a disposable test environment.
2. Realistic user-login throttling / brute-force resistance and security audit, including POST and session endpoints.
3. Full end-to-end browser CSRF tests behind the configured proxy; upgrade/downgrade of proxy schemes must not accidentally remove Secure cookies.
4. Phase 17 reconstructed billing draft requires design and migration review; lifecycle write routes must remain disabled for existing databases.
5. No PostgreSQL/Docker integration suite was launched in this execution; preserve previous confirmed user-reported 9/9 Phase 16 and 8/8 Phase 17 Windows results without re-claiming them here.

## Safety / rollback

Use Phase 17 ZIP as the rollback checkpoint. Code changes are limited to HTTP policy and tests; no SQL changes, database migration, setup, upgrade, rotate, revoke or `docker compose down -v` operations were performed. No original `.prooflayer` content, secrets or database volume included.
