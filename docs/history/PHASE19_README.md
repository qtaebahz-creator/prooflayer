# ProofLayer Phase 19 — Disposable TLS smoke and login throttling

Date: 2026-11-09. **EXPERIMENTAL STAGING ONLY — NOT APPROVED FOR PRODUCTION.**

## Starting point

Derived from `ProofLayer_Phase18_Windows_TestFix_2026-11-09.zip` which the user ran locally in Windows with `Ran 248 tests; OK (skipped=3)`. Phase 16 PostgreSQL integration (9/9) and Phase 17 billing integration (8/8) succeeded in earlier, separate Windows runs; they are **not** rerun by the Phase 19 unit suite.

## Changes

- `src/prooflayer/foundation/login_throttle.py`: thread-safe fixed-window rolling attempt reservation. Default limit is five **total** login attempts per 60 seconds from each direct TCP peer address (both successful and unsuccessful attempts count); bounded peer tracking fails closed when exhausted. The implementation uses monotonic time and does not trust user-sent forwarding headers.
- `src/prooflayer/foundation_runtime.py`: optional `login_throttle` injected into `FoundationHTTPServer`, with `429` and `Retry-After` before processing credentials or body. Set environment `PROOFLAYER_LOGIN_THROTTLE=1` to enable with default limits when launching foundation runtime. **Disabled by default** to preserve existing experimental integration interfaces. Validated origin remains checked before throttling.
- `tests/test_phase19_tls_and_throttle.py`: ten new tests, including six **actual loopback TLS handshakes** generated with a short-lived disposable self-signed test certificate (using the Python `cryptography` library); verify trust validation, Secure/HttpOnly/SameSite cookie, HTTPS HSTS, foreign/missing Origin rejection, spoofed forward headers, and HTTP 429 throttling. Four rate-limit tests verify time window, peer isolation, bounded clients and atomic concurrency.
- No SQL, billing schema, migrations, Docker Compose configuration, persistent data, external certificates or user secrets changed.

## Tests and boundaries

Executed in an isolated Linux Python environment:

```
PYTHONPATH=src python -m unittest discover -s tests -q
Ran 258 tests
OK
```

Actual full integration across a *real reverse proxy* and full GUI browser is still pending. TLS smoke uses a local Python SSL test server, **not** Caddy/Nginx and **not** public HTTPS. Certificate is ephemeral, testing-only, never installed in any OS trust store and never added to this ZIP. Existing phase 16/17 integration results must be independently rechecked on the Windows side after any substantive deployment changes.

The in-process throttle is a **staging safeguard, not production-ready brute-force protection**: it resets on process restart, is shared by callers behind one proxy IP, cannot scale across processes, counts legitimate successful logins, and has no account-based cross-IP distributed controls. Production needs trusted-edge IP derivation, shared persistent throttling, monitoring, appropriate account security and load tests. An HTTPS URL in `PROOFLAYER_PUBLIC_ORIGIN` **does not** enable TLS transport by itself. Origin checks alone are not comprehensive CSRF defense. All billing writes and reconstructed migration status remain subject to previous safety restrictions.

## Windows recheck

Extract into a **new** directory containing `src`, `tests`, `scripts`.

```powershell
python -m pip install 'cryptography>=42'
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
```

Expect `Ran 258 tests`, `OK`, with the same or additional justified Windows skips (the older symlink privilege test may skip; TLS tests should run if cryptography is installed). Capture the test summary. If an unexpected failure appears, do not alter production data; send the traceback. No Docker or PostgreSQL connection is needed for these tests.

## Future gates

1. Test a real TLS reverse proxy in an isolated Compose network with backend inaccessible from external interfaces.
2. Complete browser CSRF and actual session expiration/revocation checks behind this proxy.
3. Replace staging rate limit with trusted, distributed production controls and an explicit secure-cookie/session policy.
4. Resolve `ResourceWarning`s and document any skipped Windows symlink security test.
5. Review reconstructed billing schema/migration before using against existing DB.
