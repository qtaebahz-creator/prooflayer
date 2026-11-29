# ProofLayer Phase 30 — Hardened runtime integration candidate

This upgrade carries forward Phase29's disposable PostgreSQL / Caddy HTTPS smoke fixture
and incorporates the user's experimentally validated CVE remediation: `zlib` from
Alpine v3.24 supported repositories and removal of `pip` from active runtime filesystem.
Multi-stage Docker build installs the six SHA256-locked offline wheel artifacts in a builder
and copies only installed application dependencies into the runtime image.

## Execution (PowerShell, within ProofLayer_Phase30)

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase30-alpine-https.py --ack-disposable
trivy image --scanners vuln --severity LOW,MEDIUM,HIGH,CRITICAL prooflayer-phase30-backend:local
```

The smoke runner creates a new random Compose project, randomized disposable credentials,
PostgreSQL on tmpfs with no host DB port, and a loopback-only TLS ingress. It checks liveness, readiness, browser login, database outage/recovery, and sanitized
operational logs. The expanded runner additionally checks **disposable** tenant A/B
PostgreSQL login, tenant-scoped contract listing, anonymous access rejection, cross-tenant
session-token substitution, origin enforcement, secure cookies/HSTS, restart persistence,
logout revocation, and forced session expiry. These are representative integration checks,
not a comprehensive penetration test or authorization audit of every endpoint.

The test-only `prooflayer-phase30-final:test` inspected by the user previously scanned
with zero findings, but was NOT the actual integrated application image. Treat the
new image as unverified until the tests and fresh Trivy scan complete on the user's PC.

## Risks and boundaries

- No production access / no shared volumes; no production migrations.
- This is not a zero-CVE attestation for Caddy or PostgreSQL (scan separately).
- Runtime stage uses upstream `python:3.12-alpine` with pip uninstalled, but pip bytes
  may remain in inherited base layers. For layer-purged images, create a separately
  tested/approved flattened runtime or distroless build.
- `python:3.12-alpine` and other image tags are not pinned by immutable digests.
- The existing `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql` remains unapproved.
- Never run `docker compose down -v` or reuse any original project database.

## Resume note (Phase30 verification enhancement, 2026-11-10)

The smoke runner now includes the previously missing Phase21 tenant A/B and
session/Origin checks alongside Phase29 monitoring checks. Its scope is strictly
the randomized, disposable `prooflayer_phase21_disposable` database created in tmpfs.
**No Docker engine or Trivy is available in the artifact-authoring environment:**
run the real integration and image scan on Windows before closing Phase30.

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase30-alpine-https.py --ack-disposable
trivy image --scanners vuln --severity LOW,MEDIUM,HIGH,CRITICAL prooflayer-phase30-backend:local
```

Never apply `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql`, never use
production connection strings, and never run `docker compose down -v`.
