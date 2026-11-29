# Phase 223 — security refresh of the backend and PostgreSQL test images (2026-11-28)

## Why
Re-running the Phase 33 gate on 2026-11-28 (Trivy 0.76.2, DB downloaded the same day) on the historical
images returned **BLOCKED**: backend 16 HIGH (krb5-libs), postgres 26 HIGH (krb5-libs, libxml2, libxslt),
all Alpine OS packages with fixes available. Proxy (Caddy) showed only the documented go-jose/v3 HIGH.
With those real reports present, `tests/test_phase34_evidence_gate.py` gives **11/12 OK**. The one failure,
`test_historical_evidence_can_be_revalidated_when_refreshed`, is an **honest** failure: the historical
Phase 32/33 images are no longer acceptable under today's vulnerability data. It is intentionally not edited.

## What changed (historical tags untouched, per the Phase 54 rule)
- `phase223/Dockerfile.backend-patched-v3`: same locked wheels; `apk upgrade` of **all** runtime packages
  (Phase 32 upgraded zlib only) → tag `prooflayer-phase223-backend:patched-v3`.
- `phase223/Dockerfile.postgres-patched-v3`: Phase 54 patched-v2 recipe rebuilt with today's packages
  → tag `prooflayer-phase223-postgres:patched-v3`.
- `scripts/phase223_security_gate.py`: reuses the Phase 33 `analyse`/`decide` rules unchanged; scans the new
  tags; explicit `pin` step writes `phase223/image-pins.json` (local image IDs, trust on first use, never
  overwritten); `scan` blocks on any identity change. Reports in `phase223/local-reports/` (git-ignored).
- `tests/test_phase223_security_gate.py`: 11 logic tests on synthetic data (not evidence).

## Result on the owner's Windows host (Docker Desktop 4.98.0, Trivy 0.76.2)
| Image | ID (pinned) | CRITICAL | HIGH | MEDIUM | LOW |
|---|---|---|---|---|---|
| backend patched-v3 | sha256:48b2026093e8… | 0 | 0 | 0 | 0 |
| proxy caddy:test (unchanged) | sha256:1341817bfdfb… | 0 | 1 (CVE-2026-116587 go-jose/v3, no fix) | 13 | 4 |
| postgres patched-v3 | sha256:07b72262b9bf… | 0 | 0 | 1 | 0 |

**DISPOSABLE_REHEARSAL: PASS — PRODUCTION: BLOCKED.**

## Open items
- postgres MEDIUM CVE-2026-61801 in `github.com/moby/sys/user v0.1.0` inside the gosu binary (fixed 0.4.1):
  next rebuild should add `go get github.com/moby/sys/user@v0.4.1` to the gosu build.
- Caddy go-jose/v3 HIGH remains unremediated; 13 MEDIUM / 4 LOW on proxy need review.
- IDs are local Docker image IDs, not registry digest pins; no supply-chain attestation.
- Evidence is time-bound: re-scan before every use (vulnerability data changes daily).

## Re-run
    docker build --pull -f phase223\Dockerfile.backend-patched-v3 -t prooflayer-phase223-backend:patched-v3 .
    docker build --pull -f phase223\Dockerfile.postgres-patched-v3 -t prooflayer-phase223-postgres:patched-v3 .
    python scripts\phase223_security_gate.py pin --ack-pin-local-images     (only when no pin file exists)
    python scripts\phase223_security_gate.py scan --ack-local-scan
