ProofLayer Phase32 — LOCAL DISPOSABLE VENDOR-IMAGE INTEGRATION (NOT PRODUCTION)

Use the existing locally built, individually audited Docker images:
- prooflayer-phase32-postgres:test: gosu 1.19 rebuilt with Go 1.26.10; Trivy HIGH/CRITICAL zero.
- prooflayer-phase32-caddy:test: Caddy 2.11.9 with x/net >=0.62.0; Trivy still reports
  CVE-2026-116587 HIGH for go-jose/v3. This risk remains OPEN.

The Phase32 test checks exact local Docker image IDs reported by the user in this
conversation, so a different/rebuilt image is intentionally BLOCKED until reviewed.
This is a host-specific rehearsal and not digest-pinned production deployment.

From project root on user's Windows PowerShell, with Docker Desktop running:
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase32-staging-rehearsal.py --ack-disposable

Expected milestone markers:
PASS PHASE32_LOCAL_VENDOR_IMAGE_IDENTITIES
PASS PHASE32_DISPOSABLE_TENANT_AUTH_HTTPS
PASS PHASE32_DISPOSABLE_PGDUMP
PASS PHASE32_DISPOSABLE_BACKUP_RESTORE_RLS
PASS PHASE32_ALPINE_CADDY_MONITORING_SMOKE

Compose uses a randomly named project, PostgreSQL tmpfs, no PostgreSQL host port,
read-only source mounts, isolation network and loopback-only port 18443. It tests
HTTPS, authentication, tenant RLS, session revocation and expiry, restart,
backup/restore into a second disposable database and outage recovery.
Cleanup uses docker compose down WITHOUT -v and never touches any persistent DB.

AFTER THE REHEARSAL audit all four severities explicitly, e.g.:
trivy image --scanners vuln --severity LOW,MEDIUM,HIGH,CRITICAL prooflayer-phase32-postgres:test
trivy image --scanners vuln --severity LOW,MEDIUM,HIGH,CRITICAL prooflayer-phase32-caddy:test

DO NOT SHIP: Caddy's go-jose/v3 HIGH risk is unresolved; vendor source commits,
architecture-specific digests, persistent DB backup tests, staging secrets,
rollbacks and human approval of billing migration remain pending. Never run
REVIEW_ONLY_0003_billing_lifecycle.sql or docker compose down -v.
