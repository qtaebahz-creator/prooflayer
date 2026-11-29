ProofLayer Phase31 — controlled staging-readiness rehearsal (DISPOSABLE ONLY)

Prerequisites: Windows PowerShell, Docker Desktop / Compose, Python 3 with
cryptography, Trivy for optional scan. Run from ProofLayer_Phase31 root.

1. $env:PYTHONPATH = 'src'
2. python -m unittest discover -s tests -q
3. python scripts/run-phase31-staging-rehearsal.py --ack-disposable
4. python scripts/phase31_image_audit.py

The staging rehearsal starts a fresh RANDOMLY NAMED Compose project with a tmpfs
PostgreSQL database and no published database port. Its HTTPS proxy is bound
ONLY to 127.0.0.1:18443. It tests login for tenants A/B, tenant isolation,
cookie binding and expiry, restart/logout, liveness/readiness and an outage.
In addition it pg_dumps the disposable database into memory, restores into
a separate database in the SAME temporary PG container, checks tenant and
contract counts, the forced RLS policies, and revoked/expired sessions.
Finally it removes the temporary containers and networks WITHOUT -v.
Do not run it simultaneously with Phase30, as both bind port 18443.

The image audit scans backend, Caddy, and PostgreSQL SEPARATELY and writes
reports under milestones/phase31/local-reports, which should NOT be shared publicly
without reviewing metadata. Passing backend scan DOES NOT mean Caddy or PG
are cleared. The audit may pull vendor image layers during scanning. It does
not restart services or change a database.

STAGING/PRODUCTION REMAIN BLOCKED UNTIL THESE INDEPENDENT GATES:
* Record verified platform-specific immutable digests for the actual images;
  edit deployment references to image@sha256:<verified digest> and retest.
  No unverified digests have been inserted into this package.
* Review/remediate Caddy and PostgreSQL (including embedded gosu binaries)
  vulnerability reports and document reachability/accepted exceptions.
* Build immutable application image with code COPY rather than development
  read-only bind mounts. Verify startup and configuration on staging only.
* Plan and test persistent database backups, tested restore procedures,
  secret injection/rotation, ingress TLS trust and rollback in a genuinely
  separate staging infrastructure. The disposable tmpfs rehearsal is NOT a
  substitute for persistent backup or disaster recovery.
* Human review/approval for REVIEW_ONLY_0003_billing_lifecycle.sql remains
  required; no billing migration is applied here.

Do not use docker compose down -v. Never point these fixtures at any existing
PostgreSQL database; no original data is needed for these tests.
