# ProofLayer Phase 58 — Real repository failover laboratory (candidate)

**Status:** CODE IMPLEMENTED, 9/9 new offline tests PASS. **Docker integration NOT RUN in this environment**. `PRODUCTION: BLOCKED`. `HA: NOT_PROVEN`.

This candidate carries forward the intact Phase57 Fix2 project. It adds a *real ProofLayer repository* workload on a separate non-superuser app role behind the Phase57 primary-only proxy. The reviewed existing `migrations/0001_foundation.sql` is applied ONLY to a uniquely named disposable PostgreSQL laboratory. No schema changes occur on any persistent or production database.

## Covered

- Existing Phase57 three-etcd / two-Patroni PostgreSQL / single-host isolated Compose lab and failover/rejoin drill.
- A new `appclient` lab image containing actual `prooflayer.foundation.db`, `ContractRepository`, `EventRepository` Python source, and migration 0001.
- Real logged-in PostgreSQL role `phase58_app` with `NOSUPERUSER NOBYPASSRLS` and minimum grants, and tenant-context transactions using `PostgresConnectionFactory.session()`.
- Write one contract, event, and idempotent job for each of tenant A and B; assert forced RLS and absent cross-tenant repository reads.
- After forced primary failure, open **fresh** sessions to elected primary through stable proxy, check committed contracts/events/jobs, append recovery events, retry unique idempotency keys and check no duplicates.
- After old primary rejoin, validate tenant events and event hash-chain links as read through the primary. Trivy high/critical gates remain mandatory.

## Not covered / do not overclaim

- Real HTTP/HTTPS API flows, browser sessions, login, previously opened TCP connections, in-flight uncertain commits, data-loss RPO, independent hosts, external STONITH, etcd mTLS/auth, real production network DNS, performance or end-to-end application recovery.
- Both this and Phase57 are **single-host Docker labs**, and PostgreSQL replication is asynchronous. Even with a PASS, **zero-loss and production high availability remain NOT PROVEN**.
- The app role relies on the application's trusted tenant context. This is a database-layer isolation test, not proof of authentication/authorization correctness at the HTTP boundary.
- Historical phase34 unit-test fixture reports are missing from the provided ZIP; 12 historical tests error for absent `phase33/local-reports/phase33-decision.json`. DO NOT fabricate those historical security reports. Obtain authentic Phase33 reports from a trusted older archive if a full suite pass is required.

## Windows PowerShell — from project root

Only use Docker Desktop Linux containers on a disposable test installation. **The runner intentionally kills one newly created lab database container and deletes only its own uniquely named Compose project volumes**. Do not run it against any existing database.

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase58_application.py' -v
# Build the new client image locally from the original, pinned Phase57 Patroni base image:
docker build --progress=plain -f phase58/Dockerfile.client -t prooflayer-phase58-client:lab-v1 .
# Prior to running, verify the source image identity and check local Trivy database availability.
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN prooflayer-phase58-client:lab-v1
# Execute strictly disposable destructive lab rehearsal after reviewing scope:
python scripts/run-phase58-application.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-kill-lab-primary `
  --ack-delete-lab-volumes `
  --scan-images
Get-Content phase58/local-reports/phase58-decision.json -Raw
```

Phase57 prerequisite local images must exist and match phase57/phase56 pinned IDs: `prooflayer-etcd:patched-v2`, `prooflayer-patroni:patched-v2`, `prooflayer-phase57-proxy:patched-v3`. **Do not substitute arbitrary image IDs or disable scanning to obtain PASS.**

Expected phase58 status only after execution succeeds: `application_before=PASS`, `application_after=PASS`, `application_rejoin=PASS`, and the inherited Phase57 failover/rejoin statuses PASS. `production=BLOCKED`, `ha=NOT_PROVEN`, `application_http_e2e=NOT_RUN`. If any step fails, preserve the report and error before changing code.

## Next phase

Phase59: run the real FoundationHTTPServer/authentication/contracts HTTP over the same proxy, test HTTP logins and session persistence across failover, bounded retry handling for new requests, tenant authorization, and explicit ambiguous-in-flight-transaction recovery. Phase60+: independent-host infrastructure, fencing, and measured RPO/RTO.
