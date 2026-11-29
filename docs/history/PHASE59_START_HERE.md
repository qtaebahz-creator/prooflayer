# ProofLayer — Phase 59 candidate (2026-11-12)

**State:** Implemented candidate; 9/9 Phase59 offline static tests and 10/10 Phase58 static tests passed on authoring host. **Docker runtime and live failover are NOT yet verified for Phase59.** PRODUCTION: BLOCKED; HA: NOT_PROVEN.

## Scope / what is real
- Uses actual `FoundationHTTPServer`, `AuthHTTPAPI`, `PostgresAuthService`, `PostgresTenantDirectory` and `ContractsHTTPAPI`/`PostgresContractCatalog` from source; not a mock authentication service.
- A disposable app service connects through the same Phase57 proxy into the Phase58 isolated Patroni cluster. Bootstrap is performed only after Phase58's audited disposable migration and application-role creation.
- HTTPS is real TLS >=1.2 with a freshly generated *self-signed localhost laboratory certificate*, verified by a client *inside the same container*. This DOES NOT verify a real public TLS endpoint or commercial/public-trust certificate.
- Tests cookie Secure/HttpOnly/SameSite, login A/B, invalid login, CSRF origin rejection, contract/event retrieval, cross-tenant 404, persisted session before/after failover, readiness during failure, logout/revocation and non-revocation of other tenant, and previous-primary rejoin.
- No public host ports, no persistent lab credentials or user data. Unique Docker Compose project and scoped volumes. The operator must explicitly acknowledge destructive actions on the **disposable** lab only.

## Requirements
- Windows PowerShell; Python; Docker Desktop Linux containers and `trivy` in PATH.
- Local images already present and individually verified from earlier phases: `prooflayer-etcd:patched-v2`, `prooflayer-patroni:patched-v2`, `prooflayer-phase57-proxy:patched-v3`, `prooflayer-phase58-client:lab-v1`.
- Build dependency images only from known reviewed source; do not replace missing images with arbitrary tags.
- Working directory: root of `ProofLayer_Phase59` (the extracted ZIP internal folder).

## 1. Host tests
```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase59_http.py" -v
python -m unittest discover -s tests -p "test_phase58_application.py" -v
```
Expected: 9/9 and 10/10. Historical full-suite tests may still require missing Phase33 `local-reports` from older packages. Never fabricate release/security reports to satisfy legacy tests.

## 2. Build disposable HTTPS image
```powershell
docker build --pull=false --progress=plain -f phase59/Dockerfile.http -t prooflayer-phase59-http:lab-v1 .
```
Expected: `PASS PHASE59_HTTP_RUNTIME_IMPORT_SMOKE`. The image uses the already built Phase58 base; rebuild Phase58's image first if and only if it is absent and you have verified the original reviewed base/lockfiles.

## 3. Scan and exercise on disposable lab ONLY
```powershell
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN prooflayer-phase59-http:lab-v1
python scripts/run-phase59-http.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-kill-lab-primary `
  --ack-delete-lab-volumes `
  --scan-images
Get-Content "phase59/local-reports/phase59-decision.json" -Raw
```
`trivy` output of zero items is conditional on database/time/scan; runner scans **every** dependency image with its strict vulnerability gate. If a scan fails, stop; do not disable the gate.

## Successful result must include
- `http_before`, `http_during`, `http_after`, `http_rejoin`, `application_http_e2e`, `application_before`, `application_after`, `application_rejoin`, `automatic_failover`, `rejoin`, `forced_rls`, `client_reconnection` = `PASS`
- `errors=[]`, `ha=NOT_PROVEN`, `production=BLOCKED`, `production_ready=false`.
- Do not confuse PostgreSQL promotion RTO with HTTP recovery RTO; Phase59 does not yet measure a continuous HTTP availability time-series.

## Important scope limitations
- Runs on **one** Docker host, without multi-host fencing/STONITH. Does not prove true HA, external security controls, durable offsite backups, RPO=0, or production readiness.
- No production certificates, OIDC/MFA, real tenant credentials, or payments. The HTTP fixture only exercises the specific recovered read-only routes. Postgres replication is asynchronous; acknowledged writes may still be lost in a broader failure window.
- Existing TCP sessions are not preserved across a database failover, though previously committed sessions in the database can be revalidated via a **new** connection. A transaction interrupted mid-write is not guaranteed to complete or be exactly-once; safe retry design remains future work.
- App does not expose host ports, so browser access from Windows is intentionally disabled.
- During failover, HTTP readiness must return a bounded status (`200` or `503`), not a promise that every application request remains available. The backend's behavior for mid-request DB failure is not established here.

## Recovery
Keep `ProofLayer_Phase59_Candidate_2026-11-12.zip`, the SHA256 text and the **actual** `phase59-decision.json` generated on Windows outside the conversation. If a step fails, send the relevant terminal output and JSON; patch a new Fix1 instead of asserting that Phase59 passed.
