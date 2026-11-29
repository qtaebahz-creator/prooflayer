# ProofLayer Phase 40 — Isolated disaster recovery rehearsal

Research/staging ONLY. PRODUCTION BLOCKED. This **does not** measure a real production RPO/RTO or simulate loss of a PostgreSQL host.

## Scope

- A random disposable Docker Compose project with PostgreSQL **tmpfs**, unique credentials, internal network, loopback-only 127.0.0.1:18443 TLS, and zero published PostgreSQL ports.
- Phase40 pinned Nginx image scan, image ID check, live nginx configuration check.
- Stop/start **only** temporary `proxy` and `backend` services; verify tenant A session and contract survived, measure restoration time.
- `pg_dump -Fc` into a temporary **host-side** file, SHA-256 integrity verification and corruption rejection.
- Independently restore into `prooflayer_phase32_rehearsal`, verify tenant rows, sessions and enforced RLS; **drop only that scratch database**, check it is gone, then re-create and restore from temporary host copy. **The live disposable `prooflayer_phase21_disposable` DB is never dropped**.
- Timing observations are informational; `production_rpo_rto` remains NOT_ESTABLISHED.
- All fixture containers/networks and backup files deleted in `finally`/temporary-directory cleanup.

## Windows PowerShell from ProofLayer_Phase40

```powershell
$env:PYTHONPATH='src'
python -m unittest discover -s tests -q

docker pull nginx:stable-alpine
$rawRef = docker image inspect nginx:stable-alpine --format '{{index .RepoDigests 0}}'
if ($rawRef -notmatch '^(?:docker.io/library/)?nginx(?::stable-alpine)?@sha256:([0-9a-f]{64})$') { throw "Bad digest: $rawRef" }
$baseRef = "nginx:stable-alpine@sha256:$($Matches[1])"
docker build --no-cache --build-arg "NGINX_BASE_REF=$baseRef" -f milestones/phase40/Dockerfile.nginx-candidate -t prooflayer-phase40-nginx:test .

python scripts/run-phase40-disposable.py --ack-disposable --ack-local-scan
```

Expected gates: `PASS PHASE40_PINNED_BASE_AND_TRIVY`, `PASS PHASE40_IMAGE_IDENTITY`, `PASS PHASE40_CONTAINERS_RECOVERED`, `PASS PHASE40_OFF_CONTAINER_ARCHIVE_AND_INTEGRITY`, `PASS PHASE40_SCRATCH_DB_DESTROY_RESTORE_RLS`, `PHASE40_SCAN: PASS`, `PHASE40_RUNTIME: PASS`, `PRODUCTION: BLOCKED`.

Report: `milestones/phase40/local-reports/phase40-decision.json`.

**Caveats:** disposable test database only; no real disaster, no backup encryption, no offsite retention or immutable backups, no external key management, and no verified production RPO/RTO/SLO. Never point this runner to production Compose infrastructure.
