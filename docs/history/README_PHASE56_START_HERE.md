# ProofLayer Phase 56 — Patroni PostgreSQL Auto-Failover Integration (LAB)

**Base:** Phase55_Fix3, operator-verified 16/16 unit tests, 7/7 live Docker gates, etcd 3.6.16 `prooflayer-etcd:patched-v2` with image ID `sha256:cc114d435d1909a5c17503345718b023031fd6bd8c876d6d3b4f3ca7cfcfb55d`.

## Scope

A disposable two-PostgreSQL / three-etcd laboratory, managed with Patroni 4.1.5, exercises automatic primary promotion after SIGKILL, verifies pre-replicated synthetic marker, a writable new primary, and forced tenant RLS. Strict Trivy checks run *before* Docker Compose launches any lab nodes. **No production DB, external host ports, preexisting networks or PGDATA.** All lab resources are named with a random unique Compose project and removed with `down -v`.

**No assurance of production HA:** single Docker host, HTTP etcd DCS, no independent fencing or client router, no independent host partition testing, no standby rejoin/failback testing. Async replication means no guaranteed RPO=0. The RTO drill is only SIGKILL-to-writable-standby, not application failover or recovery SLA. **PRODUCTION: BLOCKED.**

## Windows PowerShell — from extracted `ProofLayer_Phase56` directory

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase56_patroni.py' -v

# Ensure the two previously validated local images exist:
docker image inspect prooflayer-etcd:patched-v2 --format '{{.Id}}'
docker image inspect prooflayer-phase32-postgres:patched-v2 --format '{{.Id}}'

# Build an isolated Patroni image FROM previously patched PostgreSQL image:
docker build --progress=plain -f phase56/Dockerfile.patroni -t prooflayer-patroni:patched-v1 .

# Required security gates; both must have ZERO HIGH / CRITICAL / UNKNOWN:
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN --format table prooflayer-patroni:patched-v1
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN --format table prooflayer-etcd:patched-v2

# Execute only after reviewing the deliberately destructive DISPOSABLE lab actions:
python scripts/run-phase56-patroni.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-kill-lab-primary `
  --ack-delete-lab-volumes `
  --scan-images

Get-Content 'phase56/local-reports/phase56-decision.json' -Raw
```

If Trivy reports any forbidden severity (even UNKNOWN), stop and patch the **Patroni image**; do not bypass the scanner. This package does *not* claim the custom Python dependency image has already been scanned. It has **not** been Docker-tested here; run it on your Windows Docker Desktop and share any errors for repair.

## Expected PASS (only after live rehearsal)

- `PASS PHASE56_MANDATORY_TRIVY_GATES`
- `PASS PHASE56_REAL_ETCD3_QUORUM`
- `PASS PHASE56_PATRONI_PRIMARY_AND_REPLICA`
- `PASS PHASE56_STREAMING_REPLICATION`
- `PASS PHASE56_PREVERIFIED_MARKER_AND_FORCED_RLS`
- `PASS PHASE56_AUTOMATIC_FAILOVER_AND_WRITABLE_STANDBY`
- `PASS PHASE56_POST_PROMOTION_FORCED_RLS_AND_MARKER`
- `PASS PHASE56_OLD_PRIMARY_STOPPED`
- `PHASE56_HA: NOT_PROVEN` / `PRODUCTION: BLOCKED`

If the Patroni image fails Trivy, `phase56-decision.json` records `NOT_RUN` and no Compose resources will be created. Use `docker compose -p <isolated-project> -f phase56/compose.yml ...` only for the ephemeral project written by the runner, never with production data.

## Implementation notes

- PostgreSQL base image from Phase54 has `gosu` and PostgreSQL binaries. The Patroni image adds Python, pinned Patroni and the PostgreSQL driver; it is a *new security boundary* and must pass a separate scan.
- `patroni.yml` has a temporary local `trust` pg_hba entry for the synthetic Unix socket only; never reuse in production. Client network connections require SCRAM, but the localhost bootstrap is deliberately not hardened.
- The script explicitly creates *only* namespaced Compose resources and destroys its temporary volumes. Reports retain no passwords. Docker administrators can see ephemeral environment variables during the lab; protect your workstation.
- Use external network/DCS certificates and independent fencing for multi-host HA, and prove client-side redirection/lag thresholds before production.

## Sources

- https://patroni.readthedocs.io/en/latest/ENVIRONMENT.html
- https://patroni.readthedocs.io/en/latest/yaml_configuration.html
- https://github.com/patroni/patroni/blob/master/docker-compose.yml
