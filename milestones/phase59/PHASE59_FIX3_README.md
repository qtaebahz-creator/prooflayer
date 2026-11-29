# Phase 59 Fix3 — diagnostic handover (2026-11-12)

Status: **candidate only**. Docker runtime failover and HTTPS E2E are NOT yet verified. PRODUCTION: BLOCKED.

## Observed Windows evidence
- Phase59 Fix2: 11/11 unit tests; prior Phase59 Docker build and scoped Trivy scan succeeded.
- `rehearse` stopped after `PASS PHASE58_ACTUAL_REPOSITORY_WORKLOAD_BEFORE_FAILOVER` with exit code 137, without `bootstrap_diagnostics` in the report. This does not prove an OOM kill or confirm which command failed.

## Fix3 changes
- Dispatched one-off HTTP bootstrap as a uniquely named **detached** disposable container (`docker compose run -d`) and used `docker wait` to read its actual exit code.
- Recorded `bootstrap_diagnostics` from `docker inspect` before removing the uniquely named temporary container; its `OOMKilled` field is reported, not presumed.
- Added `failed_stage` to report failures at an identified execution stage.
- Added regression test; 12/12 Phase59 and 10/10 Phase58 static/unit tests passed in preparation environment.
- Existing lab isolation, mandatory vulnerability scans, intentional primary SIGKILL and explicit acknowledgments retained. No production-readiness claim.

## Windows commands (from repository root)
```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase59_http.py" -v
# Reuse locally built prooflayer-phase59-http:lab-v1 from Fix1/2.
# If image missing, rebuild with: docker build --pull=false -f milestones/phase59/Dockerfile.http -t prooflayer-phase59-http:lab-v1 .
python scripts/run-phase59-http.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-kill-lab-primary `
  --ack-delete-lab-volumes `
  --scan-images
Get-Content "milestones/phase59/local-reports/phase59-decision.json" -Raw
```

CAUTION: the rehearsal intentionally kills the primary of an **isolated disposable** Compose cluster, then cleans its own lab volumes. Do not point it to production or reuse persistent project names/volumes. Do not run docker-wide prune commands.

If failure repeats, provide `failed_stage`, `bootstrap_diagnostics`, and errors. Since the compose project is removed on completion, capture host-level Docker Desktop memory/events separately if OOM is suspected.
