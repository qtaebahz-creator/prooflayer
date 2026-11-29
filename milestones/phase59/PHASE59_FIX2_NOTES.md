# Phase 59 Fix2 — SIGKILL 137 diagnostics (2026-11-12)

## Verified observation on Windows

Phase59 Fix1: 10/10 Python tests passed, HTTP image built and Trivy reported zero HIGH/CRITICAL/UNKNOWN findings. The runtime rehearsal stopped immediately after Phase58 repository-before PASS with Docker Compose exit code 137 when running the one-off Phase59 bootstrap. HTTP requests and automatic failover did NOT run.

## Fix2 change

The bootstrap is launched with a uniquely scoped temporary container name and without `--rm` until its state can be inspected. If the command fails, `docker inspect` records `ExitCode`, `OOMKilled`, state, and error in `milestones/phase59/local-reports/phase59-decision.json`. The temporary bootstrap container is then removed by name. On an OOMKilled=true result the operator should review Docker Desktop memory limits; `137` alone is NOT proof of OOM. No safety flags are bypassed and production remains blocked.

## Run

From root in Windows PowerShell:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase59_http.py' -v
python scripts/run-phase59-http.py rehearse --ack-disposable --ack-security-scan --ack-kill-lab-primary --ack-delete-lab-volumes --scan-images
Get-Content 'milestones/phase59/local-reports/phase59-decision.json' -Raw
```

The existing HTTP image can be reused without rebuilding because its content has not changed. Run only against disposable Docker resources.
