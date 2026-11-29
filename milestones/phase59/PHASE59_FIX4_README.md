# ProofLayer Phase 59 Fix4 — 2026-11-12

## Verified cause in source
The HTTP service in `milestones/phase59/compose.yml` passed `P58_APP_PASSWORD` into
its container. The actual HTTP application in `milestones/phase59/http_lab.py` requires
`PHASE58_APP_PASSWORD`. This mismatch prevented the HTTP server from starting.
The observed Docker Compose code 137 on `http_probe_before` alone is not
proof of an OOM: the Phase59 Fix3 bootstrap container exited successfully
with `oom_killed=false`. Fix4 checks HTTP service container status separately.

## Changes
- `milestones/phase59/compose.yml`: pass `PHASE58_APP_PASSWORD` to `apphttp`, matching the Phase58 app role.
- `scripts/run-phase59-http.py`: check `http_service_health` before first probe; record
  `http_service_diagnostics` with Docker status, exit code and OOM flag.
- `tests/test_phase59_http.py`: regression test for password environment mapping
  and startup diagnostics.

## Local verification (not a Docker runtime claim)
- `PYTHONPATH=src python -m unittest discover -s tests -p test_phase59_http.py -v` — 13 PASS.
- `PYTHONPATH=src python -m unittest discover -s tests -p test_phase58_application.py -q` — 10 PASS.

## Windows PowerShell (inside `ProofLayer_Phase59`)
```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p test_phase59_http.py -v
python scripts/run-phase59-http.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-kill-lab-primary `
  --ack-delete-lab-volumes `
  --scan-images
Get-Content "milestones/phase59/local-reports/phase59-decision.json" -Raw
```

Do not run against any non-disposable host or data. Only uniquely named isolated
Docker Compose resources are intended. The operator must confirm isolation.
Docker images previously built and scanned for Fix1/Fix3 may be reused: only
Compose environment mapping and Python runner/tests changed in Fix4.

**PRODUCTION: BLOCKED**; **HA: NOT_PROVEN**. Do not claim Phase59 PASS until
real Windows Docker rehearsal emits application_http_e2e=PASS with no errors.
