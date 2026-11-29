# ProofLayer Phase 61 Fix2 — probe import collision repair

## Observed Windows failure

`phase61_before` failed after the HTTP bootstrap with `AttributeError: module 'http_probe' has no attribute 'COOKIEFILE'`. The Phase61 probe imported the Phase60 probe under a shared basename. The Phase60 probe in turn imported `http_probe` for the Phase59 cookie file, but Python resolved that name to the wrong module.

## Fix

- `milestones/phase61/http_probe.py` reads `/tmp/phase59-cookies.json` directly, which is written by the original Phase59 HTTPS login probe; no ambiguous `http_probe` imports.
- New functional regression verifies JSON tenant cookie read through the Phase61 module.
- Docker image build smoke imports the Phase61 HTTP handler and probe under separate module names.
- No changes to production APIs, persistence, HA topology, deployment keys, or historical stage results.

## Verify in Windows PowerShell (disposable lab only)

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase61_http.py' -v
docker build --pull=false --progress=plain -f milestones/phase61/Dockerfile.http -t prooflayer-phase61-http:lab-v1 .
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN prooflayer-phase61-http:lab-v1
python scripts/run-phase61-http.py rehearse --ack-disposable --ack-security-scan --ack-kill-lab-primary --ack-delete-lab-volumes --scan-images
Get-Content 'milestones/phase61/local-reports/phase61-decision.json' -Raw
```

Do **not** run the rehearsal against production data or volumes. `PRODUCTION: BLOCKED`, `HA: NOT_PROVEN`. The scenario has not been executed in Docker as part of this Fix2 packaging.
