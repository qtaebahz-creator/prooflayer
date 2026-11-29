# Phase 59 Fix1 — Docker non-root bytecode permissions

The previous image build failed with Permission denied: /opt/phase59/__pycache__. The inherited image runs as postgres, and the COPY destination is not writable by that user.

Fix: set PYTHONPYCACHEPREFIX=/tmp/phase59-build-pycache for the build-time py_compile and import smoke command only. /tmp is writable to postgres. This does NOT grant root privileges, and retains USER postgres.

The 10 Phase 59 Python tests are static checks; Docker build, Trivy image scan and real HTTPS failover rehearse MUST be executed on Windows before marking Phase 59 PASS.

## Windows PowerShell

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase59_http.py" -v
docker build --pull=false --progress=plain -f milestones/phase59/Dockerfile.http -t prooflayer-phase59-http:lab-v1 .
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN prooflayer-phase59-http:lab-v1
python scripts/run-phase59-http.py rehearse --ack-disposable --ack-security-scan --ack-kill-lab-primary --ack-delete-lab-volumes --scan-images
Get-Content "milestones/phase59/local-reports/phase59-decision.json" -Raw
```

WARNING: rehearse kills disposable PostgreSQL containers and removes disposable lab volumes. Never run against production or reused data. Production remains BLOCKED.
