# Phase 71 Fix1 — Windows Docker probe dependencies and UTF-8

This full project archive preserves earlier phases. In `ProofLayer_Phase71` PowerShell:

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase71_consensus.py" -v
docker image inspect prooflayer-phase58-client:lab-v1
python scripts/run-phase71-consensus.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-stop-lab-etcd-majority `
  --ack-delete-lab-volumes `
  --scan-images
Get-Content "phase71/local-reports/phase71-decision.json" -Raw
```

Three etcd containers are scoped to the disposable unique Compose project and its network/volumes. No real fencing. No production authorization. A missing image or failed Trivy scan must block the rehearsal.

`HA: NOT_PROVEN` and `PRODUCTION: BLOCKED` even if this experiment succeeds.
