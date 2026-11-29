# Phase 90 — Controlled follower restart and scoped KV persistence

## Scope and limitations

Uses the *existing* Phase87 disposable lab (three etcd containers on a **single Docker Desktop host**) after Phase89 completed successfully. Do not create new labs, delete volumes, change cluster membership, promote PostgreSQL, or claim production HA/RTO/RPO.

**Real `run` creates and RETAINS one unique synthetic test key** under `/prooflayer/disposable/phase90/`, stops **one non-leader** container, reads synthetic key from the surviving pair, starts the **same original** container, and verifies the value and member identities from all three. Test results are written to a unique JSON report; there is no deletion or overwrite of reports. Real trial is disruptive and can fail to restore if Docker or PowerShell dies; do not run on a shared/production cluster.

## Commands from extracted `ProofLayer_Phase90` in PowerShell

```powershell
$env:PYTHONPATH='.'
python -m unittest discover -s tests -p 'test_phase90_integrity.py' -v
python scripts/run-phase90-integrity.py validate
python scripts/run-phase90-integrity.py rehearse --ack-disposable
Get-Content phase90/local-reports/phase90-decision.json -Raw
```

## Existing lab (same directory retained since Phase87)

```powershell
$ExistingLab='%USERPROFILE%\Desktop\New folder113\ProofLayer_Phase87_Candidate_2026-11-14\ProofLayer_Phase87\phase87-disposable-lab'
python scripts/run-phase87-lab.py verify --lab-dir $ExistingLab
python scripts/run-phase90-integrity.py dry-run --lab-dir $ExistingLab --target etcd-a
```

Before real trial, ensure the three old etcd containers are healthy; choose a **follower**. Node `etcd-a` was a follower previously but leadership may change; the tool validates again at runtime. Do not run while anyone else tests the cluster.

### Optional, disruptive live test after review and explicit approval

```powershell
$Report=Join-Path (Get-Location) 'phase90-live-report.json'
python scripts/run-phase90-integrity.py run --lab-dir $ExistingLab --target etcd-a --report $Report --recovery-wait-seconds 75 --ack-disposable --ack-scoped-kv-write --ack-single-follower-restart
Get-Content $Report -Raw
python scripts/run-phase90-integrity.py inspect-key --lab-dir $ExistingLab --report $Report --ack-disposable
```

The tool will not overwrite `phase90-live-report.json`; use a new filename for another trial. If an interrupted trial leaves a follower stopped, use the **existing** Phase88 recover command *after checking the stopped target and both remaining members*. Never use `docker compose down -v`. An interrupted report and retained key require manual review; do not delete blindly.

**HA: NOT_PROVEN · RPO: NOT_PROVEN · RTO: NOT_PROVEN · PRODUCTION: BLOCKED**.
