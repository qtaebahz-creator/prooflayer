# Phase 57 Fix 1 — 2026-11-12

## Reproduced evidence

- Python 12/12 passed on operator Windows.
- Trivy image prooflayer-phase57-proxy:patched-v1: 0 HIGH/CRITICAL/UNKNOWN.
- Lab passed through pre-failover replication/marker/Forced RLS.
- Failed in post-promotion proxy SQL check; insufficient diagnostics in original runner.

## Changes

- TCP relay no longer discards server response after client-to-server EOF; half-close independent.
- Post-failover proxy timeout includes latest safe error and Patroni roles for diagnosis.
- Verify the old primary stopped BEFORE restart; after it rejoins require exactly one primary and one replica.
- Proxy image retagged as prooflayer-phase57-proxy:patched-v2 to force rebuild.
- Added three regression tests, including socket-level half-close behavior.

## Run — PowerShell from ProofLayer_Phase57

```
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p test_phase57_recovery.py -v
docker build --progress=plain -f milestones/phase57/Dockerfile.proxy -t prooflayer-phase57-proxy:patched-v2 .
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN --format table prooflayer-phase57-proxy:patched-v2
python scripts/run-phase57-recovery.py rehearse --ack-disposable --ack-security-scan --ack-kill-lab-primary --ack-delete-lab-volumes --scan-images
Get-Content 'milestones/phase57/local-reports/phase57-decision.json' -Raw
```

Only experimental test scope. No live Docker run from author environment. Production remains BLOCKED.
