# Phase 61 — Transaction Outcome Reconciliation & Failure Injection

**Status:** CANDIDATE (Python structural tests only until operator runs Docker). **PRODUCTION: BLOCKED. HA: NOT_PROVEN.**

Scope: separate disposable-only HTTPS endpoint `/__phase61_lab/write`, with real ProofLayer PostgreSQL session authentication, per-tenant forced RLS, a unique `(tenant_id, request_key)`, controlled pre-commit rollback and post-commit lost HTTP response. No changes to production contract write routes. After recovery, GET status by tenant and request key, then same-key replay. No cross-tenant access.

The before-commit injection explicitly rolls back; after-commit injection commits before disconnecting HTTP without acknowledgement. The lost response test is a deliberate injection, **not** a claim that actual in-flight failover is proven. The during-failover attempt may be of unknown outcome; status must be reconciled after promotion before replay. The test pre-verifies two committed rows on the standby prior to the SIGKILL. This does NOT establish RPO=0 or exactly-once side effects.

Prerequisites: Windows PowerShell, Python, Docker Desktop Linux containers, Trivy and local previously scanned images from Phase60 (`prooflayer-phase60-http:lab-v1`, `prooflayer-phase58-client:lab-v1`, `prooflayer-phase57-proxy:patched-v3`, `prooflayer-patroni:patched-v2`, `prooflayer-etcd:patched-v2`). Run only against unique disposable project resources. Avoid production secrets.

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase61_http.py" -v
docker build --pull=false --progress=plain -f milestones/phase61/Dockerfile.http -t prooflayer-phase61-http:lab-v1 .
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN prooflayer-phase61-http:lab-v1
python scripts/run-phase61-http.py rehearse --ack-disposable --ack-security-scan --ack-kill-lab-primary --ack-delete-lab-volumes --scan-images
Get-Content "milestones/phase61/local-reports/phase61-decision.json" -Raw
```

Successful Phase61 fields: `phase61_before`, `phase61_during`, `phase61_after`, `phase61_rejoin`, `automatic_failover`, and previous phase flags all PASS, `errors=[]`. `HA=NOT_PROVEN`, `PRODUCTION=BLOCKED` remain mandatory. Docker is not available in the artifact authoring environment; no runtime success is asserted.

## Fix1 — Docker import collision (2026-11-12)

Resolved the circular import between the Phase60 and Phase61 files both named `http_lab.py`. Phase61 now loads Phase60 with an explicit file location and a distinct module identifier. Docker build import-smoke also loads Phase61 with its own distinct module identifier. Regression unit test added. **Docker integration outcome remains unverified until operator reruns build and rehearsal.**
