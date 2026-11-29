# ProofLayer Phase 75 — Start Here (Windows)

**Candidate, disposable single-Docker-host lab ONLY.** This does not prove multi-host HA, RPO, external fencing, or production readiness.

Prerequisites: Python 3.14 or compatible Python with `cryptography`, Docker Desktop Linux containers, lab images `prooflayer-etcd:patched-v2` and `prooflayer-phase58-client:lab-v1`, and `trivy` in PATH. The runner refuses unacknowledged destructive operations. It scans images and deletes only its uniquely named Compose project's volumes. Do **not** run against production or replace the image references with unverified images.

From the extracted `ProofLayer_Phase75` directory:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase75_matrix.py" -v
python scripts/run-phase75-matrix.py validate
python scripts/run-phase75-matrix.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-stop-lab-etcd-majority `
  --ack-delete-lab-volumes
Get-Content "milestones/phase75/local-reports/phase75-decision.json" -Raw
```

Expected if the runtime exercise passes:

```text
PASS PHASE75_BEFORE_SECURITY_LAB
PASS PHASE75_TRANSPORT_FAULT_MATRIX
PASS PHASE75_MULTI_PROCESS_STRESS
PASS PHASE75_DURING_SECURITY_LAB
PASS PHASE75_AFTER_SECURITY_LAB
PHASE75_FAULT_MATRIX_LAB: PASS
PHASE75_HA: NOT_PROVEN
PRODUCTION: BLOCKED
```

Inspect `matrix.pre`, `matrix.post`, `matrix.delay`, `matrix.stress` and the `during`/`after` fields. **PRE** closes a TLS/TCP connection before forwarding the transaction to etcd; a linearizable read confirms no consume in THIS controlled case. **POST** forwards, observes etcd's CAS success and closes the downstream connection before the response can be received. **DELAY** waits 3 seconds after observing commit, while client timeout is 0.7 seconds, then closes. Both POST and DELAY reconcile via a separate direct etcd connection and must reject replay. **STRESS** submits 8 simultaneous clients in separate Python worker processes to the same etcd keyspace, requiring exactly one accept and seven replay blocks. All steps run with mTLS and etcd RBAC on one host.

The fault proxy is **not** a trusted independent fencing authority, and its in-memory report is not a signed externally anchored attestation. Transport interruption differs from IP-level packet loss. The experiment does not perform live fencing, real PostgreSQL promotion, or guarantee RPO. Any failure means Phase 75 remains candidate/blocked. Cleanup removes the lab's own volumes and temporary certs.
