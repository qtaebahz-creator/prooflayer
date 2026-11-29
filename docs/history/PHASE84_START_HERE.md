# ProofLayer Phase 84 — controlled cross-host baseline (read-only)

**Scope**: Phase 84 performs offline preflight and can *assess* three signed, operator-collected endpoint observations. It DOES NOT deploy etcd, start/stop nodes, demonstrate independent physical hosts, verify actual key-pin provenance, prove HA/RTO/RPO, authorize promotion or perform fencing.

## Windows — do this now

Open PowerShell in `ProofLayer_Phase84`:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase84_baseline.py" -v
python scripts/run-phase84-baseline.py validate
python scripts/run-phase84-baseline.py rehearse --ack-disposable
Get-Content "phase84/local-reports/phase84-decision.json" -Raw
```

`rehearse` generates **only synthetic** signed receipts and verifies negative cases. It does not require Docker or any existing servers.

## Later, only with an explicitly approved isolated three-host lab

Do not run this on a live production cluster. For each real Linux host, inspect host readiness using Phase 83's documented `inspect-host` command and independently establish authentic signer public-key fingerprints via a trusted channel. For a pre-existing lab etcd cluster, use Phase 80's `collect` command **separately on each host** to collect three signed read-only observations, one from each respective private endpoint. It requires correct mTLS client credentials, an Ed25519 signing key on each host, and `--ack-readonly-remote-observation`.

Transfer only the three receipt JSON files and a topology + operator verified pin map to a trusted verifier; never copy private signing keys. After auditing the pin provenance, run:

```powershell
python scripts/run-phase84-baseline.py assess-live `
  --topology "C:\lab84\topology.json" `
  --pins "C:\lab84\pins.json" `
  --receipt "C:\lab84\etcd-a.receipt.json" `
  --receipt "C:\lab84\etcd-b.receipt.json" `
  --receipt "C:\lab84\etcd-c.receipt.json" `
  --ack-existing-disposable-cluster
```

`assess-live` is **offline-only**; it checks signatures, configured IPs, membership and time coherence, not live network connectivity. Successful signed receipt reconciliation is *not* host attestation or HA proof, and cannot verify that the signer keys were obtained through an independent channel.

Further real tests (fault injection, reboots, partition or fencing) are entirely outside Phase 84 and require separate explicit approvals. The project remains `PRODUCTION: BLOCKED`, `HA: NOT_PROVEN`, `RTO: NOT_PROVEN`, `RPO: NOT_PROVEN`.
