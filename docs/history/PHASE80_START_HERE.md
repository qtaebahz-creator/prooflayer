# ProofLayer Phase 80 — Three-Host etcd Deployment Preflight & Quorum Evidence

**This phase does NOT deploy etcd, execute Fencing, promote PostgreSQL, or prove multi-host HA.**

The `validate` and `rehearse` actions are offline. The latter creates **synthetic signed fixtures** in memory and is not a real etcd rehearsal. A separate `collect` action can execute two **read-only** etcdctl queries against a pre-existing authorized TLS endpoint. `assess` verifies three short-lived signed observations against **pins obtained independently by the operator**, but neither signatures nor source IP claims establish physical host independence.

## Windows local tests

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase80_quorum.py" -v
python scripts/run-phase80-quorum.py validate
python scripts/run-phase80-quorum.py rehearse --ack-disposable
Get-Content "phase80/local-reports/phase80-decision.json" -Raw
```

## Real three-host observation — optional, only when three independent hosts already exist

Do not run this procedure against an uncontrolled or production etcd cluster without authorization. Deploy the three-member etcd cluster separately following an approved runbook, with individual peer/client mTLS identities and a third fault domain. **Phase 80 never provisions or changes cluster membership.** Prepare `topology.json` with actual private numeric IPs and three different fault domains. Obtain each Ed25519 public-key SHA-256 pin **out of band** and create `pins.json` with entries for all three host IDs (example: `phase80/pins.example.json`). Do not use the sample IP addresses on a real network.

On **each host**, provision an existing Ed25519 private signing key and its own etcdctl TLS client certificates. Do **not** copy private keys among hosts. Collect a read-only receipt locally (example for host-a; replace values and paths):

```powershell
$env:PYTHONPATH = "."
python scripts/run-phase80-quorum.py collect `
  --ack-readonly-remote-observation `
  --topology topology.json `
  --host etcd-a --deployment lab80 `
  --endpoint https://10.78.0.11:2379 `
  --ca C:\secure\ca.pem --cert C:\secure\client-a.pem --key C:\secure\client-a.key `
  --signing-key C:\secure\signer-a.pem --output evidence-a.json
```

Repeat for hosts b and c, then transfer **only signed JSON receipts** to a verifier. Do not transfer signing or TLS private keys. Verify (example):

```powershell
python scripts/run-phase80-quorum.py assess `
  --topology topology.json --pins pins.json `
  --receipt evidence-a.json --receipt evidence-b.json --receipt evidence-c.json
```

This checks matching member lists, cluster IDs, leader IDs, distinct member IDs, endpoints, trusted signer pins, and receipt timestamps. It does not test actual peer traffic, quorum survivability under loss, independent hardware/VM failure domains, external fencing, HA, RTO or RPO. Even a successful `assess` reports `live_quorum_proven: false`, because a consistent set of status snapshots alone is insufficient to prove a safe failover under faults.

**Security:** `collect` uses argv-only `etcdctl -w json endpoint status` and `member list`; no `endpoint health` (may submit a consensus proposal), no `put`, no membership mutation, no Docker destructive actions. All network activity is opt-in. `assess` is offline. Real-world host attestation and authenticated out-of-band pin provenance are out of scope.

**Next:** Phase 81 — Real Cross-Host Quorum Trial & Fault Domain Verification (requires real separately controlled hosts and explicit maintenance approval).
