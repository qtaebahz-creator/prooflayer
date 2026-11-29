# ProofLayer Phase 85 — Real Three-Host Connectivity and Live Quorum Baseline (candidate)

**Scope:** Three *operator-supplied* signed `etcdctl` status/member-list observations PLUS three successful explicitly **linearizable** `get` RPCs. The CLI never starts etcd or Docker, writes to etcd, alters membership, fences hosts, promotes PostgreSQL, or disrupts nodes. The offline Windows exercise uses synthetic fixtures only.

## Run now on Windows PowerShell

Open PowerShell **inside** the `ProofLayer_Phase85` directory after unzipping:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase85_live.py" -v
python scripts/run-phase85-live.py validate
python scripts/run-phase85-live.py rehearse --ack-disposable
Get-Content "milestones/phase85/local-reports/phase85-decision.json" -Raw
```

Expected: `Ran 41 tests ... OK` and:

```
PASS PHASE85_THREE_ENDPOINT_TOPOLOGY_PREFLIGHT
PASS PHASE85_SYNTHETIC_SIGNED_LINEARIZABLE_READ_WITNESSES
PASS PHASE85_NEGATIVE_EVIDENCE_GATES
PHASE85_LIVE_BASELINE: PASS
PHASE85_HA: NOT_PROVEN
PRODUCTION: BLOCKED
```

The `rehearse` command does **not** connect to any external service. It creates 3 synthetic signed observations and rejects 5 invalid variants. In particular it does NOT establish any cross-host mTLS, cross-host quorum, or independent failure domain.

## Optional later — actual EXISTING, dedicated disposable three-host etcd cluster

**Do not use these commands yet unless you have three separate, approved Linux hosts with an existing, healthy, dedicated disposable etcd cluster.** These commands only query, not deploy; nevertheless do not direct them at production and do not copy certificates/private keys to this conversation. Requirements:

- Explicit authorization from all host owners and a reviewed topology matching actual *private* endpoint IPs; `milestones/phase80/topology.example.json` contains **non-operational sample addresses**.
- `etcdctl` 3.x installed on each observation host or approved machine, existing trusted CA, least-privileged observer **client** cert+key, separate Ed25519 signing PEM private key for each collector. Do not reuse server keys. Check certificate SAN and verify signing-key SHA-256 pins by an out-of-band trusted channel; accepting a supplied pins file does not prove its origin.
- Three independent **failure domains cannot be inferred** from different IPs, process IDs, Docker containers, signed receipts or rack labels. A read-only baseline does not demonstrate failover or quorums under faults.
- Use a **single fresh common challenge** for all three observations. This challenge is echoed in each signed witness. On PowerShell generate it locally using `$challenge = [guid]::NewGuid().ToString("N")`; do not paste keys into chat.

For each host, after verifying files and real endpoint addresses, collect **once**, one receipt per host. Example shown for A only (replace all placeholders with real approved paths and private addresses):

```bash
export PYTHONPATH=.
python scripts/run-phase85-live.py collect-live \
  --topology /secure/real-topology.json \
  --host etcd-a --endpoint https://10.78.0.11:2379 \
  --deployment phase85lab \
  --ca /secure/ca.crt --cert /secure/observer.crt --key /secure/observer.key \
  --signing-key /secure/observer-a-ed25519.pem \
  --challenge YOUR_SHARED_32_HEX_CHALLENGE \
  --output /secure/receipts/etcd-a.json \
  --ack-existing-disposable-etcd
```

Repeat for etcd-b and etcd-c with the respective verified endpoint and separate private signing key. `collect-live` uses **three** read-only commands: `endpoint status`, `member list`, and a linearizable `get --consistency=l /prooflayer/phase85/readiness-readonly`. It does not store the returned KV values. Its report is **signed** but not a remote attestation of physical host identity.

After collecting exactly three receipt files, make a **read-only** assessment with three pretrusted Ed25519 public key pins:

```bash
python scripts/run-phase85-live.py assess-live \
  --topology /secure/real-topology.json --pins /secure/operator-pins.json \
  --challenge YOUR_SHARED_32_HEX_CHALLENGE \
  --receipt /secure/receipts/etcd-a.json \
  --receipt /secure/receipts/etcd-b.json \
  --receipt /secure/receipts/etcd-c.json \
  --output /secure/reports/phase85-live.json \
  --ack-existing-disposable-etcd
```

A `PASS` proves the three signed **reported** endpoint status/member-list views and three signed successful linearizable read observations are mutually consistent, within a time window, and bound to the operator-provided pins and challenge. It is **not** independent proof of three physical hosts, hardware ownership, fault-domain diversity, cross-host network topology or HA/RTO/RPO. A genuinely independent cross-host lab proof requires audited host inventory and controlled separate tests.

**Always:** `HA: NOT_PROVEN`, `RTO/RPO: NOT_PROVEN`, `PRODUCTION: BLOCKED`, `FENCING: NOT_EXECUTED`, `PROMOTION: NOT_AUTHORIZED`.
