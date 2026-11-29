# ProofLayer Phase 81 — Signed Staged Quorum Observations

## Scope and safety

Phase 81 **does not** install etcd, create independent VMs, stop an etcd member, block traffic, perform fencing, promote PostgreSQL, or prove HA/RTO/RPO. The default `validate` and `rehearse` commands run *offline only*. The optional `collect-stage` command **only reads** three existing etcd endpoints with `etcdctl endpoint status` and a linearizable `etcdctl get` operation on a harmless dedicated key; it does not perform a write. All real service disruptions, if any, must be arranged separately by the authorized operator in an **isolated disposable environment**. Do not run staged failure tests against production, and do not expose the cluster on public networks.

### Windows PowerShell — offline check

Open PowerShell inside `ProofLayer_Phase81`:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase81_quorum.py" -v
python scripts/run-phase81-quorum.py validate
python scripts/run-phase81-quorum.py rehearse --ack-disposable
Get-Content "phase81/local-reports/phase81-decision.json" -Raw
```

Expected: `Ran 44 tests ... OK`, `PHASE81_QUORUM_TRIAL: PASS`, `PHASE81_HA: NOT_PROVEN`, `PRODUCTION: BLOCKED`.

The rehearsal creates **synthetic signed fixtures** with 12 receipts, not etcd traffic. Their staged patterns are baseline (3 responding, 3 linearizable read successes), one member unavailable (2/2), two unavailable (1 responding, 0 linearizable reads), and restoration (3/3). Signed agreement only means the observed reports agree; it does NOT establish why endpoints failed, independent fault domains, or physical host identity.

### Optional live collection — requires existing separately managed three-host etcd

Preconditions:

- There are **three existing lab etcd voting members** at private IPs, on separately administered test hosts. Provisioning and disruptions are **out of scope** of this package.
- An authorized operator independently verifies each observer's Ed25519 public-key SHA-256 pin out of band. The program never vouches for pin provenance.
- A CA file and least-privileged etcd mTLS client cert/key are already provisioned on each observer. The identity must be able to run endpoint status and read `/prooflayer/phase81/readonly-probe`; it does not need write, member-change, or administrative privileges.
- The `phase80/topology.example.json` addresses are **illustrative** (`10.78.0.11` etc.); replace the file with a trusted real lab topology; keep three distinct private IPs and peer SANs.
- Use the *same* fresh random `--run-id` and 64-character lowercase hex `--challenge` for all twelve captures. Keep the stages time-ordered and finish within 30 minutes for receipt freshness (the verifier uses a 30-minute window). Clock synchronization is necessary.

The optional `collect-stage` runs the same **read-only command** from each of three observers for every stage, yielding 12 separate signed JSON receipts. It accepts only fail-closed observed patterns; `etcdctl` timeout/transport failures **cannot prove** the reason for failure or physical node independence. Authentication/TLS/permissions failures reject evidence rather than masquerading as lost quorum.

Example *template* for one stage and one observer, from the appropriate observer machine; replace all placeholders locally. **Do not upload private keys, signed bearer credentials, or environment secrets to chat**:

```powershell
python scripts/run-phase81-quorum.py collect-stage `
  --stage baseline --observer etcd-a `
  --run-id phase81lab20261114abc `
  --challenge <64-lowercase-hex-challenge> `
  --topology C:\lab\topology.json `
  --ca C:\lab\tls\ca.crt --cert C:\lab\tls\client.crt --key C:\lab\tls\client.key `
  --signing-key C:\lab\identity\etcd-a-ed25519.pem `
  --output C:\lab\evidence\baseline-etcd-a.json `
  --ack-readonly-remote-observation
```

Capture the other two observers (`etcd-b`, `etcd-c`) and the other three stages (`one_member_unreachable`, `two_members_unreachable`, `restored`) **only after deliberately arranging those conditions in a disposable lab using separately approved runbooks**. No member is stopped by Phase 81. Then assess the 12 receipts with independently verified signer pins:

```powershell
python scripts/run-phase81-quorum.py assess-live `
  --topology C:\lab\topology.json `
  --pins C:\lab\trusted-pins.json `
  --receipt C:\lab\evidence\baseline-etcd-a.json `
  --receipt C:\lab\evidence\baseline-etcd-b.json `
  --receipt C:\lab\evidence\baseline-etcd-c.json `
  --receipt C:\lab\evidence\one_member_unreachable-etcd-a.json `
  --receipt C:\lab\evidence\one_member_unreachable-etcd-b.json `
  --receipt C:\lab\evidence\one_member_unreachable-etcd-c.json `
  --receipt C:\lab\evidence\two_members_unreachable-etcd-a.json `
  --receipt C:\lab\evidence\two_members_unreachable-etcd-b.json `
  --receipt C:\lab\evidence\two_members_unreachable-etcd-c.json `
  --receipt C:\lab\evidence\restored-etcd-a.json `
  --receipt C:\lab\evidence\restored-etcd-b.json `
  --receipt C:\lab\evidence\restored-etcd-c.json
```

`trusted-pins.json` format: `{ "etcd-a": "<64 lowercase hex SHA256>", "etcd-b": "...", "etcd-c": "..." }`.

A successful `assess-live` only reports `SIGNED_STAGED_READONLY_OBSERVATIONS_CONSISTENT`; the report still states `actual_independent_hosts_proven: false`, `root_cause_of_failures_proven: false`, `ha: NOT_PROVEN`, `production: BLOCKED`. It is a preflight evidence review, not permission for cluster promotion or fencing. Individual observers may see different conditions during a real partition, causing correct fail-closed rejection.

**Known limitations:** Deliberate fault source and physical isolation are not remotely attested. Read-only status/get operations cannot establish a production HA, RTO, or RPO guarantee. A report with unavailable endpoints cannot distinguish etcd unavailability from routing problems. Observations are ephemeral and can expire before review; re-collect rather than disable freshness.
