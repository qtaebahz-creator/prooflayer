# ProofLayer Phase 78 — Real Cross-Host mTLS Readiness & Three-Member Quorum Preparation

**Scope:** topology preflight + read-only mTLS socket protocol + local loopback rehearsal. This archive **does not** deploy etcd across real hosts, perform fencing or authorize promotion. No public ports are opened during `rehearse`.

## Windows PowerShell (run from `ProofLayer_Phase78`)

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase78_crosshost.py" -v
python scripts/run-phase78-crosshost.py validate
python scripts/run-phase78-crosshost.py rehearse --ack-disposable
Get-Content "milestones/phase78/local-reports/phase78-decision.json" -Raw
```

Expected 30 passing Phase 78 tests, plus `PASS PHASE78_THREE_MEMBER_TOPOLOGY_PREFLIGHT`, `PASS PHASE78_REAL_LOOPBACK_MTLS_HANDSHAKE`, `PASS PHASE78_BIDIRECTIONAL_CERTIFICATE_PINS`, `PHASE78_CROSS_HOST_READINESS_LAB: PASS`, `PHASE78_HA: NOT_PROVEN`, `PRODUCTION: BLOCKED`.

The test TLS certificates and keys exist only in a temporary local directory and are deleted at the end of the trial. It confirms a real bidirectional mTLS TCP connection **on loopback**, NOT across physical/virtual host boundaries.

## Optional — read-only mTLS test between TWO actual hosts

Only perform this with administrator approval and a dedicated lab network. Phase 78 does **not** generate usable host certificates for this test. Provision independently issued server/client leaf certificate/key pairs from a trusted lab CA, with `serverAuth` or `clientAuth` EKU as appropriate. The server's certificate must include `DNS:server.phase78.lab` (or substitute your actual DNS name), and the client must have a valid client authentication EKU. Provision keys securely on their respective hosts and do not share them or paste their contents into chat.

Verify the exact DER SHA-256 certificate fingerprints through a separate trusted channel (not by reading untrusted data from the probe itself). You can calculate a DER certificate fingerprint locally via OpenSSL or Python. Use the same deployment ID on both hosts. Bind the server to its **specific private interface IP**, never `0.0.0.0`. Open its TCP port temporarily only between the approved two hosts and close it after the test. No etcd requests are sent.

**Host A (listener)** — values below are placeholders, not the topology example addresses for your actual environment:

```powershell
python scripts/run-phase78-crosshost.py serve-once `
  --bind <HOST_A_PRIVATE_IP> --port 27478 `
  --ca C:\lab\ca.crt --cert C:\lab\server.crt --key C:\lab\server.key `
  --deployment lab78 --pinned-client-sha256 <VERIFIED_CLIENT_DER_SHA256> `
  --ack-readonly-network-probe
```

**Host B (client)** — replace the DNS name with the verified server certificate SAN, and resolve it to the IP of host A:

```powershell
python scripts/run-phase78-crosshost.py probe-once `
  --address <HOST_A_PRIVATE_IP> --port 27478 --dns-name server.phase78.lab `
  --ca C:\lab\ca.crt --cert C:\lab\client.crt --key C:\lab\client.key `
  --deployment lab78 --pinned-server-sha256 <VERIFIED_SERVER_DER_SHA256> `
  --ack-readonly-network-probe
```

Each command exits after one connection. Failure is **blocked**; credentials are never printed. The commands prove an mTLS socket exchange only if actually run on two different hosts. They do not perform external host attestation, so output deliberately retains `cross_host_independence_attested: false` until separately verified. `validate`/`rehearse` reports deliberately remain scoped to loopback tests; do **not** paste a manual probe output into the decision report and present it as a trusted machine attestation.

## Three-voter architecture

The `milestones/phase78/topology-three-member.example.json` contains **illustrative, unallocated RFC1918 addresses only**. The offline gate requires 3 voters, 3 distinct private addresses, peer DNS SANs, and 3 declared fault domains; declared domains are **not independently attested**. Quorum size for 3 voters is 2, but no etcd cluster is launched or validated in Phase 78.

## Hard limits

- Single-machine loopback success is not proof of real cross-host connectivity.
- Signed evidence from Phase 77 is a local readiness input; out-of-band key-pin provenance still has to be verified.
- No real distributed consensus, etcd promotion, PostgreSQL failover, external fencing, HA, RTO, or RPO is proven.
- `PRODUCTION: BLOCKED` always.
