# ProofLayer Phase 74 — Transport-Level Failure Injection & Recovery Verification

**Scope:** DISPOSABLE single-Docker-host etcd v3 laboratory. All HA, multi-host RPO, production approval, and real fencing remain **NOT_PROVEN/BLOCKED**.

This phase adds an actual HTTPS/TCP client-response interruption using a disposable, TLS-terminating proxy. A request is forwarded to real etcd v3 over a second mTLS leg with an RBAC bearer token. After etcd replies to a successful atomic compare-and-swap, the proxy closes the downstream client socket **before sending its HTTP response**. The client must treat the outcome as unknown and must not retry to obtain authorization. A fresh direct connection reads back the consumed marker and verifies replay rejection.

This is **not** a raw packet drop or complete end-to-end TCP disruption simulation. The proxy observes the decrypted HTTP response on its TLS-terminated upstream leg. There is no production fencing adapter, no PostgreSQL promotion, no independent hosts, and no certified audit attestation.

## Windows PowerShell

Run in the extracted `ProofLayer_Phase74` directory:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase74_transport.py" -v
python scripts/run-phase74-transport.py validate
```

For a real Docker rehearsal: Ensure Docker Desktop, both **locally trusted** `prooflayer-etcd:patched-v2` and `prooflayer-phase58-client:lab-v1` images, and Trivy are available. This operation creates containers, stops two disposable etcd nodes, restarts them and removes this lab's isolated volumes. **Only run if you explicitly accept this scope**:

```powershell
python scripts/run-phase74-transport.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-stop-lab-etcd-majority `
  --ack-delete-lab-volumes
Get-Content "milestones/phase74/local-reports/phase74-decision.json" -Raw
```

The required successful stages are `before`, `transport`, `during`, and `after`. `transport` must show `socket_interruption_attempted=true`, `proxy_upstream_commit_observed=true`, `client_response_lost=true`, `replay_rejected=true`, and `independent_reconciliation=CONSUMED_OBSERVED_NO_AUTHORIZATION`. `during` must demonstrate real KV read and write attempted after loss of etcd quorum. A report claiming PASS without these fields must **not** be accepted.

## Important implementation/security boundaries

* The local proxy's status endpoint is in-memory lab instrumentation; not independent/signed evidence of physical fencing or production audit.
* The two TLS sessions are verified independently, but the proxy decrypts then re-encrypts the request. This is not direct endpoint-to-endpoint encryption between the application and etcd.
* The generated certificates, test account and permissions are disposable. `milestones/phase74/runtime-certs` must be absent before the run and deleted after it.
* No published host ports, no production network routes, no Patroni promotion commands, no actual STONITH.
* `real_network_packet_loss_executed=false`: the proxy deliberately closes a socket; it does not drop raw network packets or simulate all possible network partitions.
* The Docker runtime rehearsal cannot be executed in the package-creation environment; **run it on Windows and inspect the report before acceptance**.
