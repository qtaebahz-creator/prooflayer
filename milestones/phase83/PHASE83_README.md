# ProofLayer Phase 83 — Three-Host Execution Readiness and Cross-Host mTLS Verification

## Actual scope and safety

Phase 82 was approved for **offline topology/blueprint checks only**. Phase 83 adds a separate, **host-local, read-only preflight** for actual host certificates, keys and an empty new-cluster data directory, and an **explicit operator-invoked read-only** query of an already running etcd endpoint. Phase 83 does **not** provision hosts, start or stop Docker, update etcd membership, grant privileges, modify etcd data, execute fencing, promote PostgreSQL, verify fault-domain independence, or claim HA/RTO/RPO.

**NOTE:** Offline `rehearse` uses a temporary self-issued test CA and a completely synthetic image digest (example.invalid), not usable for a deployment. A successful rehearsal is NOT a cross-host mTLS test.

## Windows PowerShell tests — do these now

Open PowerShell in the extracted `ProofLayer_Phase83` folder:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase83_deployment.py" -v
python scripts/run-phase83-deployment.py validate
python scripts/run-phase83-deployment.py rehearse --ack-disposable
Get-Content "milestones/phase83/local-reports/phase83-decision.json" -Raw
```

Expected: `Ran 40 tests ... OK`, followed by:

```
PASS PHASE83_THREE_HOST_DEPLOYMENT_BLUEPRINT
PASS PHASE83_LOCAL_MTLS_CERTIFICATE_AND_EMPTY_DATA_PREFLIGHT
PASS PHASE83_TAMPER_REJECTION
PHASE83_DEPLOYMENT_PREFLIGHT: PASS
PHASE83_HA: NOT_PROVEN
PRODUCTION: BLOCKED
```

`validate` does not inspect real host TLS files. `rehearse` creates disposable keys in a temporary directory and deletes them.

## Optional actual deployment preparation — do not run without three dedicated disposable Linux hosts

**Separate prerequisites:** three Linux hosts/VMs genuinely separated into independently reviewed fault domains; private routed addresses and firewalls restricting TCP 2379/2380; established DNS/SAN and an audited signing CA; individually verified pinned etcd image digest; synchronized clocks; tested backups and rollback; node owners explicitly authorizing the work; an **entirely new empty-data** disposable etcd cluster. A label such as `rack-a` does not establish independent rack power/network.

1. On Windows or a secure administrative machine, review real topology JSON and generate Phase 82 plan with a real digest and `--ack-lab-only`. Verify it with `verify-plan`. Keep the same complete reviewed plan on each Linux host.
2. On each *Linux host*, stage **only its own** Compose blueprint (e.g. `etcd-a.compose.json` on A), prepare `/srv/prooflayer-phase82/<deployment-id>/<node>/tls/` with `ca.crt`, `server.crt`, `server.key`, `peer.crt`, `peer.key`, and an **empty** `data/` directory. Check key owner/mode (600 on Linux), chain, DNS/IP SANs, EKUs, firewall, interface IP, and local directory ownership. Do not use Phase 83's disposable fixture as a real CA.
3. On each Linux host, from a trusted Python environment containing this complete project, run:

```bash
export PYTHONPATH=.
python scripts/run-phase83-deployment.py inspect-host \
  --plan-dir /path/to/reviewed-plan \
  --node etcd-a \
  --tls-dir /srv/prooflayer-phase82/<deployment-id>/etcd-a/tls \
  --data-dir /srv/prooflayer-phase82/<deployment-id>/etcd-a/data \
  --ack-lab-only
```

Substitute each host's *actual* reviewed node name and lab directory. Success checks local files and flags; it does **not** authenticate remote nodes, prove ownership of the machine, or prove cross-host networking. Record signed asset inventory and key pins out-of-band separately.

4. **Manual operator action only, not automated by Phase 83:** after all three local preflights and change approval, start the three *new-cluster* members from their reviewed Compose files on their respective Linux hosts. The exact command would be `docker compose -f etcd-a.compose.json up -d` (using corresponding filenames on B/C). **Do not run it** against a previous cluster, reused data directory, production data or on one shared Windows Docker host. Operator is responsible for verifying Docker version/Compose JSON compatibility, Linux host-network support, image provenance, TLS chain, host firewalls, network routability and recovery plan before start. Review all generated flags and storage mount paths; specifically `--initial-cluster-state=new` is only for first boot of a fresh cluster.
5. Once the dedicated lab cluster actually runs, issue **read-only** host-local observations, on each host, with a separate client certificate and least-privilege identity (not a server private key):

```bash
python scripts/run-phase83-deployment.py observe-live \
  --endpoint https://10.78.0.11:2379 \
  --cacert /path/to/ca.crt \
  --cert /path/to/observer.crt \
  --key /path/to/observer.key \
  --ack-existing-disposable-etcd
```

The IP above is illustrative; replace it with the actual approved private host IP. Requires `etcdctl` on PATH. This command uses only `endpoint status` and `member list`, refuses HTTP and public endpoints, and reports ID/term/leader observations. It deliberately **does not** claim that one observation proves live majority, cross-host independence, TLS peer-to-peer, failover or correctness after a fault. Use the Phase 80/81 signed collection workflow and independent inventory for multi-observer verification.

## Constraints before proceeding beyond Phase 83

- A running three-member cluster with `endpoint status` is *not* an independent fault-domain or HA proof.
- Real cross-host mTLS requires captures/attested signed receipts from actual distinct machines and out-of-band verified certificate/signing-key pins; Phase 83 local certificate validation is not an on-wire test.
- No failure injection, network isolation, Fencing, automatic promotion or data mutation in this phase. Future controlled disruption requires a separate, explicitly approved lab-only exercise.
- HA, RTO, RPO: **NOT_PROVEN**. PRODUCTION: **BLOCKED**.
