# ProofLayer Phase 86 — Real Three-Host Baseline Preparation

## Important distinction
This candidate implements operator-invoked actual TLS network checks and read-only etcdctl baseline. It **does not provision or run** independent Linux hosts automatically, issue certificates, attest independent physical hardware, modify etcd, run failure injection, or prove HA/production readiness. A single Windows machine (even with three Linux VMs) cannot establish independent physical fault domains.

## Windows offline verification (run from ProofLayer_Phase86)
```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase86_lab.py" -v
python scripts/run-phase86-lab.py validate
python scripts/run-phase86-lab.py rehearse --ack-disposable
Get-Content "phase86/local-reports/phase86-decision.json" -Raw
```

## Operator-controlled real lab workflow
1. Obtain **three independent Linux hosts** (e.g. isolated VMs on separate physical machines). Document physical machine IDs/fault domains, owned by an operator and verified out of band. Never use production hosts.
2. Configure three unique private, routable IP addresses, stable DNS as needed, restricted firewalls (client port 2379 and peer port 2380 only to trusted lab IPs). SSH access and TLS certificate issuance are outside this phase.
3. On your Windows workstation, update `topology.json` to genuine private IPs. Use Phase 82 `plan` with the genuine SHA256 digest of a vetted etcd image and a unique disposable deployment ID. Review generated `*.compose.json` on each host. Verify the exact plan with `python scripts/run-phase86-lab.py verify-plan --plan-dir PATH`.
4. Provision CA, server and peer certificates per node with proper SANs and extendedKeyUsage for mTLS. Never paste private keys into ChatGPT or put them in the shared archive. On every Linux host check files and empty data directories with Phase 83 `inspect-host` instructions; protect private keys at the filesystem level.
5. **Manual deployment only**, explicitly approved by the lab operator after independent verification. The generated Phase82 Compose files are Linux host-network templates and require careful human inspection; `initial-cluster-state=new` is valid only when forming the disposable cluster once with **empty data directories**. Do not repeatedly bootstrap or delete existing data.
6. From a trusted observation host with `etcdctl` and approved client credentials, optionally run:
```powershell
python scripts/run-phase86-lab.py tls-probe --topology C:\lab86\topology.json --ca C:\lab86\tls\ca.crt --cert C:\lab86\tls\client.crt --key C:\lab86\tls\client.key --output C:\lab86\tls-observation.json --ack-existing-disposable-cluster
python scripts/run-phase86-lab.py etcd-probe --topology C:\lab86\topology.json --ca C:\lab86\tls\ca.crt --cert C:\lab86\tls\client.crt --key C:\lab86\tls\client.key --output C:\lab86\baseline-observation.json --ack-existing-disposable-cluster
```
These commands are **opt in** and require a pre-existing accessible cluster, etcdctl in PATH and issued TLS files. They can only observe current network/membership; they cannot prove independent hosts or failover resilience. Failures do not automatically suggest network outage: they may indicate certificate, authorization, configuration, or other issues.

## Safety and acceptance
- `validate`/`rehearse` are **offline**. No Docker dependency.
- `tls-probe` connects via mTLS to exactly three expected private endpoints, requires hostname/IP SAN verification and trusted CA; the output contains only endpoint, leaf cert fingerprint and TLS version. It does not claim cross-host peer mTLS between etcd nodes.
- `etcd-probe` runs ONLY `etcdctl endpoint status` and `member list` without exposing secrets or raw output in saved reports. The output is an operator-observed baseline; no real failure test.
- No automatic service start, stop, membership changes, fencing, failover or PostgreSQL promotion.
- `HA: NOT_PROVEN`, `RTO/RPO: NOT_PROVEN`, `PRODUCTION: BLOCKED`.
