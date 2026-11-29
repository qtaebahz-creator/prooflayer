# ProofLayer Phase 72 Candidate — Windows / Docker Desktop

## Baseline and limits

Derived from Phase 71 Fix2; Phase 71's three-stage consensus experiment was reported PASS by the Windows operator. Phase 72's **offline** policy/unit checks were executed during packaging, but the **secure Docker rehearsal has NOT been run by the package author**; it requires the operator's Windows Docker Desktop environment.

**NOT production**: only one Docker host, lab-only CA and credentials, one shared server certificate across lab nodes, unauthenticated external fencing absent, no Patroni promotion. Local TCP ports are not exposed. The lab injects a lost application response after a real etcd transaction, not a real network packet cut; this does not prove recovery from all network failure modes.

## Run from inside `ProofLayer_Phase72` in PowerShell

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase72_security.py" -v
python scripts/run-phase72-security.py validate
Get-Content "phase72/local-reports/phase72-decision.json" -Raw
```

Expected: 35 tests `OK`, offline policy `OFFLINE_PASS_RUNTIME_NOT_EXECUTED`; `HA: NOT_PROVEN`, `PRODUCTION: BLOCKED`.

## Authorized disposable Docker experiment

This workflow creates and destroys a fresh, uniquely-named 3-member etcd cluster and temporary TLS keys; **it stops two lab nodes** for quorum-loss testing and removes its volumes. Verify the local Docker images and Trivy are available first. It does NOT operate on existing production containers.

```powershell
python scripts/run-phase72-security.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-stop-lab-etcd-majority `
  --ack-delete-lab-volumes

Get-Content "phase72/local-reports/phase72-decision.json" -Raw
```

To pass, the runner must report `PASS PHASE72_BEFORE_SECURITY_LAB`, `PASS PHASE72_DURING_SECURITY_LAB`, `PASS PHASE72_AFTER_SECURITY_LAB`, and `PHASE72_SECURITY_LAB: PASS`. On failure, report remains BLOCKED with an error. Please share output and report to diagnose any Windows-specific issues.

## What is checked

- A short-lived disposable CA, separate server/peer/client leaf certificates, SAN and EKU preflight; TLS peer verification and mutual TLS handshake in runtime lab.
- etcd v3 RBAC: `phase72-writer` is granted read/write **only** under `/prooflayer/phase71/disposable/v1/`; wrong password and writes outside that prefix must be denied.
- Three-member etcd etcdctl bootstrap with no published ports; quorum-loss testing with two lab nodes stopped and restored.
- Reconciliation of a real etcd commit whose HTTP response is deliberately dropped by the client wrapper **after** etcd returns success: unknown outcome fails closed, linearizable reconciliation observes consumption, and replay is denied.
- Volumes and temporary keys removed at end. Container image scans are mandatory and fail closed.

## Security limitations

- No trusted independent signing/fencing authority, host separation, external attestation, or production promotion.
- Credentials for this **disposable** test are generated per run and supplied to `etcdctl` through its CLI, so they may briefly be visible to local process inspection; do not use this method to manage real secrets.
- TLS private keys in the throwaway bind-mounted directory may be made readable by the container's service account to support Docker Desktop. Never reuse these certificates or secrets.
- The three lab etcd servers reuse a server TLS leaf, which is not adequate for independent production identities. Use separate per-host certs and protected key storage for actual deployment.
- Certificate policy checking is static, and not a general PKI chain validator; Docker handshake provides the runtime TLS check.
- `HA: NOT_PROVEN`, `RPO: NOT_PROVEN`, and `PRODUCTION: BLOCKED` remain unconditional.
