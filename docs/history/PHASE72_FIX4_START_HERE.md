# ProofLayer Phase 72 Fix4 — Windows Docker 503 diagnostic correction

This release starts from Phase 72 Fix3 and addresses one probable trigger of
`SecureUnavailable:secure_http_status_503` in the **single-host disposable etcd**
secure gRPC-Gateway lab.

## Change

The HTTPS server certificate was previously issued with `serverAuth` EKU only.
For some etcd embedded gRPC gateway paths, the same leaf is used for an internal
TLS client connection to the gRPC service. The lab server certificate now
contains **both** `serverAuth` and `clientAuth` EKUs. The probe client certificate
remains `clientAuth` only. The certificates remain CN-free for HTTP gateway
compatibility. No TLS verification bypass, no RBAC downgrade, no plaintext
listener, no exposed host ports, no real fencing or promotion.

The strict certificate preflight rejects a server leaf without `clientAuth`.
Two new tests verify the expected EKU and perform an in-memory strict mTLS
handshake in which the server leaf is used in the client role.

The underlying Docker 503 failure is **not yet verified as resolved** without
running the lab on the user's Windows Docker Desktop host.

## Windows PowerShell

From the extracted `ProofLayer_Phase72` directory:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase72_security.py" -v
python scripts/run-phase72-security.py validate
python scripts/run-phase72-security.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-stop-lab-etcd-majority `
  --ack-delete-lab-volumes
Get-Content "phase72/local-reports/phase72-decision.json" -Raw
```

`rehearse` creates disposable etcd services, stops a majority temporarily,
restores them and deletes only its own lab volumes/certificates. Check Docker
Desktop resources and the dedicated lab before running. No production systems.

Successful runtime gates must include `BEFORE`, `DURING`, `AFTER` PASS and
`errors: []`. Even if this happens: `ha: NOT_PROVEN`, `production: BLOCKED`.

If HTTP 503 persists, do NOT disable mTLS or RBAC. Inspect sanitized etcd
server logs / gateway response status in the ephemeral lab to distinguish
internal TLS/identity from Raft/quorum and transient availability errors.
