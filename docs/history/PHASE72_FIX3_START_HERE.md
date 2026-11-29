# ProofLayer Phase 72 Fix3 — Windows Docker HTTP 400 (etcd gRPC-Gateway)

## Change

Phase 72 Fix2 successfully completed TLS verification but the etcd HTTP gRPC-Gateway returned HTTP 400. etcd documentation says gRPC-Gateway cannot use TLS client-certificate Common Name authentication, and may reject non-empty CN. The disposable server and probe certificates now carry Organization + SAN identities **without** Common Name. Strict mutual TLS remains mandatory, and the scoped RBAC user still authenticates by password/token. Certificate preflight explicitly rejects nonempty CN for HTTP-gateway certificates.

This is a *candidate fix* for the HTTP 400: the runtime exact reason cannot be conclusively inferred without the etcd response's safe error classification. We do not turn off certificate validation or RBAC.

## Windows test

From inside `ProofLayer_Phase72`:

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

The rehearsal only controls disposable containers created in its own Compose project. It creates then removes test keys. It never authorizes promotion or fencing.

## Expected gate

PASS PHASE72_BEFORE_SECURITY_LAB / DURING / AFTER, with `HA: NOT_PROVEN` and `PRODUCTION: BLOCKED`. If HTTP 400 persists, do not bypass TLS/RBAC; collect sanitized HTTP status, request stage and etcd server logs excluding credentials before making another change.
