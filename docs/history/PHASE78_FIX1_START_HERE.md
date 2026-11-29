# ProofLayer Phase 78 Fix1 — Windows deterministic negative nonce test

This package is the complete Phase 78 project based on Phase 78 Candidate. It fixes a Windows-only race in `tests/test_phase78_crosshost.py::test_nonce_rejects_invalid`.

## Change

The malformed nonce test previously wrote a request and immediately closed the TLS client connection. On Windows, the server thread could observe a socket/SSL close before it recorded the intended `invalid_readiness_request`, resulting in an intermittent false-negative test. The updated test holds the client connection until the server thread signals it has completed validation, and asserts the exact protocol-rejection error. This **changes only the test**, not the network service's behavior, TLS checks, certificate pinning, authorization policy, or deployment safety gates.

## Run on Windows PowerShell from `ProofLayer_Phase78`

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase78_crosshost.py" -v
python scripts/run-phase78-crosshost.py validate
python scripts/run-phase78-crosshost.py rehearse --ack-disposable
Get-Content "phase78/local-reports/phase78-decision.json" -Raw
```

## Limits

`rehearse` is a **loopback-only** mTLS test plus a topology preflight. It does not prove network mTLS across independent hosts, a real three-node etcd cluster, HA, external fencing, or RTO/RPO; production remains blocked.
