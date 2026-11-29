# ProofLayer Phase 72 Fix1 — Secure etcd probe connectivity diagnostics

## Why Fix1?
The first Windows Docker rehearsal reached `mtls_and_rbac_bootstrap: PASS`, but the `probe` raised `SecureUnavailable:secured_etcd_unavailable_or_denied`. The original error erased the underlying transport category. The cause cannot be established from that generic error alone.

## Changes
* Explicitly disable ambient HTTP(S) proxies for private Docker HTTPS endpoints (etcd1/2/3).
* Retry authentication only for transient connection errors during the post-auth bootstrap window; deny invalid credentials or TLS failures without retry.
* Preserve safe diagnostic categories (`secure_http_status_403`, `secure_tls_verification_failed`, `secure_tls_handshake_failed`, `secure_connection_unavailable`, and others), without dumping raw response bodies, tokens, or passwords.
* Add four unit tests for no proxy, safe 403, transient authentication retry, and immediate denial.

## Tests on Windows PowerShell (from ProofLayer_Phase72)
```
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase72_security.py" -v
python scripts/run-phase72-security.py validate
python scripts/run-phase72-security.py rehearse --ack-disposable --ack-security-scan --ack-stop-lab-etcd-majority --ack-delete-lab-volumes
Get-Content "phase72/local-reports/phase72-decision.json" -Raw
```

## Status
Docker was not available to this build environment. A Windows Docker run is required. If still blocked, the new error category is actionable; send the PowerShell output and JSON decision. No real fencing or promotion occurs. Even successful lab experiments leave HA NOT_PROVEN and PRODUCTION BLOCKED.
