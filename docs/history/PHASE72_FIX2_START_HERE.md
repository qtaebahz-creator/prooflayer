# ProofLayer Phase 72 Fix2 — Strict TLS certificate-chain correction

## Root cause

The disposable certificates generated in Phase72 Fix1 omitted the CA's X.509
Subject Key Identifier (SKI) and the issued certificates' Authority Key
Identifier (AKI). Modern Python/OpenSSL strict chain validation rejects those
certificates, producing `SecureUnavailable:secure_tls_verification_failed`.
The issue was reproducible without Docker using `openssl verify -x509_strict`.

## Fix

- `phase72/certificates.py`: issue CA with SKI and server/client/peer leaf
  certificates with matching SKI/AKI extensions.
- `phase72/security.py`: fail offline preflight if strict SKI/AKI chain binding
  is absent or inconsistent.
- `tests/test_phase72_security.py`: verify SKI/AKI, run a socketless real
  Python/OpenSSL mTLS handshake with `VERIFY_X509_STRICT` enabled.
- No disabling TLS verification, no Fencing, no real promotion, no independent hosts.

## Windows validation

Open PowerShell **inside** `ProofLayer_Phase72`:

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

The rehearsal operates only on a new disposable one-host Docker Compose
project with three etcd lab nodes, may stop two lab nodes and delete its lab
volumes, and cleans up temporary certificate material. Review its Docker
Compose scope before running. The Docker rehearsal has NOT been run in the
packaging environment. Its result must be verified on Windows.

Expected only **if** the Docker run succeeds:

```
PASS PHASE72_BEFORE_SECURITY_LAB
PASS PHASE72_DURING_SECURITY_LAB
PASS PHASE72_AFTER_SECURITY_LAB
PHASE72_SECURITY_LAB: PASS
PHASE72_HA: NOT_PROVEN
PRODUCTION: BLOCKED
```

Note: a successful single-host lab **never** proves production security,
independent multi-host HA, or real external fencing.
