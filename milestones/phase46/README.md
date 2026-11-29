# ProofLayer Phase 46 — Offline Ed25519 signing of disposable release evidence

Phase45 has passed on the operator's Windows Docker Desktop. Phase46 is **not production approval**. This phase adds signing and verification of a deterministic attestation bound to the *exact* Phase45 source-manifest bytes, fresh Phase45 report bytes, and local Nginx Docker image SHA256 and pinned base reference. Ed25519 signing is offline and uses the `cryptography` library. The ZIP contains **no private signing key or trusted public key**.

## Windows PowerShell, from `ProofLayer_Phase46`

Install a vetted Python `cryptography` package in your selected Python environment if missing. Keep keys outside the project, backed up and access-controlled. Generate a demonstration keypair **once only** in a new path outside the project (the command refuses an existing directory):

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase45-release.py --ack-disposable --ack-local-scan --run-disposable
python scripts/run-phase46-signing.py keygen --key-dir "$HOME\prooflayer-signing-demo-46"
python scripts/run-phase46-signing.py sign --private-key "$HOME\prooflayer-signing-demo-46\signing-private.pem" --bundle "milestones/phase46\local-reports\release-signed.json"
python scripts/run-phase46-signing.py verify --trusted-public-key "$HOME\prooflayer-signing-demo-46\trusted-public.pem" --bundle "milestones/phase46\local-reports\release-signed.json"
Get-Content "milestones/phase46\local-reports\phase46-decision.json"
```

**Trust boundary:** The verifier must get `trusted-public.pem` from a trusted channel (not from the signed artifact itself) and compare its displayed SHA256 fingerprint with an independently recorded expectation. A key generated on the same development PC establishes a *demonstration* of tamper detection, **not independent supply-chain provenance**. The private key is deliberately unencrypted on disk for this disposable proof of concept; do not use it as a real organization/production key. Hardware-backed signing/key custody and signing authorization remain unresolved. The CLI never uploads, deploys or gives production approval.

Fail-closed checks: edited content; mismatch to fresh Phase45 local evidence; different Nginx Docker image ID; wrong public key; invalid signatures; malformed attestation; production scope; missing key. The local Phase45 test recreates disposable tenants and temp certificates only; ensure Docker Desktop and Trivy are running and the phase43 image already exists. No production database or production secret is involved. Release bundle and reports are local, not trusted by themselves.
