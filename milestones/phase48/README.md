# ProofLayer — Phase48: Local Build-Material Provenance (Disposable Only)

Phase47 Fix3 is the verified baseline. Phase48 builds on its signed SBOM and records a **local observation** of materials, Docker image identities and selected configuration, and tools. The observation can be signed and checked against a separately supplied trusted Ed25519 public key.

**This is not a verified, independently generated SLSA/in-toto build attestation, nor a reproducible build.** The PostgreSQL Dockerfile still references mutable `golang:1.26-alpine` and `postgres:16-alpine`, and clones `gosu` by git tag without verifying a commit. Docker image IDs are local IDs, not portable registry digests. A signature using the locally generated demo key does not independently identify a trusted builder. All runs stay `PRODUCTION: BLOCKED`.

## Prerequisites on Windows PowerShell

- Extract a fresh Phase48 ZIP; open PowerShell at its `ProofLayer_Phase48` root.
- Docker Desktop + Trivy installed and previous image tags present, especially `prooflayer-phase32-postgres:patched` (Phase47, locally rebuilt and tested).
- Phase46 experimental Ed25519 keys are in `$HOME\prooflayer-signing-demo-46` outside the repository.
- Python 3.14 with dependencies present, and Trivy current vulnerability database.

## 1. Test suite

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -q
```

## 2. Rebuild test evidence in new extracted folder (required)

```powershell
$keyDir = "$HOME\prooflayer-signing-demo-46"
python scripts/run-phase45-release.py --ack-disposable --ack-local-scan --run-disposable
python scripts/run-phase46-signing.py sign --private-key "$keyDir\signing-private.pem" --bundle "milestones/phase46\local-reports\release-signed.json"
python scripts/run-phase46-signing.py verify --trusted-public-key "$keyDir\trusted-public.pem" --bundle "milestones/phase46\local-reports\release-signed.json"
python scripts/run-phase47-patched-integration.py --ack-disposable --ack-local-scan
python scripts/run-phase47-sbom.py generate --trusted-public-key "$keyDir\trusted-public.pem" --ack-disposable --ack-local-scan
python scripts/run-phase47-sbom.py sign --trusted-public-key "$keyDir\trusted-public.pem" --private-key "$keyDir\signing-private.pem"
python scripts/run-phase47-sbom.py verify --trusted-public-key "$keyDir\trusted-public.pem"
```

## 3. Generate, sign and verify Phase48 local observation

```powershell
python scripts/run-phase48-provenance.py generate --trusted-public-key "$keyDir\trusted-public.pem" --ack-local-observation
python scripts/run-phase48-provenance.py sign --trusted-public-key "$keyDir\trusted-public.pem" --private-key "$keyDir\signing-private.pem"
python scripts/run-phase48-provenance.py verify --trusted-public-key "$keyDir\trusted-public.pem"
```

Expected markers:

```
PASS PHASE48_MATERIALS_AND_IMAGES_RECORDED
PASS PHASE48_SIGNED_PHASE47_SBOM_BOUND
PASS PHASE48_LOCAL_BUILDER_LIMITATIONS_DECLARED
PASS PHASE48_ED25519_PROVENANCE_SIGNED
PASS PHASE48_TRUSTED_PROVENANCE_AND_SBOM
PHASE48_PROVENANCE: PASS
PHASE48_SIGNATURE: VERIFIED
PRODUCTION: BLOCKED
```

Reports and evidence are written under `milestones/phase48/local-reports/`. The code does not package a signing private key. Never modify the evidence after it is signed. Unexpected image or file drift MUST cause the verification to fail.

## Remaining production blockers

Pin all external base images to approved digests and verify gosu source commit and Go module hashes, add independent CI builder isolation and signed provenance, trusted signing-key lifecycle/HSM or KMS, cross-host build validation, production secrets, encrypted external backups and full operational acceptance. Phase48 does not silently mark these complete.
