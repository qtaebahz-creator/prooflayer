# Phase 49 — Local root-signed signing-key lifecycle (NOT production KMS)

Phase49 adds a **separate externally held Ed25519 trust root** which authorizes
an external release signing public key for Phase46/47/48 artifacts, including
scopes and UTC validity intervals. The trust registry is signed by that root.
The release key is never copied to the project. Revocation and rotation require
an external root private key, and are fail-closed. A revoked key no longer passes
Phase49 verification, even if its old artifact signature is mathematically valid.

**Non-goals / blockers:** no managed KMS/HSM, no secure hardware, no organization
identity verification, no authorized signing workflow, no monotonic independent
checkpoint or rollback protection, no fully signed CI builds, no audit log
backed by independent storage. Current keygen uses unencrypted local PEM files,
which is only acceptable for the disposable demonstration workflow. Host file
permissions on Windows must not be treated as a secure secret vault. No live
service credentials or real secrets should be used. Production remains BLOCKED.

## Windows prerequisites

Complete the Phase45, 46, 47, 48 evidence/sign/verify sequence in the same
unpacked tree, using the pre-existing release signing keys in
`$HOME\prooflayer-signing-demo-46`.

Create an **independent** root key in a new directory outside the project:

```powershell
python scripts/run-phase46-signing.py keygen --key-dir "$HOME\prooflayer-root-demo-49"
$rootDir = "$HOME\prooflayer-root-demo-49"
$releaseDir = "$HOME\prooflayer-signing-demo-46"
python scripts/run-phase49-trust.py init `
  --root-private-key "$rootDir\signing-private.pem" `
  --root-public-key "$rootDir\trusted-public.pem" `
  --release-public-key "$releaseDir\trusted-public.pem" `
  --not-after "2027-01-01T00:00:00Z"
python scripts/run-phase49-trust.py verify `
  --root-public-key "$rootDir\trusted-public.pem" `
  --release-public-key "$releaseDir\trusted-public.pem"
```

Keep the root signing key **separate** from the release signing key.
Create another disposable release key to test rotation in an **independent
copy** of the demo project, then run `rotate` or `revoke`. These actions modify
only local test registry state and deliberately invalidate previous release
signer authorization; do not rotate until you finish validating Phase49 init.
`--not-after` must be a future time at execution.

Report: `milestones/phase49/local-reports/phase49-decision.json`.

## Full local evidence preparation from a newly extracted Phase49 ZIP

Keep the original Docker images for Phase43/45 and the patched PostgreSQL image
from Phase47 on your Windows Docker Desktop. From project root:

```powershell
$env:PYTHONPATH = "src"
$releaseDir = "$HOME\prooflayer-signing-demo-46"
python -m unittest discover -s tests -q
python scripts/run-phase45-release.py --ack-disposable --ack-local-scan --run-disposable
python scripts/run-phase46-signing.py sign --private-key "$releaseDir\signing-private.pem" --bundle "milestones/phase46\local-reports\release-signed.json"
python scripts/run-phase46-signing.py verify --trusted-public-key "$releaseDir\trusted-public.pem" --bundle "milestones/phase46\local-reports\release-signed.json"
python scripts/run-phase47-patched-integration.py --ack-disposable --ack-local-scan
python scripts/run-phase47-sbom.py generate --trusted-public-key "$releaseDir\trusted-public.pem" --ack-disposable --ack-local-scan
python scripts/run-phase47-sbom.py sign --trusted-public-key "$releaseDir\trusted-public.pem" --private-key "$releaseDir\signing-private.pem"
python scripts/run-phase47-sbom.py verify --trusted-public-key "$releaseDir\trusted-public.pem"
python scripts/run-phase48-provenance.py generate --trusted-public-key "$releaseDir\trusted-public.pem" --ack-local-observation
python scripts/run-phase48-provenance.py sign --trusted-public-key "$releaseDir\trusted-public.pem" --private-key "$releaseDir\signing-private.pem"
python scripts/run-phase48-provenance.py verify --trusted-public-key "$releaseDir\trusted-public.pem"
```

After all pass, run the Phase49 independent-root keygen/init/verify commands above.
If the root demo folder already exists, do not reuse it for key generation or
silently overwrite it. Choose a new outside-project name and update `$rootDir`.

### Explicit revocation demonstration (optional, destructive to local trust state)

```powershell
python scripts/run-phase49-trust.py revoke `
  --root-private-key "$rootDir\signing-private.pem" `
  --root-public-key "$rootDir\trusted-public.pem" `
  --release-public-key "$releaseDir\trusted-public.pem"
python scripts/run-phase49-trust.py verify `
  --root-public-key "$rootDir\trusted-public.pem" `
  --release-public-key "$releaseDir\trusted-public.pem"
```

The last verification **must fail** because the release signer was revoked.
Execute these only in a disposable unpacked copy, never on a validated release
bundle that must remain usable for the next phase. **The signed trust registry
alone is not rollback-resistant:** restoring an older valid signed registry
would restore its previous authorization status without an external checkpoint.
