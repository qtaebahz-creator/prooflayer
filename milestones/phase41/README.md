# ProofLayer Phase 41 — Release governance evidence gate

**Staging evidence only. Production remains BLOCKED.** This phase verifies a source integrity manifest, checks disposable Compose safeguards, inspects the exact locally built Phase40 Nginx image, and requires a **fresh** Phase40 Docker/Trivy recovery rehearsal, binding its JSON evidence to the exact running image ID. It does not deploy, change live infrastructure, or approve production.

## Windows PowerShell (inside ProofLayer_Phase41)

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -q

# Reuse the existing prooflayer-phase40-nginx:test image from Phase40 Fix1.
# If unavailable, build it using milestones/phase40/README.md and a verified full Nginx base digest.
docker image inspect prooflayer-phase40-nginx:test --format '{{.Id}}'
python scripts/run-phase41-governance.py --ack-disposable --ack-local-scan --run-disposable
Get-Content milestones/phase41\local-reports\phase41-decision.json
```

The runner creates fresh random disposable PostgreSQL on tmpfs and binds HTTPS only to 127.0.0.1:18443. It does not target real databases. It does **not** assume a previously generated PASS report is valid. Fails closed if image, manifest, Phase40 gates or DR observations do not match. Root user in Nginx image is recorded as a production blocker rather than making a false hardened claim.

## Not covered

This is not a cryptographically signed attestation. The manifest is an integrity snapshot stored beside the source and can be changed by an attacker with write access. A real release requires protected CI signing keys, SBOM/provenance attestations, independent restore tests, secrets management, secured observability and explicit change authorization. RPO/RTO not established.
