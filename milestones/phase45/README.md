# ProofLayer Phase 45 — Release Evidence, Not Production Approval

Phase 44 Fix 2 was confirmed PASS on the user's Windows Docker Desktop. Phase 45 adds a fail-closed **local** release-evidence gate rather than connecting to a live secrets manager or deploying services.

- A critical-source SHA256 manifest catches accidental source drift; **it is not cryptographically signed**, so it does not prove authenticity against an attacker who can replace both files and hashes.
- Verify the Phase43 Nginx image's exact sha256 identifier, pinned base, UID/GID 101:101 and scope labels.
- Rerun Phase44 on a fresh disposable project and require direct runtime markers and a report whose image ID matches the inspected image. Do not accept a stale report on its own.
- Gate Trivy HIGH/CRITICAL/UNKNOWN; record MEDIUM findings. Do not equate passing scans with production readiness.
- All outputs set `production_ready: false` and `production: BLOCKED`, regardless of results.

## Windows PowerShell

From inside `ProofLayer_Phase45`:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase45-release.py --ack-disposable --ack-local-scan --run-disposable
Get-Content 'milestones/phase45/local-reports/phase45-decision.json'
```

Docker Desktop, Trivy, cryptography, and the locally built `prooflayer-phase43-nginx:test` image are required. The test uses ephemeral Docker Compose/PG tmpfs and temporary TLS storage. It does not touch production. The previous Phase44 integration will repeat and can take time. No production rollout is approved by this script.

### Production-blocking work

Define an external secret manager, encryption key custody, attestation/signing trust roots, durable offsite backup, real failure recovery goals, deployment topology, monitoring, vulnerability exception ownership and an approval workflow. None is implemented by this release-evidence gate.
