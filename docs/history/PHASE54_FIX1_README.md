# Phase 54 Fix 1 — PostgreSQL security refresh (11 Nov 2026)

The old `prooflayer-phase32-postgres:patched` image is intentionally **not** replaced or retagged. Its pinned identity is referenced by historical stages 32–53 and signed local release evidence. The Phase54 rehearsal has an isolated new default image `prooflayer-phase32-postgres:patched-v2`.

Changes: `phase32/Dockerfile.gosu-patched-v2` uses Go `1.26.11` for `gosu` and upgrades Alpine packages in the PostgreSQL base image; Phase54 checks the new image identity before scanning and using the image at every PostgreSQL Docker call. Scan policy still rejects HIGH/CRITICAL/UNKNOWN. Existing stages remain unchanged.

The pinned v2 digest from the operator's local BuildKit output is:
`sha256:2f345ecec324a8215333f53eb46967eb410063727ad60931d69d0835c6c24bad`.
**Verify this is also the local image ID.** BuildKit may output a manifest-list digest that differs from `docker image inspect --format '{{.Id}}'` on some configurations. If different, DO NOT disable the identity gate; report the exact image ID for audited update.

Run PowerShell from this project's root:
```powershell
$env:PYTHONPATH = 'src'
docker image inspect prooflayer-phase32-postgres:patched-v2 --format '{{.Id}}'
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN --format table prooflayer-phase32-postgres:patched-v2
python -m unittest discover -s tests -p 'test_phase54*' -v
python scripts/run-phase54-quorum.py rehearse --postgres-image prooflayer-phase32-postgres:patched-v2 --ack-disposable --ack-local-scan --ack-fence-primary --ack-network-partition --ack-quorum-simulation
Get-Content phase54\local-reports\phase54-decision.json -Raw
```

This is a **single-host manual failover safety drill** with simulated signed voters. No distributed consensus, external fencing, automatic failover or production HA is claimed. The Dockerfile uses floating base-image tags and a Git tag; production requires independent reproducible-build provenance and immutable source digests. Security results are point-in-time scans and should be renewed.
