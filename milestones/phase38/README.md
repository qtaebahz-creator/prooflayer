# ProofLayer Phase38 — pinned-base Nginx and disposable reload rehearsal

The phase37 test on Windows passed. Phase38 adds a mandatory **full upstream manifest digest** at image build, a Trivy gate, and tests an actual Nginx reload with a live, authenticated session and proxy log redaction. This is **not** production approval; it does not implement public certificates, external secrets infrastructure, or restore to a production database.

## Windows PowerShell (inside ProofLayer_Phase38)

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q

docker pull nginx:stable-alpine
$rawRef = docker image inspect nginx:stable-alpine --format '{{index .RepoDigests 0}}'
if ($rawRef -notmatch '^nginx(?::stable-alpine)?@sha256:([0-9a-f]{64})$') { throw "Unexpected upstream digest: $rawRef" }
$baseRef = "nginx:stable-alpine@sha256:$($Matches[1])"
docker build --no-cache --build-arg "NGINX_BASE_REF=$baseRef" -f milestones/phase38/Dockerfile.nginx-candidate -t prooflayer-phase38-nginx:test .
python scripts/run-phase38-disposable.py --ack-disposable --ack-local-scan
```

**Important:** Docker may return `nginx@sha256:...` in RepoDigests; the PowerShell snippet validates and normalizes this exact full digest before building. Never manufacture or truncate the digest. The pinned base digest is read from a Docker image *label*, not independently attested by the registry; this is a useful gate but not a comprehensive supply-chain attestation. `docker pull` intentionally refreshes the mutable tag and may change the digest over time.

Runtime test uses temporary, isolated Compose networks, per-run passwords, tmpfs PostgreSQL, certificates made for localhost and loopback 127.0.0.1:18443. No persistent production DB is touched. The Phase32 Caddy historical image is still identity-checked even though Nginx is the actual proxy.

If Trivy detects HIGH/CRITICAL/UNKNOWN findings, the candidate is blocked. MEDIUM is recorded, including previously seen CVE-2026-4738, and must be reviewed separately. Production remains BLOCKED regardless of PASS.

### Follow-up work

- Registry-signed build provenance and SBOM, pin backend/PostgreSQL too and verify image signatures
- TLS certificate rotation tests with real trust handling, protected secret mount and permissions
- Operational restore/rollback runbook and disaster recovery drills
- Full threat review and monitoring/privacy audit before any public ingress
