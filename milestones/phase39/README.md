# ProofLayer Phase 39 — disposable TLS certificate rotation and rollback

Phase38 passed 448 executed Python tests (3 skipped) and its Docker integration on Windows. Phase39 adds an **isolated test-only** rotation between two independent, short-lived self-signed `localhost` certificates. It cryptographically checks the actual peer certificate fingerprint, new trust, old-trust rejection, a live authenticated session, and a rollback to the first certificate. It verifies the proxy image identity and rejects private-key / token appearances in proxy logs.

The test retains the prior disposable Docker architecture: randomly named Compose project, loopback-only HTTPS at `127.0.0.1:18443`, temporary bind-mounted certificates, internal-only database networking, and tmpfs PostgreSQL. No production DB or live certificate is touched. **The initial and rotated credentials are both disposable.**

### Windows PowerShell (from ProofLayer_Phase39)

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q

docker pull nginx:stable-alpine
$rawRef = docker image inspect nginx:stable-alpine --format '{{index .RepoDigests 0}}'
if ($rawRef -notmatch '^(?:docker.io/library/)?nginx(?::stable-alpine)?@sha256:([0-9a-f]{64})$') { throw "Unrecognized Nginx repo digest: $rawRef" }
$baseRef = 'nginx:stable-alpine@sha256:' + $Matches[1]
docker build --no-cache --build-arg "NGINX_BASE_REF=$baseRef" -f milestones/phase39/Dockerfile.nginx-candidate -t prooflayer-phase39-nginx:test .
python scripts/run-phase39-disposable.py --ack-disposable --ack-local-scan
```

### Expected evidence

- `PASS PHASE39_PINNED_BASE_AND_TRIVY`
- `PASS PHASE39_IMAGE_IDENTITY`
- `PASS PHASE39_TLS_ROTATION_FINGERPRINT`
- `PASS PHASE39_OLD_TRUST_REJECTS_NEW_CERT`
- `PASS PHASE39_CERT_ROLLBACK_AND_LOG_REDACTION`
- `PHASE39_SCAN: PASS`, `PHASE39_RUNTIME: PASS`, `PRODUCTION: BLOCKED`

Report: `milestones/phase39/local-reports/phase39-decision.json`.

**Caveats:** This uses a pair of temporary files replaced separately; writing a cert/key pair is **not atomic as a unit** and this rehearsal is not a real certificate-management system. Nginx keeps previously loaded credentials until a successful configuration reload. If an unexpected interruption occurs between file replacements, the temporary host files may be mismatched; the container and directory are removed by the disposal fixture. This tests explicit rollback of the original cert, not a production renewal mechanism, issuance/ACME, HA reload, or continuous traffic without dropped requests. Windows permissions on secret files are not audited. The medium severity finding in earlier Nginx scans requires an independent review. The `InvalidDefaultArgInFrom` Docker warning about a missing default build argument is harmless when the required explicit reference is supplied, but remains a future cleanup item. Do not expose this fixture to the public Internet or interpret PASS as production certification.
