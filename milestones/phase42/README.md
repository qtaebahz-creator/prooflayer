# ProofLayer Phase42 — disconnected nonroot container security candidate

## Scope
Validates a **separate** Nginx image using UID:GID 101:101; no published ports, no network,
no bind mounts, a read-only root filesystem, all Linux capabilities dropped, no-new-privileges,
and a tiny /tmp tmpfs. The probe runs `nginx -t` using an independent non-TLS configuration.
It never connects to the application and is not a complete HTTPS integration test.

## Why TLS is explicitly NOT tested as nonroot
`make_certificate()` in scripts/run-phase20-https.py writes a private key with mode 0600
on Unix hosts, and Windows bind-mount permissions differ. Running Nginx unprivileged
against that key requires a separate secure secret mount or init/chown strategy.
**Do not chmod the private key 0644. Do not remove the baseline restrictions.**
Phase41/40 validated integration uses the previous Nginx image and remains unchanged.

## Windows commands (in this project folder)

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q

docker pull nginx:stable-alpine
$rawRef = docker image inspect nginx:stable-alpine --format '{{index .RepoDigests 0}}'
if ($rawRef -notmatch '^(?:docker.io/library/)?nginx(?::stable-alpine)?@sha256:([0-9a-f]{64})$') { throw "Invalid base digest: $rawRef" }
$baseRef = "nginx:stable-alpine@sha256:$($Matches[1])"
docker build --no-cache --build-arg "NGINX_BASE_REF=$baseRef" -f milestones/phase42/Dockerfile.nginx-rootless-candidate -t prooflayer-phase42-nginx:test .
python scripts/run-phase42-hardening.py --ack-disposable --ack-local-inspection
```

The local report is `milestones/phase42/local-reports/phase42-decision.json`.
`PHASE42_HARDENING: PASS` means only the disconnected runtime controls worked.
`PHASE42_TLS_NONROOT_INTEGRATION: NOT_TESTED` and `PRODUCTION: BLOCKED` are mandatory.

Remaining blockers: production KMS/secrets, rootless TLS key access, signed provenance,
full application integration with rootless proxy, encrypted durable backup and DR/SLO targets.
