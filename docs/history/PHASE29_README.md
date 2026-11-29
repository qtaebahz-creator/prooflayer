# ProofLayer Phase 29 — Alpine + Caddy disposable integration

This phase does **not** authorize production deployment. No migration of existing PostgreSQL and no persistent volumes. The disposable database is tmpfs and the HTTPS listener is 127.0.0.1:18443 only.

## Inputs to copy from REAL Phase28 Windows run

Copy `phase28/alpine-wheelhouse/*.whl` (exactly six genuine musllinux/py3 wheels) and `phase28/requirements-alpine-py312.lock` into the same paths in the extracted Phase29 project. The ZIP intentionally includes no fabricated wheel bytes, and the Docker build will fail closed without these files. The lock was generated locally by the user after SHA256 calculations.

## Test

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase29-alpine-https.py --ack-disposable
```

Runner invokes Docker Compose with unique random project id, generates a temporary TLS certificate, uses PostgreSQL tmpfs with new temporary database and randomized credentials, waits for a healthy DB and seed, probes /livez and /readyz via HTTPS, pauses only the disposable project DB to test outage handling, and cleans up without `-v`.

Additional security scan (scanner DB download may need network):

```powershell
trivy image --scanners vuln --severity HIGH,CRITICAL prooflayer-phase29-backend:local
```

Even if the container tests pass: image digests are not pinned, residual Caddy high-severity findings need review, PostgreSQL gosu vulnerabilities remain, other dependencies and OS package scans are unapproved, and there are no production readiness guarantees.
