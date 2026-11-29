ProofLayer Phase30 — disposable hardened multi-stage Alpine backend.

DO NOT deploy to production. Images are not digest-pinned, application mounts are read-only
from the developer workspace, and proxy/PostgreSQL images are not zero-vulnerability cleared.
No access to original production data, no host PostgreSQL ports, no named Docker volumes.

Preconditions: Docker Desktop + Compose; Python with cryptography for HTTPS test; Trivy optional.
The included milestones/phase28/alpine-wheelhouse/*.whl and requirements-alpine-py312.lock are
real user-supplied artifacts and MUST NOT be replaced by placeholders.

Run from project root in PowerShell:
  $env:PYTHONPATH = 'src'
  python -m unittest discover -s tests -q
  python scripts/run-phase30-alpine-https.py --ack-disposable
  trivy image --scanners vuln --severity LOW,MEDIUM,HIGH,CRITICAL prooflayer-phase30-backend:local
  docker run --rm --entrypoint apk prooflayer-phase30-backend:local info -v | Select-String zlib

Phase30 uses a builder with offline --require-hashes wheels. The runtime stage has
upgraded zlib and no pip installed in its active filesystem, and runs as UID 65532.
WARNING: pip originally shipped in python:3.12-alpine base image layers; to remove
historical bytes altogether requires a separately audited flattened/distroless base.
The user previously confirmed zero Trivy findings for a separate test-only dependencies
image; this Phase30 app integration image MUST be scanned anew after building.
No billing review-only migration is applied. No docker compose down -v.
