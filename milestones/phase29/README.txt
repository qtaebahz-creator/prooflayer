Phase29 — disposable Docker HTTPS test: Python 3.12 Alpine + Caddy 2.11.9 Alpine.
Copy real milestones/phase28/alpine-wheelhouse (six wheel files) and milestones/phase28/requirements-alpine-py312.lock from Phase28 to matching paths first.
Must not copy fake/placeholder Wheels, never bypass SHA256 checks.
Run local unit suite: $env:PYTHONPATH='src'; python -m unittest discover -s tests -q
Run isolated smoke: python scripts/run-phase29-alpine-https.py --ack-disposable
Runner automatically creates temporary PostgreSQL on tmpfs and random passwords, checks HTTPS liveness/readiness, DB failure/recovery, login and safe logs. It uses a new random Docker Compose project and no shared databases or named volumes.
DO NOT use docker compose down -v or existing production stacks.
Trivy base image findings are insufficient: audit the locally BUILT phase29 backend image too.
Run: trivy image --scanners vuln --severity HIGH,CRITICAL prooflayer-phase29-backend:local
IMAGE / DEPLOYMENT STATUS: STAGING_TEST_CANDIDATE_ONLY, NOT PRODUCTION READY.
