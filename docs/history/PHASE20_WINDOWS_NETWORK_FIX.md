# ProofLayer Phase 20 — Windows HTTPS network fix (2026-11-09)

## Issue
On Docker Desktop Windows, Python tests completed but Phase 20 Caddy HTTPS smoke could not reach localhost:18443. Both containers were running, yet `docker compose ps` showed proxy `8443/tcp` without host binding.

## Change
The backend stays only on the Docker `isolated` internal network. Caddy joins both `isolated` and a second ordinary `ingress` bridge network. Only Caddy publishes `127.0.0.1:18443:8443`. No database services, migrations, persistent volumes or production credentials are used.

The runner verifies that Docker Compose actually publishes port 18443 before making HTTPS requests.

## On Windows
From the `ProofLayer_Phase20` directory:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase20-https.py
```

Expected smoke success: `PASS PHASE20_PROXY_SMOKE`. The demo uses in-memory accounts, test certificates, and no billing or original database. Never use `docker compose down -v`.

## Limits
This Windows network publication fix must be verified on the user's Docker Desktop. A passing local unit-test suite is not proof of a working HTTPS proxy on Windows. Production authentication, persistent session PostgreSQL integration, hardened distributed throttling, and production certificates remain out of scope.
