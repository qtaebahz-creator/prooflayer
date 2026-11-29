# ProofLayer Phase 20 — Windows Docker backend dependency fix

2026-11-09. The Windows command successfully ran 263 unit tests, with three skips, but the disposable HTTPS proxy smoke failed during startup because the `python:3.12-slim` backend lacked `cryptography`. The backend's `prooflayer/__init__.py` imports `signing.py` which needs that dependency. The fact that `cryptography` is installed on Windows does not install it inside Docker.

## Fix

- `phase20/Dockerfile.backend`: builds the disposable Python backend with cryptography installed and verifies its import at build-time.
- `phase20/compose.phase20.yml`: builds this backend image before container launch; the isolated runtime network remains `internal: true`; no PostgreSQL, production volumes, billing changes or new host port.
- `tests/test_phase20_backend_container.py`: regression guard to detect omission of this dependency.

## Windows rerun

Unzip to a NEW folder and open PowerShell inside `ProofLayer_Phase20`. Docker Desktop must be running.

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase20-https.py
```

First Docker build requires network access to obtain `cryptography` from package index, and may take longer than a cached run. Expected final line: `PASS PHASE20_PROXY_SMOKE`. If it fails, share `PHASE20 FAILED` and the subsequent Docker logs. Do not run `docker compose down -v` or apply any migration.

This fix is validated by Python local tests only. Actual Windows Caddy smoke remains unverified until user reruns it. The disposable demo backend is in-memory, not production auth.
