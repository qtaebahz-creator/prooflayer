# ProofLayer Phase 23 — Operational Monitoring & Readiness (2026-11-09)

## Scope

This phase builds on the Phase 22 successfully exercised by the user on Windows: PostgreSQL backup/restore, temporary outage and session recovery. It adds a **disposable test-only operational monitoring layer**, without changing the primary database or approved migration history.

### Changes

- `GET /livez`: lightweight process liveness, `200 {"status":"alive"}`. Does not query the database (intentionally still 200 during dependency outage).
- `GET /readyz`: PostgreSQL connectivity probe, `200 {"status":"ready"}` or `503 {"status":"not_ready"}`. On failure, returns only generic status, not DSN/credentials/errors. Responses use `Cache-Control: no-store`.
- Readiness transition event logger emits JSON with only `event`, `state`, and UTC `timestamp`; repeated identical states do not spam logs. This is a **local operational signal**, not production monitoring or alert delivery.
- `phase23/compose.phase23.yml`: fresh disposable PostgreSQL 16.15 data in `tmpfs`, no published DB/backend port; Caddy TLS exposed only to `127.0.0.1:18443`; Docker backend healthcheck probes `/readyz`. Connection timeout is limited to 2 seconds for the disposable backend.
- `scripts/run-phase23-monitoring.py`: independently named Compose project with random secrets and temporary TLS certificate; validates liveness/readiness during injected PostgreSQL pause/unpause, redacted responses, transition logs and cleanup. Requires explicit `--ack-disposable`. The fault injection is **only** to the newly created temporary container.
- Six new Python tests in `tests/test_phase23_monitoring.py` cover status transitions, endpoints, fail-closed exceptions, Compose isolation, runner safety and port guard.

### Local verification

In the artifact creation environment: `PYTHONPATH=src python -m unittest discover -s tests -q` => **283 tests run, OK**. No Docker daemon was available in that environment, so the Docker/HTTPS fault-injection scenario is **not yet validated**. On Windows, expected skips may occur as in Phases 18–22.

### Run on Windows (PowerShell)

From inside the extracted `ProofLayer_Phase23` directory, with Docker Desktop running:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase23-monitoring.py --ack-disposable
```

Success marker: `PASS PHASE23_OPERATIONAL_MONITORING_SMOKE`. The runner cleans up its own randomly named containers/networks even if the test fails. No `docker compose down -v` is run. Do not run any commands against the original ProofLayer database.

### Limitations / release gate

- `/livez` is process-only and `/readyz` checks a simple DB query, not full authorization, schema migration state, storage health or queue processing.
- This version does not have production monitoring, distributed tracing, Prometheus metrics, external alert notifications or SLO-based paging.
- HTTP probe endpoints are reachable through test-only local HTTPS; production deployment should restrict monitoring endpoints as appropriate.
- No disk failure, production TLS termination, load testing, multi-instance throttle coordination, external backup retention or disaster recovery objectives have been validated.
- The review-only billing migration remains unapplied, billing production writes are disabled. This is **not production ready**.
