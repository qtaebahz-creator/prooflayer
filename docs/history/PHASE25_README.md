# ProofLayer Phase 25 — Parsed Docker Compose Preflight (2026-11-09)

## Scope

A **read-only, no-container** check of the existing *disposable Phase23* Docker Compose configuration, using Docker Compose's JSON renderer instead of only searching YAML source text. It checks that the test database remains ephemeral and unpublished, backend remains private, HTTPS binds only to localhost, application source mounts are read-only, and the billing draft is not mounted.

**This is not production staging**, nor a production-security review. The original Phase24 code, operational smoke scripts, databases and draft billing migration are unchanged. This phase intentionally does not install software or alter Docker services.

## New files

- `scripts/phase25_compose_preflight.py`: performs `docker compose config --format json`, capturing rendered config entirely in memory. The command uses randomly generated disposable placeholder credentials and an empty temporary certificate directory. It emits only a sanitized Boolean report, never interpolated connection strings or secrets.
- `tests/test_phase25_compose_preflight.py`: twelve offline unit/mutation tests for parsed configuration guardrails.

## Verification on Windows

From the `ProofLayer_Phase25` folder in PowerShell:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/phase24_readiness_audit.py
python scripts/phase25_compose_preflight.py --docker
```

Expected parsed preflight status:

`STAGING_COMPOSE_PREFLIGHT_PASS_NOT_PRODUCTION_READY`

The third command **does not** start containers, apply migrations, create named volumes, or contact your PostgreSQL server. A failing Docker Compose invocation is reported without exposing potentially sensitive rendered values.

## Release blockers / NO-GO

1. The test fixture uses PostgreSQL tmpfs. A **separate, durable staging design** with backups and restore validation is needed; do not reuse this fixture for real data.
2. Runtime Compose validation here covers test configuration only. External production exposure, TLS trust chain, identity provider, load and fault behavior remain unreviewed.
3. `Dockerfile.backend` still installs range-based Python dependencies without a hash-locked requirements file. Current CVE scanning and SBOM generation have **not** been performed.
4. Secrets manager, centralized logging, alerting, off-site encrypted backup retention, RPO/RTO drills, and production authentication controls are not validated.
5. Billing migration remains REVIEW_ONLY, not approved for real or persistent staging databases.
6. Windows tests may skip symlink privilege tests; warnings from HTTPError cleanup also remain a quality issue.

## Integrity note

No historical SQL migration reconstruction was claimed to be the verified original. Use phase16 and phase17 disposable results only as integration evidence, not as approval to promote the schema.
