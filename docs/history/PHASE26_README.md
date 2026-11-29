# ProofLayer Phase 26 — Dependency Baseline & Advisory-Scan Gate (2026-11-09)

## What is included

An **offline, read-only inventory and candidate direct-dependency pin baseline**. It does not change the Phase23 Docker fixture, production code, SQL, Windows settings, or running Docker images.

- `phase26/requirements-direct-pinned.txt` contains candidate **direct** pins for cryptography 50.0.2, psycopg 3.3.8, and psycopg-binary 3.3.8, based on versions observed on Windows earlier. It is NOT a complete dependency graph and NOT hash-locked.
- `phase26/Dockerfile.backend.REVIEW_ONLY` illustrates a version-pinned test image with a Python base that still needs a verified image digest and `pip check`; **it is not linked to any Compose service**.
- `scripts/phase26_dependency_audit.py` runs offline pin/integrity guardrails; with `--scan`, runs an explicit online pip-audit lookup on direct pins.
- `tests/test_phase26_dependency_audit.py` adds 12 defensive tests.

## Windows validation

Open PowerShell in `ProofLayer_Phase26`:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/phase26_dependency_audit.py
```

**To check current known PyPI advisories (network required):**

```powershell
python -m pip install pip-audit
python scripts/phase26_dependency_audit.py --scan
```

The scan is read-only for ProofLayer files and databases. It queries external advisory services and must be rerun regularly; online results can change. Exit code 2 means findings, incomplete scan, or tool/network failure. Do **not** interpret a static PASS as a vulnerability clean bill.

**More complete audit:** Create a fresh Python 3.12 isolated environment or image from the approved lockfile (which has not yet been produced), then audit all transitive packages, Python base OS packages and Caddy/PostgreSQL images. `pip-audit --no-deps` here only checks the exact direct pins supplied; it does NOT resolve the complete installed dependency tree. Pin wheels with SHA256 per platform and validate with pip `--require-hashes` before adopting a reproducible build. Avoid running `--fix` on the project.

## Stage / production blockers

- No fully resolved hash-locked transitive requirements or validated reproducible build.
- Vulnerability scan must run online; no current CVE finding is claimed by this package.
- OS/container-image CVE scans (Caddy, Python, PostgreSQL) are not included.
- Existing Phase23 fixture remains ephemeral, not durable staging.
- Secrets, external encrypted backup retention, alerting and billing review remain incomplete.
- Do not apply `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql` or touch the original PostgreSQL databases.

## Provenance

The previous console output showed a truncated base-image digest, not a verifiable complete SHA256. No digest was invented or inserted. Exact base-image digest verification and OS package scanning remain future requirements.
