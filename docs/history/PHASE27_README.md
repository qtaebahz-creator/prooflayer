# ProofLayer Phase 27 — Hash-locked Python wheelhouse and dependency inventory

## What this phase actually adds

`/scripts/phase27_supply_chain.py` downloads Python wheel packages in a **disposable Python 3.12 Linux amd64 container** (explicit network opt-in), then prepares an **offline, wheel SHA256-hashed**, fully resolved requirements file, a CycloneDX-format wheel inventory (SBOM), and a machine-readable manifest. Generation uses an *exclusive new directory*: an existing wheelhouse is **never overwritten**. All downloaded artifacts are required to be wheels; package names and versions are verified against wheel metadata. The lock is validated using `pip install --dry-run --ignore-installed --require-hashes --no-index` in the same container.

This is a candidate **Linux x86_64 / CPython 3.12 wheel set**, not a universal lockfile. It is generated on demand, not bundled as if externally verified. `phase21/`, `phase23/`, PostgreSQL, billing draft and all running Docker images are unchanged. No production-ready claim.

## Windows (PowerShell), inside ProofLayer_Phase27

First, review that Docker Desktop runs (`docker info --format '{{.ServerVersion}}'`). In the new extracted Phase27 directory:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/phase27_supply_chain.py --verify
```

The second command should initially return `BLOCKED` because the real downloaded wheelhouse does not exist. **This is expected**, not a failed project test.

To generate the lock and SBOM from real package files on Linux Python 3.12 (requires internet and Docker; writes ONLY to `phase27/artifacts`):

```powershell
docker run --rm --mount "type=bind,source=$($PWD.Path),target=/work" -w /work python:3.12-slim python scripts/phase27_supply_chain.py --generate --ack-network
```

Then independently verify hashes and run an **offline** package resolver check:

```powershell
python scripts/phase27_supply_chain.py --verify
docker run --rm --network none --mount "type=bind,source=$($PWD.Path),target=/work" -w /work python:3.12-slim python scripts/phase27_supply_chain.py --verify --verify-install
```

Expected final statuses: `GENERATED_AND_PIP_HASH_DRY_RUN_PASSED_NOT_PRODUCTION_READY` then `WHEEL_HASHES_AND_MANIFEST_VERIFIED_NOT_PRODUCTION_READY`. The full generated lock will contain *all actual downloaded Python wheels*, not only the three direct pins. The SBOM enumerates Python wheels; it does not inventory OS packages, the database or Caddy images.

## Scan vulnerabilities after generation

With `pip-audit` installed on Windows, run:

```powershell
python -m pip_audit --no-deps --disable-pip -r phase27/artifacts/requirements-linux-py312.lock
```

The advisory service must be online. Save the actual output; do not infer a clean result from a tool installation or offline hash verification. If your pip-audit version does not support the generated hash syntax, use a fresh isolated auditor environment and extract only the pinned name/version pairs for the audit, without weakening hash requirements for installation.

For the Docker base image, record its **real** digest on Windows:

```powershell
docker image inspect python:3.12-slim --format '{{json .RepoDigests}}'
```

Then use an approved image scanning tool (e.g. Docker Scout or Trivy if installed and supported), and record results for `python:3.12-slim`, `caddy:2.10.2-alpine`, and `postgres:16.15-alpine`. The script does not silently install a scanner or claim the images are CVE-free. All current production and test Dockerfiles remain unchanged until a reviewed release explicitly approves a base digest and wheel lock.

## Remaining blockers

- The generated wheel lock still needs an approved base image **digest**, independent online CVE scan (including transitive wheels), and OCI/OS vulnerability scanning.
- This does not constitute byte-for-byte image reproducibility; pip wheel lock is only one input.
- Test deployment uses temporary PostgreSQL, not persistent staging. Secrets management, encrypted offsite backups, alerts, production TLS, and billing migration are **unapproved**.
- Never apply `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql` to existing databases.
