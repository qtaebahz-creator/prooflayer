# ProofLayer Phase 28 — Verified offline installation and OCI image audit

## Delivered

`/scripts/phase28_container_audit.py` adds four explicit checks:

1. `--verify-artifacts`: recheck genuine Phase27 wheel/lock/SBOM hashes.
2. `--offline-install`: **real pip installation** of six wheels into a temporary directory, followed by module imports, in isolated Linux CPython 3.12. Not a dry-run.
3. `--image-inventory`: record the real locally pulled Docker RepoDigest(s) of Python, Caddy, and PostgreSQL images. This only reads Docker metadata, does not deploy anything. Does not claim selected architecture's manifest digest is approved for production.
4. `--scan-images --ack-network`: optional Trivy image CVE scan of the three actual image tags; requires user-installed Trivy and network access to advisory data. Returns explicit findings and never labels production ready. Report is printed, and the user may redirect stdout to a file.

**NOT INCLUDED:** Phase27 wheelhouse bytes created on the user's Windows computer. Those artifacts were generated AFTER the Phase27 ZIP was delivered and are not accessible here. Do not regenerate fake hashes. Copy the actual `phase27/artifacts` folder from Phase27 on Windows to the equivalent folder of Phase28 before running offline checks. All scripts and tests use a fresh Phase28 directory. No original databases are accessed. No production/billing migrations are run.

## Windows PowerShell

Unpack Phase28 into a new folder; open PowerShell inside `ProofLayer_Phase28`. Run:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
```

Before the artifact checks, copy Phase27's generated `phase27/artifacts` folder from your existing Phase27 directory into this Phase28 directory. You may copy it in File Explorer; preserve all six `.whl` files, manifest, lockfile and SBOM. **Never copy into an original or production application directory.**

Verify integrity on Windows:

```powershell
python scripts/phase28_container_audit.py --verify-artifacts
```

Test a **real offline installation** with no outbound network, Docker network none and a read-only bind mount:

```powershell
docker run --rm --network none --mount "type=bind,source=$($PWD.Path),target=/work,readonly" -w /work python:3.12-slim python scripts/phase28_container_audit.py --offline-install
```

Get image digest inventory from the Docker images you already pulled:

```powershell
python scripts/phase28_container_audit.py --image-inventory
```

If an image is not present locally, use `docker pull <exact image tag>` and re-run inventory. Do not infer digests. If the Docker scanner is **already installed** and approved, run:

```powershell
python scripts/phase28_container_audit.py --scan-images --ack-network
```

For Trivy installation guidance consult its official project. The script does not install Trivy or modify images. `--ack-network` permits Trivy to download the current vulnerability database; it must be opt-in. A clean result applies only to the database/time and image tags scanned. Preserve outputs in a safe report location if needed.

## Security limitations and next actions

- Downloaded and verified CPython 3.12 Linux AMD64 wheels are platform-specific.
- Real offline installation is **not** a byte-for-byte reproducible OCI image build.
- Docker tag-to-digest is recorded but NOT an approved pinned production image; platform selection and signatures must be reviewed.
- Trivy may report vulnerabilities in OS packages. Each finding requires severity and exploitability triage, not silent auto-updates.
- Python package advisories must be assessed separately using the complete resolved lock (not only Phase26 direct pins). The existing Phase26 scan covered direct pins only.
- Persistent staging, centralized alerts, secret manager, encrypted remote backups, signed images and billing migration remain pending.
- `ResourceWarning` and three Windows skips from earlier phases still require hygiene review.
- Never deploy to production, remove Docker volumes or apply `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql`.

**Status:** `PHASE28_IMPLEMENTED_PENDING_WINDOWS_IMAGE_SCAN_NOT_PRODUCTION_READY`.
