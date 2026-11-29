# ProofLayer Phase 102 — Independent Recovery Host Validation & End-to-End DR Drill (Candidate)

This release adds a portable second-host **procedure** and a measured, **disposable** etcd restore. It does not certify that any test ran on a physically distinct host. Operator-provided source/observer host labels are not verified physical identities. No hardware TPM or external custody attestation; no production RTO, RPO, HA, fencing or DR readiness.

**Safety**: the snapshot `snapshot.db` can include secrets from the source etcd cluster and the FAT32 USB used in prior phases was not proven encrypted. Do not transfer snapshot media to an untrusted second PC or cloud service. Prefer a designated encrypted media and authorized host, or use a sanitized lab-only snapshot. The CLI never uploads anything and never automatically deletes Docker resources or files. It creates a new isolated etcd Docker container and network only when you run `drill` with three explicit acknowledgements. Don't rerun a failed drill using the same workspace; inspect it first. The original source cluster is not intentionally modified.

## Run offline tests on primary Windows PC

Extract ZIP and open PowerShell inside `ProofLayer_Phase102`:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase102_drill.py" -v
python scripts/run-phase102-drill.py validate
python scripts/run-phase102-drill.py rehearse
```

## Prepare a portable drill plan on the primary host

```powershell
$Media = "G:\ProofLayer_Phase96_Backup_01"
$Phase100 = "%USERPROFILE%\Desktop\New folder129\ProofLayer_Phase100_Candidate_2026-11-16\ProofLayer_Phase100"
$Request = Join-Path $Phase100 "phase100-external-evidence-request.json"
$Pin = (Get-FileHash -Algorithm SHA256 $Request).Hash.ToLowerInvariant()
# IMPORTANT: On a different host, verify the trusted request SHA-256 out of band.
$Plan = Join-Path (Get-Location) "phase102-handoff-plan.json"
python scripts/run-phase102-drill.py prepare `
  --media-directory $Media --request $Request --trusted-request-sha256 $Pin `
  --source-host-label "primary Windows lab (operator assertion)" --output $Plan
python scripts/run-phase102-drill.py inspect `
  --plan $Plan --request $Request --trusted-request-sha256 $Pin --media-directory $Media
```

The new handoff plan has no snapshot bytes. It has a random nonce, prior hashes and declared primary host label. Keep the full Phase102 code, the plan and the request available to the secondary computer. Do not transfer the source private keys; no keys are required for Phase102.

## Real second-host test (optional, only on a genuinely separate authorized Windows PC)

- Install Python, Docker Desktop, and required images on that computer. The existing Phase92 restore implementation needs an isolated Docker environment. Make a safe snapshot available on **protected media** and verify the pinned request hash via an independent trusted channel. Paths may change on the second PC, but `phase96-media-manifest.json` contains an original media path; this legacy portability check can refuse a changed drive/path. Do not edit manifests to bypass verification. If the media manifest requires the old path, choose a matching path or stop and report the limitation.
- Extract the full Phase102 ZIP on the second PC, open PowerShell in its root and set `PYTHONPATH="."`.
- Choose an unused recovery directory, preferably a folder on the second PC's protected local disk. Do not use the original primary PC's restore workspace.

```powershell
$Media = "G:\ProofLayer_Phase96_Backup_01"  # replace with verified mounted media path
$Request = "C:\Phase102-Handoff\phase100-external-evidence-request.json"
$Plan = "C:\Phase102-Handoff\phase102-handoff-plan.json"
$Pin = "PASTE_TRUSTED_PHASE100_REQUEST_SHA256_HERE"  # not the Phase102 ZIP hash
$Workspace = "C:\Phase102-Recovery-Lab-01"          # must not exist
python scripts/run-phase102-drill.py inspect --plan $Plan --request $Request `
  --trusted-request-sha256 $Pin --media-directory $Media
python scripts/run-phase102-drill.py drill --plan $Plan --request $Request `
  --trusted-request-sha256 $Pin --media-directory $Media `
  --recovery-workspace $Workspace `
  --observer-host-label "secondary physical PC (operator assertion)" `
  --ack-sensitive-snapshot --ack-disposable --ack-isolated-restore
python scripts/run-phase102-drill.py verify-report --plan $Plan --request $Request `
  --trusted-request-sha256 $Pin --recovery-workspace $Workspace --media-directory $Media
Get-Content (Join-Path $Workspace "phase102-host-drill-evidence.json") -Raw
```

**Local test**: on the same PC you can run the drill using `--observer-host-label "same PC second local run (not independent)"` and a new empty workspace; do not claim second-host independence. The application does not attest physical host provenance in either case.

Measured times:
- `restore_to_verified_key_seconds`: Phase101's strictly scoped Docker restore + verified test key read.
- `local_preflight_plus_restore_and_verification_seconds`: Phase102's locally measured Phase101 execution and offline evidence check (includes copying portable snapshot to disposable workspace).
Neither is a production RTO (which includes detection, response, deployment, and service-level readiness). RPO is not measurable without a known last committed write and recovery point. This lab does not simulate physical host loss or validate external fencing.

**Expected decision after success:** `PHASE102_INDEPENDENT_HOST: NOT_PROVEN`, `PHASE102_RTO_RPO: NOT_PROVEN`, `PHASE102_DR_READY: NO`, `PRODUCTION: BLOCKED`.
