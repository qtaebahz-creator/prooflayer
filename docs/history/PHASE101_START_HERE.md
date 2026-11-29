# ProofLayer Phase 101 — Portable Disposable Recovery & Local Time Measurement

**Candidate. Not production-ready.** Phase 101 supports a disposable, single-member etcd restore from a verified Phase 96 portable USB snapshot on a **separate Windows host** where available. The actual host's physical independence **is not automatically attested**. The code verifies test-key recovery and measures **one invocation's elapsed duration via Python monotonic timing**, from the start of the `restore` operation until successful verified key read. This is NOT a production RTO. **RPO is NOT measured** (no independent source write-stop/commit timeline). Source snapshot is read-only; no backup deletion, no cleanup, no production network access. The isolated Docker test leaves a new container and internal network intact for evidence.

## Safety

- The `snapshot.db` from Phases 92–100 can contain sensitive etcd content. **Do not transfer the USB snapshot to an untrusted or unencrypted second host.** Use verified encrypted transfer/storage or a sanitized synthetic snapshot instead. Phase 101 does not encrypt or upload it.
- Keep all old `phase96`–`phase100` artifacts unchanged. Use a **new recovery workspace** that does not yet exist. No elevated production readiness is claimed.
- Docker Desktop must be running before `exercise`; the original etcd project must not be used as the restore target. New Docker single-member isolated network has no host-published ports.
- On the second host, install prerequisites compatible with the previously pinned etcd image and support `docker`, `cryptography`, and Python. Never expose Docker services to the host network.

## Local no-Docker checks

From `ProofLayer_Phase101` in PowerShell:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase101_recovery.py" -v
python scripts/run-phase101-recovery.py validate
python scripts/run-phase101-recovery.py rehearse
```

## Portable source and trusted request pin

Use Phase 96 USB snapshot and Phase 100 request; independently verify the request SHA-256 **before transferring** it or copying the pin to the second device (do not derive the trusted pin solely from the potentially untrusted copy on the second host). On the source host:

```powershell
$Request = "%USERPROFILE%\Desktop\New folder129\ProofLayer_Phase100_Candidate_2026-11-16\ProofLayer_Phase100\phase100-external-evidence-request.json"
(Get-FileHash -Algorithm SHA256 $Request).Hash.ToLowerInvariant()
```

Record that hash using a different trusted channel. The pin is the **request file digest**, not Phase100 ZIP hash or observer public-key hash.

On the destination host **only after approving the transfer security**, adapt these paths to the actual USB drive letter and request location:

```powershell
$Media = "G:\ProofLayer_Phase96_Backup_01"
$Request = "C:\ProofLayerEvidence\phase100-external-evidence-request.json"
$TrustedRequestSHA256 = "PASTE_THE_REQUEST_FILE_SHA256_FROM_TRUSTED_SOURCE"
$Workspace = "C:\ProofLayerLabs\phase101-isolated-restore-01"

python scripts/run-phase101-recovery.py inspect `
  --media-directory $Media --request $Request `
  --trusted-request-sha256 $TrustedRequestSHA256
```

If no second host is available, you can perform a **same-host local rehearsal** using the original request file location. Label the observer appropriately. **That will not establish independent recovery.**

## Explicitly authorized, isolated live recovery

Do this only on a disposable Docker-capable lab and after reading the safety section. `exercise` creates a new workspace, restores into an internal-only Docker network with a new etcd cluster ID and verifies the retained test key, while measuring only the elapsed recovery command duration:

```powershell
python scripts/run-phase101-recovery.py exercise `
  --media-directory $Media --request $Request `
  --trusted-request-sha256 $TrustedRequestSHA256 `
  --recovery-workspace $Workspace `
  --observer-label "operator-observed second-host lab; independence not attested" `
  --ack-sensitive-snapshot --ack-disposable --ack-isolated-restore
```

Use `same Windows PC local rehearsal` as the label when running on the original host. **Do not rerun using the same workspace if an error occurred**. Retain any partial workspace for diagnosis.

Then verify the evidence file without invoking Docker:

```powershell
python scripts/run-phase101-recovery.py verify-report `
  --recovery-workspace $Workspace --request $Request `
  --trusted-request-sha256 $TrustedRequestSHA256 `
  --media-directory $Media
Get-Content (Join-Path $Workspace "phase101-recovery-evidence.json") -Raw
```

An independent verifier could validate report and source hashes, but neither SHA-256 self-seals nor an operator-supplied host label proves the machine is separate or the storage is encrypted. The `phase101-recovery-evidence.json` report remains **NOT_PROVEN for physical host independence, RTO/RPO, DR readiness and production**. Any physical-host-loss drill requires a separately authorized controlled experiment and measured workload timelines, not this single-node test.
