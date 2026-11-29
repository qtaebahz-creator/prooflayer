# Phase 96 — Independent Backup Media Evidence & Recovery Readback

**Baseline:** Phase 95 VERIFIED (local snapshot export and isolated restore); Phase 94 Fix 1.

**Status:** CANDIDATE until tested on operator's Windows host.

This phase can **copy a previously verified Phase95 exported snapshot to an operator-chosen medium**, verify its digest, **retrieve** it to a new disposable workspace, restore it to a new internally networked one-member Docker etcd instance, and validate the Phase90 retained key. It cannot cryptographically or physically prove that the destination is an off-host, separate fault domain, even if the destination is a USB drive or the operator says so. Always report `STORAGE_INDEPENDENCE: NOT_PROVEN`, `DR_READY: NO`, `PRODUCTION: BLOCKED`.

**Sensitive data:** snapshot.db contains all etcd data (not encrypted by this tool). Use an authorized encrypted disk and protect its access. Do NOT upload the snapshot or its original full contents to chat, GitHub or shared services. Reports contain local paths and checksums: treat them as operational artifacts.

**NO destructive operations** in Phase96. There is no `rm`, Docker cleanup, Compose down, key deletion, source snapshot rewrite, or production promotion. `restore` creates a *new*, isolated disposable container/network; it never mutates existing etcd containers. There is no automatic cleanup. Never rerun `restore` in a partially restored workspace without inspecting it.

## A. Safe offline checks (PowerShell in `ProofLayer_Phase96`)

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase96_media.py" -v
python scripts/run-phase96-media.py validate
python scripts/run-phase96-media.py rehearse --ack-disposable
```

## B. Verify the intended media is physically distinct

After connecting the *authorized and encrypted* external medium, Windows PowerShell can display device information (these commands are read-only):

```powershell
Get-Volume
Get-Disk | Select-Object Number, FriendlyName, BusType, OperationalStatus, IsBoot, IsSystem
# Replace E with the actual removable media drive letter:
Get-Partition -DriveLetter E | Get-Disk | Select-Object Number, FriendlyName, BusType, IsBoot, IsSystem
```

Do not infer off-host DR from the drive letter or from `BusType=USB` alone. An encrypted removable drive can be disconnected and stored elsewhere, but physically disconnecting it and keeping it in a separate location must be evidenced operationally. The software does **not** independently attest to those facts.

## C. Stage verified Phase95 export onto selected new media folder

```powershell
$SourceExport = "%USERPROFILE%\Desktop\ProofLayer_Phase95_Export_01"
# Replace E: with your own approved encrypted USB/external media. Destination must NOT exist.
$Media = "E:\ProofLayer_Phase96_Backup_01"

python scripts/run-phase96-media.py stage `
  --source-export $SourceExport `
  --media-directory $Media `
  --media-description "operator-selected encrypted external disk" `
  --ack-sensitive-snapshot `
  --ack-new-media-directory

python scripts/run-phase96-media.py verify-media --media-directory $Media --require-source
```

You may now safely eject / disconnect the drive **using Windows**, then reconnect it in a separate operator-observed session. Phase96 does not eject or mount anything. **Do not disconnect during a copy.** After reconnecting, run again:

```powershell
python scripts/run-phase96-media.py verify-media --media-directory $Media
```

If Windows changes the drive letter, the path embedded in the manifest will not match. Do not edit the manifest or its seal: assign the original letter through Windows Disk Management, or use a new work session/copy procedure. An altered manifest invalidates the evidence.

## D. Retrieve onto a *new* local disposable recovery workspace

```powershell
$Recovery = "%USERPROFILE%\Desktop\ProofLayer_Phase96_Recovery_01"
python scripts/run-phase96-media.py retrieve `
  --media-directory $Media `
  --recovery-workspace $Recovery `
  --ack-sensitive-snapshot `
  --ack-new-recovery
```

After successful verified retrieval, the external medium may be removed; the local copy remains sufficient for the next isolated Docker restore. Detached retrieval does *not* prove actual drive/media-loss survivability. Keep original exported and media copies untouched.

## E. Optional live isolated restore (creates **one** new Docker container and network)

```powershell
python scripts/run-phase96-media.py restore `
  --recovery-workspace $Recovery `
  --ack-disposable `
  --ack-isolated-restore

python scripts/run-phase96-media.py verify-live `
  --recovery-workspace $Recovery `
  --ack-disposable `
  --ack-readonly-live
```

**Important:** `restore` is not Docker-read-only. It creates a new *isolated lab* but does not stop, change, or delete any existing container.

## F. Final readiness and evidence

```powershell
python scripts/run-phase96-media.py readiness `
  --media-directory $Media `
  --recovery-workspace $Recovery

Get-Content (Join-Path $Recovery "phase96-verification-evidence.json") -Raw
```

Expected terminal outcomes on successful test:

- `PHASE96_MEDIA: MEDIA_COPY_VERIFIED_IN_THIS_SESSION`
- `PHASE96_MEDIA: MEDIA_SHA256_READBACK_VERIFIED`
- `PHASE96_MEDIA: MEDIA_SNAPSHOT_RETRIEVED_SHA256_VERIFIED`
- `PHASE96_MEDIA: ISOLATED_RESTORE_STARTED_NOT_YET_VERIFIED`
- `PHASE96_MEDIA: ISOLATED_MEDIA_RESTORE_KEY_VERIFIED_LIVE`
- `PHASE96_MEDIA: MEDIA_RECOVERY_EVIDENCE_VERIFIED_OFFHOST_NOT_PROVEN`

All still include `PHASE96_STORAGE_INDEPENDENCE: NOT_PROVEN`, `PHASE96_DR_READY: NO`, `PRODUCTION: BLOCKED`.

## Remaining proof requirements

- External trusted storage inventory, independently established fault-domain separation and authenticated custody/immutability evidence.
- Encrypted at-rest backup with key recovery independent of the failing host.
- Demonstrated isolated recovery after actual loss/unavailability of original host/storage.
- Measured end-to-end RTO/RPO for specified workloads.
- Independent multi-host etcd/PostgreSQL HA, quorum/fencing, and app-level recovery.

**Never publish or upload snapshot.db itself.**
