# ProofLayer Phase 107 — Encrypted Backup & Key Management (Candidate)

Phase 107 adds **a new encrypted portable copy** of three verified Phase 96 media files. It does not encrypt the existing original USB data in place and does not verify hardware-backed key custody. `PRODUCTION: BLOCKED`, `DR_READY: NO` remain invariant.

## Prerequisites

Windows PowerShell, Python with `cryptography` installed, existing Phase96 verified media `G:\ProofLayer_Phase96_Backup_01`. Run in `ProofLayer_Phase107` directory. No Docker required.

**Caution:** Existing G: source contains an unencrypted snapshot unless separately protected; *do not move it to another machine without protecting the transport and storage*. Do not move private Ed25519 key files or expose encryption passphrase in chat, environment variables, command-line options, scripts or version control. Save the passphrase in a managed password vault and test access by an authorized recovery operator. Back up the encrypted package and its independently pinned SHA256; do not solely store them with the key.

## 1. Offline tests

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase107_encrypted_backup.py" -v
python scripts/run-phase107-encrypted-backup.py validate
python scripts/run-phase107-encrypted-backup.py rehearse
```

## 2. Create new encrypted package

```powershell
$Media = "G:\ProofLayer_Phase96_Backup_01"
$Encrypted = Join-Path $HOME "Desktop\ProofLayer_Phase107_Encrypted_01"
Test-Path $Media      # True
Test-Path $Encrypted  # False required
python scripts/run-phase107-encrypted-backup.py encrypt `
  --media-directory $Media `
  --output $Encrypted `
  --ack-sensitive-snapshot
```

The program prompts for a **new passphrase of 16+ characters twice** and prints `PIN ENCRYPTED MANIFEST SHA256 THROUGH INDEPENDENT CHANNEL: ...` followed by `ENCRYPTED_COPY_CREATED_ORIGINAL_MEDIA_PRESERVED`. Do **not** paste a placeholder or the ZIP SHA256 in place of this manifest SHA256. Independently retain and corroborate the actual printed value (or an externally approved trust anchor). Set it to:

```powershell
$ManifestPin = "PASTE_ACTUAL_64_CHARACTER_MANIFEST_SHA256_HERE"
```

## 3. Verify entire encrypted package, without creating plaintext files

```powershell
python scripts/run-phase107-encrypted-backup.py verify `
  --package $Encrypted `
  --trusted-manifest-sha256 $ManifestPin
```

The program asks for the passphrase; expected `ENCRYPTED_FILES_AUTHENTICATED_NO_PLAINTEXT_WRITTEN`. The manifest is separately pinned and each of the three cipher files is AES-256-GCM authenticated with unique 96-bit nonces and context-bound AAD. Key derived with scrypt N=32768 r=8 p=1 using random 128-bit salt.

## 4. OPTIONAL: decrypt into a *fresh disposable* workspace

The recovered workspace **contains plaintext confidential Snapshot**; do not run this unless there is a specific recovery need. Prefer testing the encrypted package on an isolated encrypted volume, with access restricted to the operator.

```powershell
$Plaintext = Join-Path $HOME "Desktop\ProofLayer_Phase107_PLAINTEXT_Recovery_01"
Test-Path $Plaintext # MUST be False
python scripts/run-phase107-encrypted-backup.py recover `
  --package $Encrypted `
  --trusted-manifest-sha256 $ManifestPin `
  --workspace $Plaintext `
  --ack-plaintext-workspace
```

All ciphertexts are verified **before writing any plaintext**. When successful, the output contains `snapshot.db`, `snapshot-evidence.json`, `phase96-media-manifest.json`, and `phase107-decryption-receipt.json`. The original Phase96 media manifest records the original absolute G: path: it is **deliberately not rewritten** or presented as newly authenticated physical media. This step proves only local authenticated decryption and integrity, **not** isolated Docker restoration, independent host recovery, or production RTO/RPO.

After an operator-approved successful test, apply your organization's secure disposal process to any plaintext workspace; Phase107 performs no automatic cleanup.

## 5. Evidence boundary and known limitations

- Encryption protects newly created copy only, not existing unencrypted source data or transport.
- It does not prove passphrase custody, password strength entropy, disk/volume encryption, offline storage, immutability, physical host separation or disaster recovery readiness.
- Manifest SHA256 is necessary for identity binding but requires external independent pinning, not merely computing it from downloaded files.
- `recover` is not a full etcd restore: it verifies decryption of Snapshot bytes only.
- Failed recovery can leave a partial plaintext workspace if an unexpected storage error occurs after authentication; handle it as sensitive and never overwrite/reuse it.
- The required passphrase is not recoverable. Loss of both the passphrase and any managed backup means the encrypted package may be unusable.
- Original source Snapshot, Phase106 audit register, previous private keys and Docker source cluster are preserved.

**Pass criteria for Phase107 locally:** 28 new unit tests (allow explicit platform skips if present), offline policy, successful encrypted package creation, `verify` with manually pinned manifest, and optional authenticated recovery in a fresh restricted workspace. Completion only authorizes `ENCRYPTED_PORTABLE_COPY_VERIFIED_LOCAL`, not `DR_READY` or `PRODUCTION_READY`.
