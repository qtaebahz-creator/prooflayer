# ProofLayer Phase 98 — Signed Witness Receipt (Candidate)

**Purpose:** Phase 97 custody receipt can be cryptographically signed with an Ed25519 witness private key and checked by the originating operator using a **previously trusted, independently obtained public-key fingerprint**. The source media, etcd, PostgreSQL and earlier evidence are read-only. No Docker or network operations are performed by the Phase 98 CLI.

**Hard security boundary:** signature validity proves possession of the pinned private key, NOT that it came from a second physical host, is TPM backed, is encrypted at rest, or proves disaster recovery. The witness device information is supplied by an operator; Phase 98 does not attest it. `PHASE98_STORAGE_INDEPENDENCE: NOT_PROVEN`, `PHASE98_DR_READY: NO`, `PRODUCTION: BLOCKED` are deliberately unchanged. This step is not a measured host-loss test.

**Prerequisites:** Python 3.11+ and `cryptography` with Ed25519 support on **both** machines. Install the package in a controlled environment following organizational package policy, e.g. `python -m pip install cryptography` if approved. Snapshot contains potentially sensitive etcd secrets. **Do not attach or upload the snapshot to ChatGPT or untrusted cloud services.** If encryption at rest of the USB drive has not been established, do not expose that copy to a second machine; use a verified encrypted drive or a disposable, sanitized test snapshot instead. Do not treat a FAT32 drive as encrypted.

## A. Tests on the original Windows machine

Open the extracted `ProofLayer_Phase98` directory:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase98_attestation.py" -v
python scripts/run-phase98-attestation.py validate
python scripts/run-phase98-attestation.py rehearse
```

## B. On a separately administered witness machine (when safe to transfer media)

Copy the **Phase 97 challenge** file to the witness, but do NOT copy the witness's private key back to the origin. Use the Phase 97 script there to create a **new receipt**; the existing Phase 97 local receipt is not independent.

```powershell
$Media = "G:\ProofLayer_Phase96_Backup_01"  # adjust for actual drive
$Challenge = "C:\witness\phase97-custody-challenge.json"
$Receipt = "C:\witness\phase98-remote-receipt.json"
$Private = "C:\witness\witness-private-ed25519.pem"
$Public = "C:\witness\witness-public-ed25519.pem"
$Signed = "C:\witness\phase98-signed-attestation.json"
python scripts/run-phase97-custody.py inspect --media-directory $Media --challenge $Challenge
python scripts/run-phase97-custody.py receive --media-directory $Media --challenge $Challenge --receipt $Receipt --receiver-label "independent witness operator" --storage-observation "operator statement; hardware not attested" --ack-sensitive-snapshot
python scripts/run-phase98-attestation.py keygen --private-key $Private --public-key $Public
python scripts/run-phase98-attestation.py attest --media-directory $Media --challenge $Challenge --receipt $Receipt --private-key $Private --output $Signed --witness-label "second machine operator" --environment-observation "self-reported different host; not hardware attested" --ack-sensitive-snapshot
```

Choose a unique, strong passphrase for the witness private key. Passphrase prompts are interactive, not command-line arguments. Keep `$Private` encrypted at rest, separate from USB and the exported report. Verify the fingerprint of `$Public` **out of band** with a trusted recipient/channel before marking it trusted. The fact it appears in a report or chat alone does not make it trusted. Restrict Windows ACLs on private key and receipt folders.

## C. On the origin, independently verify the returned signature

Return only `$Receipt`, `$Signed` and `$Public` to original machine, plus the fingerprint independently confirmed. The original Phase 97 challenge and media must also remain available for this strict check. The witness private key must **never** be returned.

```powershell
$Media = "G:\ProofLayer_Phase96_Backup_01"
$Challenge = "C:\path\to\phase97-custody-challenge.json"
$Receipt = "C:\path\to\phase98-remote-receipt.json"
$Signed = "C:\path\to\phase98-signed-attestation.json"
$Public = "C:\path\to\witness-public-ed25519.pem"
$TrustedFingerprint = "REPLACE_WITH_INDEPENDENTLY_CONFIRMED_64_CHAR_HEX_SHA256"
$Report = Join-Path (Get-Location) "phase98-witness-verification.json"
python scripts/run-phase98-attestation.py verify --media-directory $Media --challenge $Challenge --receipt $Receipt --attestation $Signed --public-key $Public --trusted-fingerprint $TrustedFingerprint --output $Report
Get-Content $Report -Raw
```

Expected only after successful cryptographic verification:

```
PHASE98_ATTESTATION: ED25519_SIGNATURE_AND_SNAPSHOT_CONTEXT_VERIFIED
PHASE98_STORAGE_INDEPENDENCE: NOT_PROVEN
PHASE98_DR_READY: NO
PRODUCTION: BLOCKED
```

## Optional same-machine rehearsal (no independent evidence)

It is acceptable to use existing Phase97 local receipt and generate a **new** witness key and attestation on the same machine to test the code. It **does not** establish a trusted independent witness. Label the observation explicitly as `LOCAL TEST ONLY`. The previous `phase97-custody-receipt.json` can be used for this rehearsal. Do not confuse cryptographic signature validation with physical host identity or an off-site disaster recovery test.

## Current deferred gates

- Independent host identity and fault-domain attestation (e.g. hardware-backed identity + independently established chain of trust).
- Verified encrypted-at-rest snapshot custody and separation of private keys.
- Physical loss scenario from an isolated host and measured RTO/RPO.
- Independent hosts/quorum, verified external fencing, production change management.

No files are overwritten, no snapshots are deleted, and no live Docker action is taken by this Phase98 tooling.
