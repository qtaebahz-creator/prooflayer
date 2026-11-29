# ProofLayer Phase 100 — Independent Recovery Readiness & External Evidence Validation

Candidate. Offline and non-destructive. This phase supports **cryptographically signed observer claims**, and **does not prove** independent physical host, at-rest encryption, physical-host-loss recovery, measured RTO/RPO, external fencing, or production readiness. No network, Docker, uploads, deletion, or automatic copying of snapshot bytes. The original snapshot and previous reports are read-only.

## Windows prerequisites

Python 3.14 with `cryptography` installed; Phase 99 local verification completed and source artifacts accessible. Run commands from the extracted `ProofLayer_Phase100` directory:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase100_evidence.py" -v
python scripts/run-phase100-evidence.py validate
python scripts/run-phase100-evidence.py rehearse
```

## Source paths — original Windows test workstation

```powershell
$Media = "G:\ProofLayer_Phase96_Backup_01"
$Phase97 = "%USERPROFILE%\Desktop\New folder126\ProofLayer_Phase97_Candidate_2026-11-15\ProofLayer_Phase97"
$Phase98 = "%USERPROFILE%\Desktop\New folder127\ProofLayer_Phase98_Candidate_2026-11-15\ProofLayer_Phase98"
$Phase99 = "%USERPROFILE%\Desktop\New folder128\ProofLayer_Phase99_Candidate_2026-11-16\ProofLayer_Phase99"
$Challenge = Join-Path $Phase97 "phase97-custody-challenge.json"
$Receipt = Join-Path $Phase97 "phase97-custody-receipt.json"
$Attestation = Join-Path $Phase98 "phase98-signed-attestation.json"
$Public = Join-Path $Phase98 "phase98-witness-public.pem"
$Enrollment = Join-Path $Phase99 "phase99-witness-enrollment.json"
$Phase98Report = Join-Path $Phase98 "phase98-verification.json"
$Phase99Report = Join-Path $Phase99 "phase99-recovery-gates.json"
$Recovery = "%USERPROFILE%\Desktop\ProofLayer_Phase96_Recovery_01"
$RegistryPin = "466fb8979b19caf1a57fa81f2e6a72c03488c82d8310fde05dfd8a4c06058153"
$Request = Join-Path (Get-Location) "phase100-external-evidence-request.json"
$Observation = Join-Path (Get-Location) "phase100-observer-receipt.json"
$ObserverPublic = Join-Path (Get-Location) "phase100-observer-public.pem"
$ObserverPrivate = Join-Path (Get-Location) "phase100-observer-private.pem"
$Report100 = Join-Path (Get-Location) "phase100-recovery-gates.json"
```

Before proceeding, check media health, security, and existence. Phase96 USB snapshot contains **potential secrets**; do not transfer it to a new computer unless properly encrypted or replaced by sanitized synthetic material. A description such as "encrypted USB" does not prove encryption.

## Step 1 — issue cryptographic request

```powershell
python scripts/run-phase100-evidence.py prepare `
  --phase99-report $Phase99Report --media-directory $Media `
  --challenge $Challenge --receipt $Receipt --attestation $Attestation `
  --public-key $Public --enrollment $Enrollment `
  --trusted-registry-sha256 $RegistryPin `
  --phase98-report $Phase98Report --recovery-workspace $Recovery `
  --output $Request

python scripts/run-phase100-evidence.py inspect --media-directory $Media --request $Request
```

## Step 2 — local rehearsal of observer signature (NOT external proof)

Create a **new** observer key. For an actual second host, generate and keep the private key *only there* using `scripts/run-phase98-attestation.py keygen`, and trust its fingerprint via a genuinely independent controlled communication channel. The following uses this same PC for a safe local rehearsal:

```powershell
python scripts/run-phase98-attestation.py keygen `
  --private-key $ObserverPrivate --public-key $ObserverPublic
```

Record the output public-key fingerprint outside the files being assessed. Do not send any private key or passphrase.

```powershell
python scripts/run-phase100-evidence.py observe `
  --media-directory $Media --request $Request `
  --private-key $ObserverPrivate --output $Observation `
  --observer-label "local test observer" `
  --host-observation "Same Windows host local rehearsal only" `
  --custody-observation "USB mounted locally; physical independence not proven" `
  --ack-sensitive-snapshot
```

`observe` can accept `--encryption-evidence <existing-file>`, `--recovery-evidence <existing-file>`, `--rto-seconds <n>` and `--rpo-seconds <n>`. Such evidence is hashed without being copied, and **not automatically trusted or elevated to PASS**.

## Step 3 — verify signed observer receipt and source chain

Set `$ObserverFingerprint` to the **actual** 64-character fingerprint displayed by the new observer key generation. No placeholders.

```powershell
$ObserverFingerprint = "REPLACE_WITH_ACTUAL_NEW_OBSERVER_FINGERPRINT"

python scripts/run-phase100-evidence.py assess `
  --phase99-report $Phase99Report --media-directory $Media `
  --challenge $Challenge --receipt $Receipt --attestation $Attestation `
  --public-key $Public --enrollment $Enrollment `
  --trusted-registry-sha256 $RegistryPin `
  --request $Request --observation $Observation `
  --observer-public-key $ObserverPublic --observer-fingerprint $ObserverFingerprint `
  --phase98-report $Phase98Report --recovery-workspace $Recovery `
  --output $Report100

python scripts/run-phase100-evidence.py verify-report `
  --phase99-report $Phase99Report --media-directory $Media `
  --challenge $Challenge --receipt $Receipt --attestation $Attestation `
  --public-key $Public --enrollment $Enrollment `
  --trusted-registry-sha256 $RegistryPin `
  --request $Request --observation $Observation `
  --observer-public-key $ObserverPublic --observer-fingerprint $ObserverFingerprint `
  --phase98-report $Phase98Report --recovery-workspace $Recovery `
  --report $Report100

Get-Content $Report100 -Raw
```

## Optional distinct second physical computer

Only after explicit encryption/security approval: copy the Phase96 medium and the request JSON to the other computer. Never copy the original private signing key. On that computer, run `inspect`, generate *its own* protected Ed25519 observer key, and `observe`. Return only observer public key + signed observer receipt via the chosen trusted process, anchoring the fingerprint independently. On the original computer run `assess` and `verify-report`. Neither signature nor operator-supplied notes proves the remote computer, secure independent storage, measured RTO/RPO, or actual host-loss recovery. All remain NOT_PROVEN.

## Final status

- `PHASE100_EVIDENCE: OBSERVER_SIGNATURE_VALIDATED_INDEPENDENCE_NOT_PROVEN` (expected for valid local flow)
- `PHASE100_INDEPENDENT_HOST: NOT_PROVEN`
- `PHASE100_DR_READY: NO`
- `PRODUCTION: BLOCKED`

**No production or disaster-recovery certification is made by Phase100.**
