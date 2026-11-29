# ProofLayer Phase 99 — Trusted Witness Enrollment & Independent Recovery Evidence Gates

## Security interpretation

Phase 99 records an **operator-approved Ed25519 public-key fingerprint** and re-verifies the **Phase 97 challenge, receipt and snapshot bytes**, the **Phase 98 digital signature**, and optionally the **Phase 96 isolated recovery evidence**. The enrollment JSON contains a local SHA-256 self-seal and its whole-file SHA-256 must be **pinned outside the transport path**. This is a local trusted-key configuration **NOT** independently verified person/host identity, TPM attestation, physical separation, protected encryption at rest, immutable backup or successful host-loss recovery. No Docker, snapshot copying, automatic deletion, uploads or network operations are performed.

**All results remain** `PHASE99_INDEPENDENT_HOST: NOT_PROVEN`, `PHASE99_DR_READY: NO`, `PRODUCTION: BLOCKED`. No stage converts an operator description or USB bus into a production authorization.

Never upload `snapshot.db`, recovery workspace private keys, or encrypted witness private key. Treat the snapshot as potentially containing secrets. Phase 98's `phase98-witness-private.pem` must stay outside the transfer/USB folder. The SHA-256 of the enrollment registry printed on creation must be compared with a trusted value recorded by the operator through an independently controlled channel; re-reading it from an untrusted file does not establish independent trust.

## A. Tests (on original Windows)

Extract ZIP and open PowerShell inside `ProofLayer_Phase99`:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase99_enrollment.py" -v
python scripts/run-phase99-enrollment.py validate
python scripts/run-phase99-enrollment.py rehearse
```

## B. Configure previously VERIFIED Phase 97/98 evidence

```powershell
$Media = "G:\ProofLayer_Phase96_Backup_01"
$Phase97 = "%USERPROFILE%\Desktop\New folder126\ProofLayer_Phase97_Candidate_2026-11-15\ProofLayer_Phase97"
$Phase98 = "%USERPROFILE%\Desktop\New folder127\ProofLayer_Phase98_Candidate_2026-11-15\ProofLayer_Phase98"
$Challenge = Join-Path $Phase97 "phase97-custody-challenge.json"
$Receipt = Join-Path $Phase97 "phase97-custody-receipt.json"
$Public = Join-Path $Phase98 "phase98-witness-public.pem"
$Signed = Join-Path $Phase98 "phase98-signed-attestation.json"
$Phase98Report = Join-Path $Phase98 "phase98-verification.json"
$Enrollment = Join-Path (Get-Location) "phase99-witness-enrollment.json"
$Phase99Report = Join-Path (Get-Location) "phase99-recovery-gates.json"
$Recovery = "%USERPROFILE%\Desktop\ProofLayer_Phase96_Recovery_01"
@($Media,$Challenge,$Receipt,$Public,$Signed,$Phase98Report,$Recovery) | ForEach-Object { "$_ : $(Test-Path $_)" }
Test-Path $Enrollment
Test-Path $Phase99Report
```

The seven source paths should exist and the two new output files should not. Review and adjust paths if any test is false. The witness in this example is **the same local Windows test witness** as Phase 98, not a second host.

## C. Register local witness public key (not identity)

```powershell
python scripts/run-phase99-enrollment.py enroll `
  --public-key $Public `
  --output $Enrollment `
  --witness-id "local-phase98-test-witness" `
  --verification-note "Operator confirmed local Phase98 public key; independent identity not verified" `
  --ack-local-pin
```

Copy the printed 64-character `PIN REGISTRY SHA256` into your trusted records. Set it explicitly, **do not use the placeholder**:

```powershell
$TrustedRegistrySHA256 = "REPLACE_WITH_PRINTED_AND_INDEPENDENTLY_SAVED_64_HEX"
python scripts/run-phase99-enrollment.py verify-enrollment `
  --enrollment $Enrollment `
  --public-key $Public `
  --trusted-registry-sha256 $TrustedRegistrySHA256
```

## D. Reverify Phase 97/98 and optional Phase 96 recovery evidence

```powershell
python scripts/run-phase99-enrollment.py assess `
  --media-directory $Media `
  --challenge $Challenge `
  --receipt $Receipt `
  --attestation $Signed `
  --public-key $Public `
  --enrollment $Enrollment `
  --trusted-registry-sha256 $TrustedRegistrySHA256 `
  --phase98-report $Phase98Report `
  --recovery-workspace $Recovery `
  --output $Phase99Report
```

If old Phase 96 restore evidence is missing, omit `--recovery-workspace` to get `NOT_CHECKED` (not PASS); do not fabricate recovery evidence. The command performs read-only verification of prior JSON and snapshot bytes and **does not launch a new restore**.

```powershell
python scripts/run-phase99-enrollment.py verify-report `
  --report $Phase99Report `
  --media-directory $Media `
  --challenge $Challenge `
  --receipt $Receipt `
  --attestation $Signed `
  --public-key $Public `
  --enrollment $Enrollment `
  --trusted-registry-sha256 $TrustedRegistrySHA256 `
  --phase98-report $Phase98Report `
  --recovery-workspace $Recovery
Get-Content $Phase99Report -Raw
```

**Expected**, if all referenced prior evidence matches:

```
PHASE99_ENROLLMENT: LOCAL_ENROLLMENT_AND_SIGNATURE_VERIFIED_DR_BLOCKED
PHASE99_INDEPENDENT_HOST: NOT_PROVEN
PHASE99_DR_READY: NO
PRODUCTION: BLOCKED
```

## E. Future independent witness requirements (not implemented / not proven)

An actual second physical machine, identity enrollment with an independently established trust chain, independent custody of its signing key, approved encryption-at-rest, external host/fault-domain inventory, repeatable recovery after loss of original host, independently measured RTO/RPO and external fencing / multi-host HA evidence. No operator-entered label or public-key SHA-256 can substitute for those prerequisites.
