# Phase 103 — Signed recovery evidence and independent-host identity gates

This stage verifies and signs the *existing* Phase102 isolated-restore report. It is entirely offline: no Docker operations, no Snapshot copying or deletion, no host-attestation claim. The cryptographic signature attests control of a witness private key, **not** identity, machine independence, physical host loss recovery, RTO, RPO, encryption, HA or production readiness.

Run in the extracted `ProofLayer_Phase103` directory with Python and `cryptography` installed:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase103_host_attestation.py" -v
python scripts/run-phase103-host-attestation.py validate
python scripts/run-phase103-host-attestation.py rehearse
```

Reuse the existing Phase102 source files **without changing them**:

```powershell
$Media = "G:\ProofLayer_Phase96_Backup_01"
$Phase100 = "%USERPROFILE%\Desktop\New folder129\ProofLayer_Phase100_Candidate_2026-11-16\ProofLayer_Phase100"
$Phase102 = "%USERPROFILE%\Desktop\New folder131\ProofLayer_Phase102_Candidate_2026-11-16\ProofLayer_Phase102"
$Request = Join-Path $Phase100 "phase100-external-evidence-request.json"
$Plan = Join-Path $Phase102 "phase102-handoff-plan.json"
$Workspace = "%USERPROFILE%\Desktop\ProofLayer_Phase102_Recovery_01"
$Pin = "2bf6215b20639853cd50393fc59ade4e21663b433376aa27b885faf79a7c26b6"
$Private = Join-Path (Get-Location) "phase103-witness-private.pem"
$Public = Join-Path (Get-Location) "phase103-witness-public.pem"
$Signed = Join-Path (Get-Location) "phase103-signed-recovery.json"
$Report = Join-Path (Get-Location) "phase103-host-verification.json"
```

Generate a NEW protected signing key using the existing Phase98 CLI, record the displayed fingerprint (64 lower-case hex characters) in a separately protected location. Do not copy the private key or passphrase to a different machine.

```powershell
python scripts/run-phase98-attestation.py keygen --private-key $Private --public-key $Public
$Fingerprint = "PASTE_ACTUAL_NEW_PUBLIC_KEY_FINGERPRINT"
```

Sign the prior recovery report (local pilot):

```powershell
python scripts/run-phase103-host-attestation.py attest `
  --workspace $Workspace --plan $Plan --request $Request `
  --trusted-request-sha256 $Pin --media-directory $Media `
  --private-key $Private --output $Signed `
  --host-label "same original Windows PC" `
  --observation "Local source machine only; independent physical host not proven" `
  --ack-local-signed-evidence
```

Verify and audit the signed evidence (note: use the **new** fingerprint, not the ZIP hash or earlier Phase98/100 fingerprints):

```powershell
python scripts/run-phase103-host-attestation.py verify `
  --workspace $Workspace --plan $Plan --request $Request `
  --trusted-request-sha256 $Pin --media-directory $Media `
  --attestation $Signed --public-key $Public `
  --trusted-fingerprint $Fingerprint --output $Report

python scripts/run-phase103-host-attestation.py verify-report `
  --workspace $Workspace --plan $Plan --request $Request `
  --trusted-request-sha256 $Pin --media-directory $Media `
  --attestation $Signed --public-key $Public `
  --trusted-fingerprint $Fingerprint --report $Report
Get-Content $Report -Raw
```

For a real second-host trial: separately provision a trusted host with Docker and a *non-sensitive or properly encrypted* snapshot, execute Phase102 drill on that host, create the Phase103 private key **on that host**, verify the public-key fingerprint out of band, sign its Phase102 report, then independently review the evidence. Such results still leave physical-host independence NOT_PROVEN automatically: operator host labels are not hardware attestation, and the verifier cannot independently establish ownership, topology, location, encryption or host-loss conditions.

Never publish `snapshot.db`, TLS private keys, witness private keys or password. Do not erase any Phase92–102 artifacts. Production remains BLOCKED.
