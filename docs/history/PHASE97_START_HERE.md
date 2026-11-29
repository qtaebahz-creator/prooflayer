# Phase 97 — Independent Backup Custody & Disaster-Recovery Evidence Validation

The Phase96 snapshot already has a verified local USB restore on Windows. Phase97
adds a portable, read-only snapshot and custody readback workflow with a nonce-based
challenge, separate receiving receipt, and fail-closed custody audit.

**NOT independent physical attestation:** names, drive letters, self-hashes, USB,
operator statements and offline receipts do not independently prove custody on a
second physical host, encryption, independent power or storage, signed evidence,
remote RTO/RPO, host-loss DR, HA, external fencing or production readiness.

The `snapshot.db` is **sensitive** and is not encrypted by this application. Do not
upload it to public platforms. The operator must use protected and encrypted media.
All receipt files should be created on a different directory or (ideally) separate
controlled verification host. No automatic external transfers or Docker commands.

## Commands, from the root of the unzipped package in Windows PowerShell

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase97_custody.py" -v
python scripts/run-phase97-custody.py validate
python scripts/run-phase97-custody.py rehearse
$Media = "G:\ProofLayer_Phase96_Backup_01"
$Challenge = Join-Path (Get-Location) "phase97-custody-challenge.json"
$Receipt = Join-Path (Get-Location) "phase97-custody-receipt.json"
$Audit = Join-Path (Get-Location) "phase97-custody-audit.json"
python scripts/run-phase97-custody.py prepare --media-directory $Media --challenge $Challenge --ack-sensitive-snapshot
python scripts/run-phase97-custody.py inspect --media-directory $Media --challenge $Challenge
python scripts/run-phase97-custody.py receive --media-directory $Media --challenge $Challenge --receipt $Receipt --receiver-label "local Windows verification" --storage-observation "USB mounted on original Windows PC; not an independent fault domain" --ack-sensitive-snapshot
python scripts/run-phase97-custody.py audit --media-directory $Media --challenge $Challenge --receipt $Receipt --output $Audit
```

For a genuinely second host, first run `prepare` on original host and physically
transport encrypted media + the challenge file. Install Python and this program on
the receiving computer; run `inspect` and `receive` there, saving a receipt
outside USB; transfer receipt back by an approved channel for audit. **Do not
manually edit receipts to assert that a second host has been proven.** The report
will still say `NOT_PROVEN` until independent evidence/verification exists.

The process does NOT verify encryption; the security label is an operator claim.
No deletion, pruning, reformatting, source modifications, host network access,
Docker execution, snapshot bytes in reports or automatic promotion.

**Outcome:** offline custody chain verified / independent attestation NOT PROVEN /
production BLOCKED.
