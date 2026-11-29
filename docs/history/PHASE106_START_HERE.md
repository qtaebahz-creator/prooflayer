# ProofLayer Phase 106 — DR Remediation Register (fail-closed)

This release extends the complete Phase 105 source tree. **It does not run Docker, access remote machines, alter snapshots, or claim independent disaster recovery readiness.**

## What is checked

1. **Phase 105 file digest** must match an already pinned SHA-256 value. The pin must be verified out-of-band; computing it from the same untrusted file is only a local consistency check.
2. **Phase 105 evidence chain is recomputed** from the original Phase 100–104 files and compared to the saved report.
3. The eight unproven DR gates become a remediation register with explicit evidence requirements.
4. Optional supporting files are SHA-256 hashed, **never accepted as independently verified just because supplied**. Evidence contents are not copied into the report.
5. Each report has a content integrity seal and can be reverified without Docker.

## Windows PowerShell quick start

Open PowerShell in `ProofLayer_Phase106`:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase106_remediation.py" -v
python scripts/run-phase106-remediation.py validate
python scripts/run-phase106-remediation.py rehearse
```

Use the same `$Common` array from the Phase 105 workflow, configured to point to your unchanged original evidence files. Define:

```powershell
$Phase105 = "%USERPROFILE%\Desktop\New folder134\ProofLayer_Phase105_Candidate_2026-11-16\ProofLayer_Phase105"
$Audit105 = Join-Path $Phase105 "phase105-dr-readiness-audit.json"
$AuditPin = "<verify and paste the original independent Phase105 report SHA256>"
$Audit106 = Join-Path (Get-Location) "phase106-dr-remediation-register.json"
python scripts/run-phase106-remediation.py assess @Common --phase105-report $Audit105 --trusted-audit-sha256 $AuditPin --output $Audit106
python scripts/run-phase106-remediation.py verify-report @Common --phase105-report $Audit105 --trusted-audit-sha256 $AuditPin --report $Audit106
Get-Content $Audit106 -Raw
```

If you don't have a previously pinned Phase105 report hash, calculate it with `(Get-FileHash $Audit105 -Algorithm SHA256).Hash.ToLowerInvariant()` for **local rehearsal only** and keep `INDEPENDENT_VALIDATION: NOT_PROVEN`.

### Optional supporting evidence intake

To inventory *non-sensitive*, immutable documentary evidence for a single gate:

```powershell
$Evidence = "C:\safe-evidence\host-attestation.txt"
python scripts/run-phase106-remediation.py assess @Common --phase105-report $Audit105 --trusted-audit-sha256 $AuditPin --evidence "independent_physical_host_identity=$Evidence" --output $Audit106
```

Use a fresh output path for each run. The evidence file is hashed but remains `SUBMITTED_UNVERIFIED`. Phase106 **cannot** promote a gate to PROVEN. Identity, independent fault domains, encryption, physical host-loss recovery, RTO/RPO and multi-host HA all require independently verifiable evidence and separate, authorized evaluation. Do not transfer unencrypted backups, private PEMs or secret values into these evidence folders.

## Required result

- `PHASE106_REMEDIATION: LOCAL_READINESS_REMEDIATION_REGISTERED_DR_BLOCKED`
- `PHASE106_REMEDIATION: PHASE106_REGISTER_AND_PHASE105_CHAIN_REVERIFIED_DR_BLOCKED`
- `PHASE106_INDEPENDENT_HOST: NOT_PROVEN`
- `PHASE106_DR_READY: NO`
- `PRODUCTION: BLOCKED`

Do not reuse the Phase105 report as a permanent trust anchor unless the digest was approved via an independent channel.
