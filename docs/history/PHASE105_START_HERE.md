# ProofLayer Phase 105 — Local Recovery Evidence Consolidation & DR Readiness

## Scope

Offline/no Docker, no snapshot write, no upload or cleanup. Verify the **original** Phase103 signed recovery evidence and the **second** Phase104 signed recovery evidence against the original Phase100 request, Phase102 plan, Phase104 pinned challenge and media. The two recovery runs may have happened on the **same** Windows computer; this does not establish independent hosts. The program always reports `DR_READY: NO` and `PRODUCTION: BLOCKED`.

Source Phase104 was operator-verified locally on 2026-11-16; local second restoration was timed at 3.884681 s for verified key and 3.949668 s scoped end-to-end. Phase102 original measured 4.266702 s for verified key. These are historical operator outputs; Phase105 will independently re-evaluate the *files* on the user's Windows computer. Times do not represent production RTO or measured RPO.

## 1. Open PowerShell in ProofLayer_Phase105

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase105_audit.py" -v
python scripts/run-phase105-audit.py validate
python scripts/run-phase105-audit.py rehearse
```

Expected 26 new tests `OK`, and `NO_DOCKER` status for validate and rehearse.

## 2. Setup Windows paths (adjust if moved)

```powershell
$Media = "G:\ProofLayer_Phase96_Backup_01"
$Phase100 = "%USERPROFILE%\Desktop\New folder129\ProofLayer_Phase100_Candidate_2026-11-16\ProofLayer_Phase100"
$Phase102 = "%USERPROFILE%\Desktop\New folder131\ProofLayer_Phase102_Candidate_2026-11-16\ProofLayer_Phase102"
$Phase103 = "%USERPROFILE%\Desktop\New folder132\ProofLayer_Phase103_Candidate_2026-11-16\ProofLayer_Phase103"
$Phase104 = "%USERPROFILE%\Desktop\New folder133\ProofLayer_Phase104_Candidate_2026-11-16\ProofLayer_Phase104"
$OriginalWorkspace = "%USERPROFILE%\Desktop\ProofLayer_Phase102_Recovery_01"
$SecondWorkspace = Join-Path $HOME "Desktop\ProofLayer_Phase104_Recovery_01"
$Request = Join-Path $Phase100 "phase100-external-evidence-request.json"
$Plan = Join-Path $Phase102 "phase102-handoff-plan.json"
$OriginalAttestation = Join-Path $Phase103 "phase103-signed-recovery.json"
$OriginalPublic = Join-Path $Phase103 "phase103-witness-public.pem"
$OriginalReport = Join-Path $Phase103 "phase103-host-verification.json"
$Challenge = Join-Path $Phase104 "phase104-second-recovery-challenge.json"
$SecondAttestation = Join-Path $Phase104 "phase104-second-signed-recovery.json"
$SecondPublic = Join-Path $Phase104 "phase104-second-public.pem"
$SecondReport = Join-Path $Phase104 "phase104-external-recovery-verification.json"
$Audit105 = Join-Path (Get-Location) "phase105-dr-readiness-audit.json"

$RequestPin = "2bf6215b20639853cd50393fc59ade4e21663b433376aa27b885faf79a7c26b6"
$ChallengePin = "44f6cf45b822dae73b91d103ba763bb0410b12e34ae0ddffa8209455277141c3"
$OriginalFingerprint = "0797fcb955aef50687f796b03e8252be8adf8ef3bc46c61b673db1da66d7cb76"
$SecondFingerprint = "0004326823b69e5ee9c918be46ac40231df6c3c852ebe27e5bae34fdffc01a5d"
```

**Trust:** these literal hashes reflect the previous local run. To claim out-of-band trust, recheck those fingerprints through an *independent* source/channel. The CLI only verifies exact SHA-256 matches; it cannot establish the channel's independence.

Check presence before running: 

```powershell
@($Media,$OriginalWorkspace,$SecondWorkspace,$Request,$Plan,$OriginalAttestation,$OriginalPublic,$OriginalReport,$Challenge,$SecondAttestation,$SecondPublic,$SecondReport) | ForEach-Object { "$(Test-Path $_)  $_" }
Test-Path $Audit105  # should be False to prevent overwrite
```

## 3. Run consolidated audit (no Docker)

```powershell
$Common = @(
  '--original-workspace', $OriginalWorkspace,
  '--second-workspace', $SecondWorkspace,
  '--plan', $Plan,
  '--request', $Request,
  '--request-pin', $RequestPin,
  '--original-attestation', $OriginalAttestation,
  '--original-public-key', $OriginalPublic,
  '--original-fingerprint', $OriginalFingerprint,
  '--original-report', $OriginalReport,
  '--challenge', $Challenge,
  '--challenge-pin', $ChallengePin,
  '--second-attestation', $SecondAttestation,
  '--second-public-key', $SecondPublic,
  '--second-fingerprint', $SecondFingerprint,
  '--second-report', $SecondReport,
  '--media-directory', $Media
)
python scripts/run-phase105-audit.py assess @Common --output $Audit105
python scripts/run-phase105-audit.py verify-report @Common --report $Audit105
Get-Content $Audit105 -Raw
```

Expected:
- `PHASE105_AUDIT: LOCAL_SIGNED_RECOVERY_EVIDENCE_CONSOLIDATED_DR_BLOCKED`
- `PHASE105_AUDIT: PHASE105_REPORT_REVERIFIED_DR_STILL_BLOCKED`
- 6 PASS local cryptographic/evidence gates; 8 NOT_PROVEN external readiness gates.
- `PHASE105_INDEPENDENT_HOST: NOT_PROVEN`, `PHASE105_RTO_RPO: NOT_PROVEN`, `PHASE105_DR_READY: NO`, `PRODUCTION: BLOCKED`.

If blocked: preserve original data, share only the non-secret error and sanitized JSON. Do not modify signed source files or overwrite an existing report. If rerunning in a fresh audit, choose a new output basename.

## External evidence not yet established

Independent physical machine and fault domain (third-party attestation), independent witness identity, encrypted-at-rest portable backup, source-host-loss recovery, approved production RTO/RPO objectives and measured evidence, multi-host HA/fencing. Key signing or changing a Docker cluster ID does not prove any of these.
