# Phase104 — Second-host signed recovery challenge (candidate)

## Scope
Phase104 is an offline evidence protocol, not a device-authentication product. It does **not** itself run Docker, transfer snapshots or encrypt data. A cryptographically distinct key, different restored etcd cluster ID, and host-label text are not physical-host identity evidence. DR and production stay blocked.

## Source Windows PC (Phase103 verified)
Open PowerShell inside ProofLayer_Phase104 and set `$env:PYTHONPATH="."`. Define the known paths used in Phase103:

```powershell
$Media = "G:\ProofLayer_Phase96_Backup_01"
$Phase100 = "%USERPROFILE%\Desktop\New folder129\ProofLayer_Phase100_Candidate_2026-11-16\ProofLayer_Phase100"
$Phase102 = "%USERPROFILE%\Desktop\New folder131\ProofLayer_Phase102_Candidate_2026-11-16\ProofLayer_Phase102"
$Phase103 = "%USERPROFILE%\Desktop\New folder132\ProofLayer_Phase103_Candidate_2026-11-16\ProofLayer_Phase103"
$Request = Join-Path $Phase100 'phase100-external-evidence-request.json'
$Plan = Join-Path $Phase102 'phase102-handoff-plan.json'
$OriginalWorkspace = '%USERPROFILE%\Desktop\ProofLayer_Phase102_Recovery_01'
$OriginalAttestation = Join-Path $Phase103 'phase103-signed-recovery.json'
$OriginalPublic = Join-Path $Phase103 'phase103-witness-public.pem'
$OriginalReport = Join-Path $Phase103 'phase103-host-verification.json'
$RequestPin = '2bf6215b20639853cd50393fc59ade4e21663b433376aa27b885faf79a7c26b6'
$OriginalFingerprint = '0797fcb955aef50687f796b03e8252be8adf8ef3bc46c61b673db1da66d7cb76'
$Challenge = Join-Path (Get-Location) 'phase104-second-recovery-challenge.json'
python scripts/run-phase104-external-recovery.py validate
python scripts/run-phase104-external-recovery.py rehearse
python scripts/run-phase104-external-recovery.py prepare --original-workspace $OriginalWorkspace --plan $Plan --request $Request --trusted-request-sha256 $RequestPin --original-attestation $OriginalAttestation --original-public-key $OriginalPublic --original-fingerprint $OriginalFingerprint --original-report $OriginalReport --media-directory $Media --output $Challenge
(Get-FileHash -Algorithm SHA256 $Challenge).Hash.ToLowerInvariant()
```

**Use independent trusted communication to pin the challenge SHA-256, request SHA-256, and second-host public key fingerprint.** Do not simply accept digests copied with the transferred files. Source files and original private keys must not be changed or moved.

## Second *physical* Windows PC (requires an actual other device)
- Install Python, cryptography and Docker Desktop with Linux containers; extract the **same** Phase104 source ZIP into a distinct directory. Do not run on production Docker and do not alter source cluster.
- Securely deliver ONLY the Phase104 challenge, Phase100 request, Phase102 handoff plan, and appropriately **encrypted or non-sensitive** Phase96 snapshot media. Preserve the Phase96 media directory structure and manifest. Never transfer any private key. Verify digests via trusted independent channel before starting.
- Set second host `$Request`, `$Plan`, `$Challenge`, `$Media`, `$RequestPin` to the actual local paths. Set `$ChallengePin` to the SHA-256 printed on the source host and confirmed independently (not recalculated from the transferred copy alone). Run `python scripts/run-phase104-external-recovery.py inspect --challenge $Challenge --trusted-challenge-sha256 $ChallengePin --request $Request --trusted-request-sha256 $RequestPin --plan $Plan`.
- Run a fresh **Phase102** drill on second host, into a NEW workspace (not the first PC's workspace). Example, after choosing an empty path `$SecondWorkspace`:

```powershell
python scripts/run-phase102-drill.py drill --plan $Plan --request $Request --trusted-request-sha256 $RequestPin --media-directory $Media --recovery-workspace $SecondWorkspace --observer-host-label 'second physical PC operator declaration only' --ack-sensitive-snapshot --ack-disposable --ack-isolated-restore
python scripts/run-phase102-drill.py verify-report --plan $Plan --request $Request --trusted-request-sha256 $RequestPin --recovery-workspace $SecondWorkspace --media-directory $Media
```

- Create a **new** second-host encrypted Ed25519 key there (`run-phase98-attestation.py keygen`). Retain its encrypted private key **on this second PC only**. Save/publicly verify the public key SHA-256 fingerprint via trusted external channel.
- Sign the second-host drill evidence using the `sign` CLI, with new `$SecondPrivate`, `$SecondReceipt` variables:

```powershell
python scripts/run-phase104-external-recovery.py sign --challenge $Challenge --trusted-challenge-sha256 $ChallengePin --plan $Plan --request $Request --trusted-request-sha256 $RequestPin --workspace $SecondWorkspace --media-directory $Media --private-key $SecondPrivate --output $SecondReceipt --observer-label 'second Windows PC (operator declaration)' --observation 'Physical host separation requires independent inspection' --ack-sensitive-recovery-evidence
```

## Offline verification
On the verifying machine (source or third party) provide the full second-host recovery workspace and media, Phase104 challenge, Phase100 request, Phase102 plan, signed second receipt and its public key, and *independently pinned* public fingerprint. Use `verify` and `verify-report` commands (both require `--trusted-challenge-sha256 $ChallengePin`), `--workspace $SecondWorkspace`, `--attestation $SecondReceipt`, `--public-key $SecondPublic`, `--trusted-fingerprint $SecondFingerprint`, `--output $Phase104Report` / `--report $Phase104Report`. The verifier must also have authentic original challenge already pinned; validation of the old report is performed during `prepare` on source PC and the challenge records its digest.

No identity statement is inferred from an OS name, a different key or a different restored etcd cluster. Independent third-party physical-host evidence and measured full service restoration are separate requirements. Production RTO and RPO remain NOT_PROVEN.

## Safety
No automatic deletion or cleanup. The snapshot may be sensitive. Do not attach a raw database backup, private key, or passphrase to a chat. Use dedicated disposable resources only. Phase104 never declares independent-host proof or production readiness.
