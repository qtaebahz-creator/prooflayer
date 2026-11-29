# ProofLayer — Phase 95: Off-Host Backup Evidence & Recovery Readiness Validation

**Status:** Candidate; Windows live export and isolated restore not yet tested.
**Previous verified baseline:** Phase 94 Fix 1. **Production:** BLOCKED.

## Guarantee boundary

Phase95 provides an operator-directed COPY to a NEW directory, hash read-back,
then optional retrieval to ANOTHER new directory and an isolated single-member
Docker etcd snapshot restore via Phase92's proven lab-only mechanism. No actions
on source etcd containers or PostgreSQL, no automatic deletion, no source snapshot
overwrite, no external fencing, no HA/RTO/RPO/production claims.

**A different pathname, another drive letter or removable USB on the same host
is NOT itself proof of independent fault domain or loss-of-host resilience.**
Off-host protection requires externally verifiable storage identity and independent
recovery (e.g., a distinct computer), plus encryption/access controls and a
trustworthy external attestation. Phase95 keeps `OFFHOST: NOT_PROVEN` and
`DR_READY: NO` even if all commands pass.

### Windows PowerShell commands

Extract ZIP; open PowerShell inside `ProofLayer_Phase95`:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase95_offhost.py" -v
python scripts/run-phase95-offhost.py validate
python scripts/run-phase95-offhost.py rehearse --ack-disposable
```

Identify **existing** evidence (do not modify):

```powershell
$Phase92 = "%USERPROFILE%\Desktop\New folder119\ProofLayer_Phase92_Candidate_2026-11-15\ProofLayer_Phase92\phase92-disposable-restore-workspace"
$Phase93 = "%USERPROFILE%\Desktop\ProofLayer_Phase93_PortableRestore_01"
$Phase94 = "%USERPROFILE%\Desktop\New folder121\ProofLayer_Phase94_Candidate_2026-11-15\ProofLayer_Phase94\phase94-recovery-audit.json"
$Export = "%USERPROFILE%\Desktop\ProofLayer_Phase95_Export_01"
$Recovery = "%USERPROFILE%\Desktop\ProofLayer_Phase95_Recovery_01"
```

The example `$Export` is **local**; this proves local portability only. To use
independent storage, explicitly set `$Export` to a NEW directory on trusted
external storage, with its parent existing. Ensure snapshot confidentiality:
**`snapshot.db` is sensitive and not encrypted by this tool.** Prefer full-device
or appropriate authenticated encryption before moving it into untrusted storage.

```powershell
python scripts/run-phase95-offhost.py export `
  --phase92-workspace $Phase92 --phase93-workspace $Phase93 `
  --phase94-report $Phase94 --destination $Export `
  --ack-sensitive-snapshot --ack-new-destination
python scripts/run-phase95-offhost.py verify-export --destination $Export
python scripts/run-phase95-offhost.py readiness --destination $Export
```

The next steps are OPTIONAL. `retrieve` copies into a new local workspace; `restore`
creates a NEW one-member etcd Docker container and network. Neither touches the
source cluster. Run only on a disposable host where you accept creating a new
container and retain the recovery workspace and all old evidence:

```powershell
python scripts/run-phase95-offhost.py retrieve `
  --destination $Export --recovery-workspace $Recovery `
  --ack-sensitive-snapshot --ack-new-recovery
python scripts/run-phase95-offhost.py restore `
  --recovery-workspace $Recovery --ack-disposable --ack-isolated-restore
python scripts/run-phase95-offhost.py verify-live `
  --recovery-workspace $Recovery --ack-disposable --ack-readonly-live
python scripts/run-phase95-offhost.py readiness `
  --destination $Export --recovery-workspace $Recovery
```

### Evidence and limitations

- `$Export/phase95-export-manifest.json` — export evidence and local SHA256 seal.
- `$Recovery/phase95-retrieval-evidence.json` — retrieved read-back evidence.
- `$Recovery/phase95-verification-evidence.json` — restored key and cluster evidence.
- A local SHA256 self-seal is **not** an independently anchored signature.
- **No test here measures production RTO/RPO, off-host isolation, physical loss,
  backups on an independent host, externally attested evidence or fencing.**
- No automatic cleanup: do NOT run `docker prune`, `docker compose down -v` or
  delete your old snapshot directories. If restore fails, stop and inspect the
  partial new workspace; do not re-run on the same destination.

Expected tested offline state: `OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED`.
Expected live success: `RETRIEVED_SNAPSHOT_RESTORED_KEY_VERIFIED_LIVE`.
DR/production still blocked.
