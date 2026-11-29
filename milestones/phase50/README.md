# ProofLayer Phase 50 — Disposable persistent-volume encrypted recovery rehearsal

Phase 49 is the last operator-verified predecessor; Phase 50 is a **LOCAL TEST CANDIDATE**.

## Scope

- A completely fresh PostgreSQL fixture in a random Docker named volume, with no host ports and `--network none`.
- Two synthetic tenant records and a force-RLS policy (this is *not* the full Phase 21/32 schema).
- `pg_dump -Fc` piped into a streaming AES-256-GCM encrypted archive. No unencrypted dump file is written.
- Authenticated encrypted archive, resistant to frame modification/truncation/reordering; a terminal authenticated digest.
- Fail-closed negative checks for corruption and wrong key.
- Original PostgreSQL container **and source volume destroyed** before independently restoring to a new Docker volume.
- Post-restore record counts, tenant identifiers, RLS enable/force flag and policy existence verified.
- Encrypted ciphertext is **retained** at an operator-selected location outside the source tree, to be copied to independently secured storage manually.

## Known limitations

This is a disposable recovery rehearsal only, not production backup automation. It does not back up a real ProofLayer deployment; it does not exercise full Phase32 schema, retention, external offsite storage, cloud KMS, WAL/PITR, RPO/RTO SLA, HA, audit controls, rotation, evidence attestation or independent restore host. The single local key is unencrypted at rest (filesystem permissions are not a KMS), and Windows ACLs must be secured separately. Do not use actual customer data or production secrets. `PRODUCTION: BLOCKED` regardless of outcome.

## Windows PowerShell (inside ProofLayer_Phase50)

```powershell
$env:PYTHONPATH = 'src'
$keyFolder = Join-Path $HOME 'prooflayer-phase50-demo-key'
$backupFolder = Join-Path $HOME 'prooflayer-phase50-encrypted-backups'
New-Item -ItemType Directory -Force $keyFolder,$backupFolder | Out-Null
python scripts/run-phase50-backup.py keygen --key-file "$keyFolder\backup-key.bin"
python scripts/run-phase50-backup.py rehearse --key-file "$keyFolder\backup-key.bin" --backup-dir "$backupFolder" --ack-disposable --ack-encrypted-backup
Get-Content milestones/phase50\local-reports\phase50-decision.json
```

`keygen` refuses to overwrite any key. The encrypted archive is retained while disposable volumes are deleted. Copy both the ciphertext and key (separately, securely) to independent storage as appropriate for a *test*. If you run `rehearse` again it creates a new archive.

## Decision criteria

`PASS PHASE50_PERSISTENT_DISPOSABLE_VOLUME_SEEDED`
`PASS PHASE50_ENCRYPTED_PGDUMP_NO_PLAINTEXT_FILE`
`PASS PHASE50_ENCRYPTED_BACKUP_AUTHENTICATION`
`PASS PHASE50_TAMPER_AND_WRONG_KEY_REJECTED`
`PASS PHASE50_FRESH_VOLUME_RESTORE_DATA_AND_FORCED_RLS`
`PASS PHASE50_EXTERNAL_ENCRYPTED_ARCHIVE_RETAINED`
`PHASE50_BACKUP: PASS`
`PHASE50_RESTORE: PASS`
`PRODUCTION: BLOCKED`

The rehearsal re-creates the **fixture-only** `phase50_reader` global role before restoring the dump. A `pg_dump -Fc` does not include PostgreSQL global roles; a real deployment needs an independently versioned, audited role/privilege restoration process. No network port is published. The archive is encrypted but intentionally **not** uploaded to a cloud, and keeping it on the same workstation does not satisfy off-site recovery requirements.
