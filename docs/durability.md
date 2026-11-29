# Durable storage and restart recovery

ProofLayer `0.6.0` can preserve the complete local pilot state across
service, PowerShell, and Windows restarts.

## What is persisted

The SQLite database stores:

- the validated execution-contract document and lifecycle status;
- authorized call count and recorded cost;
- human approvals and pending approval requests;
- idempotency decisions;
- parent/child relationships, outstanding authorizations, and revocations;
- governed recovery plans, approvals, usage, and completion evidence;
- independently collected evidence hashes;
- the signed fulfillment receipt; and
- the globally ordered, hash-chained event ledger.

Dashboard login sessions and the temporary UI admin token are deliberately not
persisted. A fresh token is printed for every start.

v0.4 migrates the v0.3.1 SQLite schema from version 1 to version 2 in place.
The migration adds durable revocation tombstones and does not rewrite existing
snapshot envelopes or hash-chained events. Use `upgrade-control-center.ps1` to
create a safety backup before the first upgraded start.

## Windows locations

The guided setup uses:

```text
%USERPROFILE%\.prooflayer\config.json
%USERPROFILE%\.prooflayer\data\prooflayer.db
%USERPROFILE%\.prooflayer\backups\
%USERPROFILE%\.prooflayer\receipt-signing-secret.dpapi
%USERPROFILE%\.prooflayer\keys\<github-app-key>.pem
```

The directory ACL permits the current user and `SYSTEM`. The receipt-signing
secret is encrypted by Windows DPAPI for the current user. The SQLite database
itself is not encrypted and must not contain API keys or private documents.

## Recovery behavior

Run the normal command after a restart:

```powershell
.\scripts\start-control-center.ps1
```

Before serving requests, startup applies any staged restore, opens SQLite,
validates SQLite itself, every stored contract snapshot, and the event hash
chain, then restores prior state. A durable contract snapshot remains
authoritative during upgrade and restart. If the packaged contract JSON file
has the same `contractId` but a different document hash, startup prints a
warning and ignores the on-disk file; it does not stop, replace the durable
contract, or silently reuse the changed document. To create a different
contract, use a new contract ID through the Control Center.

The Control Center dashboard displays `Durable SQLite` and the number of
contracts recovered during that startup.

## Backup, integrity, and restore

Use **Create backup now** in the Control Center to create a consistent live
SQLite backup. The SQLite backup API includes committed WAL data and the new
file must pass database, snapshot, and event-chain checks before ProofLayer
publishes it. The dashboard shows the last backup, backup count, current size,
and integrity result.

Use **Stage latest backup restore** to validate and queue the newest backup.
The live database is not replaced while it is open. Stop ProofLayer with one
`Ctrl+C`, run `start-control-center.ps1` again, and startup will create a
pre-restore safety copy before atomically installing the staged database.

The database backup does not contain the GitHub private key or receipt-signing
secret. Back up the complete `.prooflayer` directory separately if disaster
recovery must also preserve verification of receipts signed with the local
DPAPI-protected key. Protect all backups as sensitive local metadata.

To start an intentionally separate pilot, use a new `contractId` and preferably
a separate database path. Deleting the database permanently removes the local
contract snapshots and event history, so make a backup first.

## Current release limitation

Snapshot updates and event appends are individually durable SQLite writes, but
this release is not a replicated or multi-tenant transaction service. Production
deployments still require authenticated identities, encrypted persistence,
external key management, backup policy, and recovery testing.
