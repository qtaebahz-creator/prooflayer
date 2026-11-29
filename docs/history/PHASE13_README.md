# ProofLayer Phase 13 — Auditable, fail-closed PostgreSQL integration runner

**Status: STAGING TOOLING; no live DB verification yet. Not production ready.**

## Delivered
- `staging_integrations.py`: preflight checks + SHA-256 source manifest + sequential base RLS and transaction-boundary audits. Any prerequisite failure blocks live execution; a failed base audit suppresses the boundary audit.
- `run-phase13-integration-audits.py`: offline by default. Only `--live` with `PROOFLAYER_PHASE13_LIVE_READ_ONLY=I_AUTHORIZE_READ_ONLY_AUDIT` and Phase 12 prerequisites attempts a DB connection. No migrations, database modifications, backups or imports.
- Unit tests for gating, sequencing, failure redaction, manifest sensitivity and tenant target safeguards.

## How to run
1. Provision a **separate** disposable PostgreSQL 16+ instance, with fictional tenant data and correct RLS; review source SQL manually. No real user data or protected backups.
2. Follow `PHASE12_README.md`, including an independent backup and restore rehearsal. Do not set the YES environment flags unless verified in reality.
3. `PYTHONPATH=src python scripts/run-phase13-integration-audits.py` (offline preflight).
4. Set `PROOFLAYER_PHASE13_LIVE_READ_ONLY=I_AUTHORIZE_READ_ONLY_AUDIT` and execute `PYTHONPATH=src python scripts/run-phase13-integration-audits.py --live`.
5. Keep sanitized report. `PASSED_READ_ONLY_AUDITS` is **not** approval for billing writes or deployment; it verifies only the declared read-only checks.

## Limitations
No PostgreSQL server or Docker available in the assistant's execution environment. No live DB checks, backup, restore, transaction concurrency, migration or process restart test was carried out. PostgreSQL role and database identity are also verified at runtime by the existing audit.
