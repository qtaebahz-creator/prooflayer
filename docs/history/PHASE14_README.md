# ProofLayer Phase 14 — offline schema-contract review

**STATUS: STATIC REVIEW ONLY — NOT READY FOR PRODUCTION OR DATABASE MIGRATION.**

This phase adds a review-only contract check between the historical `0001_foundation.sql` and reconstructed `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql`. It checks a limited allowlist of expected patterns: tenant keys, composite foreign keys, uniqueness, forced RLS, policy tenant scope, and destructive statements. This is NOT a SQL parser and cannot verify PostgreSQL semantics.

## Run locally without PostgreSQL

```powershell
$env:PYTHONPATH='src'
python scripts/review-phase14-schema.py
python -m unittest discover -s tests -v
```

`PASS_STATIC_ONLY` means only the listed text-level expectations are met. **Do not apply `REVIEW_ONLY_0003_billing_lifecycle.sql` to the original database.**

## Operator-gated real database verification — not performed here

1. Provision separately a local disposable PostgreSQL 16 instance with no production data or credentials.
2. Have a qualified reviewer reconcile both SQL schemas, indexes, role grants, and RLS policies against the actual implementation. Never run the historical `setup/upgrade/rotate/revoke` commands.
3. Execute a manual restore rehearsal from a fictional disposable backup into a second disposable database, recording evidence and schema hashes.
4. Run `scripts/check-phase12-readiness.py` then `scripts/run-phase13-integration-audits.py` offline; only run the gated live read-only audit after reviewing and satisfying all required safeguards.
5. Exercise two real DB connections, tenant changes across transactions, concurrent renew/cancel requests, idempotency replay, failure rollback, and user session survival after application restart. Record observed outcomes.

## Known gaps

- No PostgreSQL/Docker available here, so no live SQL migration validation or transaction testing.
- The reconstructed billing schema is not confirmed to be compatible with the original v0.9 implementation.
- Historical signature format, real restore evidence and launch acceptance remain outstanding.
- Current package is for recovery/testing, not deployment.
