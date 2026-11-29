# ProofLayer Phase 3 — recovered contract and integrity HTTP adapters

**Unverified reconstruction: DO NOT DEPLOY.** Original v0.7 source and v0.9 patch files remain preserved in earlier archives. This reconstruction is not a replacement for the lost v0.8 application.

Recovered read-only routes: `GET /v1/contracts`, `GET /v1/contracts/detail?contract_id=...`, `GET /v1/events/integrity`, `GET /v1/events/integrity/report`.

All read operations derive tenant identity exclusively from authenticated server session. Postgres catalogs use tenant-scoped transactions plus RLS. Integrity checks validate contiguous full-tenant hash-chain sequence, previous hash, and canonical SHA-256 hash; when over the maximum, the outcome is `not_checked` (never misleading `verified`). Unsigned integrity report is marked `signed: false`.

`POST /v1/events/integrity/report/verify` intentionally returns 503: the original signed-report verifier was not recovered. The production PostgreSQL auth adapter still refuses to start. Billing database migration is missing. Do not apply migrations or run against production data.

Run: `PYTHONPATH=src python -m unittest discover -s tests -v`. Tests run in memory only. Further work: restore PostgreSQL authentication, verify original event timestamp/hash encoding with imported rows, restore signed report verifier, build read-only PostgreSQL integration tests, recover remaining billing schema.
