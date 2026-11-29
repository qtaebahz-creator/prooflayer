# v0.7.0 Foundation

## Added

- PostgreSQL multi-tenant schema with explicit `tenant_id`, composite constraints, indexes, and RLS policies.
- Tenant-scoped repository layer for contracts, events, and tenant reads.
- Read-only SQLite export and validated PostgreSQL import plan with idempotent target writes.
- Local and S3 object-storage adapters.
- In-memory and PostgreSQL queue abstractions.
- Development-only local authentication/session skeleton.
- Docker Compose for local PostgreSQL and a non-mutating foundation health service.
- Foundation unit tests and rollback documentation.

## Safety boundary

The v0.6.0 reference archive and v0.5.0 rollback archive are not modified. No setup, upgrade, key rotation, key revocation, or deletion of the Windows ProofLayer profile is performed by this change.
