# Phase 57 Fix 2 — Docker DNS after SIGKILL

Observed: PostgreSQL failover succeeds with pg1 primary and pg2 killed, but the
proxy client times out while establishing a new connection. Root cause is not
confirmed from the application log; the leading hypothesis is blocking Docker
DNS lookups for the stopped service in the primary-only proxy. This patch pins
both backend IPv4 addresses while the two containers exist, uses those addresses
for Patroni REST health checks and PostgreSQL TCP connections, and disables HTTP
proxy environment settings for internal REST calls. It does not skip checking
both nodes and retains fail-closed behavior if two /primary checks succeed.

This strategy is safe only for a disposable, fixed-membership, single-host
Docker Compose lab. It must **not** be copied to production where container IPs
change, DNS needs dynamic resolution, and a hardened network proxy is required.

The patched Python unit tests are not a substitute for real Docker verification.
