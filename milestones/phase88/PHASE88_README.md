# Phase 88 implementation and evidence contract

The Phase 88 run is a real, operator-authorized one-container interruption on the
pre-existing disposable Phase 87 Docker Desktop lab. No Docker is invoked by
`validate`, `rehearse`, or `dry-run`.

The live run is gated by two explicit acknowledgement flags, the existing Phase87
immutable plan and TLS certificate verification, Docker Compose ownership labels,
container identities, pinned image digest, all 3 currently running, stable
three-voter member list, successful 3/3 linearizable reads, and a **follower**
stop target. It stops exactly one named service via `docker compose stop` and
checks 2/2 survivor linearizable reads and same cluster/member identities.
It calls `docker compose start` only on the same named service and awaits baseline
recovery with stable identities. The failure handler attempts target restart and
writes a failure report; cannot guarantee recovery when Docker is unavailable.

This proves single-container fault behavior **only if a live report is PASS**.
Offline tests never establish that claim. Reports do not contain TLS private keys
or KV values, but may contain internal container IDs.

A failed live run may leave an isolated member stopped; use explicit `recover`
after reviewing state and the operator's intended scope. Never use `down -v`.

Not proven: independent hosts, domains, external fencing, production HA, RTO,
RPO, PostgreSQL promotion, safety of a two-member failure, or failover.
