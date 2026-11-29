# Phase90 engineering notes

- Controlled KV operation uses etcdctl `put` once to a randomly generated key and `get` with linearizable consistency.
- Stores key and SHA256 of synthetic value in evidence; never records raw value.
- Existing Docker Desktop scope only; no physical host independence.
- Baseline + member IDs + cluster ID checked before and after follower restart.
- Single designated **follower** stopped via Compose, same original container resumed; no volume cleanup.
- On failure after attempted stop, restoration attempted; not guaranteed on host crash.
- A single retained disposable test key is intentionally not deleted.
- No proof of production RPO/RTO, external fencing, HA, or PostgreSQL promotion.
