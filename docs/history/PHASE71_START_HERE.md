# ProofLayer Phase 71 Candidate — start here

See `phase71/PHASE71_README.md`. Continues Phase 70 Fix1 without modifying its Python modules.

Phase 71 stages: before (eight concurrent consumers, one wins); during (stop two of three disposable etcd nodes, fail closed); after (restore quorum, reconcile and reject replay).

**Safety: lab only; no fencing or promotion; no production authorization.**

`HA: NOT_PROVEN` / `PRODUCTION: BLOCKED`.

## Phase 71 Fix2 (Windows etcd gateway proto3 JSON)

Fix2 handles etcd v3 gateway responses where a failed Compare-and-Swap transaction omits the proto3 `succeeded=false` field. A transaction reply with an etcd header and omitted `succeeded` is **not accepted**: the registry makes linearizable reads, then returns `BLOCK_REPLAY` if a binding exists. An empty or unrecognizable response remains `BLOCK_UNKNOWN_COMMIT`; loss of quorum remains blocked. Added five unit tests covering omitted-false replay, concurrent consumers, malformed response, missing bindings, and failed quorum reads. All fencing remains simulation-only.
