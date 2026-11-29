# ProofLayer v0.7 Foundation

This is an additive development line based on the v0.6.0 Stable source. The original local runtime remains available in this tree, while `src/prooflayer/foundation/` contains the first multi-tenant SaaS seams.

Read [`docs/v0.7-foundation-ar.md`](docs/v0.7-foundation-ar.md) for the data model, migration safety boundary, file map, and rollback procedure.

Important: v0.7 does not auto-run migrations during startup. The Compose service exposes health and connectivity only. Reviewed deployment automation belongs to the next controlled step.
