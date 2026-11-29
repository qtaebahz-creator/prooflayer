# Phase 56 Fix 2 — JSON/CLI stream isolation

## Observed issue
The operator's Phase56 Fix1 container build and Trivy table scan passed, but the rehearsal aborted before starting the laboratory with `Extra data: line 2370 column 1`.

## Root cause and fix
`run()` concatenated stdout and stderr. Trivy emits machine-readable JSON on stdout and diagnostic text on stderr; concatenation corrupted the JSON parsed by `scan()`. `run()` now returns stdout on success and on `check=False`, preserves stderr when reporting a nonzero exit, and does not alter required Trivy checks.

## Evidence
15/15 dedicated Phase56 Python tests pass in the development environment, including regression tests for JSON plus stderr and nonzero commands. Operator's Docker test has NOT been repeated for this fix.

## Security
No vulnerability exemptions. The `prooflayer-patroni:patched-v2` and `prooflayer-etcd:patched-v2` image tags are unchanged; the runner continues mandatory independent Trivy validation before creating test resources. Do not claim production readiness.
