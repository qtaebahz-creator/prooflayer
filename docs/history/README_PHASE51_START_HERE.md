# ProofLayer Phase51 — Start here

Phase51 extends the tested Phase50 source without rewriting the signed source evidence for Phases 45–49. Historical attestations are not asserted to cover new Phase51 source files.

1. `python -m unittest discover -s tests -q` (with `$env:PYTHONPATH = "src"` on PowerShell).
2. Follow `phase51/README.md`. Use the retained **synthetic** Phase50 encrypted archive, external key, and independently recorded SHA256.
3. Run `scripts/run-phase51-dr.py rehearse` and inspect `phase51/local-reports/phase51-decision.json`.
4. Verify the encrypted recovery copy using `verify-copy` mode.

**No production readiness assertion. HA and independent-host DR are not yet implemented or tested.**
