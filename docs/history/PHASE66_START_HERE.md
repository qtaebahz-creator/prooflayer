# ProofLayer Phase 66 Candidate — design-only

Baseline: Phase 65 Fix1, successful Windows isolated Docker lab. This is a **design validation** increment, not a multi-host implementation.

Run from this folder:

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase66_architecture.py" -v
python scripts/run-phase66-validation.py validate
Get-Content "phase66/local-reports/phase66-decision.json" -Raw
```

See `phase66/PHASE66_README.md` and `phase66/failure-matrix.json`.
`HA: NOT_PROVEN`; `PRODUCTION: BLOCKED`.
