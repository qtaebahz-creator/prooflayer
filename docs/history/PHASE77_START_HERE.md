# ProofLayer Phase 77 Candidate

Source baseline: Phase 76 Candidate **verified by the user on Windows**.

Phase77 is **offline signed readiness**, not a multi-host deployment or proof of network mTLS. Tests and disposable local two-process rehearsal only can be run in the authoring environment. Use `phase77/PHASE77_README.md` for details.

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase77_readiness.py" -v
python scripts/run-phase77-readiness.py validate
python scripts/run-phase77-readiness.py rehearse --ack-disposable
Get-Content "phase77/local-reports/phase77-decision.json" -Raw
```

Always: `PHASE77_HA: NOT_PROVEN`; `PRODUCTION: BLOCKED`.
