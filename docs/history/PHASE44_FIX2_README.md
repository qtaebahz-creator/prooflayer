# Phase44 Fix 2 — TLS trust context during rotation

After the rotated TLS certificate is installed, the test must use an SSL context that trusts **that new certificate** to check existing authenticated sessions. The prior test incorrectly called `get()` using the original certificate trust, causing a client-side TLS verification failure even when Nginx had rotated correctly.

The rollback continues using the original trust. No image, TLS secret permissions, RLS policies, or production controls were changed.

Run on Windows from the `ProofLayer_Phase44` directory:

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -q
python scripts/run-phase44-disposable.py --ack-disposable --ack-local-scan
Get-Content phase44\local-reports\phase44-decision.json
```

If Docker still reports `PHASE44_RUNTIME: NOT_RUN`, inspect `errors` in the JSON report. Do not approve production.
