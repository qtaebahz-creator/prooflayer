# Phase 44 Fix 1 — staged certificate permissions

The certificate staging command previously performed `chown` before `chmod` under a container with only `CAP_CHOWN` (and `no-new-privileges`). That ordering can fail with EPERM because the root process no longer owns the file and lacks CAP_FOWNER. The corrected order is `chmod` first, `chown` second, verify UID/mode, and finally rename the staged files. The rootless Nginx container is unchanged.

Run inside ProofLayer_Phase44 on Windows PowerShell (Docker Desktop running):

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -q
python scripts/run-phase44-disposable.py --ack-disposable --ack-local-scan
Get-Content phase44\local-reports\phase44-decision.json
```

Production remains BLOCKED; only disposable localhost TLS material is used. If another failure occurs, retain the full decision report for analysis.
