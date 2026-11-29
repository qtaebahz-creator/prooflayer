# ProofLayer — Phase 73 Fix1 (Windows token-mode compatibility)

**Baseline:** Phase 73 Candidate. This patch changes only the local token permission gate and its test.

On Windows, `os.stat().st_mode & 0o077` is not authoritative evidence of Windows ACL permissions. Rather than bypass checking sensitive bearer tokens, **token loading on native Windows fails closed** with `windows_token_acl_not_verified`. The runtime `phase73-session-probe.py` remains inside a Linux Docker container and continues to require private POSIX file permissions. This is not a production credential-handling implementation.

The user previously verified Docker **before/during/after PASS** on Phase 73 Candidate, including authenticated direct KV attempts during etcd majority loss. This patch does not change those lab routines. Re-run the commands in this new copy to establish a clean version-level result.

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase73_recovery.py" -v
python scripts/run-phase73-recovery.py validate
Get-Content "phase73/local-reports/phase73-decision.json" -Raw
```

Optional isolated Docker rehearsal (stops two temporary etcd containers and deletes disposable lab volumes):

```powershell
python scripts/run-phase73-recovery.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-stop-lab-etcd-majority `
  --ack-delete-lab-volumes
Get-Content "phase73/local-reports/phase73-decision.json" -Raw
```

Expected continued limitations: `HA: NOT_PROVEN`, `RPO: NOT_PROVEN`, `PRODUCTION: BLOCKED`.
