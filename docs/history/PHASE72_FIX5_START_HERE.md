# Phase 72 Fix5 — quorum-loss authentication gate

Addresses Windows Docker Fix4 where BEFORE passed and DURING failed at `AuthenticatedGateway.__init__` with `secure_connection_unavailable` after etcd2/etcd3 were intentionally stopped.

During quorum loss, a new client's authentication request may fail before KV reads/writes can run. Fix5 accepts only transient unavailability/503/504 as an **authentication fail-closed observation**; it does not falsely mark KV read or write as attempted. TLS failures, HTTP 400/401/403, and other unexpected responses still block the lab. If authentication succeeds, the probe performs both read and consume checks and requires failure-closed results.

No actual fencing, promotion, independent hosts or production claim is made. The actual three-stage Docker rehearsal on Windows remains necessary. Check `during.auth_during_quorum_loss`, `during.kv_read_attempted`, and `during.kv_write_attempted` in the resulting report.

PowerShell from the inner project directory:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase72_security.py" -v
python scripts/run-phase72-security.py validate
python scripts/run-phase72-security.py rehearse --ack-disposable --ack-security-scan --ack-stop-lab-etcd-majority --ack-delete-lab-volumes
Get-Content "phase72/local-reports/phase72-decision.json" -Raw
```
