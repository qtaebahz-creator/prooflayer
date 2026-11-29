# ProofLayer Phase 55 Fix 2 — etcdctl stdin forwarding

## Fixed
Phase55 Fix1 successfully launched a three-member etcd cluster and passed the Trivy gate on the locally built `prooflayer-etcd:patched-v2` image, but failed when invoking the first `etcdctl txn` with `Error: EOF`. The runner previously omitted `-i` from `docker exec`, so its Python-provided stdin was not forwarded to `etcdctl`. Fix2 adds `-i` only for stdin-based commands (e.g., `txn`) and removes obsolete `ETCDCTL_API=3` for etcd 3.6. Two regression tests cover both paths.

## Windows PowerShell
From inside `ProofLayer_Phase55`:

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase55_dcs.py" -v
python scripts/run-phase55-dcs.py rehearse `
  --ack-disposable `
  --ack-image-pull `
  --ack-quorum-test `
  --ack-kill-lab-voters `
  --scan-image
Get-Content "phase55\local-reports\phase55-decision.json" -Raw
```

Prerequisite: local `prooflayer-etcd:patched-v2` built and scanned in Docker Desktop; ZIP does **not** contain the image or copy it automatically. The runner enforces the security scan every time. All nodes are disposable, use a random dedicated internal network, and do not publish ports. The runner intentionally kills laboratory members and deletes only its own resources.

## Limitations
Successful Raft quorum and lease tests do **not** establish Patroni PostgreSQL automatic failover, independent hosts, external fencing, or production readiness. `PRODUCTION: BLOCKED` remains mandatory.
