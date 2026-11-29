# ProofLayer Phase 57 — single-host disposable Patroni rejoin and reconnect lab

**DO NOT DEPLOY**. Tested Phase 56 predecessor passed on the operator's Windows Docker Desktop. Phase 57 is NEW and its full Docker rehearsal has NOT yet been executed.

## Scope
Three real etcd nodes, two Patroni PostgreSQL nodes, isolated TCP primary-only proxy. Verify stable internal proxy endpoint 15432 with a new client connection before and after SIGKILL-failover. Restart the old primary, demand rejoin as a read-only replica, check post-promotion WAL replay, Forced RLS and one leader. This is not a real application reconnect, zero RPO proof, multi-host HA or fencing.

## Windows PowerShell commands from project root

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase57_recovery.py' -v

docker build --progress=plain -f phase57/Dockerfile.proxy -t prooflayer-phase57-proxy:patched-v1 .
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN --format table prooflayer-phase57-proxy:patched-v1

python scripts/run-phase57-recovery.py rehearse `
 --ack-disposable `
 --ack-security-scan `
 --ack-kill-lab-primary `
 --ack-delete-lab-volumes `
 --scan-images
Get-Content 'phase57/local-reports/phase57-decision.json' -Raw
```

The runner invokes Trivy on all three exact image tags before creating Docker resources. All Docker Compose resources have unique random project prefix and are removed with `docker compose -p <project> down -v --remove-orphans`. Docker container killing occurs **only** after all explicit acknowledgements. **Production remains BLOCKED irrespective of lab success.**

> No host ports. Never point this lab at existing PostgreSQL data. `PGPASSWORD` test secrets are ephemeral. Existing live PostgreSQL sessions are NOT expected to survive SIGKILL; only newly initiated sessions through the proxy are tested.
