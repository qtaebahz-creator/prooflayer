# Phase 54 — single-host simulated quorum safety rehearsal

**NOT real multi-node consensus.** Three distinct Ed25519 voting identities are simulated in one Python orchestrator. They are not external, persistent, or isolated hosts, and no actual etcd, Patroni, power fencing, load-balancer failover, or automatic election is implemented. The experiment gates a **manual** PostgreSQL standby promotion on (a) local Docker primary stopped, and (b) 2 distinct valid signed votes out of 3. This is useful to prototype fail-closed behavior, not to establish production HA.

Windows PowerShell from project root:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest tests.test_phase54_quorum -v
python scripts/run-phase54-quorum.py rehearse --ack-disposable --ack-local-scan --ack-fence-primary --ack-network-partition --ack-quorum-simulation
Get-Content milestones/phase54\local-reports\phase54-decision.json -Raw
```

The script destroys ONLY randomly named test containers, networks, and volumes it creates. It uses no published DB ports. RPO is not measured; the RTO is a same-host manual test metric. Production remains BLOCKED. Next phase requires real independent DCS/witness nodes and externally enforced fencing.
