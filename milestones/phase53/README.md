# Phase 53: single-host signed witness emulator and partition/fencing drill

**This is not production High Availability.** The signed local witness is an
**in-process emulator**, not an independent failure domain or consensus quorum.
There is no external fence authority, no automatic election, no multi-host
network isolation, no durable lease, no client redirection, and no end-to-end RTO.

## Run on Windows PowerShell from ProofLayer_Phase53

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase53-witness.py rehearse `
  --ack-disposable --ack-local-scan --ack-fence-primary --ack-network-partition
Get-Content milestones/phase53\local-reports\phase53-decision.json -Raw
```

Dependencies: running Docker Desktop, Trivy, local image
`prooflayer-phase32-postgres:patched` with the pinned Phase47 image identity,
and Python `cryptography`.

## Experiment

1. Create an isolated Docker bridge network, two disposable volumes, and
   synthetic PostgreSQL primary and standby (no published host ports).
2. Confirm WAL streaming, standby tenant A/B records, forced row-level security.
3. Demonstrate a local signature-grant guard refuses an **alive** primary.
4. Disconnect the **live primary** from the internal Docker network. Verify
   the guard still refuses promotion (network partition is **not** fencing).
5. Reconnect the primary and wait for WAL streaming to resume.
6. SIGKILL the exact test primary, check its Docker image identity, name,
   container ID and non-restart state, issue a short-lived Ed25519-signed,
   single-use local grant, verify/consume it, promote the standby.
7. Verify writable promoted database, marker retention, RLS, and old primary
   remains fenced, then clean up the newly created test resources only.

The ephemeral private witness key is held in the orchestrator process; it is
**not** protected by KMS/HSM or backed by independent consensus. A signature
here does **not** attest external fencing. Docker network disconnection on a
single host is only a simulated partition. `rto_seconds` is not app RTO, and
`rpo_seconds` is not measurable from one preverified synthetic marker.

**PRODUCTION: BLOCKED** until at least three independent quorum voters, durable
fencing/STONITH, controlled old-primary rejoin, load-balancer and client
reconnect, multi-host failover, monitoring/alerts, and independently measured
availability objectives are implemented and validated.
