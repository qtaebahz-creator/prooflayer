# Phase 60 — Concurrent Transactions & Safe HTTP Retry (candidate)

The previous Phase59 Fix4 verified real HTTPS authentication, persisted sessions, and PostgreSQL failover in a one-host disposable Docker laboratory.

This phase adds a **lab-only authenticated HTTPS write endpoint** `/__phase60_lab/write`. It does not change product contract APIs. The endpoint stores a tenant-scoped unique idempotency key and payload digest under a single PostgreSQL transaction, forced RLS, and a non-bypass application role. 12 concurrent same-key requests per tenant must yield exactly one first-insert response in stable conditions and the rest replay responses. Different-payload reuse must return 409. During failover an acknowledgement can be unknown: the client observes an optional HTTP response or transport exception, then reconciles by GET and submits the **same key and same payload** after failover. No automatic blind POST retry.

## Preconditions
Windows PowerShell, Docker Desktop Linux, Python, Trivy. Original previously verified local images: prooflayer-etcd:patched-v2, prooflayer-patroni:patched-v2, prooflayer-phase57-proxy:patched-v3, prooflayer-phase58-client:lab-v1, prooflayer-phase59-http:lab-v1. This is an isolated single-host lab only.

## Commands
```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase60_http.py" -v
docker build --pull=false --progress=plain -f milestones/phase60/Dockerfile.http -t prooflayer-phase60-http:lab-v1 .
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN prooflayer-phase60-http:lab-v1
python scripts/run-phase60-http.py rehearse --ack-disposable --ack-security-scan --ack-kill-lab-primary --ack-delete-lab-volumes --scan-images
Get-Content "milestones/phase60/local-reports/phase60-decision.json" -Raw
```

The rehearse command kills a disposable primary and removes ONLY volumes in its unique temporary Compose project. **Never run against production or any data you need.** The report must show PASS for Phase60 before/during/after/rejoin and no errors. This does NOT prove true HA, RPO=0, preservation of open TCP connections, exactly-once semantics, or correctness of arbitrary product write APIs. Production BLOCKED. No host ports; ephemeral TLS. Do not delete Phase59 Fix4 ZIP or Windows reports.
