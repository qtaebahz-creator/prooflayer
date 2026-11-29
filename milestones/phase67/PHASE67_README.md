# ProofLayer Phase 67 — Multi-Host Deployment Readiness & Fencing Interface

**Scope:** Offline templates and an evidence-aware, fail-closed static readiness validator. No real hosts, network probes, TLS handshakes, cloud calls, or fencing commands are run. This phase does **not** deploy Multi-Host HA.

## Files

- `milestones/phase67/inventory-template.json`: three proposed hosts/domains with empty management addresses and attestations, explicitly undeployed.
- `milestones/phase67/security-template.json`: required etcd peer/client mTLS and Patroni REST HTTPS/auth policies; certificate *file references* are deliberately empty, never embedded private keys.
- `milestones/phase67/fencing-contract.json`: independent fencing interface specification, explicit fail-closed outcomes and auditable provider evidence; no executor.
- `milestones/phase67/evidence-register.json`: mandatory externally verifiable acceptance evidence, all initially MISSING.
- `scripts/run-phase67-readiness.py`: offline checker. Configuration PASS means only that the *template safety policy* passed. Deployment readiness is **always BLOCKED** by this tool.
- `tests/test_phase67_readiness.py`: negative tests for broken policy, duplicate failure domains, fake evidence, unsafe fencing and embedded secrets.

## Windows PowerShell

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase67_readiness.py' -v
python scripts/run-phase67-readiness.py validate
Get-Content 'milestones/phase67/local-reports/phase67-decision.json' -Raw
```

Expected: `PHASE67_CONFIGURATION_POLICY: PASS`, `PHASE67_DEPLOYMENT_READINESS: BLOCKED`, `PHASE67_MULTI_HOST_HA: NOT_PROVEN`, `PRODUCTION: BLOCKED`.

## Deployment gates, not yet met

1. Collect authoritative inventory of independently powered/placed hosts; inspect actual DNS/address resolution and failure domains from a safe authorized operator environment.
2. Generate a real PKI (CA/cert/key outside this ZIP); enforce verified etcd client/peer TLS, Patroni HTTPS/auth, rotation/revocation, ACLs; demonstrate negative access tests.
3. Implement and approve an independent fencing adapter/provider with out-of-band confirmed OFF/terminated evidence and identity binding. Unknown, timeout, or stale proof MUST BLOCK write promotion.
4. Separately execute supervised destructive failure-injection on explicitly approved disposable independent hosts. Continuously observe old and new writer status and reconcile acknowledged writes.
5. Publish evidence-backed RPO/RTO and operational runbooks. Only a separately authorized future stage can change `HA: NOT_PROVEN` or `PRODUCTION: BLOCKED`.

Do not edit `scope` to claim a deployed installation; this validator intentionally rejects claimed live evidence. Do not put passwords or PEM private keys in JSON or the ZIP.
