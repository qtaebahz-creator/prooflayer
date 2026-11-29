# Phase 87 — Real three-container etcd test lab on one Docker Desktop host

## Key distinction
Phase87 can launch a **real** three-etcd-member, mTLS-encrypted Docker Compose cluster on a **single physical Docker host**. It is NOT three independent physical hosts or HA evidence. Docker Compose startup is not automatic; no host ports are published, all networking remains inside an `internal: true` Docker network. Never use this with production data. No failover, fencing, member disruption, or PostgreSQL promotion.

## A. Mandatory Windows offline testing (no Docker)
Open PowerShell inside `ProofLayer_Phase87`:
```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase87_lab.py" -v
python scripts/run-phase87-lab.py validate
python scripts/run-phase87-lab.py rehearse --ack-disposable
Get-Content "phase87/local-reports/phase87-decision.json" -Raw
```

## B. Optional real single-Docker-host experiment (do only after reviewing lab isolation)
Docker Desktop must be running with Linux containers. This stage is separate from offline approval.

1. Download a **vetted** etcd container image from an official registry, e.g. `docker pull gcr.io/etcd-development/etcd:v3.6.0` (example tag; validate version and digest before use). Inspect its canonical digest with:
```powershell
docker image inspect gcr.io/etcd-development/etcd:v3.6.0 --format '{{json .RepoDigests}}'
```
Choose a returned `gcr.io/etcd-development/etcd@sha256:<64-character digest>`; record it in `$EtcdImage`. Do not copy placeholder digests. Registry digest needs to match vetted artifact. The image may be downloaded on start if not cached. This lab has no exposed host ports; containers share one host and one Docker daemon.

2. Prepare the lab in a **new dedicated directory** (replace `$EtcdImage` with real value):
```powershell
$EtcdImage = 'gcr.io/etcd-development/etcd@sha256:REPLACE_WITH_REAL_DIGEST'
python scripts/run-phase87-lab.py prepare --lab-dir "$PWD\phase87-disposable-lab" --image $EtcdImage --ack-disposable
python scripts/run-phase87-lab.py verify --lab-dir "$PWD\phase87-disposable-lab"
```
`prepare` generates fresh lab-only CA and node/observer certificates under `phase87-disposable-lab/tls`. **Never publish or share this lab directory; private keys are stored there.** On Windows, Python cannot attest restrictive NTFS ACL permissions: use a trusted Windows account and restrict directory permissions as necessary. NEVER reuse these credentials outside this lab.

3. **Operator-approved explicit start, and ONLY on disposable Docker Desktop:**
```powershell
python scripts/run-phase87-lab.py start --lab-dir "$PWD\phase87-disposable-lab" --ack-disposable
```
Container startup can take some time. Do not rerun `prepare` for existing data, or delete the generated `data` directories unless intentionally discarding the entire lab.

4. Observe a **real** etcd baseline (no fault injection, uses read-only `etcdctl`):
```powershell
python scripts/run-phase87-lab.py observe --lab-dir "$PWD\phase87-disposable-lab" --ack-disposable
Get-Content 'phase87/local-reports/phase87-decision.json' -Raw
```
`observe` checks status and successful linearizable reads to all three container endpoints and three-member cluster membership. It does not prove physical independence or HA. If startup is slow, retry `observe` once cluster containers are running.

5. To **stop** (does NOT delete Docker volumes or data):
```powershell
docker compose -p prooflayer-phase87-disposable -f "$PWD\phase87-disposable-lab\compose.phase87.json" stop
```
Avoid `down --volumes`, `rm -rf`, and other destructive cleanup. This is a disposable environment and **must not share a Docker Compose project name or network with any live deployment**.

## Security notes
- TLS encryption and client/peer certificate authentication are enabled on etcd. Ed25519 CA and leaf certificates expire after 14–15 days; re-provision an entirely new disposable lab when expired, not a previously populated data directory.
- Docker network is internal, no host port mappings. `docker exec` runs etcdctl **inside** the lab network; it does not prove Internet access, cross-physical-host TLS, or host security boundaries.
- The Compose file uses the pinned digest; verified certificates must match CA and private keys. A trusted observer outside the Docker host is still needed for independent evidence.
- The `manifest.json` is a local integrity check, not a signature or externally anchored provenance.
- Docker must be available on **your** Windows machine. Local authoring environment did not have Docker, so real startup was NOT executed or verified by the assistant.
- ALWAYS: `HA: NOT_PROVEN`, `RTO/RPO: NOT_PROVEN`, `PRODUCTION: BLOCKED`.
