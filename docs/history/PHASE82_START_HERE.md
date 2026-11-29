# ProofLayer Phase 82 — Independent Three-Host Blueprint & Controlled Failure Runbook

## Safety scope

**Phase 82 creates offline, review-only deployment blueprints; it NEVER provisions remote hosts, starts etcd, stops nodes, changes membership, changes firewall rules, performs Fencing, or promotes PostgreSQL.** It does not prove independent physical hosts, cross-host mTLS, quorum durability, HA, RTO, RPO, or production readiness. HA: **NOT_PROVEN**, PRODUCTION: **BLOCKED**.

The prior Phase 81 verified only synthetic signed four-stage quorum observations. Do not present the blueprint or local fixture as a real distributed deployment. Any operational deployment requires separate approval, a dedicated disposable three-host environment, and validated recovery and access controls.

## Windows PowerShell — offline validation

Run within `ProofLayer_Phase82`:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase82_deployment.py" -v
python scripts/run-phase82-deployment.py validate
python scripts/run-phase82-deployment.py rehearse --ack-disposable
Get-Content "phase82/local-reports/phase82-decision.json" -Raw
```

Expected: `Ran 34 tests ... OK`; three `PASS PHASE82_...` markers; `PHASE82_DEPLOYMENT_LAB: PASS`; `PHASE82_HA: NOT_PROVEN`; `PRODUCTION: BLOCKED`. Rehearsal creates *temporary* three-host blueprints plus 12 synthetic signed stage observations; **it never contacts etcd or Docker**.

## Generate an offline deployment plan (optional)

First replace the illustrative `phase80/topology.example.json` with a reviewed private-IP, independent-fault-domain **lab topology**; independence of labels is not proof of distinct hosts. Choose an image verified and pinned to its actual sha256 digest; verify publisher signatures and image provenance separately.

```powershell
python scripts/run-phase82-deployment.py plan `
  --topology C:\lab82\topology.json `
  --image "quay.io/coreos/etcd@sha256:REPLACE_WITH_REAL_64_HEX_DIGEST" `
  --deployment-id phase82-lab-only `
  --output-dir C:\lab82\reviewed-plan `
  --ack-lab-only
python scripts/run-phase82-deployment.py verify-plan `
  --plan-dir C:\lab82\reviewed-plan
```

The placeholder image digest **will not pass** validation. Replace with an authentic registry digest. An existing output directory is refused; to regenerate, select a new empty location, not an existing evidence directory.

Outputs include three `.compose.json` files, a topology snapshot and a SHA-256 manifest. `verify-plan` recomputes and compares the complete expected manifests; SHA-256 is local integrity, not an external attestation. The files are **Linux host-network mode** templates only and are **not runnable on Windows Docker Desktop as multi-host infrastructure**. There is no automatic execution command in this project phase.

## Strict preconditions before any external operation (separately authorized)

1. Use *three actual isolated lab Linux hosts/VMs* on separate fault domains. Confirm by an independent asset inventory and network evidence; unique hostnames/IP labels are insufficient.
2. Permit the required **private** TCP peer/client paths (typically 2380/2379) between the lab nodes only. Never bind to `0.0.0.0` or expose etcd to a public network. Test security groups and firewall rules in a separately approved procedure.
3. Supply unique valid X.509 server/peer certificates per host, with private IP SANs matching planned peer and client URLs, an accepted CA chain, compatible EKUs, short lifetime and appropriate key permissions. Confirm certificates, keys and registry image supply-chain security.
4. Review each template manually. The `--initial-cluster-state=new` command is **only for brand-new disposable empty-data test clusters**; never apply it to an existing cluster or reuse persistent data. Replacing a failed real etcd member is out of scope.
5. Arrange physical separation, least-privileged read-only observation identities, synchronized clocks, independent, out-of-band pinned signing keys and a rollback/recovery plan before any failure experiment.
6. **No automatic disruptions**. Operators must independently approve a separate runbook for single-node and two-node fault experiments in the disposable lab. Capture Phase 81 signed `collect-stage` receipts for `baseline`, `one_member_unreachable`, `two_members_unreachable`, `restored` and run `assess-live` as instructed in `PHASE81_START_HERE.md`.
7. `etcdctl` failures can indicate TLS/auth/network trouble and must not be interpreted as verified loss of quorum. The observer's view does not prove fault cause, host independence, HA, RTO or RPO. Keep Fencing and PostgreSQL promotion disabled.

## Acceptance criteria for Phase 82

Local acceptance is limited to passing unit tests, blueprint generation, replay of synthetic signed observations and tamper rejection. A later, separately authorized real three-host experiment will require genuine host inventories, mutually authenticated networking and separately collected live evidence from multiple hosts. Until then: **INDEPENDENT HOSTS: NOT_PROVEN; HA: NOT_PROVEN; PRODUCTION: BLOCKED**.
