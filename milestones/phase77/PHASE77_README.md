# Phase 77 — Independent Host Readiness (offline evidence only)

This phase adds disposable Ed25519-signed readiness evidence for **two independently administered host identities**; it does **NOT** deploy a consensus cluster, execute a network handshake, prove the hosts are independent, perform fencing or promote PostgreSQL. It is an initial readiness gate.

**Important design warning:** two etcd voting members by themselves provide no fault tolerance. Real HA planning needs a third independent voting member/witness, safe network and quorum design, tested fencing, and privileged operator review.

## Threat model
- Each host generates its **own** disposable evidence-signing key locally. Never share the private key.
- Operator creates a fresh random 32-byte challenge, distributes it to both hosts out-of-band, and **independently verifies each public-key fingerprint** before using verification.
- Host evidence contains only hashes of certificates, SAN, roles, challenge and 15-minute validity.
- `verify-pair` authenticates statements made by signed files, **not** a real machine, TCP/mTLS transport, OS integrity, physical segregation, or quorum.
- Certificate validation is offline against an operator-provided CA and exact SAN; live mTLS verification is deferred.
- Evidence files can be replayed within their validity if the same challenge is reused. Use new challenges per run. Public-key pinning must be out of band.
- Generated `DISPOSABLE-READINESS-ONLY.key` is unencrypted and **must remain isolated**. On Windows, ACL enforcement requires OS-level confirmation; generated key is NOT approved for production.

## Minimal workflow
`python scripts/run-phase77-readiness.py validate`

`python scripts/run-phase77-readiness.py rehearse --ack-disposable`

For independently operated nodes (prepare separate operator-provisioned TLS server certificates with SAN matching `node-a`/`node-b`, signed by the same trusted CA):

`python scripts/run-phase77-readiness.py enroll-host --role host-a --deployment-id lab77 --host-id node-a --challenge <64-hex> --cert node-a.crt --ca ca.crt --output node-a-evidence`

Repeat on host-b with `--role host-b`, `--host-id node-b`, its own cert and output. Exchange ONLY `evidence.json` and an independently authenticated fingerprint. Verify from a separate operator machine:

`python scripts/run-phase77-readiness.py verify-pair --a node-a-evidence/evidence.json --b node-b-evidence/evidence.json --pin-a <sha256> --pin-b <sha256> --deployment-id lab77 --challenge <64-hex>`

Never treat a PASS from this script as authorization for HA, promotion or fencing.
