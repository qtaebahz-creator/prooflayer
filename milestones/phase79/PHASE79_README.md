# ProofLayer Phase 79 — Independent Host Connectivity & Trust Verification

**Scope:** one-shot **read-only** mTLS challenge/response, signed Ed25519 receipts, and offline matching of host reports. Not a deployment, not HA, not etcd quorum, not fencing, not promotion. Production stays BLOCKED.

The `rehearse` command runs **only loopback** with disposable certificates and ephemeral signing keys. It cannot prove host independence or trust-pin provenance. Actual cross-host commands must run on distinct machines under the operator's control.

## Windows commands — local candidate verification

Open PowerShell in `ProofLayer_Phase79`:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase79_hosttrust.py" -v
python scripts/run-phase79-hosttrust.py validate
python scripts/run-phase79-hosttrust.py rehearse --ack-disposable
Get-Content "milestones/phase79/local-reports/phase79-decision.json" -Raw
```

Expected local test: `Ran 34 tests`, `OK`; rehearsal: `PASS PHASE79_TOPOLOGY_AND_TRUST_PREFLIGHT`, `PASS PHASE79_LOOPBACK_SIGNED_MTLS`, `PASS PHASE79_SIGNED_RECEIPT_RECONCILIATION`, `PHASE79_HOST_TRUST_LAB: PASS`, `PHASE79_HA: NOT_PROVEN`, `PRODUCTION: BLOCKED`.

## Cross-host prerequisite checklist

1. **Two actual computers/VMs**, each with its own operating-system instance, private routed IP address and confirmed access. A separate physical fault domain is not inferred merely from two IP addresses or VM labels.
2. Securely generate or provision a **trusted CA**; issue a unique server leaf with `serverAuth`, correct DNS SAN and private key, and a unique client leaf with `clientAuth` and private key. Keep private keys only on their respective hosts. The `phase78` local demo certificates must **never** be used across hosts or for production.
3. Generate two *different* Ed25519 receipt-signing keys, one per host, stored securely. Example on each host: `openssl genpkey -algorithm ED25519 -out receipt-signing.key`; follow your OS access-control policy. Do not transmit private keys.
4. Verify **four SHA-256 pins** out-of-band (two TLS certificate fingerprints and two Ed25519 signing-public-key fingerprints) using an independent trusted channel. Merely reading a pin from the same connection to be verified is not trusted provenance. Obtain TLS DER SHA-256 pins using the `phase78.network.pem_cert_sha256()` helper or `openssl x509 -in cert.crt -outform DER | openssl dgst -sha256` on a compatible terminal. Compute signing fingerprint using `python scripts/run-phase79-hosttrust.py pin-key --public-or-private-key receipt-signing.key` locally.
5. Generate a fresh 32-byte **operator challenge** as exactly 64 lowercase hex characters, for example with `python -c "import secrets; print(secrets.token_hex(32))"`. Distribute the same challenge and deployment ID to both hosts through your approved channel. Do not reuse challenges. Adjust private firewall rules only for the intended client IP and one dedicated test port. No publicly exposed listeners.

### Host A — read-only server (PowerShell)

Replace every `<...>` placeholder with **your verified values**. The listener binds to a specific private host IP; it accepts **one** client request, then exits. Keep the server process active while triggering Host B.

```powershell
$env:PYTHONPATH = "."
python scripts/run-phase79-hosttrust.py serve-once `
  --bind <HOST_A_PRIVATE_IP> --port 24791 `
  --ca <TRUSTED_CA_PEM> --cert <HOST_A_SERVER_CERT_PEM> --key <HOST_A_SERVER_KEY_PEM> `
  --signing-key <HOST_A_ED25519_PRIVATE_PEM> `
  --deployment <DEPLOYMENT_ID> --client-host <HOST_B_ID> --server-host <HOST_A_ID> `
  --challenge <64_HEX_OPERATOR_CHALLENGE> `
  --client-cert-pin <HOST_B_TLS_CERT_SHA256> --server-cert-pin <HOST_A_TLS_CERT_SHA256> `
  --client-signer-pin <HOST_B_ED25519_PUBLIC_KEY_SHA256> `
  --server-signer-pin <HOST_A_ED25519_PUBLIC_KEY_SHA256> `
  --output <HOST_A_REPORT_JSON> --ack-readonly-network-probe
```

### Host B — read-only client (PowerShell)

```powershell
$env:PYTHONPATH = "."
python scripts/run-phase79-hosttrust.py probe-once `
  --address <HOST_A_PRIVATE_IP> --port 24791 --dns-name <HOST_A_CERT_DNS_SAN> `
  --ca <TRUSTED_CA_PEM> --cert <HOST_B_CLIENT_CERT_PEM> --key <HOST_B_CLIENT_KEY_PEM> `
  --signing-key <HOST_B_ED25519_PRIVATE_PEM> `
  --deployment <DEPLOYMENT_ID> --client-host <HOST_B_ID> --server-host <HOST_A_ID> `
  --challenge <64_HEX_OPERATOR_CHALLENGE> `
  --client-cert-pin <HOST_B_TLS_CERT_SHA256> --server-cert-pin <HOST_A_TLS_CERT_SHA256> `
  --client-signer-pin <HOST_B_ED25519_PUBLIC_KEY_SHA256> `
  --server-signer-pin <HOST_A_ED25519_PUBLIC_KEY_SHA256> `
  --output <HOST_B_REPORT_JSON> --ack-readonly-network-probe
```

After securely collecting both non-secret JSON reports on a trusted verifier, run:

```powershell
python scripts/run-phase79-hosttrust.py verify-receipts `
  --server-report <HOST_A_REPORT_JSON> --client-report <HOST_B_REPORT_JSON> `
  --server-signer-pin <HOST_A_ED25519_PUBLIC_KEY_SHA256> `
  --client-signer-pin <HOST_B_ED25519_PUBLIC_KEY_SHA256> `
  --server-cert-pin <HOST_A_TLS_CERT_SHA256> `
  --client-cert-pin <HOST_B_TLS_CERT_SHA256> `
  --deployment <DEPLOYMENT_ID> --challenge <64_HEX_OPERATOR_CHALLENGE>
```

**Interpretation:** `SIGNED_NETWORK_RECEIPTS_MATCH` checks transcript consistency, signatures, freshness at reception, and supplied pins. The tool **does not independently prove** the pin origin, physical host independence, network path beyond the observed TLS session, etcd quorum, fault-domain separation, HA, RTO, RPO, or readiness for production. An operator should review host identity and pin provenance separately and retain those attestations outside this tool.

**Important:** Do not use PowerShell transcript logging that stores private keys or credentials. Report output never includes PEM private keys. Logs may include host IDs, pinned public hashes and connection metadata; handle them under your organization's policy. No write or mutation of PostgreSQL/etcd is performed.

### Known limitations

- A local `rehearse` PASS is not evidence of crossing an actual network boundary.
- A signed response is not a remote hardware attestation, and a verifier receiving files later cannot attest to where a client ran.
- The three-member etcd topology is **only preflight validated**; Phase 79 does not deploy or query a distributed etcd cluster.
- No external fencing, promotion, production readiness, or high availability assertion is provided.
