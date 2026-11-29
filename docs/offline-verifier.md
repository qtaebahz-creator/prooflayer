# Portable offline evidence-bundle verifier

ProofLayer `0.6.0` verifies exported evidence bundles without starting
the Contract API, Control Center, MCP proxy, GitHub adapter, or any network
connection.

## What is verified

The verifier fails closed unless all applicable checks pass:

- safe ZIP paths, unique entries, bounded file count, and expanded size;
- the Ed25519- or legacy HMAC-signed bundle manifest;
- every declared file size and SHA-256 digest;
- the embedded public keyring, dual-signed rotation chain, and signed
  revocation log;
- an optional independently obtained trust anchor and exact keyring digest;
- contract, state, receipt, and manifest identifiers and statuses;
- every exported contract event's canonical hash and ordering;
- the privacy-preserving global ledger proof and its exported root;
- the receipt signature, signed ledger root, and issuance event; and
- receipt criteria against durable evidence hashes.

The JSON report contains verification metadata only. It never includes a
private key, shared secret, dashboard token, or GitHub credential.

## Trust levels

- `pinned-trust-anchor`: the selected keyring exactly matches a secret-free
  anchor obtained independently. This is the recommended v0.6 result.
- `pinned-public-keyring`: the bundle signature was verified against a keyring
  supplied separately.
- `embedded-self-asserted`: the bundle is internally consistent and correctly
  signed by its embedded public key, but that key's external identity was not
  independently established.
- `legacy-shared-secret`: a v0.4 HMAC artifact was verified with the retained
  local secret.

Pinning does not silently fall back to the embedded keyring. A wrong, malformed,
stale, or untrusted explicit keyring or anchor causes `FAIL`.

## Windows: recommended command

Download an evidence bundle and a trust anchor delivered through a separate
trusted channel. From the extracted v0.6.0 folder run:

```powershell
.\scripts\verify-evidence-bundle.ps1 "C:\Users\USER\Downloads\<contract>-evidence-bundle.zip" `
  -TrustAnchorPath "C:\trusted\prooflayer-trust-anchor.json"
```

The default public keyring comes from the existing protected ProofLayer
configuration. Select another trusted copy explicitly when needed:

```powershell
.\scripts\verify-evidence-bundle.ps1 ".\bundle.zip" `
  -PublicKeyringPath ".\trusted-public-keyring.json"
```

The script writes `<bundle>-verification.json` beside the bundle. For a legacy
v0.4 artifact, it may temporarily unlock the current user's DPAPI-protected HMAC
secret inside the process. It removes the environment variable afterward and
never writes the secret into the report.

## Cross-platform command

For a v0.6 bundle and a pinned trust anchor:

```text
python -m prooflayer verify-bundle evidence-bundle.zip \
  --trust-anchor prooflayer-trust-anchor.json \
  --report verification.json
```

The embedded keyring is sufficient for self-contained integrity verification,
so both pinning options may be omitted when self-asserted trust is acceptable.
An anchor can pin the embedded keyring without a separate `--public-keyring`.
Legacy HMAC verification requires `PROOFLAYER_HMAC_SECRET` in the current
process environment.

## Result and exit behavior

- `PASS`: every applicable structural, hash-chain, manifest, keyring, and
  signature check passed.
- `FAIL`: at least one file is missing, changed, inconsistent, unsafe, or cannot
  be cryptographically verified.
- CLI exit code `0`: PASS.
- CLI exit code `2`: FAIL.

Never rely on a failed bundle. Preserve it unchanged for investigation and use
the check identifiers in the JSON report to locate the failure.
