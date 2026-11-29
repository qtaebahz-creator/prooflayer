# Trust anchors and receipt-key revocation

ProofLayer `0.6.0` adds an independently distributable trust anchor and
signed hard revocation for retired Ed25519 receipt keys. These features are
experimental and do not replace organizational identity, PKI, hardware-backed
key custody, or a transparency service.

## Trust model

| Verification result | Material used | Assurance |
|---|---|---|
| `embedded-self-asserted` | Keyring inside the bundle | Internal integrity only |
| `pinned-public-keyring` | Separately supplied keyring | Exact supplied public state |
| `pinned-trust-anchor` | Independently delivered anchor | Exact keyring digest and revocation policy |

The `prooflayer-trust-anchor/0.1` document contains no private key or shared
secret. It pins the keyring format and SHA-256 digest, active key ID and
fingerprint, rotation count, revocation count, and fail-closed policy. A changed
keyring requires a replacement anchor.

Downloading the anchor from the same Control Center that produced a bundle is
convenient bootstrap, but it is not independent distribution. Transfer or
confirm the anchor through a separate trusted channel before relying on
`pinned-trust-anchor` as external identity assurance.

## Export and verify on Windows

With the v0.6.0 environment prepared:

```powershell
.\scripts\export-trust-anchor.ps1
```

The default output is
`%USERPROFILE%\Downloads\prooflayer-trust-anchor.json`. Move a trusted copy by a
channel separate from the bundle, then verify offline:

```powershell
.\scripts\verify-evidence-bundle.ps1 ".\bundle.zip" `
  -TrustAnchorPath ".\prooflayer-trust-anchor.json"
```

The verifier starts no ProofLayer service and needs no network. It returns
`PASS` only if the selected or embedded keyring exactly matches the anchor and
all structural, hash, ledger, receipt, signature, and revocation checks pass.
An explicitly supplied invalid or stale anchor never falls back to embedded
trust.

## Rotation changes the anchor

Stop ProofLayer cleanly, rotate, and export the replacement anchor:

```powershell
.\scripts\rotate-receipt-key.ps1 -ConfirmRotation
.\scripts\export-trust-anchor.ps1 -Force
```

Redistribute the new anchor before expecting verifiers to accept newly signed
bundles. Until a retired key is revoked, the updated keyring continues to
verify artifacts signed before rotation.

## Hard-revoke a retired key

The active key cannot be revoked. Rotate first so a later active key can sign
the revocation. Keep ProofLayer stopped, identify the exact retired key ID, and
run:

```powershell
.\scripts\revoke-receipt-key.ps1 `
  -KeyId "receipt-ed25519-..." `
  -Reason "key compromise" `
  -ConfirmRevocation
.\scripts\export-trust-anchor.ps1 -Force
```

The helper refuses to run while ports `8080`–`8082` are busy and archives the
pre-revocation public keyring under
`%USERPROFILE%\.prooflayer\keyring-history`. The revocation is signed by the
current active key. Against the replacement anchor, every receipt or bundle
whose signing key is revoked fails with `signature_key_revoked`, even if its
signature predates revocation. This fail-closed behavior is intentional.

## Compatibility

ProofLayer continues to read `prooflayer-public-keyring/0.1`; the first rotation
under v0.6 upgrades it to `0.2`. Existing v0.5 public artifacts and v0.4 legacy
HMAC artifacts remain readable unless their signing key is subsequently
hard-revoked. Use the v0.6 verifier for `prooflayer-evidence-bundle/0.6` and
keyring `0.2`; older verifiers are expected to reject unfamiliar formats.
