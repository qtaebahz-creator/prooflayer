# Public receipt signing and key rotation

ProofLayer v0.6.0 signs every new fulfillment receipt and evidence-bundle manifest
with Ed25519. Verification therefore requires public material only; the signing
private key remains under `%USERPROFILE%\.prooflayer\keys`.

## Files and responsibilities

| Item | Default Windows location | May be shared? |
|---|---|---|
| Active private key | `.prooflayer\keys\receipt-signing-ed25519.pem` | No |
| Retired private keys | `.prooflayer\keys\receipt-archive` | No |
| Public keyring | `.prooflayer\receipt-public-keyring.json` | Yes |
| Exported trust anchor | Operator-selected independent channel | Yes |
| Legacy v0.4 HMAC material | `.prooflayer\receipt-signing-secret.dpapi` | No |

The public keyring records each Ed25519 public key, its SHA-256 fingerprint and
status, the active key ID, every rotation transition, and signed revocations. A transition is valid
only when both the retiring and replacement keys sign the same canonical
transition record.

## Bootstrap and trust

The first public key is a local trust anchor. A verifier can:

1. use the keyring embedded in a bundle and obtain
   `embedded-self-asserted`; or
2. obtain the keyring independently and pass it as a pinned keyring, obtaining
   `pinned-public-keyring`; or
3. obtain a trust anchor independently and pin its exact keyring digest,
   obtaining `pinned-trust-anchor`.

The third mode is the recommended v0.6 result. Ed25519 alone does not state who
owns a key or replace certificate and transparency infrastructure. See
[`trust-anchors-and-revocation.md`](trust-anchors-and-revocation.md).

## Safe rotation on Windows

Stop ProofLayer cleanly, then run:

```powershell
.\scripts\rotate-receipt-key.ps1 -ConfirmRotation
```

The script refuses to rotate while ports `8080`, `8081`, or `8082` are busy. It
archives the old private key, writes the replacement private key, extends the
public keyring, and validates the complete rotation chain. If the update cannot
complete, it restores the prior active private key and reports failure.

After rotation:

1. restart ProofLayer;
2. confirm the dashboard's key ID and fingerprint changed;
3. export and independently redistribute the replacement trust anchor;
4. verify an older bundle with the updated keyring; and
5. export and verify a new bundle.

Never delete retired public records. They are required to verify historical
receipts. Retired private keys remain sensitive even though they no longer sign
new artifacts.

If a retired key is compromised, hard-revoke it only after rotation. A signed
revocation changes its status to `revoked` and causes verification of artifacts
signed by that key to fail against the new keyring or anchor. This is an
intentional security tradeoff, not a reversible archival annotation.
