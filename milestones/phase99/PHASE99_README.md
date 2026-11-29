# Phase99 implementation notes

- `enroll`: operator approves a PEM Ed25519 public key into a new immutable local JSON enrollment record, sealed by SHA256; prints its entire-file SHA256 for externally controlled pinning. **Not actual identity proof**.
- `verify-enrollment`: requires a separately pinned SHA-256 for that exact registry, compares PEM bytes and raw Ed25519 key fingerprint. Refuses amended registry or mismatched key.
- `assess`: revalidates Phase96 media manifest/snapshot, Phase97 nonce/challenge/receipt, Phase98 Ed25519 signature/context and prior Phase98 report. Optionally validates Phase96 on-disk recovery evidence using Phase96 `readiness` without reentering Docker. Creates an entirely new report with stable machine-readable FAIL-CLOSED gates; never promotes independence, DR or production.
- `verify-report`: compares locally sealed report against fresh evidence re-computation (not independent external attestation).
- No network/Docker operations, uploads, automatic deletion, report overwrite, or snapshot mutation.
- Python 3.11+, dependency `cryptography` (for Phase98).
