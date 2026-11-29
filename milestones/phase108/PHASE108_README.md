# Phase 108

`milestones/phase108/recovery.py` binds a Phase 107 AES-256-GCM backup package to an
isolated etcd restore using Phase 92. No new unsafe encrypted format: uses
Phase 107 KDF, nonce and AAD implementation unchanged.

Commands: `validate`, `rehearse`, `inspect`, `exercise`, `verify-report`.

`inspect` does not write plaintext or call Docker. `exercise` verifies AEAD
authenticity before writing plaintext, restores into new disposable workspace,
re-checks source package and produces sealed evidence. `verify-report` does
not require a passphrase and checks static bytes and metadata only; it cannot
cryptographically reauthenticate ciphertext (GCM) absent the key, although
that was required during `exercise`. Physical host identity, external disk
encryption, production RTO/RPO, DR readiness and production remain unproven.

No source Docker state changes or automatic cleanup; any Docker operations are
limited to the isolated restore created by Phase 92.
