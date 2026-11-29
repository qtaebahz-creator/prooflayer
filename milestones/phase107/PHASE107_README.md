# Phase 107: authenticated encrypted portable copy

Implementation: `encrypted_backup.py`; CLI: `scripts/run-phase107-encrypted-backup.py`; tests: `tests/test_phase107_encrypted_backup.py`.

AES-256-GCM authenticated streaming per file; distinct randomly generated nonce per file. The key uses scrypt (N=32768, r=8, p=1) with random 16-byte salt and a passphrase of at least 16 characters obtained through `getpass`. AAD binds package ID, file identity, source hash, source length and original media-manifest hash. SHA256 pin of the standalone manifest prevents untrusted manifest substitution if obtained from independently trusted channel. AES-GCM authenticates content; SHA256 alone cannot attest operator identity or key custody.

There are no Docker calls, network calls, original source modifications, private-key packaging, or automatic plaintext cleanup. The decryption option is gated, verifies complete ciphertext before writing to a brand-new workspace, and leaves sensitive plaintext for explicitly authorized manual cleanup. No claim of independent storage encryption or DR readiness is made.
