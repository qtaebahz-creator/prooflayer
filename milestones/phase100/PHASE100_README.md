# Phase100 evidence workflow

Implements offline `prepare`, `inspect`, `observe`, `assess`, `verify-report`, `validate`, and `rehearse` commands.

* `prepare`: re-verifies the Phase99 chain using its original evidence (including Phase98 report when Phase99 had one), creates non-reusable random request nonce and binds original Snapshot+Phase99 report SHA256.
* `inspect`: checks portable Phase96 media against the request without prior host access.
* `observe`: uses a *new* encrypted Ed25519 observer private key to sign media readback, request nonce, operator descriptions, and optional SHA256 hashes of independently produced evidence. No copies of evidence or Snapshot files are produced. Requires user acknowledgement.
* `assess`: rechecks original Phase99 chain, portable Snapshot bytes and observer signature using explicitly pinned witness public-key fingerprint; gates remain NOT_PROVEN for physical independence, encryption, external identity, physical loss, RTO/RPO and HA/fencing.
* `verify-report`: rechecks stored report against full source chain to reject changes.

**Security:** The private observer key stays on the witness computer. A signed operator claim is not independent physical attestation. Do not migrate unencrypted sensitive etcd Snapshots to untrusted or public devices. Phase100 never invokes Docker, performs deletion, or changes a source snapshot. Reports are local sealed hashes, not externally notarized. `--phase98-report` / `--recovery-workspace` must match exactly what the Phase99 report was originally generated with; no silent weakening of its verification.
