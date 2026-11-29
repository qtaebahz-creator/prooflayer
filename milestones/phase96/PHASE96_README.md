# Phase 96 security/behavior notes

- Strict `O_EXCL` copies; no overwrites or deletes.
- SHA-256 readback of `snapshot.db` and `snapshot-evidence.json` after copying.
- Source Phase95 exported manifest verified *before* copying.
- Phase96 manifest and retrieval receipt use self-sealed SHA-256; not signatures or external attestation.
- Recovery can proceed after the media disappears because retrieval evidence seals checksums of the local bytes; if media is connected it is revalidated again.
- Optional `restore` delegates to Phase92's verified offline `etcdutl` restore with fresh TLS, no external network, no host ports, and one new Docker container.
- `verify-live` compares restored key SHA-256 and refuses known original/Phase92/Phase93 cluster IDs.
- The medium's operator-supplied description is *not an independent fault-domain proof*.
- This application never claims real off-host DR or production readiness.
