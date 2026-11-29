# Security policy

This release is a reference implementation, not a production authorization
service.

## Threats considered

- forged or replayed action requests;
- confused-deputy and excessive-delegation failures;
- prompt injection attempting to bypass contract rules;
- duplicate side effects after retries;
- forged, stale, or incomplete evidence;
- tampering with the execution history;
- secrets copied into contracts or receipts;
- irreversible actions executed without an approval checkpoint.

## Required production controls

- authenticated human, workload, and agent identities;
- short-lived proof-of-possession authorization;
- external key management and key rotation;
- encrypted persistence and tenant isolation;
- replay protection and globally unique idempotency keys;
- deterministic policy evaluation before side effects;
- evidence verification from systems independent of the acting agent;
- explicit classification of actions as read-only, reversible,
  compensatable, or irreversible;
- redaction or hashing of sensitive evidence.

Never put API keys, OAuth tokens, passwords, or private documents directly in
an execution contract.

## v0.6.0 local signing and persistence boundary

The Windows pilot stores contracts, evidence hashes, receipts, and ledger events
in `%USERPROFILE%\.prooflayer\data\prooflayer.db`. The directory ACL is limited
to the current user and `SYSTEM`, but the SQLite database is not encrypted.
New receipts and bundle manifests are signed with an Ed25519 private key in
the protected `%USERPROFILE%\.prooflayer\keys` directory. The downloadable
public keyring contains public keys, fingerprints, statuses, and dual-signed
rotation transitions; it never contains private material or a shared secret.
The older receipt-signing secret remains separately protected with Windows
user-scoped DPAPI solely for verification of v0.4 artifacts.

The GitHub private key remains a separate `.pem` file under the protected key
directory. Use the Control Center for a consistent live SQLite backup. Stop
ProofLayer before manually copying live database files. Database backups contain
contract and evidence metadata but never include the GitHub key, dashboard
token, Ed25519 private key, or DPAPI-protected legacy secret.

Public verification proves that an artifact was signed by a key in the supplied
keyring. An embedded keyring is self-asserted. v0.6.0 can pin the exact
keyring, including signed revocations, with a secret-free trust anchor obtained
through an independent trusted channel. An explicit stale or invalid anchor
fails closed. Revoking a retired key intentionally invalidates historical
artifacts signed by it when checked against the new anchor.

The Control Center download is convenient bootstrap material, not an
independent channel by itself. The release does not publish anchors or revocations
to a certificate authority, transparency log, DNS record, or hosted registry;
the operator remains responsible for authentic distribution and replacement.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private
vulnerability reporting instead: open the repository's **Security** tab and choose
**Report a vulnerability**. Include the affected version, steps to reproduce, and the
impact you observed. You will get an acknowledgement as soon as possible; fixes are
released together with an advisory and credit for the reporter if desired.

ProofLayer is a reference implementation and pilot candidate, **not** a production
authorization service; see "Required production controls" above.
