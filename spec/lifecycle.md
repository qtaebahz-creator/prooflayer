# Contract lifecycle 0.1

| State | Meaning | Allowed next states |
| --- | --- | --- |
| `draft` | Contract is editable and unenforced | `approved`, `revoked` |
| `approved` | Principal accepted the immutable contract | `active`, `expired`, `revoked` |
| `active` | Actions are evaluated against the contract | `paused`, `fulfilled`, `failed`, `expired`, `revoked` |
| `paused` | No new side effects may begin | `active`, `failed`, `expired`, `revoked` |
| `fulfilled` | Required criteria were independently verified | `disputed` |
| `failed` | Goal was not completed or a termination rule fired | `recovering`, `compensated`, `disputed` |
| `revoked` | New and outstanding authority has been withdrawn | `recovering`, `disputed` |
| `recovering` | Typed recovery steps are separately approved and verified | `compensated`, `revoked` |
| `compensated` | Declared recovery actions completed | terminal |
| `disputed` | Outcome or evidence is contested | implementation-defined resolution |
| `expired` | Deadline passed before fulfillment | `failed` |

The acting agent may request a transition but may not authoritatively set
`fulfilled`. Fulfillment requires the verifier to confirm every required
criterion. A production implementation must bind approval and transition
events to authenticated identities.

A child contract is actionable only while every ancestor is active. Parent
pause, expiry, failure, or revocation blocks new child actions. Revocation
cascades to open descendants by default and cannot be bypassed by replaying an
older idempotency key.
