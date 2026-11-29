# Governance

ProofLayer begins with a lightweight maintainer model while the first portable
implementations are proven.

## Principles

1. The specification is vendor-neutral and implementation-independent.
2. Protocol changes are discussed publicly before release.
3. Breaking changes require a new major specification version.
4. Conformance behavior is normative; hosted-product behavior is not.
5. Security reports may remain private until a coordinated fix is available.

## Initial process

- Small fixes use pull requests with one maintainer approval.
- Contract semantics, lifecycle states, receipt fields, and cryptographic
  profiles require a public RFC and two maintainer approvals.
- Decisions are recorded as architecture decision records or RFCs.
- Reference adapters do not change the protocol merely to suit one vendor.

After independent implementations and real adopters exist, governance should
move to a technical steering committee with published membership and conflict
rules. Donation to an appropriate neutral standards organization should be
considered only after the protocol has demonstrated interoperability.

