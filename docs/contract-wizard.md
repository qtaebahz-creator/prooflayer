# ProofLayer v0.4.1 contract wizard

The local Control Center now creates and imports contracts without manual REST
commands. Select **Create or import contract** on the dashboard.

## Preview-first boundary

The wizard never activates execution. It has two explicit phases:

1. Build or import a document and validate it.
2. Review the effective authority and explicitly create a **draft**.

Approval and activation remain separate human actions on the contract page.

## Guided root contract

Use the guided builder to enter the issuer, bounded goal, allowed and denied
tools, simulation-only tools, cost and call limits, delegation depth, optional
deadline, and one required success criterion. ProofLayer parses these fields
into a portable `0.2.0` contract and applies the normal model validation.

## Bounded child delegation

Choose an active parent and enter the exact parent issuer in **Delegated by**.
The preview applies the same controls as the JSON API:

- the child allowlist cannot widen the parent;
- parent denials, simulation rules, and approvals are inherited;
- child deadline and delegation depth cannot exceed the parent;
- open child budgets are reserved against the parent; and
- only the active parent issuer may delegate.

The authority review shows the effective result after inheritance, not merely
the fields submitted by the operator.

## JSON import and secret handling

Portable JSON can be pasted into the import form. Credential-like fields such
as tokens, passwords, private keys, and secrets are rejected before save.
GitHub App keys, dashboard tokens, and DPAPI signing material must remain under
the protected local configuration and must never be placed in a contract.

## Current v0.6.0 boundary

This release covers creation, import, delegation, criterion-aware human evidence,
and the visual recovery dry run. Contract pages still provide visual approve,
activate, pause, revoke, evidence, fulfillment, and separately approved
recovery controls. A portable offline receipt and evidence-bundle verifier
is included and can verify v0.6.0 evidence bundles without starting the service.
