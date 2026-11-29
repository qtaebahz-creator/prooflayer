# Recovery dry run

ProofLayer `0.4.1-alpha.2` requires an operator to inspect the declared recovery
plan before the browser can start governed recovery.

## Safety properties

Opening the dry run:

- does not change the contract status;
- does not append an event to the tamper-evident ledger;
- does not approve or authorize a recovery action;
- does not call a tool or adapter; and
- does not consume recovery budget.

The preview displays the current contract status, recovery strategy, maximum
recovery cost and calls, and every declared action. Each action shows its tool,
class, expected effect, required approval role, and four remaining gates:

1. explicit human approval for the declared role;
2. one-time recovery authorization;
3. execution through the governed adapter; and
4. verified completion evidence.

## Browser flow

For a failed or revoked contract with declared actions:

1. Select **Preview recovery plan**.
2. Review every action, role, gate, and budget.
3. Check the explicit confirmation box.
4. Select **Start governed recovery**.

Starting recovery creates only the approval workflow. It still does not execute
an action. The operator must approve, authorize, execute through the adapter,
and record evidence for each recovery step separately.

## API preview

The same read-only plan is available at:

```text
GET /v1/contracts/{contractId}/recovery/dry-run
```

The response includes `dryRun: true`, `willChangeState: false`,
`willExecuteTools: false`, the action list, limits, current usage, and any
blockers that prevent recovery from starting.
