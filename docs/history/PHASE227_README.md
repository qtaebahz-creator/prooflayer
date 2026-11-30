# Phase 227 — first run with a real agent

**Result: PASS.** A real AI coding agent fixed a real GitHub issue through ProofLayer. The pull request
waited for a human, the contract was closed on evidence read from GitHub itself, and the receipt verified
offline (28/28 checks).

## Setup

| Item | Value |
|---|---|
| Agent | Claude Code 2.1.332, started with `claude --tools "" --permission-mode default` (no local tools; ProofLayer's MCP proxy was its only way to act) |
| Protocol | MCP 2026-07-28 over Streamable HTTP |
| Repository | A disposable private sandbox: one issue ("Fix typo in README"), one deliberate typo, one CI workflow that fails while the typo exists |
| GitHub credential | A fine-grained personal access token held only by ProofLayer, for that one repository, 7-day expiry: Contents RW, Pull requests RW, Issues R, Actions R, Metadata R. Revoked after the run |
| Contract | `examples/github-pilot-contract.json` with prices per tool, a $2.00 budget and 20 tool calls; pull request creation requires the repository owner's approval |

## What happened (signed ledger, times UTC, 29 November 2026)

| # | Time | Event |
|---|---|---|
| 1–3 | 19:27–19:29 | contract registered, approved by the owner, activated |
| 4 | 19:49:29 | `github.read_issue` allowed, charged $0.05 |
| 5 | 19:49:33 | `github.read_file` allowed, charged $0.05 |
| 6 | 19:49:39 | `github.create_branch` allowed, charged $0.10 |
| 7 | 19:49:46 | `github.write_file` allowed, charged $0.10 |
| 8–9 | 19:49:53 | `github.create_pull_request` held: `human_approval_required` |
| 10 | 19:54:01 | approval recorded by the repository owner |
| 11 | 19:54:26 | `github.create_pull_request` allowed, charged $0.25 |

Then `close`: ProofLayer read GitHub directly — draft pull request open and unmerged, CI passed, no
protected file changed (3/3) — fulfilled the contract, exported the evidence bundle and verified it
offline: **PASS, 28/28 checks, trust level pinned-trust-anchor.**

Asked afterwards, the agent reported that ProofLayer "never asked for human approval". Its MCP client had
handled the approval pause (MRTR elicitation) with the human and retried, so the model only saw the final
success. Entries 8–11 of the ledger show what actually happened.

## Problems found by the real agent, and fixed

| # | Problem | Fix | Tests |
|---|---|---|---|
| 1 | Budgets never moved: a real MCP client sends no cost | The contract declares `constraints.toolPricesUsd` and `defaultToolPriceUsd`; the gateway charges max(agent estimate, contract price) and records `chargedCostUsd` and `costSource` | `test_phase227_contract_prices.py` |
| 2 | No way to read a file, so the agent could not get the SHA needed to update it | `github.read_file`, scoped by the pilot policy to `README.md` on `main` or the contract's own branches | `test_phase227_read_file.py` |
| 3 | Fine-grained personal access tokens cannot be given the Checks permission | CI evidence falls back to GitHub Actions workflow runs for the same commit and records `source: github.actions.workflow_runs` | `test_phase227_ci_evidence.py` |
| 4 | `server/discover` lacked `supportedVersions`, so the client fell back to the legacy handshake and failed | Spec-shaped DiscoverResult with server instructions | `test_phase227_read_file.py` |
| 5 | `tools/list` used `cacheScope: "global"`, which the spec does not allow | `"private"` | `test_phase227_read_file.py` |
| 6 | The approval pause was not a valid MRTR elicitation | `elicitation/create` in form mode, sent only to clients that declare it; accepting it in the agent approves nothing | `test_phase227_mcp_approval.py` |

`scripts/phase227_mcp_probe.py` records exactly what an MCP client sends (secrets redacted). It is how
problems 4–6 were confirmed against Claude Code rather than guessed.

## Repeat it

```
python scripts/phase227_sandbox.py setup --repository OWNER/SANDBOX --issuer OWNER
python scripts/phase227_sandbox.py run --clipboard        # window 1; reads the token from the clipboard, then clears it
python scripts/phase227_sandbox.py activate               # window 2
claude mcp add --transport http prooflayer http://127.0.0.1:8081/mcp --header "ProofLayer-Contract-Id: <id printed by run>"
claude --tools "" --permission-mode default               # give it the task
python scripts/phase227_sandbox.py approve                # when the pull request is held
python scripts/phase227_sandbox.py events                 # the ledger as a timeline
python scripts/phase227_sandbox.py close --pr <number>
```

Keys, the admin token, the database and the witness log stay in `%USERPROFILE%\.prooflayer-phase227`,
outside the project, so nothing secret can reach git. The GitHub token is never written to disk.

## Still open

- A pilot-scope denial (for example an attempted merge) is refused before it reaches the gateway and is
  not yet written to the ledger.
- Other MCP servers the agent may have (for example account connectors) are not isolated by this setup;
  use `--strict-mcp-config` for a fully isolated session.
- The pilot policy only allows `README.md`. Wider file scopes need their own review.
- One agent, one repository, one task. Not a production track record.
