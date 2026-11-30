# ProofLayer

**Prove that an AI agent did the job it was given — with a signed receipt anyone can verify offline.**

![ProofLayer demo: a contract, the agent's actions allowed, held or denied, a signed receipt, offline verification, and tampering detected](docs/media/prooflayer-demo.gif)

AI coding agents can now open branches, edit files and create pull requests on their own.
Most guardrails answer one question: *may the agent call this tool?*
ProofLayer answers the question that comes after it: ***did the agent finish the agreed work, inside the
agreed limits — and can you prove it to someone who wasn't watching?***

![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Status](https://img.shields.io/badge/status-pilot%20candidate%20%E2%80%94%20not%20production-orange)

---

## How it works

```mermaid
flowchart LR
    H[Human writes a contract<br/>goal · allowed tools · budget · success criteria] --> P
    A[AI agent] -- every tool call --> P{ProofLayer}
    P -- allow --> T[GitHub / CI / tools]
    P -- deny --> X[Blocked]
    P -- needs approval --> H
    T -- evidence --> P
    P -- all criteria verified --> R[Signed receipt<br/>+ evidence bundle]
    R --> V[Anyone verifies offline]
```

1. **A contract** says what the agent is hired to do: the goal, which tools it may and may not use,
   a budget, a deadline, which steps need a human, and how success will be measured.
2. **Every action** the agent attempts goes through ProofLayer and is allowed, denied, or held for approval.
3. **Evidence** comes from systems independent of the agent (CI results, GitHub state), not from the
   agent's own claims.
4. **The work closes only when every success criterion is verified.** ProofLayer then issues an
   Ed25519-signed receipt and a portable evidence bundle backed by a tamper-evident event ledger.

## A real example

The contract in [`examples/coding-contract.json`](examples/coding-contract.json) hires an agent to
*"Fix GitHub issue 73 and create a pull request without merging it"*, with a $5 budget:

```json
"permissions": {
  "allowedTools": ["github.read_*", "github.create_branch", "github.write_file",
                   "ci.run_tests", "github.create_pull_request"],
  "deniedTools":  ["github.merge_pull_request", "github.delete_repository",
                   "github.modify_protected_branch"]
},
"approvals": [{ "before": "github.create_pull_request", "requiredRole": "repository_owner" }],
"successCriteria": ["ci_tests_passed", "pull_request_created", "protected_files_unchanged"]
```

What the agent gets when it tries things:

| Agent asks to… | ProofLayer decides | Reason |
|---|---|---|
| `github.read_issue` | ✅ allow | `contract_allows_action` |
| `github.create_pull_request` | ⏸ wait for the repository owner | `human_approval_required` |
| `github.merge_pull_request` | ⛔ deny | `explicitly_denied` |
| `shell.rm_rf` | ⛔ deny | `not_in_allowlist` |

When CI passes, the pull request exists unmerged and protected files are untouched, the contract is
**fulfilled** and a signed receipt records each criterion with an evidence hash and its source,
the tool calls and cost used, and the root hash of the event ledger.

## Tested with a real agent

On 29 November 2026 (UTC) ProofLayer governed a real AI coding agent (Claude Code 2.1.332) fixing a real
issue in a disposable private GitHub repository. The agent was started **with no local tools at all**,
so the only way it could touch GitHub was through ProofLayer's MCP proxy, and only ProofLayer held the
GitHub token.

| Step | What the signed ledger recorded |
|---|---|
| Read the issue, read `README.md`, create a branch, write the fix | 4 calls **allowed**, each charged the price the contract sets |
| Open the pull request | **held** — `human_approval_required` |
| The repository owner approves, about four minutes later | approval recorded |
| The agent retries | **allowed**; draft pull request created, never merged |
| Close the contract | ProofLayer asked **GitHub itself**: the pull request is open and unmerged, CI passed, protected files untouched — 3/3 |
| Verify the receipt offline | **PASS, 28/28 checks** against a pinned trust anchor |

Total cost: **$0.55** of a $2.00 budget. One detail made the point better than any demo: asked afterwards,
the agent said ProofLayer *never asked for approval*. Its client had handled the pause with the human,
so the model never saw it. The signed ledger shows the hold, the approval and the retry, with timestamps.
**Don't trust the agent's story about itself; check the record.**

The pilot also found six real problems that no simulated demo had shown, all fixed with tests: budgets
ignored by agents that report no cost, a missing file-read tool, CI evidence unreadable with personal
access tokens, and three places where the MCP server did not yet match the 2026-07-28 specification.
Details and the exact steps to repeat it: [`PHASE227_README.md`](docs/history/PHASE227_README.md).

Scope, honestly: one agent, one repository, one small task, with the pilot policy limited to `README.md`.
It is a first real proof, not a production track record.

## Quick start

Python 3.11 or newer. No external services needed for the core.

```bash
git clone <this repository> && cd <repository>
python -m pip install -e .                                    # installs the one dependency: cryptography

python scripts/demo_walkthrough.py                            # the two-minute demo shown above
python -m prooflayer validate examples/coding-contract.json   # check a contract
python -m prooflayer demo examples/coding-contract.json       # full lifecycle → signed receipt
python scripts/phase222_integration.py                        # 56 end-to-end checks over HTTP
```

Run the API locally and check it:

```bash
PROOFLAYER_HMAC_SECRET=local-development-secret python -m prooflayer serve --port 8080
curl http://127.0.0.1:8080/health
```

Verify an evidence bundle without any ProofLayer service, against a pinned trust anchor:

```bash
python -m prooflayer verify-bundle evidence-bundle.zip --trust-anchor prooflayer-trust-anchor.json
```

To try it on a real (disposable!) GitHub repository with a GitHub App, see
[`docs/github-pilot.md`](docs/github-pilot.md). To run it on a server, see
[`deploy/vps/README.md`](deploy/vps/README.md).

## What's inside

| Area | What you get |
|---|---|
| **Contracts** | JSON Schema'd execution contracts; lifecycle from draft to fulfilled, with pause, dispute, revocation, expiry and recovery; deadlines, budgets, tool allow/deny lists, approvals, idempotency |
| **Delegation** | Sub-contracts that can never exceed the parent's authority or budget; cascading revocation |
| **Evidence** | Criteria verified from GitHub and CI; human criteria need explicit operator confirmation |
| **Proof** | Hash-chained event ledger, Ed25519 receipts, key rotation and revocation, secret-free trust anchors, offline bundle verifier |
| **Rollback protection** | An external witness signs a receipt for every ledger event, so deleting or rolling back events is detected at startup |
| **Integrations** | Reference HTTP API, MCP policy proxy, GitHub MCP connector (GitHub App auth) |
| **Operations** | Control Center web UI, durable SQLite with validated backups, hardened Ubuntu deployment package |

## How it fits next to other tools

Many MCP and AI gateways already enforce *per-call* allow/deny policies, and several formats for signed
agent action receipts are being proposed. ProofLayer's focus is narrower and complementary:
**contract-level fulfillment** — a task with success criteria, evidence from independent systems, and a
verifiable record that the task was completed within its limits. It can sit behind an existing gateway.

## Status — please read

ProofLayer is a **reference implementation and pilot candidate. It is not a production authorization
service.**

- Exercised end to end with one real agent on one disposable repository (see above); not yet used by a team.
- About 2,600 automated tests. Twelve gate tests (`test_phase34_*`) need vulnerability-scan reports
  generated on the operator's machine; in a fresh clone they are skipped with an explanation.
- The Control Center uses a single shared admin token, not per-user identity. One trusted operator per
  installation.
- Production identity, managed keys, multi-tenancy and mutual TLS between services are on the roadmap,
  not implemented. See [`SECURITY.md`](SECURITY.md) and [`ROADMAP.md`](ROADMAP.md).
- Never point it at a production repository during a pilot.

## Project layout

| Path | Contents |
|---|---|
| `src/prooflayer/` | The library, CLI and services |
| `tests/` | Automated tests |
| `examples/` | Example contracts |
| `spec/` | Contract and receipt JSON Schemas, lifecycle, MCP extension |
| `docs/` | Guides; [`docs/reference.md`](docs/reference.md) is the full technical reference |
| `deploy/vps/` | Hardened single-server deployment (Ubuntu 24.04) |
| `scripts/` | Integration test, security gates, helpers |
| `milestones/`, `docs/history/` | Evidence and notes from each development phase |

## Contributing and security

Issues and pull requests are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md).
Please report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md), not in public issues.

## License

[Apache License 2.0](LICENSE). See also [`NOTICE`](NOTICE).

Built by **Qutaiba Qasem Azqiba**.

---

## ملخص بالعربية

**ProofLayer يثبت أن وكيل الذكاء الاصطناعي أنجز المهمة المتفق عليها، بإيصال موقّع يستطيع أي شخص التحقق منه بدون إنترنت.**

معظم أدوات الحماية تسأل: «هل يُسمح للوكيل باستعمال هذه الأداة؟». ProofLayer يسأل السؤال الذي يليه:
«هل أنجز الوكيل العمل المتفق عليه، ضمن الحدود المتفق عليها، وهل يمكن إثبات ذلك لمن لم يكن يراقب؟»

- **العقد** يحدد الهدف والأدوات المسموحة والممنوعة والميزانية والموعد النهائي والخطوات التي تحتاج موافقة إنسان وشروط النجاح.
- **كل عملية** يحاولها الوكيل تمرّ عبر ProofLayer: تُسمح، أو تُمنع، أو تنتظر موافقة.
- **الأدلة** تأتي من أنظمة مستقلة عن الوكيل، مثل نتائج CI وحالة GitHub.
- **لا يُغلق العمل** إلا عند تحقق كل الشروط، ثم يصدر إيصال موقّع بـ Ed25519 وحزمة أدلة، مع سجل أحداث مقاوم للعبث وشاهد يكشف حذف الأحداث.

**جُرّب مع وكيل حقيقي:** في 29 نوفمبر 2026 (UTC) عمل Claude Code عبر ProofLayer على مستودع GitHub تجريبي: أصلح خطأً في README، وانتظر موافقة صاحب المستودع قبل فتح طلب الدمج، ثم أُغلق العقد بأدلة من GitHub نفسه، ونجح التحقق من الإيصال بدون إنترنت (28/28).

**الحالة:** نسخة مرجعية مرشّحة للتجربة، **وليست جاهزة للإنتاج**. الترخيص Apache-2.0.
