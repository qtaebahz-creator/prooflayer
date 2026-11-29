# GitHub pilot setup

The recommended pilot uses a GitHub App rather than a personal access token.
The app installation token is short-lived and limited by both the app's declared
permissions and the repositories selected during installation.

## Required GitHub App permissions

Repository permissions:

- Contents: Read and write
- Pull requests: Read and write
- Issues: Read
- Checks: Read
- Metadata: Read

Do not grant Administration, Actions write, or repository deletion permissions.
Disable webhooks for this local pilot; it polls the GitHub REST API for evidence.

## Environment variables

```text
GITHUB_APP_ID
GITHUB_INSTALLATION_ID
GITHUB_PRIVATE_KEY_PATH
PROOFLAYER_HMAC_SECRET
PROOFLAYER_UI_ADMIN_TOKEN
```

For a local, disposable test only, `GITHUB_TOKEN` can replace the first three
variables. It is not the recommended production path.

Install the optional GitHub App authentication dependency:

```bash
python -m pip install -e ".[github-app]"
```

## Local ports

- `8080`: ProofLayer contract API and approval page
- `8081`: ProofLayer MCP proxy — the agent connects here
- `8082`: GitHub MCP tool server — only the proxy should connect here

## Expected flow

1. Register, approve, and activate a contract on port 8080.
2. Configure the agent's MCP endpoint as `http://127.0.0.1:8081/mcp`.
3. Send `ProofLayer-Contract-Id` with the tool call.
4. When an approval is required, open the contract page on port 8080.
5. Approve the pending action, then retry the same tool call.
6. After GitHub creates the pull request and CI completes, call the evidence
   endpoint to collect facts directly from GitHub.
7. Fulfill the contract and verify the signed receipt.

## Start the pilot

Edit `examples/github-pilot-contract.json` first. Replace the repository,
issue number, issuer identifier, and deadline. Then run:

```bash
prooflayer validate examples/github-pilot-contract.json
prooflayer pilot-github --contract examples/github-pilot-contract.json \
  --database ~/.prooflayer/data/prooflayer.db
```

The contract begins in `draft`; loading a file never implies approval. See the
Windows guide for copy-paste lifecycle, evidence, and fulfillment commands.

## Current release-candidate boundaries

- The service binds only to a loopback interface.
- Contract state and the event ledger are durable when `--database` is used;
  without it the reference runtime remains memory-only.
- Approval identity is a local identifier protected by a shared admin token.
- The MCP upstream transport handles JSON responses and not SSE streaming.
- CI is expected to run through the repository's existing GitHub Actions setup;
  ProofLayer reads the resulting check runs but does not create workflows.
- Recovery tools exist in the GitHub adapter, but the sample contract does not
  authorize an agent to invoke them automatically.
