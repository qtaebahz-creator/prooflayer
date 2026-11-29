# Run the GitHub pilot on Windows

## Upgrade from v0.5.0 to v0.6.0

Stop the older process with one `Ctrl+C`, extract v0.6.0 into a new folder, open
PowerShell there, and run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\scripts\upgrade-control-center.ps1
.\scripts\start-control-center.ps1
```

The upgrade creates a pre-v0.6 SQLite safety backup, preserves the retained
database and validated backups, and keeps the existing GitHub key, Ed25519
identity, public keyring, and legacy DPAPI signing material. Do not run setup
again and do not delete `%USERPROFILE%\.prooflayer`. After acceptance, export
the v0.6 trust anchor through a separate trusted channel.

## Earlier upgrade path

Stop the older process with one `Ctrl+C`, extract v0.4.1 into a new folder,
open PowerShell in that folder, and run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\scripts\upgrade-control-center.ps1
.\scripts\start-control-center.ps1
```

The upgrade creates a pre-v0.4.1 SQLite safety backup and reuses the existing
configuration, protected GitHub key, DPAPI signing material, database, and
validated backups under `%USERPROFILE%\.prooflayer`. Do not run setup again and
do not delete that protected directory.

## Upgrade from v0.3.1 to v0.4

Stop the older ProofLayer process with `Ctrl+C`, extract the v0.4 ZIP into a new
folder, open PowerShell in that folder, and run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\scripts\upgrade-control-center.ps1
.\scripts\start-control-center.ps1
```

The upgrade reads the existing `%USERPROFILE%\.prooflayer\config.json`, reuses
the protected GitHub key and DPAPI signing secret, creates a pre-upgrade backup,
and migrates the database automatically. Do not run the one-time setup again.

> For the new browser-based lifecycle, use the shorter guide in
> [`control-center.md`](control-center.md). The steps below document the manual
> API flow and remain useful for testing and automation.

Use a new, disposable GitHub repository for the first pilot. Do not install the
app on a production repository.

## 1. Create the GitHub App

In GitHub, open **Settings → Developer settings → GitHub Apps → New GitHub App**.
Choose any unique name and your GitHub profile or organization URL as the home
page. Disable webhooks. Grant only these repository permissions:

- Contents: Read and write
- Pull requests: Read and write
- Issues: Read
- Checks: Read
- Metadata: Read

Create the app, generate a private key, and install the app only on the test
repository. Record the App ID and installation ID. The installation ID is the
number at the end of the installation settings URL.

## 2. Prepare ProofLayer

Open PowerShell in the extracted `prooflayer-starter` directory:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[github-app]"
```

If PowerShell blocks activation, run this once in the current window and retry:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Edit `examples\github-pilot-contract.json` and replace:

- `YOUR-GITHUB-LOGIN`
- `YOUR-OWNER/YOUR-TEST-REPOSITORY`
- issue number `1`
- the deadline if needed

Keep the first run limited to a harmless documentation issue.

## 3. Set secrets for this PowerShell window

Generate two random values:

```powershell
$env:PROOFLAYER_HMAC_SECRET = python -c "import secrets; print(secrets.token_urlsafe(32))"
$env:PROOFLAYER_UI_ADMIN_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Set the GitHub App values:

```powershell
$env:GITHUB_APP_ID = "123456"
$env:GITHUB_INSTALLATION_ID = "78901234"
$env:GITHUB_PRIVATE_KEY_PATH = "C:\secure\prooflayer-app.private-key.pem"
```

These variables live only in the current PowerShell process. Do not commit the
private key or print it into logs.

## 4. Start the three local services

```powershell
.\scripts\start-github-pilot.ps1
```

Keep this window open. ProofLayer listens only on `127.0.0.1`:

- Contract API and approvals: `http://127.0.0.1:8080`
- Agent MCP endpoint: `http://127.0.0.1:8081/mcp`
- Internal GitHub MCP server: `http://127.0.0.1:8082/mcp`

## 5. Approve and activate the contract

Open a second PowerShell window in the same directory and activate the virtual
environment. Set the same admin token only if you will collect evidence later.
Replace the contract and issuer identifiers if you changed them:

```powershell
$contract = "prooflayer.github.pilot-001"
$issuer = "YOUR-GITHUB-LOGIN"
$adminToken = "PASTE-THE-CURRENT-PROOFLAYER-UI-ADMIN-TOKEN"
$adminHeaders = @{ "X-ProofLayer-Admin-Token" = $adminToken }

$approveBody = @{ actorId = $issuer } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/v1/contracts/$contract/approve" -Headers $adminHeaders -ContentType "application/json" -Body $approveBody
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/v1/contracts/$contract/activate" -Headers $adminHeaders -ContentType "application/json" -Body "{}"
```

## 6. Connect one MCP client

Configure the agent to use `http://127.0.0.1:8081/mcp`, never port `8082`.
Each MCP request must use protocol version `2026-07-28` and bind the contract by
either:

- HTTP header `ProofLayer-Contract-Id: prooflayer.github.pilot-001`; or
- `params._meta["org.prooflayer/contractId"]` with the same value.

The transport also validates `Mcp-Method` and, for tool calls, `Mcp-Name`.

Ask the agent to read the selected issue, create a branch, make a small edit,
and propose a draft pull request. The pull-request call will return
`input_required` before reaching GitHub.

## 7. Approve the blocked pull request

Open:

```text
http://127.0.0.1:8080/ui/contracts/prooflayer.github.pilot-001
```

Enter `PROOFLAYER_UI_ADMIN_TOKEN`, review the pending action, approve it, and
then retry the same agent tool call. This release approves the action type, so
inspect the agent's proposed title, branch, base, and diff before approving.

## 8. Collect evidence and close the contract

After GitHub Actions finishes, run in the second PowerShell window. Set
`$adminToken` to the same value used by the running service and replace the pull
request number and repository:

```powershell
$evidenceBody = @{
    contractId = $contract
    repository = "YOUR-OWNER/YOUR-TEST-REPOSITORY"
    pullRequestNumber = 2
} | ConvertTo-Json

Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/v1/integrations/github/evidence" -Headers $adminHeaders -ContentType "application/json" -Body $evidenceBody
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/v1/contracts/$contract/fulfill" -Headers $adminHeaders -ContentType "application/json" -Body "{}"
```

Fulfillment fails safely if the pull request is merged/closed, checks have not
all completed acceptably, or a protected path changed. In v0.5 the returned
receipt is signed by the active Ed25519 receipt identity; the public keyring is
available from the Control Center.

## Stop and reset

The manual command path above remains memory-only unless you add
`--database <path>` and reuse a stable `PROOFLAYER_HMAC_SECRET`. The recommended
`setup-control-center.ps1` and `start-control-center.ps1` workflow configures
both safely for the local Windows account. Press `Ctrl+C` before making a
file-level backup. Revoke the app installation and delete the private key after
a disposable pilot if you no longer need them.
