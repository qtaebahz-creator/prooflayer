$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $projectRoot ".venv\Scripts\python.exe"

Write-Host ""
Write-Host "ProofLayer Control Center - one-time Windows setup" -ForegroundColor Cyan
Write-Host "This creates protected local storage for durable contracts, events, and receipt signing." -ForegroundColor DarkGray
Write-Host ""

if (-not (Test-Path $venvPython -PathType Leaf)) {
    Write-Host "Creating the local Python environment..." -ForegroundColor Yellow
    py -3 -m venv (Join-Path $projectRoot ".venv")
}

& $venvPython -m pip install --upgrade pip
& $venvPython -m pip install -e "${projectRoot}[github-app]"

$appId = Read-Host "GitHub App ID"
$installationId = Read-Host "GitHub Installation ID"
$githubLogin = Read-Host "GitHub login (repository owner)"
$repository = Read-Host "Disposable test repository (owner/name)"
$issueNumberText = Read-Host "GitHub issue number"
$sourceKeyPath = (Read-Host "Full path to the downloaded GitHub private key (.pem)").Trim('"')

if ($appId -notmatch '^\d+$') {
    throw "GitHub App ID must contain digits only."
}
if ($installationId -notmatch '^\d+$') {
    throw "GitHub Installation ID must contain digits only."
}
if ([string]::IsNullOrWhiteSpace($githubLogin)) {
    throw "GitHub login is required."
}
if ($repository -notmatch '^[^/\s]+/[^/\s]+$') {
    throw "Repository must use owner/name format."
}
if ($issueNumberText -notmatch '^\d+$' -or [int]$issueNumberText -lt 1) {
    throw "GitHub issue number must be a positive integer."
}
if (-not (Test-Path $sourceKeyPath -PathType Leaf)) {
    throw "Private key not found: $sourceKeyPath"
}

$proofLayerHome = Join-Path $env:USERPROFILE ".prooflayer"
$keyDirectory = Join-Path $proofLayerHome "keys"
$dataDirectory = Join-Path $proofLayerHome "data"
$backupDirectory = Join-Path $proofLayerHome "backups"
$databasePath = Join-Path $dataDirectory "prooflayer.db"
$signingSecretPath = Join-Path $proofLayerHome "receipt-signing-secret.dpapi"
$receiptPrivateKeyPath = Join-Path $keyDirectory "receipt-signing-ed25519.pem"
$publicKeyringPath = Join-Path $proofLayerHome "receipt-public-keyring.json"
$receiptKeyArchiveDirectory = Join-Path $keyDirectory "receipt-archive"
New-Item -ItemType Directory -Force $keyDirectory | Out-Null
New-Item -ItemType Directory -Force $dataDirectory | Out-Null
New-Item -ItemType Directory -Force $backupDirectory | Out-Null
New-Item -ItemType Directory -Force $receiptKeyArchiveDirectory | Out-Null

$resolvedSource = (Resolve-Path $sourceKeyPath).Path
$resolvedKeyDirectory = (Resolve-Path $keyDirectory).Path
$finalKeyPath = $resolvedSource
if (-not $resolvedSource.StartsWith($resolvedKeyDirectory, [System.StringComparison]::OrdinalIgnoreCase)) {
    $answer = Read-Host "Move this key out of synced folders into $keyDirectory ? [Y/n]"
    if ([string]::IsNullOrWhiteSpace($answer) -or $answer -match '^[Yy]') {
        $destination = Join-Path $keyDirectory ([IO.Path]::GetFileName($resolvedSource))
        if (Test-Path $destination -PathType Leaf) {
            throw "A key with this name already exists in the protected directory: $destination"
        }
        Move-Item -LiteralPath $resolvedSource -Destination $destination
        $finalKeyPath = $destination
    }
}

& icacls $proofLayerHome /inheritance:r | Out-Null
& icacls $proofLayerHome /grant:r "${env:USERNAME}:(OI)(CI)F" "SYSTEM:(OI)(CI)F" | Out-Null

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
if (-not (Test-Path $signingSecretPath -PathType Leaf)) {
    $plainSigningSecret = & $venvPython -c "import secrets; print(secrets.token_urlsafe(48))"
    try {
        $secureSigningSecret = ConvertTo-SecureString $plainSigningSecret -AsPlainText -Force
        $protectedSigningSecret = ConvertFrom-SecureString $secureSigningSecret
        [IO.File]::WriteAllText($signingSecretPath, $protectedSigningSecret, $utf8NoBom)
    }
    finally {
        $plainSigningSecret = $null
        $secureSigningSecret = $null
        $protectedSigningSecret = $null
    }
}

& $venvPython -m prooflayer key-init --private-key $receiptPrivateKeyPath --public-keyring $publicKeyringPath | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Ed25519 receipt identity initialization failed. Existing durable data was not changed."
}

$config = [ordered]@{
    githubAppId = $appId
    githubInstallationId = $installationId
    githubPrivateKeyPath = $finalKeyPath
    databasePath = $databasePath
    backupDirectory = $backupDirectory
    signingSecretPath = $signingSecretPath
    receiptPrivateKeyPath = $receiptPrivateKeyPath
    publicKeyringPath = $publicKeyringPath
    receiptKeyArchiveDirectory = $receiptKeyArchiveDirectory
    trustDomain = "prooflayer-local"
}
$configPath = Join-Path $proofLayerHome "config.json"
[IO.File]::WriteAllText($configPath, ($config | ConvertTo-Json), $utf8NoBom)

$contractPath = Join-Path $projectRoot "examples\github-pilot-contract.json"
$contract = Get-Content $contractPath -Raw | ConvertFrom-Json
$contract.issuer.id = $githubLogin
$contract.goal.input.repository = $repository
$contract.goal.input.issueNumber = [int]$issueNumberText
[IO.File]::WriteAllText($contractPath, ($contract | ConvertTo-Json -Depth 20), $utf8NoBom)

Write-Host ""
Write-Host "Setup complete." -ForegroundColor Green
Write-Host "Configuration: $configPath"
Write-Host "Private key:  $finalKeyPath"
Write-Host "Database:     $databasePath"
Write-Host "Backups:      $backupDirectory"
Write-Host "Legacy HMAC:  Windows DPAPI protected for $env:USERNAME"
Write-Host "Receipt key:  $receiptPrivateKeyPath"
Write-Host "Public ring:  $publicKeyringPath"
Write-Host "Pilot target: $repository issue #$issueNumberText"
Write-Host "Next time run: .\scripts\start-control-center.ps1" -ForegroundColor Cyan
