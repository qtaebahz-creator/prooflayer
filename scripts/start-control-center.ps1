$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $projectRoot ".venv\Scripts\python.exe"
$configPath = Join-Path $env:USERPROFILE ".prooflayer\config.json"
$contractPath = Join-Path $projectRoot "examples\github-pilot-contract.json"
$resumeStatePath = Join-Path (Split-Path -Parent $configPath) "resume-state.json"

if (-not (Test-Path $venvPython -PathType Leaf)) {
    throw "Run .\scripts\setup-control-center.ps1 first. The local Python environment is missing."
}
if (-not (Test-Path $configPath -PathType Leaf)) {
    throw "Run .\scripts\setup-control-center.ps1 first. ProofLayer configuration is missing."
}

$versionLines = & $venvPython -c "import prooflayer; print(prooflayer.__version__)"
if ($LASTEXITCODE -ne 0) {
    throw "The local ProofLayer environment is incomplete. Run .\scripts\repair-control-center.ps1 -Apply."
}
$installedVersion = (($versionLines -join "").Trim())
$diagnosticLines = & $venvPython -m prooflayer diagnose-startup --resume-state $resumeStatePath --json
$diagnosticExitCode = $LASTEXITCODE
if ($diagnosticExitCode -notin @(0, 10, 20)) {
    throw "Startup diagnostics failed with unexpected exit code $diagnosticExitCode. Run .\scripts\repair-control-center.ps1 for a read-only diagnosis."
}
$diagnostic = (($diagnosticLines -join [Environment]::NewLine) | ConvertFrom-Json)

Write-Host ""
Write-Host "ProofLayer startup preflight" -ForegroundColor Cyan
Write-Host "Version:        $installedVersion"
Write-Host "Project folder: $projectRoot"

if ($diagnostic.resumeState) {
    Write-Host "Previous run:   $($diagnostic.resumeState.status) $($diagnostic.resumeState.version)" -ForegroundColor DarkGray
    Write-Host "Previous folder: $($diagnostic.resumeState.projectRoot)" -ForegroundColor DarkGray
}

if ($diagnosticExitCode -eq 10) {
    $runningVersion = [string]$diagnostic.existingService.version
    if ([string]::IsNullOrWhiteSpace($runningVersion)) {
        $runningVersion = "an earlier ProofLayer build"
    }
    Write-Host ""
    Write-Host "ProofLayer is already running ($runningVersion)." -ForegroundColor Yellow
    Write-Host "No duplicate service was started and no new login token was created."
    Write-Host "Use the existing browser session at http://127.0.0.1:8080/ui"
    Write-Host "If the dashboard is locked, stop the original ProofLayer PowerShell window with Ctrl+C once, then run this script again."
    return
}

if ($diagnosticExitCode -eq 20) {
    Write-Host ""
    Write-Host "Startup blocked: a required local port belongs to another process." -ForegroundColor Red
    foreach ($port in $diagnostic.busyPorts) {
        $ownerText = "owner unavailable"
        if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
            $connection = Get-NetTCPConnection -State Listen -LocalPort ([int]$port) -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($connection) {
                $process = Get-Process -Id $connection.OwningProcess -ErrorAction SilentlyContinue
                if ($process) {
                    $ownerText = "$($process.ProcessName) (PID $($process.Id))"
                }
                else {
                    $ownerText = "PID $($connection.OwningProcess)"
                }
            }
        }
        Write-Host "Port $port : $ownerText" -ForegroundColor Yellow
    }
    throw "ProofLayer did not start. Close or reconfigure the listed program; this script never terminates another process automatically."
}

Write-Host "Ports 8080, 8081, and 8082 are available." -ForegroundColor Green
if ($diagnostic.staleResumeState) {
    Write-Host "The previous run marker was stale; no service is active, so a clean resume is safe." -ForegroundColor Yellow
}

$config = Get-Content $configPath -Raw | ConvertFrom-Json
$env:GITHUB_APP_ID = [string]$config.githubAppId
$env:GITHUB_INSTALLATION_ID = [string]$config.githubInstallationId
$env:GITHUB_PRIVATE_KEY_PATH = [string]$config.githubPrivateKeyPath
$databasePath = [string]$config.databasePath
$backupDirectory = [string]$config.backupDirectory
$signingSecretPath = [string]$config.signingSecretPath
$receiptPrivateKeyPath = [string]$config.receiptPrivateKeyPath
$publicKeyringPath = [string]$config.publicKeyringPath
$trustDomain = [string]$config.trustDomain

if ([string]::IsNullOrWhiteSpace($backupDirectory)) {
    $backupDirectory = Join-Path $env:USERPROFILE ".prooflayer\backups"
}
New-Item -ItemType Directory -Force $backupDirectory | Out-Null

if (-not (Test-Path $env:GITHUB_PRIVATE_KEY_PATH -PathType Leaf)) {
    throw "GitHub private key not found: $env:GITHUB_PRIVATE_KEY_PATH"
}
if ([string]::IsNullOrWhiteSpace($databasePath)) {
    throw "Durable database path is missing. Run .\scripts\setup-control-center.ps1 again."
}
if (-not (Test-Path $signingSecretPath -PathType Leaf)) {
    throw "Protected receipt-signing secret is missing. Run .\scripts\setup-control-center.ps1 again."
}
if (-not (Test-Path $receiptPrivateKeyPath -PathType Leaf)) {
    throw "Ed25519 receipt private key is missing. Run .\scripts\upgrade-control-center.ps1."
}
if (-not (Test-Path $publicKeyringPath -PathType Leaf)) {
    throw "Public receipt keyring is missing. Run .\scripts\upgrade-control-center.ps1."
}
$env:PROOFLAYER_RECEIPT_PRIVATE_KEY_PATH = $receiptPrivateKeyPath
$env:PROOFLAYER_PUBLIC_KEYRING_PATH = $publicKeyringPath
if ([string]::IsNullOrWhiteSpace($trustDomain)) {
    $trustDomain = "prooflayer-local"
}
$env:PROOFLAYER_TRUST_DOMAIN = $trustDomain

$protectedSigningSecret = Get-Content $signingSecretPath -Raw
$secureSigningSecret = ConvertTo-SecureString $protectedSigningSecret
$secretPointer = [IntPtr]::Zero
try {
    $secretPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureSigningSecret)
    $env:PROOFLAYER_HMAC_SECRET = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($secretPointer)
}
finally {
    if ($secretPointer -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($secretPointer)
    }
    $protectedSigningSecret = $null
    $secureSigningSecret = $null
}
$env:PROOFLAYER_UI_ADMIN_TOKEN = & $venvPython -c "import secrets; print(secrets.token_urlsafe(32))"

Write-Host ""
Write-Host "ProofLayer Control Center" -ForegroundColor Cyan
Write-Host "Running version: $installedVersion"
Write-Host "The browser will open automatically at http://127.0.0.1:8080/ui"
Write-Host "Paste this temporary local token into the login screen:" -ForegroundColor Yellow
Write-Host $env:PROOFLAYER_UI_ADMIN_TOKEN -ForegroundColor Green
Write-Host "Durable database: $databasePath" -ForegroundColor DarkGray
Write-Host "Validated backups: $backupDirectory" -ForegroundColor DarkGray
Write-Host ""

try {
    & $venvPython -m prooflayer validate $contractPath
    if ($LASTEXITCODE -ne 0) {
        throw "Bootstrap contract validation failed. No ProofLayer service was started."
    }
    & $venvPython -m prooflayer pilot-github --contract $contractPath --database $databasePath --backup-directory $backupDirectory --resume-state $resumeStatePath --project-root $projectRoot --open-browser
    if ($LASTEXITCODE -ne 0) {
        throw "ProofLayer stopped with exit code $LASTEXITCODE. Review the startup messages above; no automatic repair was attempted."
    }
}
finally {
    Remove-Item Env:PROOFLAYER_HMAC_SECRET -ErrorAction SilentlyContinue
    Remove-Item Env:PROOFLAYER_UI_ADMIN_TOKEN -ErrorAction SilentlyContinue
    Remove-Item Env:PROOFLAYER_RECEIPT_PRIVATE_KEY_PATH -ErrorAction SilentlyContinue
    Remove-Item Env:PROOFLAYER_PUBLIC_KEYRING_PATH -ErrorAction SilentlyContinue
    Remove-Item Env:PROOFLAYER_TRUST_DOMAIN -ErrorAction SilentlyContinue
}
