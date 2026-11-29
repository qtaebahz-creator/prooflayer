param(
    [switch]$Apply
)

$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $projectRoot ".venv\Scripts\python.exe"
$proofLayerHome = Join-Path $env:USERPROFILE ".prooflayer"
$configPath = Join-Path $proofLayerHome "config.json"
$resumeStatePath = Join-Path $proofLayerHome "resume-state.json"

Write-Host ""
Write-Host "ProofLayer safe repair and resume check" -ForegroundColor Cyan
Write-Host "Mode: $(if ($Apply) { 'apply safe repairs' } else { 'diagnose only' })"
Write-Host "This script never deletes, restores, replaces, or rewrites SQLite, DPAPI material, configuration, or the GitHub private key." -ForegroundColor DarkGray
Write-Host ""

if (-not (Test-Path $configPath -PathType Leaf)) {
    throw "Configuration is missing: $configPath. Automatic repair is refused because recreating identity settings requires the operator."
}

try {
    $config = Get-Content $configPath -Raw | ConvertFrom-Json
}
catch {
    throw "Configuration is not valid JSON. Automatic repair is refused; the original file was not changed."
}

$databasePath = [string]$config.databasePath
$backupDirectory = [string]$config.backupDirectory
$signingSecretPath = [string]$config.signingSecretPath
$githubPrivateKeyPath = [string]$config.githubPrivateKeyPath
$receiptPrivateKeyPath = [string]$config.receiptPrivateKeyPath
$publicKeyringPath = [string]$config.publicKeyringPath
if ([string]::IsNullOrWhiteSpace($backupDirectory)) {
    $backupDirectory = Join-Path $proofLayerHome "backups"
}

$criticalPaths = [ordered]@{
    "Durable database" = $databasePath
    "DPAPI receipt-signing material" = $signingSecretPath
    "GitHub private key" = $githubPrivateKeyPath
    "Ed25519 receipt private key" = $receiptPrivateKeyPath
    "Public receipt keyring" = $publicKeyringPath
}
$criticalFailure = $false
foreach ($item in $criticalPaths.GetEnumerator()) {
    if ([string]::IsNullOrWhiteSpace([string]$item.Value) -or -not (Test-Path ([string]$item.Value) -PathType Leaf)) {
        Write-Host "[MISSING] $($item.Key)" -ForegroundColor Red
        $criticalFailure = $true
    }
    else {
        Write-Host "[OK] $($item.Key)" -ForegroundColor Green
    }
}

if (-not (Test-Path $backupDirectory -PathType Container)) {
    if ($Apply) {
        New-Item -ItemType Directory -Force $backupDirectory | Out-Null
        Write-Host "[REPAIRED] Missing backup directory created: $backupDirectory" -ForegroundColor Green
    }
    else {
        Write-Host "[REPAIRABLE] Backup directory is missing: $backupDirectory" -ForegroundColor Yellow
    }
}
else {
    Write-Host "[OK] Backup directory" -ForegroundColor Green
}

if (-not (Test-Path $venvPython -PathType Leaf)) {
    if ($Apply) {
        Write-Host "[REPAIR] Creating only the local project Python environment..." -ForegroundColor Yellow
        py -3 -m venv (Join-Path $projectRoot ".venv")
        if ($LASTEXITCODE -ne 0) {
            throw "Local Python environment creation failed; durable ProofLayer data was not changed."
        }
        & $venvPython -m pip install -e "${projectRoot}[github-app]"
        if ($LASTEXITCODE -ne 0) {
            throw "Local package repair failed; durable ProofLayer data was not changed."
        }
    }
    else {
        Write-Host "[REPAIRABLE] Local Python environment is missing. Re-run with -Apply." -ForegroundColor Yellow
    }
}

if (Test-Path $venvPython -PathType Leaf) {
    $packageHealthy = $false
    try {
        $installedVersion = (& $venvPython -c "import prooflayer; print(prooflayer.__version__)").Trim()
        $packageHealthy = ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($installedVersion))
    }
    catch {
        $packageHealthy = $false
    }
    if (-not $packageHealthy -and $Apply) {
        Write-Host "[REPAIR] Reinstalling only the local editable package..." -ForegroundColor Yellow
        & $venvPython -m pip install -e "${projectRoot}[github-app]"
        if ($LASTEXITCODE -ne 0) {
            throw "Local package repair failed; durable ProofLayer data was not changed."
        }
        $installedVersion = (& $venvPython -c "import prooflayer; print(prooflayer.__version__)").Trim()
        $packageHealthy = ($LASTEXITCODE -eq 0)
    }
    if ($packageHealthy) {
        Write-Host "[OK] Installed ProofLayer version: $installedVersion" -ForegroundColor Green
        $diagnosticLines = & $venvPython -m prooflayer diagnose-startup --resume-state $resumeStatePath --json
        $diagnosticExitCode = $LASTEXITCODE
        $diagnostic = (($diagnosticLines -join [Environment]::NewLine) | ConvertFrom-Json)
        Write-Host "[INFO] Startup status: $($diagnostic.status); busy ports: $($diagnostic.busyPorts -join ', ')"
        if ($diagnostic.resumeState) {
            Write-Host "[INFO] Last recorded folder: $($diagnostic.resumeState.projectRoot)"
            Write-Host "[INFO] Last recorded version/status: $($diagnostic.resumeState.version) / $($diagnostic.resumeState.status)"
        }
        if ($diagnosticExitCode -notin @(0, 10, 20)) {
            throw "Startup diagnostics failed with unexpected exit code $diagnosticExitCode."
        }
    }
    else {
        Write-Host "[REPAIRABLE] ProofLayer is not importable in the local environment. Re-run with -Apply." -ForegroundColor Yellow
    }
}

if (-not $criticalFailure -and (Test-Path $venvPython -PathType Leaf)) {
    $env:PROOFLAYER_REPAIR_DATABASE = $databasePath
    try {
        $integrity = (& $venvPython -c "import os,sqlite3,urllib.parse; p=os.environ['PROOFLAYER_REPAIR_DATABASE']; u='file:'+urllib.parse.quote(p.replace('\\','/'))+'?mode=ro'; c=sqlite3.connect(u,uri=True); print(c.execute('PRAGMA quick_check').fetchone()[0]); c.close()").Trim()
        if ($LASTEXITCODE -ne 0) {
            throw "SQLite read-only quick_check could not run; no durable file was modified."
        }
        if ($integrity -eq "ok") {
            Write-Host "[OK] SQLite read-only quick_check" -ForegroundColor Green
        }
        else {
            Write-Host "[BLOCKED] SQLite quick_check returned: $integrity" -ForegroundColor Red
            $criticalFailure = $true
        }
    }
    finally {
        Remove-Item Env:PROOFLAYER_REPAIR_DATABASE -ErrorAction SilentlyContinue
    }
}

Write-Host ""
if ($criticalFailure) {
    throw "Safe repair stopped. Critical durable material is missing or unhealthy; no critical file was modified. Use a validated backup and the governed restore workflow."
}

Write-Host "Safe repair check completed." -ForegroundColor Green
Write-Host "Database, configuration, receipt keys, DPAPI material, and GitHub private key were not modified." -ForegroundColor Green
if (-not $Apply) {
    Write-Host "If a [REPAIRABLE] environment or backup-directory item appeared, run .\scripts\repair-control-center.ps1 -Apply." -ForegroundColor Cyan
}
