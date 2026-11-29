$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $projectRoot ".venv\Scripts\python.exe"
$configPath = Join-Path $env:USERPROFILE ".prooflayer\config.json"

function Test-LoopbackPortInUse([int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $attempt = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        if (-not $attempt.AsyncWaitHandle.WaitOne(300)) {
            return $false
        }
        $client.EndConnect($attempt)
        return $true
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

Write-Host ""
Write-Host "ProofLayer v0.6.0 - safe Windows upgrade" -ForegroundColor Cyan
Write-Host "This keeps the existing GitHub App key, configuration, database, backups, and legacy signing material." -ForegroundColor DarkGray
Write-Host ""

if (-not (Test-Path $configPath -PathType Leaf)) {
    throw "Existing ProofLayer configuration was not found. Run .\scripts\setup-control-center.ps1 instead."
}

$busyPorts = @(@(8080, 8081, 8082) | Where-Object { Test-LoopbackPortInUse $_ })
if ($busyPorts.Count -gt 0) {
    $proofLayerRunning = $false
    if ($busyPorts -contains 8080) {
        try {
            $health = Invoke-RestMethod -Uri "http://127.0.0.1:8080/health" -TimeoutSec 1
            $proofLayerRunning = ([string]$health.service -eq "prooflayer")
        }
        catch {
            $proofLayerRunning = $false
        }
    }
    Write-Host ""
    Write-Host "Upgrade stopped before changing the environment or creating a database backup." -ForegroundColor Red
    Write-Host "Busy port(s): $($busyPorts -join ', ')" -ForegroundColor Yellow
    if ($proofLayerRunning) {
        throw "ProofLayer is still running. Press Ctrl+C once in its original service window, wait for 'ProofLayer stopped cleanly.', then run the upgrade again."
    }
    throw "Another program occupies a required ProofLayer port. No process was terminated automatically."
}

Write-Host "Ports 8080, 8081, and 8082 are available." -ForegroundColor Green

if (-not (Test-Path $venvPython -PathType Leaf)) {
    Write-Host "Creating the local Python environment..." -ForegroundColor Yellow
    py -3 -m venv (Join-Path $projectRoot ".venv")
    if ($LASTEXITCODE -ne 0) {
        throw "Python environment creation failed; durable ProofLayer data was not changed."
    }
}

& $venvPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) {
    throw "pip upgrade failed; durable ProofLayer data was not changed."
}
& $venvPython -m pip install -e "${projectRoot}[github-app]"
if ($LASTEXITCODE -ne 0) {
    throw "ProofLayer package installation failed; durable ProofLayer data was not changed."
}

$config = Get-Content $configPath -Raw | ConvertFrom-Json
$proofLayerHome = Split-Path -Parent $configPath
$receiptPrivateKeyPath = Join-Path $proofLayerHome "keys\receipt-signing-ed25519.pem"
$publicKeyringPath = Join-Path $proofLayerHome "receipt-public-keyring.json"
$receiptKeyArchiveDirectory = Join-Path $proofLayerHome "keys\receipt-archive"
New-Item -ItemType Directory -Force $receiptKeyArchiveDirectory | Out-Null
& $venvPython -m prooflayer key-init --private-key $receiptPrivateKeyPath --public-keyring $publicKeyringPath | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Ed25519 receipt identity initialization failed. Existing durable data was not changed."
}
$config | Add-Member -NotePropertyName receiptPrivateKeyPath -NotePropertyValue $receiptPrivateKeyPath -Force
$config | Add-Member -NotePropertyName publicKeyringPath -NotePropertyValue $publicKeyringPath -Force
$config | Add-Member -NotePropertyName receiptKeyArchiveDirectory -NotePropertyValue $receiptKeyArchiveDirectory -Force
if ([string]::IsNullOrWhiteSpace([string]$config.trustDomain)) {
    $config | Add-Member -NotePropertyName trustDomain -NotePropertyValue "prooflayer-local" -Force
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText($configPath, ($config | ConvertTo-Json), $utf8NoBom)
$databasePath = [string]$config.databasePath
$backupDirectory = [string]$config.backupDirectory
if ([string]::IsNullOrWhiteSpace($backupDirectory)) {
    $backupDirectory = Join-Path $env:USERPROFILE ".prooflayer\backups"
}
New-Item -ItemType Directory -Force $backupDirectory | Out-Null

if (-not [string]::IsNullOrWhiteSpace($databasePath) -and (Test-Path $databasePath -PathType Leaf)) {
    $env:PROOFLAYER_UPGRADE_DATABASE = $databasePath
    $env:PROOFLAYER_UPGRADE_BACKUPS = $backupDirectory
    try {
        & $venvPython -c "import datetime, os, pathlib, sqlite3; src=pathlib.Path(os.environ['PROOFLAYER_UPGRADE_DATABASE']); dst=pathlib.Path(os.environ['PROOFLAYER_UPGRADE_BACKUPS']) / ('prooflayer-pre-v060-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d-%H%M%S-%f') + '.db'); s=sqlite3.connect(src); d=sqlite3.connect(dst); s.backup(d); d.close(); s.close(); print(dst)"
        if ($LASTEXITCODE -ne 0) {
            throw "Pre-upgrade SQLite backup failed. Upgrade preparation stopped without migrating the database."
        }
    }
    finally {
        Remove-Item Env:PROOFLAYER_UPGRADE_DATABASE -ErrorAction SilentlyContinue
        Remove-Item Env:PROOFLAYER_UPGRADE_BACKUPS -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "Upgrade prepared." -ForegroundColor Green
Write-Host "Existing configuration: $configPath"
Write-Host "Database migration will run automatically on the next start."
Write-Host "Next run: .\scripts\start-control-center.ps1" -ForegroundColor Cyan
