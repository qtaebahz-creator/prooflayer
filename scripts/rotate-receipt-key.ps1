param(
    [switch]$ConfirmRotation
)

$ErrorActionPreference = "Stop"

if (-not $ConfirmRotation) {
    throw "Receipt key rotation requires -ConfirmRotation. No key was changed."
}

function Test-LoopbackPortInUse([int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $attempt = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        if (-not $attempt.AsyncWaitHandle.WaitOne(300)) { return $false }
        $client.EndConnect($attempt)
        return $true
    }
    catch { return $false }
    finally { $client.Close() }
}

$busyPorts = @(@(8080, 8081, 8082) | Where-Object { Test-LoopbackPortInUse $_ })
if ($busyPorts.Count -gt 0) {
    throw "Receipt key rotation is blocked while a ProofLayer port is busy: $($busyPorts -join ', '). Stop ProofLayer cleanly first."
}

$projectRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $projectRoot ".venv\Scripts\python.exe"
$configPath = Join-Path $env:USERPROFILE ".prooflayer\config.json"
if (-not (Test-Path $venvPython -PathType Leaf)) {
    throw "The local Python environment is missing. Run upgrade-control-center.ps1 first."
}
if (-not (Test-Path $configPath -PathType Leaf)) {
    throw "ProofLayer configuration is missing: $configPath"
}
$config = Get-Content $configPath -Raw | ConvertFrom-Json
$privateKeyPath = [string]$config.receiptPrivateKeyPath
$publicKeyringPath = [string]$config.publicKeyringPath
$archiveDirectory = [string]$config.receiptKeyArchiveDirectory
if ([string]::IsNullOrWhiteSpace($archiveDirectory)) {
    $archiveDirectory = Join-Path $env:USERPROFILE ".prooflayer\keys\receipt-archive"
}

Write-Host "Rotating the ProofLayer receipt identity..." -ForegroundColor Yellow
& $venvPython -m prooflayer key-rotate --private-key $privateKeyPath --public-keyring $publicKeyringPath --archive-directory $archiveDirectory
if ($LASTEXITCODE -ne 0) {
    throw "Receipt key rotation failed. Review the message above before restarting ProofLayer."
}
Write-Host "Receipt key rotation completed. Export and redistribute a new trust anchor before relying on new bundles." -ForegroundColor Green
Write-Host "Next: .\scripts\export-trust-anchor.ps1 -Force" -ForegroundColor Cyan
