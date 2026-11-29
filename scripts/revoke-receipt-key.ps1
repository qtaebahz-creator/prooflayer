param(
    [Parameter(Mandatory = $true)]
    [string]$KeyId,

    [Parameter(Mandatory = $true)]
    [string]$Reason,

    [switch]$ConfirmRevocation
)

$ErrorActionPreference = "Stop"

if (-not $ConfirmRevocation) {
    throw "Receipt key revocation requires -ConfirmRevocation. No key was revoked."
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
    throw "Receipt key revocation is blocked while a ProofLayer port is busy: $($busyPorts -join ', '). Stop ProofLayer cleanly first."
}

$projectRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $projectRoot ".venv\Scripts\python.exe"
$proofLayerHome = Join-Path $env:USERPROFILE ".prooflayer"
$configPath = Join-Path $proofLayerHome "config.json"
if (-not (Test-Path $venvPython -PathType Leaf)) {
    throw "The local Python environment is missing. Run upgrade-control-center.ps1 first."
}
if (-not (Test-Path $configPath -PathType Leaf)) {
    throw "ProofLayer configuration is missing: $configPath"
}
$config = Get-Content $configPath -Raw | ConvertFrom-Json
$privateKeyPath = [string]$config.receiptPrivateKeyPath
$publicKeyringPath = [string]$config.publicKeyringPath
if ([string]::IsNullOrWhiteSpace($privateKeyPath) -or -not (Test-Path $privateKeyPath -PathType Leaf)) {
    throw "Active receipt private key not found: $privateKeyPath"
}
if ([string]::IsNullOrWhiteSpace($publicKeyringPath) -or -not (Test-Path $publicKeyringPath -PathType Leaf)) {
    throw "Public receipt keyring not found: $publicKeyringPath"
}
$historyDirectory = Join-Path $proofLayerHome "keyring-history"
New-Item -ItemType Directory -Force $historyDirectory | Out-Null
$historyName = "public-keyring-before-revocation-$([DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fffffff')).json"
$historyPath = Join-Path $historyDirectory $historyName
Copy-Item -LiteralPath $publicKeyringPath -Destination $historyPath

Write-Host "Hard-revoking retired receipt key $KeyId ..." -ForegroundColor Yellow
& $venvPython -m prooflayer key-revoke --private-key $privateKeyPath --public-keyring $publicKeyringPath --key-id $KeyId --reason $Reason
if ($LASTEXITCODE -ne 0) {
    throw "Receipt key revocation failed. The prior public keyring remains archived at $historyPath."
}
Write-Host "Receipt key revoked. Previous public keyring archived at $historyPath" -ForegroundColor Green
Write-Host "Export and redistribute the new trust anchor before verifying any bundle." -ForegroundColor Yellow
Write-Host "Next: .\scripts\export-trust-anchor.ps1 -Force" -ForegroundColor Cyan
