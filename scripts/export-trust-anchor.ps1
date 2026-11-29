param(
    [string]$OutputPath,
    [string]$TrustDomain = "prooflayer-local",
    [switch]$Force
)

$ErrorActionPreference = "Stop"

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
$publicKeyringPath = [string]$config.publicKeyringPath
if ([string]::IsNullOrWhiteSpace($publicKeyringPath)) {
    throw "ProofLayer configuration does not contain publicKeyringPath."
}
if (-not (Test-Path $publicKeyringPath -PathType Leaf)) {
    throw "Public receipt keyring not found: $publicKeyringPath"
}
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $env:USERPROFILE "Downloads\prooflayer-trust-anchor.json"
}
$resolvedParent = Split-Path -Parent $OutputPath
if ([string]::IsNullOrWhiteSpace($resolvedParent)) {
    $resolvedParent = (Get-Location).Path
    $OutputPath = Join-Path $resolvedParent $OutputPath
}
New-Item -ItemType Directory -Force $resolvedParent | Out-Null
if ((Test-Path $OutputPath -PathType Leaf) -and -not $Force) {
    throw "Trust anchor already exists: $OutputPath. Use -Force only when intentionally replacing the distributed anchor."
}

& $venvPython -m prooflayer trust-anchor-export --public-keyring $publicKeyringPath --output $OutputPath --trust-domain $TrustDomain
if ($LASTEXITCODE -ne 0) {
    throw "Trust anchor export failed. The public keyring was not changed."
}
Write-Host "Trust anchor exported: $OutputPath" -ForegroundColor Green
Write-Host "Distribute this file through a channel separate from the evidence bundle." -ForegroundColor Yellow
