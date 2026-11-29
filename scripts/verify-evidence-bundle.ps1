param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$BundlePath,

    [string]$ReportPath,

    [string]$PublicKeyringPath,

    [string]$TrustAnchorPath
)

$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $projectRoot ".venv\Scripts\python.exe"
$configPath = Join-Path $env:USERPROFILE ".prooflayer\config.json"

if (-not (Test-Path $venvPython -PathType Leaf)) {
    throw "Run .\scripts\upgrade-control-center.ps1 first. The local Python environment is missing."
}
if (-not (Test-Path $configPath -PathType Leaf)) {
    throw "ProofLayer configuration is missing: $configPath"
}
if (-not (Test-Path $BundlePath -PathType Leaf)) {
    throw "Evidence bundle not found: $BundlePath"
}

$resolvedBundle = (Resolve-Path $BundlePath).Path
if ([string]::IsNullOrWhiteSpace($ReportPath)) {
    $bundleDirectory = Split-Path -Parent $resolvedBundle
    $bundleName = [IO.Path]::GetFileNameWithoutExtension($resolvedBundle)
    $ReportPath = Join-Path $bundleDirectory "$bundleName-verification.json"
}

$config = Get-Content $configPath -Raw | ConvertFrom-Json
$signingSecretPath = [string]$config.signingSecretPath
$configuredPublicKeyring = [string]$config.publicKeyringPath
if ([string]::IsNullOrWhiteSpace($PublicKeyringPath)) {
    $PublicKeyringPath = $configuredPublicKeyring
}
if (-not [string]::IsNullOrWhiteSpace($PublicKeyringPath) -and -not (Test-Path $PublicKeyringPath -PathType Leaf)) {
    throw "Public receipt keyring not found: $PublicKeyringPath"
}
if (-not [string]::IsNullOrWhiteSpace($TrustAnchorPath) -and -not (Test-Path $TrustAnchorPath -PathType Leaf)) {
    throw "ProofLayer trust anchor not found: $TrustAnchorPath"
}
if (Test-Path $signingSecretPath -PathType Leaf) {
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
}

Write-Host ""
Write-Host "ProofLayer Portable Offline Verifier" -ForegroundColor Cyan
Write-Host "No ProofLayer service or network connection will be started." -ForegroundColor DarkGray
Write-Host "Bundle: $resolvedBundle" -ForegroundColor DarkGray
Write-Host ""

try {
    $verifyArguments = @("-m", "prooflayer", "verify-bundle", $resolvedBundle, "--report", $ReportPath)
    if (-not [string]::IsNullOrWhiteSpace($PublicKeyringPath)) {
        $verifyArguments += @("--public-keyring", (Resolve-Path $PublicKeyringPath).Path)
    }
    if (-not [string]::IsNullOrWhiteSpace($TrustAnchorPath)) {
        $verifyArguments += @("--trust-anchor", (Resolve-Path $TrustAnchorPath).Path)
    }
    & $venvPython @verifyArguments
    $verificationExitCode = $LASTEXITCODE
}
finally {
    Remove-Item Env:PROOFLAYER_HMAC_SECRET -ErrorAction SilentlyContinue
}

if ($verificationExitCode -eq 0) {
    Write-Host "Verification completed: PASS" -ForegroundColor Green
}
else {
    Write-Host "Verification completed: FAIL" -ForegroundColor Red
    Write-Host "Do not rely on this bundle. Review the failed checks in the JSON report." -ForegroundColor Yellow
}
Write-Host "Report: $ReportPath"
