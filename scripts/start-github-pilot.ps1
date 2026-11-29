$ErrorActionPreference = "Stop"

$required = @(
    "GITHUB_APP_ID",
    "GITHUB_INSTALLATION_ID",
    "GITHUB_PRIVATE_KEY_PATH",
    "PROOFLAYER_HMAC_SECRET",
    "PROOFLAYER_UI_ADMIN_TOKEN"
)

$missing = @()
foreach ($name in $required) {
    if (-not [Environment]::GetEnvironmentVariable($name, "Process")) {
        $missing += $name
    }
}

if ($missing.Count -gt 0) {
    throw "Missing environment variables: $($missing -join ', ')"
}

if (-not (Test-Path $env:GITHUB_PRIVATE_KEY_PATH -PathType Leaf)) {
    throw "GitHub private key not found: $env:GITHUB_PRIVATE_KEY_PATH"
}

python -m prooflayer validate examples/github-pilot-contract.json
python -m prooflayer pilot-github --contract examples/github-pilot-contract.json
