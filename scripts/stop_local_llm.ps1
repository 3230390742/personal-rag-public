[CmdletBinding()]
param(
    [int]$Port = 0
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$SafeStopScript = Join-Path $env:USERPROFILE ".codex\hooks\safe-stop-process.ps1"

function Stop-VerifiedProcess {
    param([Parameter(Mandatory)]$Process)

    $expectedExecutable = [string]$Process.ExecutablePath
    if (-not $expectedExecutable -or
        -not (Test-Path -LiteralPath $expectedExecutable -PathType Leaf) -or
        -not [IO.Path]::GetFileName($expectedExecutable).Equals(
            [string]$Process.Name,
            [StringComparison]::OrdinalIgnoreCase
        )) {
        throw "Refusing to stop a process without verified executable identity"
    }
    if (-not (Test-Path -LiteralPath $SafeStopScript -PathType Leaf)) {
        throw "Safe process stop helper is unavailable"
    }
    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        & powershell.exe `
            -NoProfile `
            -ExecutionPolicy Bypass `
            -File $SafeStopScript `
            -Id $Process.ProcessId `
            -ExpectedExecutable $expectedExecutable `
            -Force 2>&1 | Out-Null
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($exitCode -ne 0) { throw "Safe process stop helper failed" }
}

function Read-RagEnv {
    param([string]$Path)

    $values = @{}
    if (-not (Test-Path -LiteralPath $Path)) {
        return $values
    }

    foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8) {
        if ($line -match '^\s*#' -or -not $line.Trim()) {
            continue
        }
        if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$') {
            $key = $Matches[1]
            $value = $Matches[2].Trim()
            if (
                ($value.StartsWith('"') -and $value.EndsWith('"')) -or
                ($value.StartsWith("'") -and $value.EndsWith("'"))
            ) {
                $value = $value.Substring(1, $value.Length - 2)
            }
            $values[$key] = $value
        }
    }
    return $values
}

$envValues = Read-RagEnv (Join-Path $Root ".env")
$baseUrl = if ($envValues.ContainsKey("RAG_LOCAL_LLM_BASE_URL")) {
    $envValues["RAG_LOCAL_LLM_BASE_URL"]
} elseif ($env:RAG_LOCAL_LLM_BASE_URL) {
    $env:RAG_LOCAL_LLM_BASE_URL
} else {
    "http://127.0.0.1:8080/v1"
}

if ($Port -le 0) {
    try {
        $baseUri = [Uri]$baseUrl
    } catch {
        throw "RAG_LOCAL_LLM_BASE_URL is not a valid URL: $baseUrl"
    }
    $Port = if ($baseUri.Port -gt 0) { $baseUri.Port } else { 8080 }
}

$targets = @()
$listeners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
foreach ($listener in $listeners) {
    $process = Get-CimInstance Win32_Process -Filter "ProcessId = $($listener.OwningProcess)" -ErrorAction SilentlyContinue
    if (
        $process -and
        $process.CommandLine -and
        ($process.Name -eq "llama-server.exe" -or $process.CommandLine -match "llama-server")
    ) {
        $targets += $process
    }
}

if (-not $targets) {
    $targets = @(
        Get-CimInstance Win32_Process |
            Where-Object {
                $_.Name -eq "llama-server.exe" -and
                $_.CommandLine -and
                (
                    $_.CommandLine -match "--port\s+$Port(\s|$)" -or
                    $_.CommandLine -match "--port=$Port(\s|$)"
                )
            }
    )
}

$targets = @($targets | Sort-Object ProcessId -Unique)

if ($targets) {
    foreach ($process in $targets) {
        Write-Host "Stopping llama-server PID $($process.ProcessId) on port $Port"
        Stop-VerifiedProcess -Process $process
    }
    Start-Sleep -Milliseconds 500
} else {
    Write-Host "No running llama-server process was found on port $Port."
}

$remaining = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
if ($remaining) {
    Write-Host "Port $Port is still listening. Remaining owners:"
    foreach ($listener in $remaining) {
        $owner = Get-Process -Id $listener.OwningProcess -ErrorAction SilentlyContinue
        Write-Host "PID $($listener.OwningProcess) $($owner.ProcessName)"
    }
    exit 1
}

Write-Host "llama-server is stopped; port $Port is not listening."
