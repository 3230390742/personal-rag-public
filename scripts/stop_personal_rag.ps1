[CmdletBinding()]
param(
    [int]$Port = 8010
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VenvPython = Join-Path $Root ".venv\Scripts\python.exe"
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

$PythonProcesses = @(
    Get-CimInstance Win32_Process |
        Where-Object {
            $_.Name -in @("python.exe", "pythonw.exe") -and
            $_.CommandLine
        }
)

$Targets = @(
    $PythonProcesses |
        Where-Object {
            $CommandLine = $_.CommandLine
            $IsPersonalRagServe = $CommandLine -match "personal_rag" -and $CommandLine -match "(^|\s)serve(\s|$)"
            $FromThisVault = $CommandLine.Contains($Root) -or $CommandLine.Contains($VenvPython)
            $IsPersonalRagServe -and $FromThisVault
        }
)

if (-not $Targets) {
    $Targets = @(
        $PythonProcesses |
            Where-Object {
                $_.CommandLine -match "personal_rag" -and $_.CommandLine -match "(^|\s)serve(\s|$)"
            }
    )
}

if ($Targets) {
    foreach ($Process in $Targets) {
        Write-Host "Stopping personal_rag serve PID $($Process.ProcessId)"
        Stop-VerifiedProcess -Process $Process
    }
    Start-Sleep -Milliseconds 500
} else {
    Write-Host "No running personal_rag serve process was found."
}

$Listeners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
if ($Listeners) {
    Write-Host "Port $Port is still listening. Remaining owners:"
    foreach ($Listener in $Listeners) {
        $Owner = Get-Process -Id $Listener.OwningProcess -ErrorAction SilentlyContinue
        Write-Host "PID $($Listener.OwningProcess) $($Owner.ProcessName)"
    }
    exit 1
}

Write-Host "personal_rag serve is stopped; port $Port is not listening."
