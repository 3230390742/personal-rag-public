[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$ExtractTasks,
    [switch]$Json
)

$ErrorActionPreference = "Stop"
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Python = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$LockPath = Join-Path $ProjectRoot "data\locks\ai-activity-sync.lock"
$LockDir = Join-Path $ProjectRoot "data\locks"
$LogDir = Join-Path $ProjectRoot "data\logs"

if (-not (Test-Path -LiteralPath $Python)) {
    throw "venv python missing, run: uv sync --python 3.12 --extra dev"
}

if (-not (Test-Path -LiteralPath $LockDir)) {
    New-Item -ItemType Directory -Force -Path $LockDir | Out-Null
}
if (-not (Test-Path -LiteralPath $LogDir)) {
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
}

$LockStream = $null
try {
    $LockStream = [System.IO.File]::Open($LockPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
} catch {
    Write-Host "AI activity sync is already running in another process."
    exit 0
}

try {
    # 1. Sync Codex threads into local archives
    & $Python -m personal_rag ai-activity sync-codex --all-cwds --include-archived
    if ($LASTEXITCODE -ne 0) { throw "sync-codex failed with exit code $LASTEXITCODE" }

    # 2. Import ChatGPT conversations if inbox files exist
    & $Python -m personal_rag ai-activity import-chatgpt
    if ($LASTEXITCODE -ne 0) { throw "import-chatgpt failed with exit code $LASTEXITCODE" }

    # 3. Extract task candidates if requested
    if ($ExtractTasks) {
        & $Python -m personal_rag ai-activity extract-tasks
        if ($LASTEXITCODE -ne 0) { throw "extract-tasks failed with exit code $LASTEXITCODE" }
    }

    # 4. Sync AI activity RAG profile index
    if ($Apply) {
        & $Python -m personal_rag ai-activity sync --apply
    } else {
        & $Python -m personal_rag ai-activity sync
    }
    if ($LASTEXITCODE -ne 0) { throw "ai-activity sync failed with exit code $LASTEXITCODE" }

} finally {
    if ($LockStream -ne $null) {
        $LockStream.Close()
        $LockStream.Dispose()
    }
}
