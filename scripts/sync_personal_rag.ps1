[CmdletBinding()]
param(
    [int]$Port = 8010,
    [switch]$NoRestore
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Python = Join-Path $Root ".venv\Scripts\python.exe"
$StopScript = Join-Path $Root "scripts\stop_personal_rag.ps1"
$StartScript = Join-Path $Root "启动知识库.cmd"

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host "==> $Message"
}

function Test-PersonalRagListening {
    param([int]$Port)
    $listeners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    return [bool]$listeners
}

if (-not (Test-Path -LiteralPath $Python)) {
    Write-Host "尚未安装环境，请先运行: uv sync --python 3.12 --extra dev"
    exit 1
}

$WasRunning = Test-PersonalRagListening -Port $Port

if ($WasRunning) {
    Write-Step "正在停止 RAG 主界面，避免索引文件被占用..."
    & powershell -NoProfile -ExecutionPolicy Bypass -File $StopScript -Port $Port
    if ($LASTEXITCODE -ne 0) {
        Write-Host "停止 RAG 主界面失败，请查看上方占用进程信息。"
        exit $LASTEXITCODE
    }
} else {
    Write-Step "未检测到正在运行的 RAG 主界面，直接开始同步。"
}

$IndexExitCode = 0
try {
    Write-Step "正在同步 AI 知识库索引..."
    & $Python -m personal_rag index --profile ai_research
    $IndexExitCode = $LASTEXITCODE
    if ($IndexExitCode -eq 0) {
        Write-Step "知识库索引同步完成。"
    } else {
        Write-Step "知识库索引同步失败，退出码: $IndexExitCode"
    }
} finally {
    if ($WasRunning -and -not $NoRestore) {
        Write-Step "正在恢复 RAG 主界面..."
        Start-Process -FilePath $StartScript -WorkingDirectory $Root -WindowStyle Hidden
        Write-Host "RAG 主界面正在后台启动: http://127.0.0.1:$Port"
    } elseif ($WasRunning -and $NoRestore) {
        Write-Step "已按 NoRestore 跳过恢复 RAG 主界面。"
    }
}

exit $IndexExitCode
