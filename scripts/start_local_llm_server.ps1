$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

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

$envValues = Read-RagEnv (Join-Path $ProjectRoot ".env")
$modelPath = if ($envValues.ContainsKey("RAG_LOCAL_LLM_MODEL_PATH")) {
    $envValues["RAG_LOCAL_LLM_MODEL_PATH"]
} else {
    $env:RAG_LOCAL_LLM_MODEL_PATH
}
$baseUrl = if ($envValues.ContainsKey("RAG_LOCAL_LLM_BASE_URL")) {
    $envValues["RAG_LOCAL_LLM_BASE_URL"]
} elseif ($env:RAG_LOCAL_LLM_BASE_URL) {
    $env:RAG_LOCAL_LLM_BASE_URL
} else {
    "http://127.0.0.1:8080/v1"
}
$chatTemplate = if ($envValues.ContainsKey("RAG_LOCAL_LLM_CHAT_TEMPLATE")) {
    $envValues["RAG_LOCAL_LLM_CHAT_TEMPLATE"]
} else {
    $env:RAG_LOCAL_LLM_CHAT_TEMPLATE
}
$serverPath = if ($envValues.ContainsKey("RAG_LOCAL_LLM_SERVER_PATH")) {
    $envValues["RAG_LOCAL_LLM_SERVER_PATH"]
} else {
    $env:RAG_LOCAL_LLM_SERVER_PATH
}

if (-not $modelPath) {
    throw "RAG_LOCAL_LLM_MODEL_PATH is empty. Set it in .env before using local LLM startup."
}

try {
    $baseUri = [Uri]$baseUrl
} catch {
    throw "RAG_LOCAL_LLM_BASE_URL is not a valid URL: $baseUrl"
}
$port = if ($baseUri.Port -gt 0) { $baseUri.Port } else { 8080 }
$healthUrl = "http://127.0.0.1:$port/health"
$llamaServer = $serverPath

if (-not $llamaServer -or -not (Test-Path -LiteralPath $llamaServer -PathType Leaf)) {
    throw "Set RAG_LOCAL_LLM_SERVER_PATH to llama-server.exe before using local LLM startup."
}

$portOpen = Test-NetConnection -ComputerName 127.0.0.1 -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue
if ($portOpen) {
    Write-Host "llama-server already appears to be running on port $port."
} else {
    $arguments = @("-m", $modelPath, "--port", [string]$port, "--ctx-size", "8192")
    if ($chatTemplate) {
        $arguments += @("--chat-template", $chatTemplate)
    }
    Write-Host "Starting llama-server on port $port..."
    Start-Process -FilePath $llamaServer -ArgumentList $arguments -WindowStyle Hidden
}

$ready = $false
for ($i = 0; $i -lt 15; $i++) {
    try {
        $response = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 2
        if ($response.StatusCode -eq 200) {
            $ready = $true
            break
        }
    } catch {
        Start-Sleep -Seconds 2
    }
}

if (-not $ready) {
    throw "llama-server did not become healthy within 30 seconds: $healthUrl"
}

Write-Host "llama-server is ready: $baseUrl"
