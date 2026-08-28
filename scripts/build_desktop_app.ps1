$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

uv sync --python 3.12 --extra dev --extra desktop
if ($LASTEXITCODE -ne 0) {
    throw "Dependency sync failed with exit code $LASTEXITCODE"
}

if (-not (Test-Path -LiteralPath "web\node_modules")) {
    npm --prefix web install
    if ($LASTEXITCODE -ne 0) {
        throw "npm install failed with exit code $LASTEXITCODE"
    }
}
npm --prefix web run build
if ($LASTEXITCODE -ne 0) {
    throw "Web build failed with exit code $LASTEXITCODE"
}

$python = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) {
    throw "Python venv not found: $python"
}

$webDist = Join-Path $ProjectRoot "web\dist"
if (-not (Test-Path -LiteralPath $webDist)) {
    throw "Web build not found: $webDist"
}

& $python -m PyInstaller `
    --noconfirm `
    --clean `
    --windowed `
    --specpath build `
    --name PersonalKnowledgeBase `
    --copy-metadata personal-rag `
    --add-data "$webDist;web\dist" `
    scripts\desktop_entry.py

if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed with exit code $LASTEXITCODE"
}

Write-Host "Desktop build created under dist\PersonalKnowledgeBase"
