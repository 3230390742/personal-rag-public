[CmdletBinding()]
param(
    [switch]$SkipDesktopBuild,
    [switch]$BootstrapCompiler,
    [string]$IsccPath = "",
    [string]$Version = "",
    [string]$DefaultVaultRoot = "",
    [string]$MetadataPath = "",
    [string]$AppSourceDirectory = "",
    [string]$InstallerOutputDirectory = ""
)

$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$DesktopBuildScript = Join-Path $PSScriptRoot "build_desktop_app.ps1"
$InstallerScript = Join-Path $ProjectRoot "installer\PersonalKnowledgeBase.iss"
$DefaultAppSourceDir = Join-Path $ProjectRoot "dist\PersonalKnowledgeBase"
$DefaultInstallerOutputDir = Join-Path $ProjectRoot "dist\installer"

function Resolve-PhysicalDirectory {
    param([string]$Path)

    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $item.Target) {
        $target = @($item.Target)[0]
        if (-not [IO.Path]::IsPathRooted($target)) {
            $target = Join-Path $item.Parent.FullName $target
        }
        return (Resolve-Path -LiteralPath $target).Path
    }
    return $item.FullName
}

function Resolve-OrdinaryDirectory {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ErrorCode
    )

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (-not ($item.PSIsContainer)) {
        throw $ErrorCode
    }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw $ErrorCode
    }
    foreach ($child in @(Get-ChildItem -LiteralPath $item.FullName -Force -Recurse -ErrorAction Stop)) {
        if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw $ErrorCode
        }
    }
    return $item.FullName
}

function Assert-AppSourceTree {
    param([Parameter(Mandatory)][string]$Root)

    try {
        $resolved = Resolve-OrdinaryDirectory -Path $Root -ErrorCode "installer_source_invalid"
    }
    catch {
        throw "installer_source_invalid"
    }
    $exe = Join-Path $resolved "PersonalKnowledgeBase.exe"
    $internal = Join-Path $resolved "_internal"
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw "installer_source_missing_exe"
    }
    if (-not (Test-Path -LiteralPath $internal -PathType Container)) {
        throw "installer_source_missing_internal"
    }
    foreach ($required in @($exe, $internal)) {
        $item = Get-Item -LiteralPath $required -Force -ErrorAction Stop
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "installer_source_invalid"
        }
    }
    return $resolved
}

function Find-Iscc {
    param([string]$RequestedPath)

    $candidates = @()
    if ($RequestedPath) {
        $candidates += $RequestedPath
    }
    if ($env:INNO_SETUP_ISCC) {
        $candidates += $env:INNO_SETUP_ISCC
    }
    $candidates += @(
        (Join-Path $ProjectRoot ".tools\inno-setup\ISCC.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 7\ISCC.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
        "C:\Program Files\Inno Setup 7\ISCC.exe",
        "C:\Program Files (x86)\Inno Setup 7\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe",
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
    )

    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }

    $command = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($command) {
        return $command.Source
    }
    return $null
}

function Install-InnoSetup {
    $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
    if (-not $winget) {
        throw "winget.exe is required for -BootstrapCompiler"
    }

    & $winget.Source install `
        --id JRSoftware.InnoSetup `
        --exact `
        --source winget `
        --silent `
        --accept-package-agreements `
        --accept-source-agreements `
        --disable-interactivity
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup installation failed with exit code $LASTEXITCODE"
    }
}

if ($AppSourceDirectory -and -not $SkipDesktopBuild) {
    throw "installer_source_requires_skip_desktop_build"
}

if (-not $SkipDesktopBuild) {
    & $DesktopBuildScript
    if ($LASTEXITCODE -ne 0) {
        throw "Desktop build failed with exit code $LASTEXITCODE"
    }
}

$sourceCandidate = if ($AppSourceDirectory) { $AppSourceDirectory } else { $DefaultAppSourceDir }
$ResolvedAppSourceDir = Assert-AppSourceTree -Root $sourceCandidate
if ($InstallerOutputDirectory) {
    if (Test-Path -LiteralPath $InstallerOutputDirectory) {
        $ResolvedInstallerOutputDir = Resolve-OrdinaryDirectory `
            -Path $InstallerOutputDirectory `
            -ErrorCode "installer_output_invalid"
    }
    else {
        New-Item -ItemType Directory -Path $InstallerOutputDirectory -Force | Out-Null
        $ResolvedInstallerOutputDir = Resolve-OrdinaryDirectory `
            -Path $InstallerOutputDirectory `
            -ErrorCode "installer_output_invalid"
    }
}
else {
    New-Item -ItemType Directory -Path $DefaultInstallerOutputDir -Force | Out-Null
    $ResolvedInstallerOutputDir = Resolve-OrdinaryDirectory `
        -Path $DefaultInstallerOutputDir `
        -ErrorCode "installer_output_invalid"
}

$DesktopExe = Join-Path $ResolvedAppSourceDir "PersonalKnowledgeBase.exe"
if (-not (Test-Path -LiteralPath $DesktopExe -PathType Leaf)) {
    throw "Desktop build not found: $DesktopExe"
}
if (-not (Test-Path -LiteralPath $InstallerScript -PathType Leaf)) {
    throw "Installer script not found: $InstallerScript"
}

if (-not $Version) {
    $pyproject = Get-Content -LiteralPath (Join-Path $ProjectRoot "pyproject.toml") -Raw
    $versionMatch = [regex]::Match($pyproject, '(?m)^version\s*=\s*"([^"]+)"')
    if (-not $versionMatch.Success) {
        throw "Could not read project version from pyproject.toml"
    }
    $Version = $versionMatch.Groups[1].Value
}
if ($Version -notmatch '^\d+\.\d+\.\d+([.-][0-9A-Za-z.-]+)?$') {
    throw "Installer version is invalid: $Version"
}

if (-not $DefaultVaultRoot) {
    $DefaultVaultRoot = $ProjectRoot
}
$DefaultVaultRoot = Resolve-PhysicalDirectory -Path $DefaultVaultRoot
if (-not (Test-Path -LiteralPath (Join-Path $DefaultVaultRoot "AGENTS.md"))) {
    throw "Default Vault is missing AGENTS.md: $DefaultVaultRoot"
}
if ($DefaultVaultRoot.Contains("'")) {
    throw "Default Vault path cannot contain a single quote"
}

$compiler = Find-Iscc -RequestedPath $IsccPath
if (-not $compiler -and $BootstrapCompiler) {
    Install-InnoSetup
    $compiler = Find-Iscc -RequestedPath $IsccPath
}
if (-not $compiler) {
    throw "ISCC.exe was not found. Install Inno Setup or rerun with -BootstrapCompiler."
}

$savedEnvironment = @{
    PKB_APP_VERSION = $env:PKB_APP_VERSION
    PKB_APP_SOURCE_DIR = $env:PKB_APP_SOURCE_DIR
    PKB_INSTALLER_OUTPUT_DIR = $env:PKB_INSTALLER_OUTPUT_DIR
    PKB_DEFAULT_VAULT_ROOT = $env:PKB_DEFAULT_VAULT_ROOT
}
try {
    $env:PKB_APP_VERSION = $Version
    $env:PKB_APP_SOURCE_DIR = $ResolvedAppSourceDir
    $env:PKB_INSTALLER_OUTPUT_DIR = $ResolvedInstallerOutputDir
    $env:PKB_DEFAULT_VAULT_ROOT = $DefaultVaultRoot

    & $compiler $InstallerScript
    if ($LASTEXITCODE -ne 0) {
        throw "Installer compilation failed with exit code $LASTEXITCODE"
    }
}
finally {
    foreach ($name in $savedEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name], "Process")
    }
}

$artifact = Join-Path $ResolvedInstallerOutputDir "PersonalKnowledgeBase-Setup-$Version.exe"
if (-not (Test-Path -LiteralPath $artifact -PathType Leaf)) {
    throw "Installer artifact was not created: $artifact"
}

$hash = Get-FileHash -LiteralPath $artifact -Algorithm SHA256
$hashFile = Join-Path $ResolvedInstallerOutputDir "PersonalKnowledgeBase-Setup-$Version.sha256"
"$($hash.Hash.ToLowerInvariant())  $([IO.Path]::GetFileName($artifact))" |
    Set-Content -LiteralPath $hashFile -Encoding ASCII

Write-Host "Installer created: $artifact"
Write-Host "SHA-256: $($hash.Hash.ToLowerInvariant())"

$artifactMetadata = [pscustomobject]@{
    artifact_metadata = $true
    filename = [IO.Path]::GetFileName($artifact)
    size = [int64](Get-Item -LiteralPath $artifact).Length
    sha256 = $hash.Hash.ToLowerInvariant()
    inno_version = ([string](Get-Item -LiteralPath $compiler).VersionInfo.ProductVersion -replace '[^0-9.]', '').Trim('.')
}
$artifactMetadataJson = $artifactMetadata | ConvertTo-Json -Compress
if ($MetadataPath) {
    $metadataParent = Split-Path -Parent ([IO.Path]::GetFullPath($MetadataPath))
    New-Item -ItemType Directory -Path $metadataParent -Force | Out-Null
    $artifactMetadataJson | Set-Content -LiteralPath $MetadataPath -Encoding UTF8
}
$artifactMetadataJson
