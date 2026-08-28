[CmdletBinding()]
param([switch]$LibraryOnly)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Throw-WebLauncherFailure {
    param([Parameter(Mandatory)][string]$Code)
    throw [InvalidOperationException]::new($Code)
}

function Test-WebReparsePoint {
    param([Parameter(Mandatory)][IO.FileSystemInfo]$Item)
    return (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Assert-WebOrdinaryDirectory {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        Throw-WebLauncherFailure "web_launcher_directory_missing"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or (Test-WebReparsePoint $item)) {
        Throw-WebLauncherFailure "web_launcher_path_not_ordinary"
    }
    return $item
}

function Assert-WebOrdinaryFile {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Throw-WebLauncherFailure "web_launcher_file_missing"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or (Test-WebReparsePoint $item)) {
        Throw-WebLauncherFailure "web_launcher_path_not_ordinary"
    }
    return $item
}

function Get-WebOrdinaryTreeFiles {
    param([Parameter(Mandatory)][string]$Root)
    $rootItem = Assert-WebOrdinaryDirectory $Root
    $queue = New-Object 'System.Collections.Generic.Queue[System.IO.DirectoryInfo]'
    $files = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
    $queue.Enqueue($rootItem)
    while ($queue.Count -gt 0) {
        $current = $queue.Dequeue()
        foreach ($child in Get-ChildItem -LiteralPath $current.FullName -Force) {
            if (Test-WebReparsePoint $child) {
                Throw-WebLauncherFailure "web_launcher_path_not_ordinary"
            }
            if ($child.PSIsContainer) {
                $queue.Enqueue([IO.DirectoryInfo]$child)
            }
            elseif ($child -is [IO.FileInfo]) {
                $files.Add([IO.FileInfo]$child)
            }
            else {
                Throw-WebLauncherFailure "web_launcher_path_not_ordinary"
            }
        }
    }
    return $files.ToArray()
}

function Get-WebRelativePath {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Path
    )
    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\') + '\'
    $pathFull = [IO.Path]::GetFullPath($Path)
    if (-not $pathFull.StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase)) {
        Throw-WebLauncherFailure "web_launcher_path_escape"
    }
    return $pathFull.Substring($rootFull.Length).Replace('\', '/')
}

function Get-WebManifestDigest {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][IO.FileInfo[]]$Files
    )
    if ($Files.Count -eq 0) {
        Throw-WebLauncherFailure "web_launcher_manifest_empty"
    }
    $records = foreach ($file in $Files) {
        $verified = Assert-WebOrdinaryFile $file.FullName
        $bytes = [IO.File]::ReadAllBytes($verified.FullName)
        $fileHash = [Security.Cryptography.SHA256]::Create()
        try {
            $digest = $fileHash.ComputeHash($bytes)
        }
        finally {
            $fileHash.Dispose()
        }
        [pscustomobject][ordered]@{
            relative_path = Get-WebRelativePath -Root $Root -Path $verified.FullName
            size = $bytes.Length
            sha256 = ([BitConverter]::ToString($digest)).Replace('-', '').ToLowerInvariant()
        }
    }
    $lines = @($records | Sort-Object relative_path | ForEach-Object {
            $_ | ConvertTo-Json -Compress
        })
    $manifestBytes = [Text.UTF8Encoding]::new($false).GetBytes(($lines -join "`n") + "`n")
    $manifestHash = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($manifestHash.ComputeHash($manifestBytes))).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $manifestHash.Dispose()
    }
}

function Get-WebInputSnapshot {
    param([Parameter(Mandatory)][string]$WebRoot)
    $root = (Assert-WebOrdinaryDirectory $WebRoot).FullName
    $fixed = @('package.json', 'package-lock.json', 'index.html', 'vite.config.ts', 'tsconfig.json')
    $sourceFiles = @($fixed | ForEach-Object {
            Assert-WebOrdinaryFile (Join-Path $root $_)
        })
    $sourceFiles += @(Get-WebOrdinaryTreeFiles (Join-Path $root 'src'))
    $sourceFiles += @(Get-WebOrdinaryTreeFiles (Join-Path $root 'scripts'))
    $dependencyFiles = @(
        Assert-WebOrdinaryFile (Join-Path $root 'package.json')
        Assert-WebOrdinaryFile (Join-Path $root 'package-lock.json')
    )
    return [pscustomobject]@{
        source_sha256 = Get-WebManifestDigest -Root $root -Files $sourceFiles
        dependency_sha256 = Get-WebManifestDigest -Root $root -Files $dependencyFiles
    }
}

function Test-WebBuildTree {
    param([Parameter(Mandatory)][string]$DistRoot)
    if (-not (Test-Path -LiteralPath $DistRoot -PathType Container)) {
        return $false
    }
    [void](Assert-WebOrdinaryDirectory $DistRoot)
    [void](Get-WebOrdinaryTreeFiles $DistRoot)
    $index = Join-Path $DistRoot 'index.html'
    if (-not (Test-Path -LiteralPath $index -PathType Leaf)) {
        return $false
    }
    return ((Assert-WebOrdinaryFile $index).Length -gt 0)
}

function Read-WebBuildReceipt {
    param([Parameter(Mandatory)][string]$DistRoot)
    $path = Join-Path $DistRoot '.pkb-web-build.json'
    if (-not (Test-Path -LiteralPath $path)) {
        return $null
    }
    [void](Assert-WebOrdinaryFile $path)
    try {
        $body = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    }
    catch {
        Throw-WebLauncherFailure "web_build_receipt_invalid"
    }
    $expected = @('built_at_utc', 'dependency_sha256', 'node_version', 'npm_version', 'schema_version', 'source_sha256')
    $actual = @($body.PSObject.Properties.Name | Sort-Object)
    if (Compare-Object $expected $actual) {
        Throw-WebLauncherFailure "web_build_receipt_invalid"
    }
    $schemaTypeValid = ($body.schema_version -is [int]) -or ($body.schema_version -is [long])
    if (-not $schemaTypeValid -or
        [int64]$body.schema_version -ne 1 -or
        $body.source_sha256 -isnot [string] -or
        [string]$body.source_sha256 -notmatch '^[0-9a-f]{64}$' -or
        $body.dependency_sha256 -isnot [string] -or
        [string]$body.dependency_sha256 -notmatch '^[0-9a-f]{64}$' -or
        $body.node_version -isnot [string] -or
        [string]::IsNullOrWhiteSpace([string]$body.node_version) -or
        $body.npm_version -isnot [string] -or
        [string]::IsNullOrWhiteSpace([string]$body.npm_version) -or
        $body.built_at_utc -isnot [string]) {
        Throw-WebLauncherFailure "web_build_receipt_invalid"
    }
    $builtAt = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse([string]$body.built_at_utc, [ref]$builtAt)) {
        Throw-WebLauncherFailure "web_build_receipt_invalid"
    }
    return $body
}

function Get-WebBuildDecision {
    param(
        [Parameter(Mandatory)][string]$DistRoot,
        [Parameter(Mandatory)]$Snapshot,
        [Parameter(Mandatory)][bool]$ListenerPresent
    )
    $current = $false
    try {
        $receipt = Read-WebBuildReceipt $DistRoot
        $current = (Test-WebBuildTree $DistRoot) -and
            $null -ne $receipt -and
            [string]$receipt.source_sha256 -eq [string]$Snapshot.source_sha256 -and
            [string]$receipt.dependency_sha256 -eq [string]$Snapshot.dependency_sha256
    }
    catch {
        if ($_.Exception.Message -ne 'web_build_receipt_invalid') {
            throw
        }
    }
    if ($current) {
        return 'reuse'
    }
    if ($ListenerPresent) {
        return 'restart_required'
    }
    return 'build'
}

function Add-WebMoveFileNative {
    if ('PkbWebLauncherMoveFileNative' -as [type]) {
        return
    }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PkbWebLauncherMoveFileNative {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool MoveFileEx(string existingName, string newName, uint flags);
}
'@
}

function Write-WebBuildReceipt {
    param(
        [Parameter(Mandatory)][string]$DistRoot,
        [Parameter(Mandatory)]$Snapshot,
        [Parameter(Mandatory)][string]$NodeVersion,
        [Parameter(Mandatory)][string]$NpmVersion
    )
    if (-not (Test-WebBuildTree $DistRoot)) {
        Throw-WebLauncherFailure "web_build_output_invalid"
    }
    $receiptPath = Join-Path $DistRoot '.pkb-web-build.json'
    if (Test-Path -LiteralPath $receiptPath) {
        [void](Assert-WebOrdinaryFile $receiptPath)
    }
    $payload = [ordered]@{
        schema_version = 1
        source_sha256 = [string]$Snapshot.source_sha256
        dependency_sha256 = [string]$Snapshot.dependency_sha256
        node_version = $NodeVersion
        npm_version = $NpmVersion
        built_at_utc = [datetime]::UtcNow.ToString('O')
    }
    $tempPath = Join-Path $DistRoot ('.pkb-web-build-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText(
            $tempPath,
            ($payload | ConvertTo-Json -Compress) + "`n",
            [Text.UTF8Encoding]::new($false)
        )
        [void](Assert-WebOrdinaryFile $tempPath)
        Add-WebMoveFileNative
        if (-not [PkbWebLauncherMoveFileNative]::MoveFileEx($tempPath, $receiptPath, 9)) {
            Throw-WebLauncherFailure "web_build_receipt_publish_failed"
        }
        $loaded = Read-WebBuildReceipt $DistRoot
        if ([string]$loaded.source_sha256 -ne [string]$Snapshot.source_sha256 -or
            [string]$loaded.dependency_sha256 -ne [string]$Snapshot.dependency_sha256) {
            Throw-WebLauncherFailure "web_build_receipt_publish_failed"
        }
    }
    finally {
        if (Test-Path -LiteralPath $tempPath -PathType Leaf) {
            Remove-Item -LiteralPath $tempPath -Force
        }
    }
}

function Assert-WebResourceValues {
    param(
        [Parameter(Mandatory)][double]$AvailablePhysicalGiB,
        [Parameter(Mandatory)][double]$CommitHeadroomGiB
    )
    if ($AvailablePhysicalGiB -lt 12 -or $CommitHeadroomGiB -lt 20) {
        Throw-WebLauncherFailure "web_launcher_resource_gate_blocked"
    }
}

function Get-WebVerifiedApplication {
    param([Parameter(Mandatory)][string]$Name)
    $commands = @(Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue)
    if ($commands.Count -eq 0) {
        Throw-WebLauncherFailure "web_build_tool_missing"
    }
    $path = [string]$commands[0].Source
    [void](Assert-WebOrdinaryFile $path)
    return $path
}

function Get-WebApplicationVersion {
    param([Parameter(Mandatory)][string]$Path)
    $output = & $Path --version 2>$null
    if ($LASTEXITCODE -ne 0 -or -not [string]$output) {
        Throw-WebLauncherFailure "web_build_tool_invalid"
    }
    return ([string]$output).Trim()
}

function Test-WebDependencyCurrent {
    param(
        [Parameter(Mandatory)][string]$WebRoot,
        [Parameter(Mandatory)][string]$DependencySha256
    )
    $vite = Join-Path $WebRoot 'node_modules\vite\bin\vite.js'
    $stamp = Join-Path $WebRoot 'node_modules\.pkb-dependency-fingerprint'
    if (-not (Test-Path -LiteralPath $vite -PathType Leaf) -or
        -not (Test-Path -LiteralPath $stamp -PathType Leaf)) {
        return $false
    }
    [void](Assert-WebOrdinaryFile $vite)
    [void](Assert-WebOrdinaryFile $stamp)
    return ((Get-Content -LiteralPath $stamp -Raw -Encoding UTF8).Trim() -eq $DependencySha256)
}

function Write-WebDependencyStamp {
    param(
        [Parameter(Mandatory)][string]$WebRoot,
        [Parameter(Mandatory)][string]$DependencySha256
    )
    $nodeModules = (Assert-WebOrdinaryDirectory (Join-Path $WebRoot 'node_modules')).FullName
    $stamp = Join-Path $nodeModules '.pkb-dependency-fingerprint'
    if (Test-Path -LiteralPath $stamp) {
        [void](Assert-WebOrdinaryFile $stamp)
    }
    [IO.File]::WriteAllText(
        $stamp,
        $DependencySha256 + "`n",
        [Text.UTF8Encoding]::new($false)
    )
    [void](Assert-WebOrdinaryFile $stamp)
}

function Assert-NoCompetingWebWorkload {
    $blocked = @(
        'python.exe',
        'pythonw.exe',
        'pytest.exe',
        'ruff.exe',
        'ffmpeg.exe',
        'pyinstaller.exe',
        'iscc.exe'
    )
    $processes = @(Get-CimInstance Win32_Process | Where-Object {
            $_.ProcessId -ne $PID -and (
                $_.Name -in $blocked -or
                ($_.Name -eq 'node.exe' -and
                    [string]$_.CommandLine -match '(?i)vite|vitest|tsc|npm-cli.*\s(ci|test|build)(\s|$)')
            )
        })
    if ($processes.Count -ne 0) {
        Throw-WebLauncherFailure "web_launcher_competing_workload"
    }
}

function Assert-WebRuntimeResourceGate {
    $os = Get-CimInstance Win32_OperatingSystem
    $availablePhysicalGiB = [double]$os.FreePhysicalMemory * 1KB / 1GB
    $commitHeadroomGiB = [double]$os.FreeVirtualMemory * 1KB / 1GB
    Assert-WebResourceValues `
        -AvailablePhysicalGiB $availablePhysicalGiB `
        -CommitHeadroomGiB $commitHeadroomGiB
    Assert-NoCompetingWebWorkload
}

function Invoke-WebBuild {
    param(
        [Parameter(Mandatory)][string]$WebRoot,
        [Parameter(Mandatory)]$Snapshot,
        [Parameter(Mandatory)][string]$NpmPath,
        [Parameter(Mandatory)][string]$NodeVersion,
        [Parameter(Mandatory)][string]$NpmVersion,
        [scriptblock]$ResourceGate = { Assert-WebRuntimeResourceGate }
    )
    [void](Assert-WebOrdinaryDirectory $WebRoot)
    [void](Assert-WebOrdinaryFile $NpmPath)
    if (-not (Test-WebDependencyCurrent `
                -WebRoot $WebRoot `
                -DependencySha256 $Snapshot.dependency_sha256)) {
        & $ResourceGate
        & $NpmPath --prefix $WebRoot ci
        if ($LASTEXITCODE -ne 0) {
            Throw-WebLauncherFailure "web_dependency_install_failed"
        }
        $vite = Join-Path $WebRoot 'node_modules\vite\bin\vite.js'
        if (-not (Test-Path -LiteralPath $vite -PathType Leaf)) {
            Throw-WebLauncherFailure "web_dependency_install_failed"
        }
        Write-WebDependencyStamp `
            -WebRoot $WebRoot `
            -DependencySha256 $Snapshot.dependency_sha256
    }
    & $ResourceGate
    & $NpmPath --prefix $WebRoot run build
    if ($LASTEXITCODE -ne 0) {
        Throw-WebLauncherFailure "web_build_failed"
    }
    $dist = Join-Path $WebRoot 'dist'
    if (-not (Test-WebBuildTree $dist)) {
        Throw-WebLauncherFailure "web_build_output_invalid"
    }
    $postBuildSnapshot = Get-WebInputSnapshot -WebRoot $WebRoot
    if ([string]$postBuildSnapshot.source_sha256 -ne [string]$Snapshot.source_sha256 -or
        [string]$postBuildSnapshot.dependency_sha256 -ne [string]$Snapshot.dependency_sha256) {
        Throw-WebLauncherFailure "web_build_inputs_changed"
    }
    Write-WebBuildReceipt `
        -DistRoot $dist `
        -Snapshot $postBuildSnapshot `
        -NodeVersion $NodeVersion `
        -NpmVersion $NpmVersion
}

function Assert-WebLauncherPreflight {
    param([Parameter(Mandatory)][string]$ProjectRoot)
    [void](Assert-WebOrdinaryDirectory $ProjectRoot)
    [void](Assert-WebOrdinaryDirectory (Join-Path $ProjectRoot 'web'))
    [void](Assert-WebOrdinaryDirectory (Join-Path $ProjectRoot 'scripts'))
    $lockPath = Join-Path $ProjectRoot 'STABILITY_LOCK.md'
    if (Test-Path -LiteralPath $lockPath) {
        [void](Assert-WebOrdinaryFile $lockPath)
        $lockText = Get-Content -LiteralPath $lockPath -Raw -Encoding UTF8
        if ($lockText -match '(?m)^状态：`ACTIVE`\s*$') {
            Throw-WebLauncherFailure "web_launcher_stability_lock_active"
        }
    }
    [void](Assert-WebOrdinaryFile (Join-Path $ProjectRoot 'scripts\start_personal_rag_web.ps1'))
    $venv = Join-Path $ProjectRoot '.venv'
    if (Test-Path -LiteralPath $venv -PathType Leaf) {
        Throw-WebLauncherFailure "web_launcher_stability_lock_active"
    }
    [void](Assert-WebOrdinaryDirectory $venv)
    [void](Assert-WebOrdinaryFile (Join-Path $venv 'Scripts\python.exe'))
    [void](Assert-WebOrdinaryFile (Join-Path $ProjectRoot 'scripts\stop_personal_rag.ps1'))
}

function Get-WebVenvInterpreterPaths {
    param([Parameter(Mandatory)][string]$VenvPython)
    $paths = New-Object 'System.Collections.Generic.List[string]'
    [void]$paths.Add([IO.Path]::GetFullPath($VenvPython))
    $venvRoot = Split-Path -Parent (Split-Path -Parent $VenvPython)
    $config = Join-Path $venvRoot 'pyvenv.cfg'
    if (Test-Path -LiteralPath $config -PathType Leaf) {
        $homeLine = @((Get-Content -LiteralPath $config -Encoding UTF8) |
                Where-Object { $_ -match '^\s*home\s*=' } |
                Select-Object -First 1)
        if ($homeLine) {
            # NOTE: do not name this $home — PowerShell's $HOME is read-only.
            $homePath = ($homeLine -replace '^\s*home\s*=\s*', '').Trim()
            if ($homePath) {
                [void]$paths.Add([IO.Path]::GetFullPath((Join-Path $homePath 'python.exe')))
            }
        }
    }
    return $paths.ToArray()
}

function Test-WebProcessIdentity {
    param(
        [Parameter(Mandatory)]$ProcessRecord,
        [Parameter(Mandatory)][string]$ExpectedPython
    )
    if (-not [string]$ProcessRecord.ExecutablePath -or
        -not [string]$ProcessRecord.CommandLine) {
        return $false
    }
    $actual = [IO.Path]::GetFullPath([string]$ProcessRecord.ExecutablePath)
    # uv-created venvs use trampoline launchers: the serve process image is
    # the base interpreter declared in pyvenv.cfg, so accept exactly the
    # venv python and that declared base interpreter.  The command-line
    # contract below is unchanged and still required.
    $expected = @(Get-WebVenvInterpreterPaths -VenvPython $ExpectedPython)
    $exeMatches = @($expected | Where-Object {
            $_.Equals($actual, [StringComparison]::OrdinalIgnoreCase)
        })
    if ($exeMatches.Count -eq 0) {
        return $false
    }
    $commandLine = [string]$ProcessRecord.CommandLine
    return (
        $commandLine -match '(?i)(^|\s)-m\s+personal_rag\s+serve(\s|$)' -and
        $commandLine -match '(?i)(^|\s)--host\s+127\.0\.0\.1(\s|$)' -and
        $commandLine -match '(?i)(^|\s)--port\s+8010(\s|$)'
    )
}

function Test-WebListenerSet {
    param([Parameter(Mandatory)][object[]]$Listeners)
    return (
        $Listeners.Count -eq 1 -and
        [string]$Listeners[0].LocalAddress -eq '127.0.0.1'
    )
}

function Test-WebStatusShape {
    param([Parameter(Mandatory)]$Status)
    if (-not [string]$Status.version -or $null -eq $Status.profiles) {
        return $false
    }
    $names = @($Status.profiles.PSObject.Properties.Name)
    $allowedStates = @('empty', 'ready')
    return (
        'ai_research' -in $names -and
        'personal_memory' -in $names -and
        'ai_activity' -in $names -and
        [string]$Status.profiles.ai_research.state -in $allowedStates -and
        [string]$Status.profiles.personal_memory.state -in $allowedStates -and
        [string]$Status.profiles.ai_activity.state -in $allowedStates -and
        $Status.profiles.personal_memory.cloud_allowed -eq $false -and
        $Status.profiles.ai_activity.cloud_allowed -eq $false
    )
}

function Get-WebStatus {
    param([int]$TimeoutSec = 3)
    try {
        $status = Invoke-RestMethod `
            -Uri 'http://127.0.0.1:8010/api/status' `
            -TimeoutSec $TimeoutSec
    }
    catch {
        Throw-WebLauncherFailure "web_launcher_health_failed"
    }
    if (-not (Test-WebStatusShape $status)) {
        Throw-WebLauncherFailure "web_launcher_health_failed"
    }
    return $status
}

function Open-WebBrowser {
    try {
        Start-Process -FilePath 'http://127.0.0.1:8010/' | Out-Null
    }
    catch {
        Throw-WebLauncherFailure "web_launcher_browser_open_failed"
    }
}

function Get-WebListenerRecords {
    return @(Get-NetTCPConnection -LocalPort 8010 -State Listen -ErrorAction SilentlyContinue)
}

function Start-WebHealthProbe {
    param(
        [Parameter(Mandatory)][string]$ResultPath,
        [Parameter(Mandatory)][string]$StopScript,
        [Parameter(Mandatory)][string]$LauncherScript
    )
    return Start-Job -ArgumentList $ResultPath, $StopScript, $LauncherScript -ScriptBlock {
        param($ResultPath, $StopScript, $LauncherScript)
        . $LauncherScript -LibraryOnly
        $deadline = [datetime]::UtcNow.AddSeconds(120)
        while ([datetime]::UtcNow -lt $deadline) {
            try {
                $status = Invoke-RestMethod `
                    -Uri 'http://127.0.0.1:8010/api/status' `
                    -TimeoutSec 3
                if (Test-WebStatusShape -Status $status) {
                    try {
                        Start-Process -FilePath 'http://127.0.0.1:8010/' | Out-Null
                        [IO.File]::WriteAllText(
                            $ResultPath,
                            "opened`n",
                            [Text.UTF8Encoding]::new($false)
                        )
                    }
                    catch {
                        [IO.File]::WriteAllText(
                            $ResultPath,
                            "browser_failed`n",
                            [Text.UTF8Encoding]::new($false)
                        )
                        & powershell.exe `
                            -NoProfile `
                            -ExecutionPolicy Bypass `
                            -File $StopScript `
                            -Port 8010 *> $null
                    }
                    return
                }
            }
            catch {
            }
            Start-Sleep -Milliseconds 500
        }
        [IO.File]::WriteAllText(
            $ResultPath,
            "timeout`n",
            [Text.UTF8Encoding]::new($false)
        )
        & powershell.exe `
            -NoProfile `
            -ExecutionPolicy Bypass `
            -File $StopScript `
            -Port 8010 *> $null
    }
}

function Invoke-NewWebServer {
    param(
        [Parameter(Mandatory)][string]$ProjectRoot,
        [Parameter(Mandatory)][string]$PythonPath,
        [Parameter(Mandatory)][string]$StopScript
    )
    Assert-WebRuntimeResourceGate
    $resultPath = Join-Path `
        ([IO.Path]::GetTempPath()) `
        ('pkb-web-probe-' + [guid]::NewGuid().ToString('N') + '.txt')
    $launcherScript = Join-Path $ProjectRoot 'scripts\start_personal_rag_web.ps1'
    $job = Start-WebHealthProbe `
        -ResultPath $resultPath `
        -StopScript $StopScript `
        -LauncherScript $launcherScript
    $exitCode = 1
    try {
        Set-Location $ProjectRoot
        & $PythonPath -m personal_rag serve --host 127.0.0.1 --port 8010
        $exitCode = $LASTEXITCODE
    }
    finally {
        $completed = Wait-Job -Job $job -Timeout 5
        if ($null -eq $completed) {
            Stop-Job -Job $job
            [void](Wait-Job -Job $job -Timeout 5)
        }
        Receive-Job -Job $job -ErrorAction SilentlyContinue | Out-Null
        Remove-Job -Job $job -Force
    }
    $probeResult = if (Test-Path -LiteralPath $resultPath -PathType Leaf) {
        (Get-Content -LiteralPath $resultPath -Raw -Encoding UTF8).Trim()
    }
    else {
        ''
    }
    if (Test-Path -LiteralPath $resultPath -PathType Leaf) {
        Remove-Item -LiteralPath $resultPath -Force
    }
    if ($probeResult -eq 'timeout') {
        Throw-WebLauncherFailure "web_launcher_health_timeout"
    }
    if ($probeResult -eq 'browser_failed') {
        Throw-WebLauncherFailure "web_launcher_browser_open_failed"
    }
    if ($probeResult -ne 'opened') {
        Throw-WebLauncherFailure "web_launcher_server_exited_before_health"
    }
    if ($exitCode -ne 0) {
        Throw-WebLauncherFailure "web_launcher_server_exit_failed"
    }
}

function Invoke-PersonalRagWebLauncher {
    $projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    Assert-WebLauncherPreflight $projectRoot
    $webRoot = Join-Path $projectRoot 'web'
    $distRoot = Join-Path $webRoot 'dist'
    $python = Join-Path $projectRoot '.venv\Scripts\python.exe'
    $stopScript = Join-Path $projectRoot 'scripts\stop_personal_rag.ps1'
    $snapshot = Get-WebInputSnapshot $webRoot
    $listeners = @(Get-WebListenerRecords)
    if ($listeners.Count -gt 0) {
        if (-not (Test-WebListenerSet -Listeners $listeners)) {
            Throw-WebLauncherFailure "web_launcher_listener_identity_invalid"
        }
        $process = Get-CimInstance `
            Win32_Process `
            -Filter ("ProcessId=" + $listeners[0].OwningProcess) `
            -ErrorAction SilentlyContinue
        if ($null -eq $process -or
            -not (Test-WebProcessIdentity -ProcessRecord $process -ExpectedPython $python)) {
            Throw-WebLauncherFailure "web_launcher_port_in_use"
        }
        [void](Get-WebStatus)
        $decision = Get-WebBuildDecision `
            -DistRoot $distRoot `
            -Snapshot $snapshot `
            -ListenerPresent $true
        if ($decision -ne 'reuse') {
            Throw-WebLauncherFailure "web_launcher_running_build_stale"
        }
        Write-Host '检测到同一项目的健康实例，复用现有服务。'
        Open-WebBrowser
        return
    }
    $decision = Get-WebBuildDecision `
        -DistRoot $distRoot `
        -Snapshot $snapshot `
        -ListenerPresent $false
    if ($decision -eq 'build') {
        Write-Host '前端输入已变化，开始受控构建。'
        Assert-WebRuntimeResourceGate
        $node = Get-WebVerifiedApplication 'node'
        $npm = Get-WebVerifiedApplication 'npm'
        $nodeVersion = Get-WebApplicationVersion $node
        $npmVersion = Get-WebApplicationVersion $npm
        Invoke-WebBuild `
            -WebRoot $webRoot `
            -Snapshot $snapshot `
            -NpmPath $npm `
            -NodeVersion $nodeVersion `
            -NpmVersion $npmVersion
    }
    else {
        Write-Host '前端构建收据有效，跳过 npm。'
    }
    Write-Host '服务将在当前窗口前台运行；请用 Ctrl+C 正常关闭。'
    Invoke-NewWebServer `
        -ProjectRoot $projectRoot `
        -PythonPath $python `
        -StopScript $stopScript
}

function Get-WebLauncherMessage {
    param([Parameter(Mandatory)][string]$Code)
    $messages = @{
        web_launcher_stability_lock_active = '个人知识库稳定锁仍生效，未启动任何运行时。'
        web_launcher_resource_gate_blocked = '当前内存或 commit headroom 未达到安全门槛。'
        web_launcher_competing_workload = '检测到并发 Python、测试、模型、构建或编码负载。'
        web_launcher_port_in_use = '8010 端口由其他程序或身份不明的进程占用。'
        web_launcher_listener_identity_invalid = '8010 存在多个监听者或非 loopback 监听者。'
        web_launcher_running_build_stale = '当前服务仍在运行且前端源码已变化，请先正常关闭后重试。'
        web_launcher_health_timeout = '服务未在 120 秒内进入健康状态。'
        web_launcher_browser_open_failed = '默认浏览器打开失败。'
        web_dependency_install_failed = '前端依赖安装失败。'
        web_build_failed = 'React 前端构建失败。'
    }
    if ($messages.ContainsKey($Code)) {
        return [string]$messages[$Code]
    }
    return '本机浏览器版启动失败，请查看方括号中的错误码。'
}

if (-not $LibraryOnly) {
    try {
        Invoke-PersonalRagWebLauncher
        exit 0
    }
    catch {
        $code = [string]$_.Exception.Message
        if ($code -notmatch '^web_[a-z0-9_]+$') {
            $code = 'web_launcher_failed'
        }
        Write-Host `
            ("启动失败 [{0}] {1}" -f $code, (Get-WebLauncherMessage $code)) `
            -ForegroundColor Red
        exit 1
    }
}
