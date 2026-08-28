[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$functionsBeforeLoad = @(Get-Command -CommandType Function | ForEach-Object Name)
$launcher = Join-Path $PSScriptRoot '..\start_personal_rag_web.ps1'
. $launcher -LibraryOnly
$launcherFunctions = @(Get-Command -CommandType Function |
        Where-Object { $_.Name -notin $functionsBeforeLoad } |
        ForEach-Object Name)

$failures = [Collections.Generic.List[string]]::new()

function Assert-True {
    param(
        [Parameter(Mandatory)][bool]$Condition,
        [Parameter(Mandatory)][string]$Name
    )
    if (-not $Condition) {
        $failures.Add($Name)
    }
}

$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$fixture = Join-Path $tempBase ('personal-rag-public-launcher-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory((Join-Path $fixture 'web'))
[void][IO.Directory]::CreateDirectory((Join-Path $fixture 'scripts'))
[void][IO.Directory]::CreateDirectory((Join-Path $fixture '.venv\Scripts'))
[IO.File]::WriteAllText((Join-Path $fixture 'scripts\start_personal_rag_web.ps1'), '')
[IO.File]::WriteAllText((Join-Path $fixture 'scripts\stop_personal_rag.ps1'), '')
[IO.File]::WriteAllText((Join-Path $fixture '.venv\Scripts\python.exe'), '')

try {
    $preflightError = $null
    try {
        Assert-WebLauncherPreflight -ProjectRoot $fixture
    }
    catch {
        $preflightError = $_.Exception.Message
    }
    Assert-True `
        -Condition ($null -eq $preflightError) `
        -Name 'public checkout preflight requires only public runtime files'

    $machinePolicyFunctions = @($launcherFunctions | Where-Object {
            $_ -match '(?i)resource|workload|stability'
        })
    Assert-True `
        -Condition ($machinePolicyFunctions.Count -eq 0) `
        -Name 'public launcher contains no private machine resource policy'

    $emptyStatus = [pscustomobject]@{
        version = '0.1.4'
        profiles = [pscustomobject]@{
            ai_research = [pscustomobject]@{ state = 'empty'; cloud_allowed = $true }
            personal_memory = [pscustomobject]@{ state = 'empty'; cloud_allowed = $false }
            ai_activity = [pscustomobject]@{ state = 'empty'; cloud_allowed = $false }
        }
    }
    Assert-True `
        -Condition (Test-WebStatusShape -Status $emptyStatus) `
        -Name 'fresh public checkout accepts empty optional profile generations'

    $unsafeStatus = [pscustomobject]@{
        version = '0.1.4'
        profiles = [pscustomobject]@{
            ai_research = [pscustomobject]@{ state = 'empty'; cloud_allowed = $true }
            personal_memory = [pscustomobject]@{ state = 'empty'; cloud_allowed = $true }
            ai_activity = [pscustomobject]@{ state = 'empty'; cloud_allowed = $false }
        }
    }
    Assert-True `
        -Condition (-not (Test-WebStatusShape -Status $unsafeStatus)) `
        -Name 'personal-memory cloud boundary remains fail closed'
}
finally {
    $resolvedFixture = [IO.Path]::GetFullPath($fixture)
    if (-not $resolvedFixture.StartsWith($tempBase, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'test fixture escaped the temporary directory'
    }
    if (Test-Path -LiteralPath $resolvedFixture) {
        Remove-Item -LiteralPath $resolvedFixture -Recurse -Force
    }
}

if ($failures.Count -ne 0) {
    foreach ($failure in $failures) {
        Write-Host "FAIL: $failure" -ForegroundColor Red
    }
    exit 1
}

Write-Host 'PASS: public launcher compatibility (4 checks)'
exit 0
