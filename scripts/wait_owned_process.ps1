function Wait-ForOwnedProcessExit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Diagnostics.Process]$Process,
        [Parameter(Mandatory)]
        [ValidateRange(1, 2147483647)]
        [int]$TimeoutMilliseconds,
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')]
        [string]$TimeoutErrorCode
    )

    if (-not $Process.WaitForExit($TimeoutMilliseconds)) {
        throw $TimeoutErrorCode
    }
}
