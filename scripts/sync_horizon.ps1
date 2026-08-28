$ErrorActionPreference = "Stop"
$script:SyncHtmlNormalizer = $null
$script:SyncHtmlNormalizerLaunchCount = 0
$script:SyncHtmlNormalizerRequestId = 0L
$script:SyncHtmlResponseTimeoutMs = 10000
$script:SyncHtmlCloseTimeoutMs = 5000
$script:SyncHtmlKillTimeoutMs = 5000
$script:SyncHtmlMaxResponseChars = 65536
$script:SyncHtmlExtraFrameGraceMs = 20

function New-SyncFinding {
    param([string]$Code, [string]$Severity = "error", [object]$Ordinal = $null)
    [ordered]@{ code = $Code; severity = $Severity; ordinal = $Ordinal }
}

function New-SyncResult {
    param(
        [string]$Operation,
        [string]$Mode,
        [string]$Status,
        [string[]]$RequestedDates = @(),
        [string[]]$AdmittedDates = @(),
        [string]$ReportOrigin = "unknown",
        [object]$ScanBindingSha256 = $null,
        [string]$MetadataStatus = "deferred",
        [string]$ImpactStatus = "deferred",
        [int]$CandidateValidationCount = 0,
        [object[]]$PublicDependencyCalls = @(),
        [bool]$WritePerformed = $false,
        [object[]]$Errors = @(),
        [object[]]$Warnings = @(),
        [int]$ExitCode = 0
    )
    [ordered]@{
        schema = "pkb-daily-sync-v3"
        operation = $Operation
        mode = $Mode
        status = $Status
        requested_dates = @($RequestedDates)
        admitted_dates = @($AdmittedDates)
        report_origin = $ReportOrigin
        scan_binding_sha256 = $ScanBindingSha256
        metadata_status = $MetadataStatus
        impact_status = $ImpactStatus
        candidate_validation_count = $CandidateValidationCount
        public_dependency_calls = @($PublicDependencyCalls)
        write_performed = $WritePerformed
        errors = @($Errors)
        warnings = @($Warnings)
        exit_code = $ExitCode
    }
}

function Write-SyncResult {
    param([object]$Result, [bool]$Json, [string]$ErrorCode = "")
    if ($Json) {
        [Console]::Out.Write(($Result | ConvertTo-Json -Compress -Depth 8) + "`n")
    }
    elseif (-not $ErrorCode) {
        [Console]::Out.Write((
            "{0} {1} {2}`n" -f $Result.operation, $Result.mode, $Result.status
        ))
    }
    if ($ErrorCode) {
        [Console]::Error.WriteLine($ErrorCode)
    }
}

function Test-CanonicalDate {
    param([string]$Value)
    if ($Value -notmatch '^\d{4}-\d{2}-\d{2}$') { return $false }
    $parsed = [datetime]::MinValue
    return [datetime]::TryParseExact(
        $Value,
        "yyyy-MM-dd",
        [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::None,
        [ref]$parsed
    ) -and $parsed.ToString("yyyy-MM-dd") -eq $Value
}

function Test-SyncKeySet {
    param([hashtable]$Table, [string[]]$Allowed)
    foreach ($key in $Table.Keys) {
        if ($key -notin $Allowed) { return $false }
    }
    return $true
}

function Assert-SyncPlainPathChain {
    param([string]$Path)
    $cursor = Get-Item -LiteralPath $Path -Force
    while ($null -ne $cursor) {
        if ($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "daily_report_sync_admission_invalid"
        }
        $cursor = $cursor.Parent
    }
}

function Assert-ReportApplyAdmission {
    param([string[]]$Dates)
    $vaultRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
    $horizonRoot = Join-Path $vaultRoot ".tools\Horizon"
    $dailyReviewName = -join @(
        [char]0x6bcf, [char]0x65e5, [char]0x7b80, [char]0x62a5
    )
    $dailyReportName = -join @([char]0x65e5, [char]0x62a5)
    $destinationRoot = Join-Path (Join-Path $vaultRoot "05_Review") $dailyReviewName
    foreach ($directory in @($vaultRoot, $horizonRoot, $destinationRoot)) {
        if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
            throw "daily_report_sync_admission_invalid"
        }
        Assert-SyncPlainPathChain -Path $directory
    }
    $destinationPrefix = $destinationRoot + [IO.Path]::DirectorySeparatorChar
    foreach ($dateValue in $Dates) {
        $destinationName = "{0} AI {1}.md" -f $dateValue, $dailyReportName
        $destination = Join-Path $destinationRoot $destinationName
        $fullDestination = [IO.Path]::GetFullPath($destination)
        $isContained = $fullDestination.StartsWith(
            $destinationPrefix, [StringComparison]::OrdinalIgnoreCase
        )
        if (-not $isContained) {
            throw "daily_report_sync_admission_invalid"
        }
        if (Test-Path -LiteralPath $destination) {
            if (-not (Test-Path -LiteralPath $destination -PathType Leaf)) {
                throw "daily_report_sync_admission_invalid"
            }
            Assert-SyncPlainPathChain -Path $destination
        }
    }
    [pscustomobject]@{
        VaultRoot = $vaultRoot
        HorizonRoot = $horizonRoot
        DestinationRoot = $destinationRoot
        DailyReviewName = $dailyReviewName
        DailyReportName = $dailyReportName
    }
}

function Assert-ValidateImpactAdmission {
    param([hashtable]$Values)
    $vaultRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
    $rawReviewRoot = [string]$Values.ReviewRoot
    if (-not [IO.Path]::IsPathRooted($rawReviewRoot) -or $rawReviewRoot.StartsWith('\\')) {
        throw "daily_report_sync_admission_invalid"
    }
    $reviewRoot = [IO.Path]::GetFullPath($rawReviewRoot)
    if ($reviewRoot.Substring(2).Contains(':') -or
        [IO.Path]::GetPathRoot($reviewRoot) -ne [IO.Path]::GetPathRoot($vaultRoot) -or
        -not (Test-Path -LiteralPath $reviewRoot -PathType Container)) {
        throw "daily_report_sync_admission_invalid"
    }
    $vaultPrefix = $vaultRoot + [IO.Path]::DirectorySeparatorChar
    $underVault = $reviewRoot.StartsWith(
        $vaultPrefix, [StringComparison]::OrdinalIgnoreCase
    )
    $firstPart = if ($underVault) {
        @($reviewRoot.Substring($vaultPrefix.Length).Split('\'))[0]
    } else { $null }
    if ($underVault -and $firstPart -in @(
        '00_Inbox', '01_Sources', '02_Knowledge', '03_Topics', '04_Outputs',
        '05_Review', '06_Skills', '99_Attachments', 'data', '.tools',
        'personal_memory'
    )) {
        throw "daily_report_sync_admission_invalid"
    }
    $cursor = Get-Item -LiteralPath $reviewRoot -Force
    while ($null -ne $cursor) {
        if ($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "daily_report_sync_admission_invalid"
        }
        $cursor = $cursor.Parent
    }
    $artifacts = @{}
    $prefix = $reviewRoot + [IO.Path]::DirectorySeparatorChar
    foreach ($name in @('Plan', 'Approval', 'Receipt')) {
        $rawPath = [string]$Values[$name]
        if (-not [IO.Path]::IsPathRooted($rawPath) -or $rawPath.StartsWith('\\')) {
            throw "daily_report_sync_admission_invalid"
        }
        $path = [IO.Path]::GetFullPath($rawPath)
        if ($path.Substring(2).Contains(':') -or
            -not $path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or
            [IO.Path]::GetExtension($path) -ne '.json' -or
            -not (Test-Path -LiteralPath $path -PathType Leaf) -or
            ((Get-Item -LiteralPath $path -Force).Attributes -band
                [IO.FileAttributes]::ReparsePoint)) {
            throw "daily_report_sync_admission_invalid"
        }
        $parent = Get-Item -LiteralPath (Split-Path -Parent $path) -Force
        while ($parent.FullName.StartsWith(
            $reviewRoot, [StringComparison]::OrdinalIgnoreCase
        )) {
            if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "daily_report_sync_admission_invalid"
            }
            if ($parent.FullName -eq $reviewRoot) { break }
            $parent = $parent.Parent
        }
        $artifacts[$name] = $path
    }
    [pscustomobject]@{
        VaultRoot = $vaultRoot
        ReviewRoot = $reviewRoot
        Plan = $artifacts.Plan
        Approval = $artifacts.Approval
        Receipt = $artifacts.Receipt
    }
}

function Read-SyncArguments {
    param([object[]]$RawArgs)
    $values = @{}
    $flags = @{}
    $valueOptions = @{
        '-hours' = 'Hours'
        '-reportdate' = 'ReportDate'
        '-reportorigin' = 'ReportOrigin'
        '-tracestart' = 'TraceStart'
        '-traceend' = 'TraceEnd'
        '-reviewroot' = 'ReviewRoot'
        '-plan' = 'Plan'
        '-approval' = 'Approval'
        '-receipt' = 'Receipt'
        '-expectedscanbinding' = 'ExpectedScanBinding'
    }
    $flagOptions = @{
        '-dryrun' = 'DryRun'
        '-apply' = 'Apply'
        '-force' = 'Force'
        '-json' = 'Json'
        '-validateimpact' = 'ValidateImpact'
    }
    for ($index = 0; $index -lt $RawArgs.Count; $index++) {
        $raw = [string]$RawArgs[$index]
        $key = $raw.ToLowerInvariant()
        if ($valueOptions.ContainsKey($key)) {
            $name = $valueOptions[$key]
            if ($values.ContainsKey($name) -or $index + 1 -ge $RawArgs.Count) {
                throw "daily_report_sync_invalid_arguments"
            }
            $index++
            $value = [string]$RawArgs[$index]
            if ($value.StartsWith('-')) { throw "daily_report_sync_invalid_arguments" }
            $values[$name] = $value
            continue
        }
        if ($flagOptions.ContainsKey($key)) {
            $name = $flagOptions[$key]
            if ($flags.ContainsKey($name)) { throw "daily_report_sync_invalid_arguments" }
            $flags[$name] = $true
            continue
        }
        throw "daily_report_sync_invalid_arguments"
    }
    [pscustomobject]@{ Values = $values; Flags = $flags }
}

function Get-SyncDestinationPath {
    param([object]$Context, [string]$DateValue)
    $name = "{0} AI {1}.md" -f $DateValue, $Context.DailyReportName
    Join-Path $Context.DestinationRoot $name
}

function Get-SyncSha256 {
    param([string]$Path)
    $stream = [IO.File]::OpenRead($Path)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant()
        }
        finally {
            $sha.Dispose()
        }
    }
    finally {
        $stream.Dispose()
    }
}

function Get-SyncBytesSha256 {
    param([byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Get-SyncPathIdentity {
    param([string]$Path)
    if ($null -eq ('PkbDailySyncIdentityNative' -as [type])) {
        $typeDefinition = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class PkbDailySyncIdentityNative {
    [StructLayout(LayoutKind.Sequential)]
    public struct BY_HANDLE_FILE_INFORMATION {
        public uint FileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr CreateFile(
        string name, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr templateFile);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool GetFileInformationByHandle(
        IntPtr handle, out BY_HANDLE_FILE_INFORMATION info);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool CloseHandle(IntPtr handle);
    public static string GetIdentity(string path) {
        IntPtr handle = CreateFile(path, 0, 7, IntPtr.Zero, 3, 35651584, IntPtr.Zero);
        if (handle == new IntPtr(-1)) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        try {
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, out info)) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            return info.VolumeSerialNumber.ToString("x8") + ":" +
                info.FileIndexHigh.ToString("x8") + info.FileIndexLow.ToString("x8");
        }
        finally {
            CloseHandle(handle);
        }
    }
}
'@
        Add-Type -TypeDefinition $typeDefinition -ErrorAction Stop | Out-Null
    }
    return [PkbDailySyncIdentityNative]::GetIdentity($Path)
}

function Assert-SyncDestinationPrecondition {
    param([object]$Context, [string]$Destination, [object]$Expected)
    try {
        $fullDestination = [IO.Path]::GetFullPath($Destination)
        $destinationPrefix = $Context.DestinationRoot + [IO.Path]::DirectorySeparatorChar
        if (-not $fullDestination.StartsWith(
            $destinationPrefix, [StringComparison]::OrdinalIgnoreCase
        )) {
            throw "destination escaped"
        }
        $parentPath = Split-Path -Parent $Destination
        Assert-SyncPlainPathChain -Path $parentPath
        $parent = Get-Item -LiteralPath $parentPath -Force
        $currentExists = Test-Path -LiteralPath $Destination -PathType Leaf
        if ($currentExists) {
            Assert-SyncPlainPathChain -Path $Destination
        }
        if ($currentExists -ne $Expected.Exists -or
            $parent.FullName -ne $Expected.ParentFullName -or
            (Get-SyncPathIdentity -Path $parentPath) -ne $Expected.ParentIdentity -or
            ($currentExists -and (
                (Get-SyncPathIdentity -Path $Destination) -ne $Expected.DestinationIdentity -or
                (Get-SyncSha256 -Path $Destination) -ne $Expected.Sha256
            ))) {
            throw "precondition changed"
        }
    }
    catch {
        throw "daily_report_sync_concurrent_change"
    }
}

function Assert-SyncRollbackTarget {
    param([object]$Entry)
    $parentPath = Split-Path -Parent $Entry.Destination
    Assert-SyncPlainPathChain -Path $parentPath
    $parent = Get-Item -LiteralPath $parentPath -Force
    if (-not (Test-Path -LiteralPath $Entry.Destination -PathType Leaf)) {
        throw "rollback target missing"
    }
    Assert-SyncPlainPathChain -Path $Entry.Destination
    if (-not $parent.FullName.Equals(
            $Entry.ParentFullName, [StringComparison]::OrdinalIgnoreCase
        ) -or
        (Get-SyncPathIdentity -Path $parentPath) -ne $Entry.ParentIdentity -or
        (Get-SyncPathIdentity -Path $Entry.Destination) -ne $Entry.CandidateIdentity -or
        (Get-SyncSha256 -Path $Entry.Destination) -ne $Entry.CandidateSha256) {
        throw "rollback target changed"
    }
}

function Assert-SyncRecoveryArtifact {
    param([object]$Entry)
    $artifact = if ($Entry.OriginalExists) { $Entry.Backup } else { $Entry.Sentinel }
    $expectedIdentity = if ($Entry.OriginalExists) {
        $Entry.BackupIdentity
    }
    else {
        $Entry.SentinelIdentity
    }
    $expectedSha256 = if ($Entry.OriginalExists) {
        $Entry.OriginalSha256
    }
    else {
        Get-SyncBytesSha256 -Bytes ([byte[]]@())
    }
    if (-not $artifact -or -not $expectedIdentity -or
        -not (Test-Path -LiteralPath $artifact -PathType Leaf)) {
        throw "recovery artifact missing"
    }
    $artifactParent = [IO.Path]::GetFullPath((Split-Path -Parent $artifact))
    if (-not $artifactParent.Equals(
            $Entry.ParentFullName, [StringComparison]::OrdinalIgnoreCase
        )) {
        throw "recovery artifact escaped"
    }
    Assert-SyncPlainPathChain -Path $artifact
    if ((Get-SyncPathIdentity -Path $artifact) -ne $expectedIdentity -or
        (Get-SyncSha256 -Path $artifact) -ne $expectedSha256) {
        throw "recovery artifact changed"
    }
}

function Assert-SyncRestoredTarget {
    param([object]$Entry)
    $parentPath = Split-Path -Parent $Entry.Destination
    Assert-SyncPlainPathChain -Path $parentPath
    $parent = Get-Item -LiteralPath $parentPath -Force
    if (-not $parent.FullName.Equals(
            $Entry.ParentFullName, [StringComparison]::OrdinalIgnoreCase
        ) -or
        (Get-SyncPathIdentity -Path $parentPath) -ne $Entry.ParentIdentity) {
        throw "restored parent changed"
    }
    if ($Entry.OriginalExists) {
        if (-not (Test-Path -LiteralPath $Entry.Destination -PathType Leaf)) {
            throw "restored target missing"
        }
        Assert-SyncPlainPathChain -Path $Entry.Destination
        if ((Get-SyncSha256 -Path $Entry.Destination) -ne $Entry.OriginalSha256) {
            throw "restored target changed"
        }
    }
    elseif (Test-Path -LiteralPath $Entry.Destination) {
        throw "restored target still exists"
    }
}

function Get-SyncArtifactSnapshot {
    param([object]$Context)
    Assert-SyncPlainPathChain -Path $Context.ReviewRoot
    $reviewRootParent = Split-Path -Parent $Context.ReviewRoot
    Assert-SyncPlainPathChain -Path $reviewRootParent
    $snapshot = @{
        ReviewRootIdentity = Get-SyncPathIdentity -Path $Context.ReviewRoot
        ReviewRootParentIdentity = Get-SyncPathIdentity -Path $reviewRootParent
    }
    foreach ($name in @('Plan', 'Approval', 'Receipt')) {
        $path = $Context.$name
        Assert-SyncPlainPathChain -Path $path
        $parentPath = Split-Path -Parent $path
        $item = Get-Item -LiteralPath $path -Force
        $snapshot[$name] = [pscustomobject]@{
            Sha256 = Get-SyncSha256 -Path $path
            Identity = Get-SyncPathIdentity -Path $path
            ParentIdentity = Get-SyncPathIdentity -Path $parentPath
            Length = $item.Length
            LastWriteTimeUtc = $item.LastWriteTimeUtc.Ticks
            CreationTimeUtc = $item.CreationTimeUtc.Ticks
        }
    }
    return $snapshot
}

function Assert-SyncArtifactSnapshot {
    param([object]$Context, [hashtable]$Expected)
    $current = Get-SyncArtifactSnapshot -Context $Context
    if ($current.ReviewRootIdentity -ne $Expected.ReviewRootIdentity -or
        $current.ReviewRootParentIdentity -ne $Expected.ReviewRootParentIdentity) {
        throw "daily_report_sync_dependency_invalid"
    }
    foreach ($name in @('Plan', 'Approval', 'Receipt')) {
        if ($current[$name].Sha256 -ne $Expected[$name].Sha256 -or
            $current[$name].Identity -ne $Expected[$name].Identity -or
            $current[$name].ParentIdentity -ne $Expected[$name].ParentIdentity -or
            $current[$name].Length -ne $Expected[$name].Length -or
            $current[$name].LastWriteTimeUtc -ne $Expected[$name].LastWriteTimeUtc -or
            $current[$name].CreationTimeUtc -ne $Expected[$name].CreationTimeUtc) {
            throw "daily_report_sync_dependency_invalid"
        }
    }
}

function Write-SyncBytes {
    param([string]$Path, [byte[]]$Bytes)
    $stream = New-Object IO.FileStream(
        $Path,
        [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write,
        [IO.FileShare]::None
    )
    try {
        $stream.Write($Bytes, 0, $Bytes.Length)
        $stream.Flush($true)
    }
    finally {
        $stream.Dispose()
    }
}

function Initialize-SyncStageNative {
    if ($null -ne ('PkbDailySyncStageNative' -as [type])) { return }
    $typeDefinition = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class PkbDailySyncStageNative {
    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME {
        public uint Low;
        public uint High;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION {
        public uint FileAttributes;
        public FILETIME CreationTime;
        public FILETIME LastAccessTime;
        public FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UNICODE_STRING {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct OBJECT_ATTRIBUTES {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_STATUS_BLOCK {
        public IntPtr Status;
        public UIntPtr Information;
    }

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr CreateFile(
        string name, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool GetFileInformationByHandle(
        IntPtr handle, out BY_HANDLE_FILE_INFORMATION information);

    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool WriteFile(
        IntPtr handle, byte[] buffer, uint count, out uint written, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool FlushFileBuffers(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("ntdll.dll")]
    private static extern int NtCreateFile(
        out IntPtr fileHandle,
        uint desiredAccess,
        ref OBJECT_ATTRIBUTES objectAttributes,
        out IO_STATUS_BLOCK ioStatusBlock,
        IntPtr allocationSize,
        uint fileAttributes,
        uint shareAccess,
        uint createDisposition,
        uint createOptions,
        IntPtr eaBuffer,
        uint eaLength);

    [DllImport("ntdll.dll")]
    private static extern uint RtlNtStatusToDosError(int status);

    public static IntPtr OpenDirectory(string path) {
        const uint FILE_LIST_DIRECTORY = 0x00000001;
        const uint FILE_TRAVERSE = 0x00000020;
        const uint FILE_READ_ATTRIBUTES = 0x00000080;
        const uint FILE_SHARE_ALL = 0x00000007;
        const uint OPEN_EXISTING = 3;
        const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        IntPtr handle = CreateFile(
            path,
            FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            IntPtr.Zero);
        if (handle == new IntPtr(-1)) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        BY_HANDLE_FILE_INFORMATION information;
        if (!GetFileInformationByHandle(handle, out information)) {
            int error = Marshal.GetLastWin32Error();
            CloseHandle(handle);
            throw new Win32Exception(error);
        }
        const uint FILE_ATTRIBUTE_DIRECTORY = 0x10;
        const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
        if ((information.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (information.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            CloseHandle(handle);
            throw new InvalidOperationException("stage route is not an ordinary directory");
        }
        return handle;
    }

    public static string GetIdentity(IntPtr handle) {
        BY_HANDLE_FILE_INFORMATION information;
        if (!GetFileInformationByHandle(handle, out information)) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        return information.VolumeSerialNumber.ToString("x8") + ":" +
            information.FileIndexHigh.ToString("x8") +
            information.FileIndexLow.ToString("x8");
    }

    public static void WriteNewFile(IntPtr parentHandle, string name, byte[] bytes) {
        if (String.IsNullOrEmpty(name) || name == "." || name == ".." ||
            name.IndexOf('\\') >= 0 || name.IndexOf('/') >= 0 || name.IndexOf(':') >= 0) {
            throw new ArgumentException("stage filename must be one relative leaf");
        }
        IntPtr nameBuffer = Marshal.StringToHGlobalUni(name);
        IntPtr unicodePointer = IntPtr.Zero;
        IntPtr fileHandle = IntPtr.Zero;
        try {
            UNICODE_STRING unicode = new UNICODE_STRING();
            unicode.Length = checked((ushort)(name.Length * 2));
            unicode.MaximumLength = checked((ushort)((name.Length + 1) * 2));
            unicode.Buffer = nameBuffer;
            unicodePointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
            Marshal.StructureToPtr(unicode, unicodePointer, false);
            OBJECT_ATTRIBUTES attributes = new OBJECT_ATTRIBUTES();
            attributes.Length = Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
            attributes.RootDirectory = parentHandle;
            attributes.ObjectName = unicodePointer;
            attributes.Attributes = 0x40;
            IO_STATUS_BLOCK ioStatus;
            const uint GENERIC_WRITE = 0x40000000;
            const uint FILE_READ_ATTRIBUTES = 0x00000080;
            const uint SYNCHRONIZE = 0x00100000;
            const uint FILE_ATTRIBUTE_TEMPORARY = 0x00000100;
            const uint FILE_CREATE = 2;
            const uint FILE_SYNCHRONOUS_IO_NONALERT = 0x20;
            const uint FILE_NON_DIRECTORY_FILE = 0x40;
            const uint FILE_OPEN_REPARSE_POINT = 0x00200000;
            int status = NtCreateFile(
                out fileHandle,
                GENERIC_WRITE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                ref attributes,
                out ioStatus,
                IntPtr.Zero,
                FILE_ATTRIBUTE_TEMPORARY,
                0,
                FILE_CREATE,
                FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE |
                    FILE_OPEN_REPARSE_POINT,
                IntPtr.Zero,
                0);
            if (status < 0 || fileHandle == IntPtr.Zero) {
                throw new Win32Exception((int)RtlNtStatusToDosError(status));
            }
            uint written;
            if (bytes.Length > 0 && (!WriteFile(
                    fileHandle, bytes, (uint)bytes.Length, out written, IntPtr.Zero) ||
                written != (uint)bytes.Length)) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            if (!FlushFileBuffers(fileHandle)) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
        }
        finally {
            if (fileHandle != IntPtr.Zero && fileHandle != new IntPtr(-1)) {
                CloseHandle(fileHandle);
            }
            if (unicodePointer != IntPtr.Zero) { Marshal.FreeHGlobal(unicodePointer); }
            Marshal.FreeHGlobal(nameBuffer);
        }
    }

    public static void Close(IntPtr handle) {
        if (handle != IntPtr.Zero && handle != new IntPtr(-1)) { CloseHandle(handle); }
    }
}
'@
    Add-Type -TypeDefinition $typeDefinition -ErrorAction Stop | Out-Null
}

function Open-SyncStageRouteHandle {
    param([string]$StageRoute)
    Initialize-SyncStageNative
    return [PkbDailySyncStageNative]::OpenDirectory($StageRoute)
}

function Close-SyncStageRouteHandle {
    param([IntPtr]$Handle)
    if ($Handle -ne [IntPtr]::Zero) {
        [PkbDailySyncStageNative]::Close($Handle)
    }
}

function Write-SyncStageBytes {
    param([IntPtr]$ParentHandle, [string]$StagePath, [byte[]]$Bytes)
    $leaf = Split-Path -Leaf $StagePath
    [PkbDailySyncStageNative]::WriteNewFile($ParentHandle, $leaf, $Bytes)
}

function New-SyncStageAdmission {
    param(
        [string]$StageRoot,
        [string]$StageReviewRoot,
        [string]$StageRoute,
        [IntPtr]$RouteHandle
    )
    foreach ($path in @($StageRoot, $StageReviewRoot, $StageRoute)) {
        if (-not (Test-Path -LiteralPath $path -PathType Container)) {
            throw "daily_report_sync_admission_invalid"
        }
        Assert-SyncPlainPathChain -Path $path
    }
    $routeIdentity = Get-SyncPathIdentity -Path $StageRoute
    if ([PkbDailySyncStageNative]::GetIdentity($RouteHandle) -ne $routeIdentity) {
        throw "daily_report_sync_admission_invalid"
    }
    return [pscustomobject]@{
        StageRoot = [IO.Path]::GetFullPath($StageRoot)
        StageReviewRoot = [IO.Path]::GetFullPath($StageReviewRoot)
        StageRoute = [IO.Path]::GetFullPath($StageRoute)
        StageRootIdentity = Get-SyncPathIdentity -Path $StageRoot
        StageReviewRootIdentity = Get-SyncPathIdentity -Path $StageReviewRoot
        StageRouteIdentity = $routeIdentity
    }
}

function Assert-SyncStageAdmission {
    param(
        [object]$Admission,
        [string]$CandidatePath = '',
        [string]$CandidateSha256 = ''
    )
    if ($null -eq $Admission) { throw "daily_report_sync_admission_invalid" }
    foreach ($path in @(
        $Admission.StageRoot,
        $Admission.StageReviewRoot,
        $Admission.StageRoute
    )) {
        if (-not (Test-Path -LiteralPath $path -PathType Container)) {
            throw "daily_report_sync_admission_invalid"
        }
        Assert-SyncPlainPathChain -Path $path
    }
    if ((Get-SyncPathIdentity -Path $Admission.StageRoot) -ne
            $Admission.StageRootIdentity -or
        (Get-SyncPathIdentity -Path $Admission.StageReviewRoot) -ne
            $Admission.StageReviewRootIdentity -or
        (Get-SyncPathIdentity -Path $Admission.StageRoute) -ne
            $Admission.StageRouteIdentity) {
        throw "daily_report_sync_admission_invalid"
    }
    if ($CandidatePath) {
        $candidateParent = [IO.Path]::GetFullPath((Split-Path -Parent $CandidatePath))
        if (-not $candidateParent.Equals(
                $Admission.StageRoute, [StringComparison]::OrdinalIgnoreCase
            ) -or
            -not (Test-Path -LiteralPath $CandidatePath -PathType Leaf)) {
            throw "daily_report_sync_admission_invalid"
        }
        Assert-SyncPlainPathChain -Path $CandidatePath
        if ($CandidateSha256 -and
            (Get-SyncSha256 -Path $CandidatePath) -ne $CandidateSha256) {
            throw "daily_report_sync_concurrent_change"
        }
    }
}

function Sync-ReportParentDirectory {
    param([string]$Directory)
    if ($null -eq ('PkbDailySyncNative' -as [type])) {
        $typeDefinition = @'
using System;
using System.Runtime.InteropServices;
public static class PkbDailySyncNative {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern IntPtr CreateFile(
        string name, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr templateFile);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool FlushFileBuffers(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr handle);
}
'@
        Add-Type -TypeDefinition $typeDefinition -ErrorAction Stop | Out-Null
    }
    $handle = [PkbDailySyncNative]::CreateFile(
        $Directory,
        [uint32]1073741824,
        [uint32]7,
        [IntPtr]::Zero,
        [uint32]3,
        [uint32]33554432,
        [IntPtr]::Zero
    )
    if ($handle -eq [IntPtr](-1)) {
        throw "parent directory open failed"
    }
    try {
        if (-not [PkbDailySyncNative]::FlushFileBuffers($handle)) {
            throw "parent directory flush failed"
        }
    }
    finally {
        [PkbDailySyncNative]::CloseHandle($handle) | Out-Null
    }
}

function Invoke-SyncProcess {
    param([string]$Executable, [string[]]$Arguments, [string]$WorkingDirectory)
    $oldPreference = $ErrorActionPreference
    Push-Location -LiteralPath $WorkingDirectory
    try {
        $ErrorActionPreference = 'Continue'
        $captured = @(& $Executable @Arguments 2>&1)
        $processExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $oldPreference
        Pop-Location
    }
    [pscustomobject]@{
        ExitCode = [int]$processExitCode
        Output = @($captured | ForEach-Object { [string]$_ })
    }
}

function Invoke-PersonalRagProcess {
    param(
        [string]$Executable,
        [string[]]$Arguments,
        [string]$VaultRoot
    )
    $priorVaultRoot = $env:RAG_VAULT_ROOT
    $priorProjectRoot = $env:PERSONAL_RAG_PROJECT_ROOT
    $env:RAG_VAULT_ROOT = $VaultRoot
    $env:PERSONAL_RAG_PROJECT_ROOT = $VaultRoot
    try {
        return Invoke-SyncProcess -Executable $Executable `
            -Arguments $Arguments -WorkingDirectory $VaultRoot
    }
    finally {
        $env:RAG_VAULT_ROOT = $priorVaultRoot
        $env:PERSONAL_RAG_PROJECT_ROOT = $priorProjectRoot
    }
}

function Test-SyncTraceResult {
    param([object]$Payload, [string]$TraceStart, [string]$TraceEnd)
    if ($null -eq $Payload -or
        [int]$Payload.schema_version -ne 1 -or
        $Payload.range_start -ne $TraceStart -or
        $Payload.range_end -ne $TraceEnd -or
        $Payload.source_index_sha256 -notmatch '^[0-9a-f]{64}$' -or
        [int]$Payload.report_count -lt 0 -or
        [int]$Payload.candidate_count -lt 0 -or
        [int]$Payload.topic_count -lt 0 -or
        [int]$Payload.linked_candidate_count -lt 0 -or
        [int]$Payload.unlinked_candidate_count -lt 0 -or
        [int]$Payload.linked_candidate_count + [int]$Payload.unlinked_candidate_count -ne
            [int]$Payload.candidate_count -or
        $null -eq $Payload.item_links -or
        $null -eq $Payload.topic_links -or
        $null -eq $Payload.report_links) {
        throw "daily_report_sync_dependency_invalid"
    }
}

function Invoke-ValidateImpact {
    param(
        [object]$Context,
        [hashtable]$Values,
        [hashtable]$State
    )
    $initial = Get-SyncArtifactSnapshot -Context $Context
    $localPython = Join-Path $Context.VaultRoot '.venv\Scripts\python.exe'
    $pythonExecutable = if (Test-Path -LiteralPath $localPython -PathType Leaf) {
        $localPython
    } else { Get-SyncExecutable -Name 'python' }
    $personalRagExecutable = Get-PersonalRagExecutable -VaultRoot $Context.VaultRoot
    $verify = Invoke-SyncProcess -Executable $pythonExecutable -Arguments @(
        '-m', 'personal_rag.daily_report_metadata_cli', 'verify',
        '--vault-root', $Context.VaultRoot,
        '--review-root', $Context.ReviewRoot,
        '--plan', $Context.Plan,
        '--approval', $Context.Approval,
        '--receipt', $Context.Receipt,
        '--expected-scan-binding', $Values.ExpectedScanBinding,
        '--json'
    ) -WorkingDirectory $Context.VaultRoot
    $State.PublicDependencyCalls += [ordered]@{
        name = 'verify_metadata_receipt'
        ordinal = $State.PublicDependencyCalls.Count + 1
        outcome = if ($verify.ExitCode -eq 0) { 'succeeded' } else { 'failed' }
    }
    if ($verify.ExitCode -ne 0) { throw "daily_report_sync_dependency_invalid" }
    $verifyPayload = ConvertFrom-SingleSyncJson -Output $verify.Output
    if ($verifyPayload.scan_binding_sha256 -ne $Values.ExpectedScanBinding) {
        throw "daily_report_sync_dependency_invalid"
    }
    $null = Assert-ValidateImpactAdmission -Values $Values
    Assert-SyncArtifactSnapshot -Context $Context -Expected $initial

    $trace = Invoke-PersonalRagProcess -Executable $personalRagExecutable -Arguments @(
        'trace-daily-impact', '--start', $Values.TraceStart,
        '--end', $Values.TraceEnd, '--dry-run', '--json'
    ) -VaultRoot $Context.VaultRoot
    $State.PublicDependencyCalls += [ordered]@{
        name = 'trace_daily_impact'
        ordinal = $State.PublicDependencyCalls.Count + 1
        outcome = if ($trace.ExitCode -eq 0) { 'succeeded' } else { 'failed' }
    }
    if ($trace.ExitCode -ne 0) { throw "daily_report_sync_dependency_invalid" }
    $tracePayload = ConvertFrom-SingleSyncJson -Output $trace.Output
    Test-SyncTraceResult -Payload $tracePayload `
        -TraceStart $Values.TraceStart -TraceEnd $Values.TraceEnd
    $null = Assert-ValidateImpactAdmission -Values $Values
    Assert-SyncArtifactSnapshot -Context $Context -Expected $initial
    $State.ScanBindingSha256 = $Values.ExpectedScanBinding
}

function Get-SyncExecutable {
    param([string]$Name)
    $command = Get-Command $Name -CommandType Application -ErrorAction Stop | Select-Object -First 1
    if ($null -eq $command -or -not $command.Source) {
        throw "daily_report_sync_dependency_invalid"
    }
    return $command.Source
}

function Get-PersonalRagExecutable {
    param([string]$VaultRoot)
    foreach ($name in @('personal-rag.exe', 'personal-rag.cmd')) {
        $candidate = Join-Path $VaultRoot ('.venv\Scripts\' + $name)
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    return Get-SyncExecutable -Name 'personal-rag'
}

function New-SyncReportBytes {
    param(
        [string]$DateValue,
        [string]$Origin,
        [string]$SummaryPath
    )
    $strictUtf8 = New-Object Text.UTF8Encoding($false, $true)
    $summary = [IO.File]::ReadAllText($SummaryPath, $strictUtf8)
    $reviewStatus = if ($Origin -eq 'backfill') {
        'manually_backfilled'
    } elseif ($Origin -eq 'diagnostic_failure') {
        'crawl_failed'
    } else { 'reviewed' }
    $manualSource = -join @(
        [char]0x4eba, [char]0x5de5, [char]0x8865, [char]0x5f55
    )
    $source = if ($Origin -eq 'backfill') { $manualSource } else { 'Horizon' }
    $header = @(
        '---',
        'type: review',
        'status: active',
        "created: $DateValue",
        "updated: $DateValue",
        'topic: AI',
        'scope: ai_research',
        'local_only: false',
        "source: $source",
        ('tags: [AI, ' + [char]0x65e5 + [char]0x62a5 + ']'),
        'source_url: https://github.com/Thysrael/Horizon',
        "published: $DateValue",
        "retrieved: $DateValue",
        'relevance: high',
        'freshness: current',
        'credibility: needs_review',
        "review_status: $reviewStatus",
        "report_origin: $Origin",
        '---',
        "# AI Daily Report $DateValue",
        ''
    ) -join "`n"
    return ,([Text.UTF8Encoding]::new($false).GetBytes($header + $summary.TrimStart()))
}

function Get-NewHorizonSummary {
    param(
        [object]$Context,
        [string]$UvExecutable,
        [string]$DateValue,
        [int]$Hours,
        [hashtable]$State
    )
    $summaryRoot = Join-Path $Context.HorizonRoot 'data\summaries'
    if (-not (Test-Path -LiteralPath $summaryRoot -PathType Container)) {
        throw "daily_report_sync_admission_invalid"
    }
    Assert-SyncPlainPathChain -Path $summaryRoot
    $before = @{}
    foreach ($file in @(
        Get-ChildItem -LiteralPath $summaryRoot -Recurse -File -Filter '*.md'
    )) {
        $before[$file.FullName] = [pscustomobject]@{
            Sha256 = Get-SyncSha256 -Path $file.FullName
            Length = $file.Length
            LastWriteTimeUtc = $file.LastWriteTimeUtc.Ticks
        }
    }
    $process = Invoke-SyncProcess -Executable $UvExecutable `
        -Arguments @('run', 'horizon', '--hours', [string]$Hours) `
        -WorkingDirectory $Context.HorizonRoot
    $ordinal = $State.PublicDependencyCalls.Count + 1
    $State.PublicDependencyCalls += [ordered]@{
        name = 'horizon'; ordinal = $ordinal
        outcome = if ($process.ExitCode -eq 0) { 'succeeded' } else { 'failed' }
    }
    if ($process.ExitCode -ne 0) {
        throw "daily_report_sync_horizon_failed"
    }
    $changed = @(
        Get-ChildItem -LiteralPath $summaryRoot -Recurse -File -Filter '*.md' |
            Where-Object {
                -not $before.ContainsKey($_.FullName) -or
                $before[$_.FullName].Sha256 -ne (Get-SyncSha256 -Path $_.FullName) -or
                $before[$_.FullName].Length -ne $_.Length -or
                $before[$_.FullName].LastWriteTimeUtc -ne $_.LastWriteTimeUtc.Ticks
            } |
            Sort-Object LastWriteTimeUtc -Descending
    )
    if ($changed.Count -ne 1) {
        throw "daily_report_sync_horizon_failed"
    }
    Assert-SyncPlainPathChain -Path $changed[0].FullName
    return $changed[0].FullName
}

function Move-SyncJsonWhitespace {
    param([string]$Json, [ref]$Position)
    while ($Position.Value -lt $Json.Length -and
        [char]::IsWhiteSpace($Json[$Position.Value])) {
        $Position.Value++
    }
}

function Read-SyncJsonString {
    param([string]$Json, [ref]$Position)
    if ($Position.Value -ge $Json.Length -or $Json[$Position.Value] -ne '"') {
        throw "daily_report_sync_dependency_invalid"
    }
    $start = $Position.Value
    $Position.Value++
    $escaped = $false
    while ($Position.Value -lt $Json.Length) {
        $character = $Json[$Position.Value]
        if ($escaped) {
            $escaped = $false
            $Position.Value++
            continue
        }
        if ($character -eq '\') {
            $escaped = $true
            $Position.Value++
            continue
        }
        if ($character -eq '"') {
            $Position.Value++
            $token = $Json.Substring($start, $Position.Value - $start)
            try {
                return [string]($token | ConvertFrom-Json -ErrorAction Stop)
            }
            catch {
                throw "daily_report_sync_dependency_invalid"
            }
        }
        if ([int]$character -lt 0x20) {
            throw "daily_report_sync_dependency_invalid"
        }
        $Position.Value++
    }
    throw "daily_report_sync_dependency_invalid"
}

function Assert-SyncJsonValue {
    param([string]$Json, [ref]$Position, [int]$Depth)
    if ($Depth -gt 64) { throw "daily_report_sync_dependency_invalid" }
    Move-SyncJsonWhitespace -Json $Json -Position $Position
    if ($Position.Value -ge $Json.Length) {
        throw "daily_report_sync_dependency_invalid"
    }
    $character = $Json[$Position.Value]
    if ($character -eq '"') {
        $null = Read-SyncJsonString -Json $Json -Position $Position
        return
    }
    if ($character -eq '{') {
        $Position.Value++
        $keys = New-Object 'Collections.Generic.HashSet[string]'
        Move-SyncJsonWhitespace -Json $Json -Position $Position
        if ($Position.Value -lt $Json.Length -and $Json[$Position.Value] -eq '}') {
            $Position.Value++
            return
        }
        while ($true) {
            Move-SyncJsonWhitespace -Json $Json -Position $Position
            $key = Read-SyncJsonString -Json $Json -Position $Position
            if (-not $keys.Add($key)) {
                throw "daily_report_sync_dependency_invalid"
            }
            Move-SyncJsonWhitespace -Json $Json -Position $Position
            if ($Position.Value -ge $Json.Length -or $Json[$Position.Value] -ne ':') {
                throw "daily_report_sync_dependency_invalid"
            }
            $Position.Value++
            Assert-SyncJsonValue -Json $Json -Position $Position -Depth ($Depth + 1)
            Move-SyncJsonWhitespace -Json $Json -Position $Position
            if ($Position.Value -ge $Json.Length) {
                throw "daily_report_sync_dependency_invalid"
            }
            if ($Json[$Position.Value] -eq '}') {
                $Position.Value++
                return
            }
            if ($Json[$Position.Value] -ne ',') {
                throw "daily_report_sync_dependency_invalid"
            }
            $Position.Value++
        }
    }
    if ($character -eq '[') {
        $Position.Value++
        Move-SyncJsonWhitespace -Json $Json -Position $Position
        if ($Position.Value -lt $Json.Length -and $Json[$Position.Value] -eq ']') {
            $Position.Value++
            return
        }
        while ($true) {
            Assert-SyncJsonValue -Json $Json -Position $Position -Depth ($Depth + 1)
            Move-SyncJsonWhitespace -Json $Json -Position $Position
            if ($Position.Value -ge $Json.Length) {
                throw "daily_report_sync_dependency_invalid"
            }
            if ($Json[$Position.Value] -eq ']') {
                $Position.Value++
                return
            }
            if ($Json[$Position.Value] -ne ',') {
                throw "daily_report_sync_dependency_invalid"
            }
            $Position.Value++
        }
    }
    $start = $Position.Value
    while ($Position.Value -lt $Json.Length -and
        $Json[$Position.Value] -notin @(',', '}', ']') -and
        -not [char]::IsWhiteSpace($Json[$Position.Value])) {
        $Position.Value++
    }
    if ($Position.Value -eq $start) {
        throw "daily_report_sync_dependency_invalid"
    }
}

function Assert-SyncJsonUniqueMembers {
    param([string]$Json)
    $position = 0
    Assert-SyncJsonValue -Json $Json -Position ([ref]$position) -Depth 0
    Move-SyncJsonWhitespace -Json $Json -Position ([ref]$position)
    if ($position -ne $Json.Length) {
        throw "daily_report_sync_dependency_invalid"
    }
}

function ConvertFrom-SingleSyncJson {
    param([string[]]$Output)
    $lines = @($Output | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($lines.Count -ne 1) {
        throw "daily_report_sync_dependency_invalid"
    }
    try {
        Assert-SyncJsonUniqueMembers -Json $lines[0]
        return $lines[0] | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "daily_report_sync_dependency_invalid"
    }
}

function New-SyncBindingFinding {
    param([string]$Code, [string]$Severity, [object]$ItemOrdinal = $null)
    [ordered]@{
        code = $Code
        item_ordinal = $ItemOrdinal
        severity = $Severity
    }
}

function Get-SyncKeywordHits {
    param([string]$Text, [string]$Keyword)
    if ($Keyword -match '^[A-Za-z0-9 -]+$') {
        return [regex]::Matches(
            $Text,
            '\b' + [regex]::Escape($Keyword) + '\b',
            [Text.RegularExpressions.RegexOptions]::IgnoreCase
        ).Count
    }
    $count = 0
    $start = 0
    while ($start -lt $Text.Length) {
        $found = $Text.IndexOf($Keyword, $start, [StringComparison]::Ordinal)
        if ($found -lt 0) { break }
        $count++
        $start = $found + $Keyword.Length
    }
    return $count
}

function New-SyncProcessTreeJob {
    param([Diagnostics.Process]$Process)
    if ($null -eq ('PkbSyncProcessTreeJob' -as [type])) {
        $typeDefinition = @'
using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;

public sealed class PkbSyncProcessTreeJob : IDisposable {
    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    private IntPtr handle;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32 {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    private PkbSyncProcessTreeJob(IntPtr jobHandle) {
        handle = jobHandle;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr attributes, string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(
        IntPtr job,
        int infoClass,
        IntPtr info,
        uint length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessInJob(
        IntPtr process, IntPtr job, out bool result);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateJobObject(IntPtr job, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32First(IntPtr snapshot, ref PROCESSENTRY32 entry);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32Next(IntPtr snapshot, ref PROCESSENTRY32 entry);

    public static PkbSyncProcessTreeJob Create(Process process) {
        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        try {
            var limits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            int length = Marshal.SizeOf(limits);
            IntPtr info = Marshal.AllocHGlobal(length);
            try {
                Marshal.StructureToPtr(limits, info, false);
                if (!SetInformationJobObject(job, 9, info, (uint)length)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }
            }
            finally {
                Marshal.FreeHGlobal(info);
            }
            if (!AssignProcessToJobObject(job, process.Handle)) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            return new PkbSyncProcessTreeJob(job);
        }
        catch {
            CloseHandle(job);
            throw;
        }
    }

    public void TerminateTree() {
        if (handle != IntPtr.Zero && !TerminateJobObject(handle, 1)) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        CloseJob();
    }

    public void AssignFirstChild(Process root, int timeoutMs) {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < deadline) {
            foreach (int childId in GetChildProcessIds(root.Id)) {
                try {
                    using (Process child = Process.GetProcessById(childId)) {
                        if (String.Equals(
                            child.ProcessName,
                            "conhost",
                            StringComparison.OrdinalIgnoreCase)) {
                            continue;
                        }
                        if (!AssignProcessToJobObject(handle, child.Handle)) {
                            int error = Marshal.GetLastWin32Error();
                            bool alreadyAssigned;
                            if (!IsProcessInJob(child.Handle, handle, out alreadyAssigned)) {
                                throw new Win32Exception(Marshal.GetLastWin32Error());
                            }
                            if (!alreadyAssigned) {
                                throw new Win32Exception(error);
                            }
                        }
                        return;
                    }
                }
                catch (ArgumentException) {
                }
                catch (InvalidOperationException) {
                }
            }
            Thread.Sleep(10);
        }
        throw new TimeoutException("command wrapper child did not start");
    }

    public void Dispose() {
        CloseJob();
        GC.SuppressFinalize(this);
    }

    private void CloseJob() {
        if (handle == IntPtr.Zero) {
            return;
        }
        IntPtr current = handle;
        handle = IntPtr.Zero;
        if (!CloseHandle(current)) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }

    private static IEnumerable<int> GetChildProcessIds(int parentId) {
        IntPtr snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == new IntPtr(-1)) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        var children = new List<int>();
        try {
            var entry = new PROCESSENTRY32();
            entry.dwSize = (uint)Marshal.SizeOf(entry);
            if (!Process32First(snapshot, ref entry)) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            do {
                if (entry.th32ParentProcessID == (uint)parentId) {
                    children.Add((int)entry.th32ProcessID);
                }
                entry.dwSize = (uint)Marshal.SizeOf(entry);
            }
            while (Process32Next(snapshot, ref entry));
        }
        finally {
            CloseHandle(snapshot);
        }
        return children;
    }
}
'@
        Add-Type -TypeDefinition $typeDefinition -ErrorAction Stop | Out-Null
    }
    return [PkbSyncProcessTreeJob]::Create($Process)
}

function New-SyncHtmlReadOperation {
    param([object]$Normalizer)
    $buffer = New-Object 'char[]' 1
    $task = $Normalizer.Process.StandardOutput.ReadAsync($buffer, 0, 1)
    return [pscustomobject]@{ Buffer = $buffer; Task = $task }
}

function Wait-SyncHtmlReadOperation {
    param([object]$Operation, [datetime]$Deadline)
    $remaining = [math]::Ceiling(($Deadline - [datetime]::UtcNow).TotalMilliseconds)
    if ($remaining -le 0 -or
        -not $Operation.Task.Wait([int][math]::Min($remaining, [int]::MaxValue))) {
        throw "normalizer response timeout"
    }
    return [pscustomobject]@{
        Count = [int]$Operation.Task.Result
        Character = $Operation.Buffer[0]
    }
}

function Assert-SyncHtmlNoPendingOutput {
    param([object]$Normalizer)
    if ($null -ne $Normalizer.PendingRead -and
        $Normalizer.PendingRead.Task.IsCompleted) {
        throw "normalizer unsolicited output"
    }
}

function Read-SyncHtmlResponseFrame {
    param([object]$Normalizer)
    if ($script:SyncHtmlResponseTimeoutMs -le 0 -or
        $script:SyncHtmlMaxResponseChars -le 0 -or
        $script:SyncHtmlExtraFrameGraceMs -le 0) {
        throw "normalizer limits invalid"
    }
    $deadline = [datetime]::UtcNow.AddMilliseconds($script:SyncHtmlResponseTimeoutMs)
    $operation = $Normalizer.PendingRead
    $Normalizer.PendingRead = $null
    if ($null -eq $operation) {
        $operation = New-SyncHtmlReadOperation -Normalizer $Normalizer
    }
    $builder = [Text.StringBuilder]::new()
    while ($true) {
        $result = Wait-SyncHtmlReadOperation -Operation $operation -Deadline $deadline
        if ($result.Count -eq 0) { throw "normalizer response eof" }
        if ($result.Character -eq "`n") { break }
        if ($builder.Length -ge $script:SyncHtmlMaxResponseChars) {
            throw "normalizer response too large"
        }
        $null = $builder.Append($result.Character)
        $operation = New-SyncHtmlReadOperation -Normalizer $Normalizer
    }
    $frame = $builder.ToString()
    if ($frame.EndsWith("`r", [StringComparison]::Ordinal)) {
        $frame = $frame.Substring(0, $frame.Length - 1)
    }
    if ([string]::IsNullOrEmpty($frame)) { throw "normalizer response missing" }
    $probe = New-SyncHtmlReadOperation -Normalizer $Normalizer
    $Normalizer.PendingRead = $probe
    if ($probe.Task.Wait($script:SyncHtmlExtraFrameGraceMs)) {
        $Normalizer.PendingRead = $null
        $null = $probe.Task.Result
        throw "normalizer extra output"
    }
    return $frame
}

function Test-SyncHtmlCanonicalResponseFrame {
    param([string]$Value)
    $pattern = '^\{"request_id":[1-9][0-9]*,"status":"ok","value":' +
        '"(?:\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})|[^"\\\x00-\x1f])*"\}$'
    return [regex]::IsMatch(
        $Value,
        $pattern,
        [Text.RegularExpressions.RegexOptions]::CultureInvariant
    )
}

function Close-SyncHtmlNormalizer {
    param([switch]$Force)
    $normalizer = $script:SyncHtmlNormalizer
    $script:SyncHtmlNormalizer = $null
    if ($null -eq $normalizer) { return }
    $failure = $null
    $terminate = [bool]$Force
    if ($script:SyncHtmlCloseTimeoutMs -le 0 -or
        $script:SyncHtmlKillTimeoutMs -le 0) {
        $failure = "normalizer close limits invalid"
        $terminate = $true
    }
    if (-not $terminate -and $null -ne $normalizer.PendingRead -and
        $normalizer.PendingRead.Task.IsCompleted) {
        $failure = "normalizer exited or emitted extra output before close"
        $terminate = $true
    }
    try {
        $normalizer.Process.StandardInput.Close()
    }
    catch {
        if ($null -eq $failure) { $failure = $_.Exception.Message }
        $terminate = $true
    }
    if (-not $terminate) {
        try {
            if (-not $normalizer.Process.HasExited -and
                -not $normalizer.Process.WaitForExit($script:SyncHtmlCloseTimeoutMs)) {
                $failure = "normalizer close timeout"
                $terminate = $true
            }
        }
        catch {
            if ($null -eq $failure) { $failure = $_.Exception.Message }
            $terminate = $true
        }
    }
    if ($terminate) {
        try {
            if ($null -ne $normalizer.Job) {
                $normalizer.Job.TerminateTree()
            }
            elseif (-not $normalizer.Process.HasExited) {
                throw "normalizer process job unavailable"
            }
        }
        catch {
            if ($null -eq $failure) { $failure = $_.Exception.Message }
        }
        try {
            if (-not $normalizer.Process.HasExited -and
                -not $normalizer.Process.WaitForExit($script:SyncHtmlKillTimeoutMs)) {
                if ($null -eq $failure) { $failure = "normalizer termination timeout" }
            }
        }
        catch {
            if ($null -eq $failure) { $failure = $_.Exception.Message }
        }
    }
    if (-not $normalizer.Process.HasExited) {
        if ($null -eq $failure) { $failure = "normalizer still running" }
    }
    elseif (-not $terminate) {
        try {
            if ($normalizer.Process.ExitCode -ne 0) {
                $failure = "normalizer nonzero exit"
            }
        }
        catch {
            if ($null -eq $failure) { $failure = $_.Exception.Message }
        }
    }
    if (-not $terminate -and $null -ne $normalizer.PendingRead) {
        try {
            if (-not $normalizer.PendingRead.Task.Wait($script:SyncHtmlKillTimeoutMs) -or
                [int]$normalizer.PendingRead.Task.Result -ne 0) {
                $failure = "normalizer extra output during close"
            }
        }
        catch {
            if ($null -eq $failure) { $failure = $_.Exception.Message }
        }
    }
    if (-not $terminate -and $null -ne $normalizer.ErrorTask) {
        try {
            if (-not $normalizer.ErrorTask.Wait($script:SyncHtmlKillTimeoutMs) -or
                -not [string]::IsNullOrEmpty([string]$normalizer.ErrorTask.Result)) {
                $failure = "normalizer stderr output"
            }
        }
        catch {
            if ($null -eq $failure) { $failure = $_.Exception.Message }
        }
    }
    try {
        if ($null -ne $normalizer.Job) { $normalizer.Job.Dispose() }
    }
    catch {
        if ($null -eq $failure) { $failure = $_.Exception.Message }
    }
    try {
        $normalizer.Process.Dispose()
    }
    catch {
        if ($null -eq $failure) { $failure = $_.Exception.Message }
    }
    if ($null -ne $failure) { throw "daily_report_sync_dependency_invalid" }
}

function Get-SyncHtmlNormalizer {
    if ($null -ne $script:SyncHtmlNormalizer) {
        try {
            if ($script:SyncHtmlNormalizer.Process.HasExited) {
                throw "normalizer exited"
            }
            return $script:SyncHtmlNormalizer
        }
        catch {
            Close-SyncHtmlNormalizer
            throw "daily_report_sync_dependency_invalid"
        }
    }
    if ($script:SyncHtmlNormalizerLaunchCount -ge 1) {
        throw "daily_report_sync_dependency_invalid"
    }
    $process = $null
    try {
        $vaultRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
        $localPython = Join-Path $vaultRoot '.venv\Scripts\python.exe'
        $pythonExecutable = if (Test-Path -LiteralPath $localPython -PathType Leaf) {
            $localPython
        }
        else { Get-SyncExecutable -Name 'python' }
        $pythonSource = @'
import base64
import html
import json
import sys

for line in sys.stdin:
    wire = line.lstrip("\ufeff").rstrip("\r\n")
    request = json.loads(base64.b64decode(wire, validate=True).decode("utf-8"))
    if type(request) is not dict or set(request) != {"request_id", "value"}:
        raise ValueError("invalid request")
    request_id = request["request_id"]
    if type(request_id) is not int or request_id < 1:
        raise ValueError("invalid request id")
    value = request["value"]
    if type(value) is not str:
        raise ValueError("invalid value")
    response = {
        "request_id": request_id,
        "status": "ok",
        "value": html.unescape(value),
    }
    sys.stdout.write(json.dumps(response, ensure_ascii=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
'@
        $sourceBytes = [Text.Encoding]::UTF8.GetBytes($pythonSource)
        $sourceBase64 = [Convert]::ToBase64String($sourceBytes)
        $bootstrap = "import base64;exec(base64.b64decode('$sourceBase64'))"
        $pythonArguments = '-I -X utf8 -u -c "' + $bootstrap + '"'
        $startInfo = [Diagnostics.ProcessStartInfo]::new()
        $isCommandWrapper = [IO.Path]::GetExtension($pythonExecutable) -in @('.cmd', '.bat')
        if ($isCommandWrapper) {
            if (-not $env:ComSpec) { throw "command processor unavailable" }
            $startInfo.FileName = $env:ComSpec
            $startInfo.Arguments = '/d /s /c ""' + $pythonExecutable + '" ' +
                $pythonArguments + '"'
        }
        else {
            $startInfo.FileName = $pythonExecutable
            $startInfo.Arguments = $pythonArguments
        }
        $startInfo.WorkingDirectory = $vaultRoot
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardInput = $true
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $strictUtf8 = [Text.UTF8Encoding]::new($false, $true)
        $startInfo.StandardOutputEncoding = $strictUtf8
        $startInfo.StandardErrorEncoding = $strictUtf8
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $startInfo
        if (-not $process.Start()) { throw "normalizer start failed" }
        $script:SyncHtmlNormalizerLaunchCount++
        $script:SyncHtmlNormalizer = [pscustomobject]@{
            Process = $process
            Job = $null
            ErrorTask = $null
            PendingRead = $null
        }
        $script:SyncHtmlNormalizer.Job = New-SyncProcessTreeJob -Process $process
        if ($isCommandWrapper) {
            $script:SyncHtmlNormalizer.Job.AssignFirstChild($process, 1000)
        }
        $script:SyncHtmlNormalizer.ErrorTask = $process.StandardError.ReadToEndAsync()
        return $script:SyncHtmlNormalizer
    }
    catch {
        if ($null -ne $script:SyncHtmlNormalizer) {
            Close-SyncHtmlNormalizer -Force
        }
        elseif ($null -ne $process) {
            try {
                $process.StandardInput.Close()
                $null = $process.WaitForExit($script:SyncHtmlKillTimeoutMs)
                $process.Dispose()
            }
            catch { throw "daily_report_sync_dependency_invalid" }
        }
        throw "daily_report_sync_dependency_invalid"
    }
}

function ConvertFrom-SyncHtml {
    param([string]$Value)
    try {
        $normalizer = Get-SyncHtmlNormalizer
        Assert-SyncHtmlNoPendingOutput -Normalizer $normalizer
        if ($script:SyncHtmlNormalizerRequestId -ge [long]::MaxValue) {
            throw "normalizer request id exhausted"
        }
        $script:SyncHtmlNormalizerRequestId++
        [long]$requestId = $script:SyncHtmlNormalizerRequestId
        $request = ConvertTo-Json -InputObject ([ordered]@{
            request_id = $requestId
            value = $Value
        }) -Compress
        $strictUtf8 = [Text.UTF8Encoding]::new($false, $true)
        $requestBase64 = [Convert]::ToBase64String($strictUtf8.GetBytes($request))
        $normalizer.Process.StandardInput.WriteLine($requestBase64)
        $normalizer.Process.StandardInput.Flush()
        $response = Read-SyncHtmlResponseFrame -Normalizer $normalizer
        if (-not (Test-SyncHtmlCanonicalResponseFrame -Value $response)) {
            throw "normalizer response wire schema invalid"
        }
        $payload = ConvertFrom-Json -InputObject $response -ErrorAction Stop
        $properties = @($payload.PSObject.Properties)
        $propertyNames = @($properties | ForEach-Object { $_.Name })
        $validRequestIdType = $payload.request_id -is [int] -or
            $payload.request_id -is [long]
        if ($payload -isnot [pscustomobject] -or $properties.Count -ne 3 -or
            -not ($propertyNames -ccontains 'request_id') -or
            -not ($propertyNames -ccontains 'status') -or
            -not ($propertyNames -ccontains 'value') -or
            -not $validRequestIdType -or [long]$payload.request_id -ne $requestId -or
            $payload.status -isnot [string] -or $payload.status -cne 'ok' -or
            $payload.value -isnot [string]) {
            throw "normalizer response invalid"
        }
        return [string]$payload.value
    }
    catch {
        Close-SyncHtmlNormalizer -Force
        throw "daily_report_sync_dependency_invalid"
    }
}

function ConvertTo-SyncCanonicalJson {
    param([object]$Value, [int]$Depth = 12)
    $json = $Value | ConvertTo-Json -Compress -Depth $Depth
    return $json.Replace('\u0026', '&').Replace('\u0027', "'").Replace(
        '\u003c', '<'
    ).Replace('\u003e', '>')
}

function Get-SyncRelevance {
    param([string]$Title, [string]$Body)
    $high = @(
        'ai', 'ml', 'llm', 'transformer', 'agent', 'agentic', 'autonomous',
        'benchmark', 'evaluation', 'fine-tuning', 'rl',
        (-join @([char]0x673a, [char]0x5668, [char]0x5b66, [char]0x4e60)),
        (-join @([char]0x6df1, [char]0x5ea6, [char]0x5b66, [char]0x4e60)),
        (-join @([char]0x795e, [char]0x7ecf, [char]0x7f51, [char]0x7edc)),
        (-join @([char]0x6a21, [char]0x578b)),
        (-join @([char]0x5927, [char]0x8bed, [char]0x8a00, [char]0x6a21, [char]0x578b)),
        (-join @([char]0x667a, [char]0x80fd, [char]0x4f53)),
        (-join @([char]0x8bc4, [char]0x4f30)),
        (-join @([char]0x6d4b, [char]0x8bd5, [char]0x96c6)),
        (-join @([char]0x8bad, [char]0x7ec3)),
        (-join @([char]0x63a8, [char]0x7406)),
        (-join @([char]0x5fae, [char]0x8c03))
    )
    $medium = @(
        'dataset', 'corpus', 'framework', 'library', 'sdk', 'open source',
        'github', 'paper', 'research', 'arxiv',
        (-join @([char]0x6570, [char]0x636e, [char]0x96c6)),
        (-join @([char]0x5de5, [char]0x5177)),
        (-join @([char]0x5f00, [char]0x6e90)),
        (-join @([char]0x8bba, [char]0x6587))
    )
    $low = @(
        'gpu',
        (-join @([char]0x8f6f, [char]0x4ef6, [char]0x5de5, [char]0x7a0b)),
        (-join @([char]0x5f00, [char]0x53d1)),
        (-join @([char]0x7f16, [char]0x7a0b)),
        (-join @([char]0x786c, [char]0x4ef6)),
        (-join @([char]0x82af, [char]0x7247)),
        (-join @([char]0x6cd5, [char]0x5f8b)),
        (-join @([char]0x653f, [char]0x7b56)),
        (-join @([char]0x76d1, [char]0x7ba1))
    )
    $decoded = ConvertFrom-SyncHtml -Value ($Title + ' ' + $Body)
    $text = [regex]::Replace(
        $decoded.Normalize([Text.NormalizationForm]::FormKC), '\s+', ' '
    ).ToLowerInvariant()
    $score = 3 * (($high | ForEach-Object { Get-SyncKeywordHits -Text $text -Keyword $_ } |
        Measure-Object -Sum).Sum -as [int])
    $score += 2 * (($medium | ForEach-Object { Get-SyncKeywordHits -Text $text -Keyword $_ } |
        Measure-Object -Sum).Sum -as [int])
    $score += (($low | ForEach-Object { Get-SyncKeywordHits -Text $text -Keyword $_ } |
        Measure-Object -Sum).Sum -as [int])
    $value = if ($score -ge 6) { 'high' } elseif ($score -ge 3) { 'medium' } else { 'low' }
    [pscustomobject]@{ Value = $value; Score = $score }
}

function Get-SyncSourceType {
    param([string]$Url)
    $primary = @(
        'arxiv.org', 'aclanthology.org', 'aclweb.org', 'openreview.net',
        'neurips.cc', 'icml.cc', 'github.com', 'gitlab.com', 'huggingface.co',
        'openai.com', 'platform.openai.com', 'anthropic.com', 'deepmind.google',
        'ai.google.dev', 'blog.google', 'meta.com', 'microsoft.com', 'pytorch.org',
        'tensorflow.org', 'metr.org', 'science.org'
    )
    $secondary = @(
        'techcrunch.com', 'theverge.com', 'wired.com', 'politico.com',
        'hacker-news.ycombinator.com', 'news.ycombinator.com', 'reddit.com',
        'old.reddit.com', 'x.com', 'twitter.com', 'medium.com', 'dev.to',
        'simonwillison.net', 'blog.cryptographyengineering.com'
    )
    $sourceHost = ([Uri]$Url).Host.TrimEnd('.').ToLowerInvariant()
    foreach ($domain in $primary) {
        if ($sourceHost -eq $domain -or $sourceHost.EndsWith('.' + $domain)) { return 'primary' }
    }
    foreach ($domain in $secondary) {
        if ($sourceHost -eq $domain -or $sourceHost.EndsWith('.' + $domain)) { return 'secondary' }
    }
    return 'unknown'
}

function ConvertFrom-SyncYamlScalar {
    param([string]$Value)
    $trimmed = $Value.Trim()
    $doubleQuoted = [regex]::Match(
        $trimmed,
        '^(?<value>"(?:\\.|[^"\\])*")\s*(?:#.*)?$'
    )
    if ($doubleQuoted.Success) {
        try {
            return $doubleQuoted.Groups['value'].Value | ConvertFrom-Json -ErrorAction Stop
        }
        catch {
            throw "daily_report_sync_dependency_invalid"
        }
    }
    $singleQuoted = [regex]::Match(
        $trimmed,
        "^'(?<value>(?:''|[^'])*)'\s*(?:#.*)?$"
    )
    if ($singleQuoted.Success) {
        return $singleQuoted.Groups['value'].Value.Replace("''", "'")
    }
    $trimmed = [regex]::Replace($trimmed, '\s+#.*$', '').Trim()
    if ($trimmed -eq '' -or $trimmed -in @('~', 'null', 'Null', 'NULL')) {
        return $null
    }
    if ($trimmed.StartsWith('[') -and $trimmed.EndsWith(']')) {
        return ,(ConvertFrom-SyncYamlFlowSequence -Value $trimmed)
    }
    if ($trimmed -cmatch '^(?:true|True|TRUE|yes|Yes|YES|on|On|ON)$') {
        return $true
    }
    if ($trimmed -cmatch '^(?:false|False|FALSE|no|No|NO|off|Off|OFF)$') {
        return $false
    }
    if ($trimmed -match '^[+-]?(?:0|[1-9][0-9]*)$') {
        $integer = [long]0
        if ([long]::TryParse(
                $trimmed,
                [Globalization.NumberStyles]::Integer,
                [Globalization.CultureInfo]::InvariantCulture,
                [ref]$integer
            )) {
            return $integer
        }
    }
    if ($trimmed -match '^[+-]?(?:[0-9]+\.[0-9]*|[0-9]*\.[0-9]+)(?:[eE][+-]?[0-9]+)?$') {
        $floating = [double]0
        if ([double]::TryParse(
                $trimmed,
                [Globalization.NumberStyles]::Float,
                [Globalization.CultureInfo]::InvariantCulture,
                [ref]$floating
            )) {
            return $floating
        }
    }
    return $trimmed
}

function ConvertFrom-SyncYamlFlowSequence {
    param([string]$Value)
    $inner = $Value.Substring(1, $Value.Length - 2)
    if ([string]::IsNullOrWhiteSpace($inner)) { return ,([object[]]@()) }
    $tokens = New-Object 'Collections.Generic.List[string]'
    $start = 0
    $singleQuoted = $false
    $doubleQuoted = $false
    $escaped = $false
    for ($index = 0; $index -lt $inner.Length; $index++) {
        $character = $inner[$index]
        if ($escaped) { $escaped = $false; continue }
        if ($doubleQuoted -and $character -eq '\') {
            $escaped = $true
            continue
        }
        if (-not $doubleQuoted -and $character -eq "'") {
            $singleQuoted = -not $singleQuoted
            continue
        }
        if (-not $singleQuoted -and $character -eq '"') {
            $doubleQuoted = -not $doubleQuoted
            continue
        }
        if (-not $singleQuoted -and -not $doubleQuoted -and $character -eq ',') {
            $tokens.Add($inner.Substring($start, $index - $start))
            $start = $index + 1
        }
        elseif (-not $singleQuoted -and -not $doubleQuoted -and
            $character -in @('[', ']', '{', '}')) {
            throw "daily_report_sync_dependency_invalid"
        }
    }
    if ($singleQuoted -or $doubleQuoted -or $escaped) {
        throw "daily_report_sync_dependency_invalid"
    }
    $tokens.Add($inner.Substring($start))
    $items = @()
    foreach ($token in $tokens) {
        $items += ,(ConvertFrom-SyncYamlScalar -Value $token)
    }
    return ,([object[]]$items)
}

function Get-SyncFrontmatterMetadata {
    param([string[]]$Lines, [int]$Closing)
    $metadata = @{}
    for ($index = 1; $index -lt $Closing; $index++) {
        if ([string]::IsNullOrWhiteSpace($Lines[$index]) -or
            $Lines[$index].TrimStart().StartsWith('#')) {
            continue
        }
        $match = [regex]::Match(
            $Lines[$index],
            '^(?<key>[a-z_]+|"[a-z_]+"|''[a-z_]+'')\s*:\s*(?<value>.*)$'
        )
        if (-not $match.Success) { throw "daily_report_sync_dependency_invalid" }
        $key = $match.Groups['key'].Value.Trim('"', "'")
        if ($metadata.ContainsKey($key)) {
            throw "daily_report_sync_dependency_invalid"
        }
        $rawValue = $match.Groups['value'].Value
        $block = [regex]::Match(
            $rawValue.Trim(),
            '^(?<style>[|>])(?<chomp>[+-])?(?:[1-9])?\s*(?:#.*)?$'
        )
        if ($block.Success) {
            $content = @()
            $cursor = $index + 1
            while ($cursor -lt $Closing) {
                $line = $Lines[$cursor]
                if ($line -ne '' -and $line -notmatch '^\s') { break }
                if ($line -eq '') {
                    $content += ''
                }
                else {
                    $content += [regex]::Replace($line, '^\s{1,}', '')
                }
                $cursor++
            }
            $text = if ($block.Groups['style'].Value -eq '|') {
                $content -join "`n"
            }
            else {
                ($content -join ' ').Trim()
            }
            if ($block.Groups['chomp'].Value -ne '-' -and $content.Count -gt 0) {
                $text += "`n"
            }
            $metadata[$key] = $text
            $index = $cursor - 1
            continue
        }
        if ([string]::IsNullOrWhiteSpace($rawValue) -and
            $index + 1 -lt $Closing -and $Lines[$index + 1] -match '^\s+-\s+') {
            $sequence = @()
            $cursor = $index + 1
            while ($cursor -lt $Closing -and
                $Lines[$cursor] -match '^\s+-\s+(?<value>.*)$') {
                $sequence += ,(ConvertFrom-SyncYamlScalar -Value $Matches.value)
                $cursor++
            }
            $metadata[$key] = [object[]]$sequence
            $index = $cursor - 1
            continue
        }
        $metadata[$key] = ConvertFrom-SyncYamlScalar -Value $rawValue
    }
    return $metadata
}

function Add-SyncBindingFinding {
    param([ref]$Findings, [string]$Code, [string]$Severity, [object]$ItemOrdinal = $null)
    if (@($Findings.Value | Where-Object {
        $_.code -eq $Code -and $_.item_ordinal -eq $ItemOrdinal
    }).Count -eq 0) {
        $Findings.Value = @($Findings.Value) + @(
            New-SyncBindingFinding -Code $Code -Severity $Severity -ItemOrdinal $ItemOrdinal
        )
    }
}

function Test-SyncSafeScalarText {
    param([object]$Value)
    if ($Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Value)) {
        return $false
    }
    foreach ($character in $Value.ToCharArray()) {
        $category = [Globalization.CharUnicodeInfo]::GetUnicodeCategory($character)
        if ($character -eq "`t" -or $category -in @(
            [Globalization.UnicodeCategory]::Control,
            [Globalization.UnicodeCategory]::Format
        )) {
            return $false
        }
    }
    return $true
}

function Test-SyncTopLevelUrl {
    param([object]$Value)
    if ($Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Value) -or
        $Value.Contains('?') -or $Value.Contains('#')) {
        return $false
    }
    foreach ($character in $Value.ToCharArray()) {
        $category = [Globalization.CharUnicodeInfo]::GetUnicodeCategory($character)
        if ([char]::IsWhiteSpace($character) -or [int]$character -eq 0x7f -or
            $category -in @(
                [Globalization.UnicodeCategory]::Control,
                [Globalization.UnicodeCategory]::Format
            )) {
            return $false
        }
    }
    $uri = $null
    return [Uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri) -and
        $uri.Scheme -in @('http', 'https') -and
        -not [string]::IsNullOrWhiteSpace($uri.Host) -and
        [string]::IsNullOrEmpty($uri.UserInfo) -and
        [string]::IsNullOrEmpty($uri.Query) -and
        [string]::IsNullOrEmpty($uri.Fragment)
}

function Get-SyncMetadataProjection {
    param([hashtable]$Metadata, [string]$DateValue)
    $errors = @()
    $warnings = @()
    $required = @('type', 'status', 'topic', 'scope', 'local_only', 'source', 'published', 'tags')
    $allowed = $required + @(
        'created', 'updated', 'source_url', 'relevance', 'freshness',
        'credibility', 'retrieved', 'review_status', 'backfilled', 'report_origin'
    )
    if (@($Metadata.Keys | Where-Object { $_ -notin $allowed }).Count -gt 0) {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'invalid_frontmatter' -Severity 'error'
        return [pscustomobject]@{
            Origin = 'unknown'; IsDiagnostic = $false
            Errors = @($errors); Warnings = @($warnings)
        }
    }
    if (@($required | Where-Object {
        $_ -notin @('source', 'published') -and -not $Metadata.ContainsKey($_)
    }).Count -gt 0) {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'required_field_missing' -Severity 'error'
    }
    if (-not $Metadata.ContainsKey('source') -or -not $Metadata.source) {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'missing_source' -Severity 'error'
    }
    if ($Metadata.ContainsKey('type') -and $Metadata.type -cne 'review') {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'metadata_mismatch' -Severity 'error'
    }
    if ($Metadata.ContainsKey('status')) {
        if ($Metadata.status -isnot [string]) {
            Add-SyncBindingFinding -Findings ([ref]$errors) `
                -Code 'invalid_frontmatter' -Severity 'error'
        }
        elseif ($Metadata.status -notin @('inbox', 'active')) {
            Add-SyncBindingFinding -Findings ([ref]$errors) `
                -Code 'metadata_mismatch' -Severity 'error'
        }
    }
    if ($Metadata.ContainsKey('topic')) {
        if ($Metadata.topic -is [string] -and $Metadata.topic -eq '') {
            Add-SyncBindingFinding -Findings ([ref]$errors) `
                -Code 'required_field_missing' -Severity 'error'
        }
        elseif (-not (Test-SyncSafeScalarText -Value $Metadata.topic) -or
            ([string]$Metadata.topic).StartsWith('/') -or
            ([string]$Metadata.topic).StartsWith('\') -or
            [string]$Metadata.topic -match '^[A-Za-z]:[\\/]') {
            Add-SyncBindingFinding -Findings ([ref]$errors) `
                -Code 'invalid_frontmatter' -Severity 'error'
        }
    }
    if ($Metadata.ContainsKey('scope')) {
        if ($Metadata.scope -isnot [string]) {
            Add-SyncBindingFinding -Findings ([ref]$errors) `
                -Code 'invalid_frontmatter' -Severity 'error'
        }
        elseif ($Metadata.scope -cne 'ai_research') {
            Add-SyncBindingFinding -Findings ([ref]$errors) `
                -Code 'metadata_mismatch' -Severity 'error'
        }
    }
    if ($Metadata.ContainsKey('local_only') -and
        ($Metadata.local_only -isnot [bool] -or $Metadata.local_only -ne $false)) {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'metadata_mismatch' -Severity 'error'
    }
    if ($Metadata.ContainsKey('source')) {
        $manualSource = -join @([char]0x4eba, [char]0x5de5, [char]0x8865, [char]0x5f55)
        if ($Metadata.source -isnot [string] -or
            ($Metadata.source -and $Metadata.source -notin @('Horizon', $manualSource))) {
            Add-SyncBindingFinding -Findings ([ref]$errors) `
                -Code 'metadata_mismatch' -Severity 'error'
        }
    }
    if (-not $Metadata.ContainsKey('published') -or
        $Metadata.published -isnot [string] -or
        -not (Test-CanonicalDate -Value $Metadata.published) -or
        $Metadata.published -cne $DateValue) {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'published_date_mismatch' -Severity 'error'
    }
    if ($Metadata.ContainsKey('tags')) {
        $dailyReportTag = -join @([char]0x65e5, [char]0x62a5)
        if ($Metadata.tags -isnot [array] -or
            @($Metadata.tags | Where-Object { $_ -isnot [string] }).Count -gt 0 -or
            'AI' -notin $Metadata.tags -or $dailyReportTag -notin $Metadata.tags) {
            Add-SyncBindingFinding -Findings ([ref]$errors) `
                -Code 'invalid_frontmatter' -Severity 'error'
        }
    }
    $parsedDates = @{}
    foreach ($field in @('created', 'updated', 'retrieved', 'backfilled')) {
        if (-not $Metadata.ContainsKey($field)) {
            if ($field -in @('created', 'updated', 'retrieved')) {
                Add-SyncBindingFinding -Findings ([ref]$warnings) `
                    -Code 'optional_field_missing' -Severity 'warning'
            }
            continue
        }
        $dateText = $Metadata[$field]
        if ($dateText -isnot [string] -or -not (Test-CanonicalDate -Value $dateText)) {
            Add-SyncBindingFinding -Findings ([ref]$errors) `
                -Code 'invalid_frontmatter' -Severity 'error'
        }
        else {
            $parsedDates[$field] = [datetime]::ParseExact(
                $dateText, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture
            )
        }
    }
    if ($parsedDates.ContainsKey('created') -and $parsedDates.ContainsKey('updated') -and
        $parsedDates.updated -lt $parsedDates.created) {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'metadata_mismatch' -Severity 'error'
    }
    if (-not $Metadata.ContainsKey('source_url') -or $null -eq $Metadata.source_url -or
        ($Metadata.source_url -is [string] -and
            [string]::IsNullOrWhiteSpace($Metadata.source_url))) {
        Add-SyncBindingFinding -Findings ([ref]$warnings) `
            -Code 'missing_source_url' -Severity 'warning'
    }
    elseif (-not (Test-SyncTopLevelUrl -Value $Metadata.source_url)) {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'invalid_frontmatter' -Severity 'error'
    }
    foreach ($fieldSpec in @(
        [pscustomobject]@{ Name = 'relevance'; Allowed = @('high', 'medium', 'low') },
        [pscustomobject]@{ Name = 'freshness'; Allowed = @('current', 'dated') },
        [pscustomobject]@{
            Name = 'review_status'
            Allowed = @('reviewed', 'crawl_failed', 'manually_backfilled')
        }
    )) {
        if (-not $Metadata.ContainsKey($fieldSpec.Name)) {
            Add-SyncBindingFinding -Findings ([ref]$warnings) `
                -Code 'optional_field_missing' -Severity 'warning'
        }
        elseif ($Metadata[$fieldSpec.Name] -isnot [string] -or
            $Metadata[$fieldSpec.Name] -notin $fieldSpec.Allowed) {
            Add-SyncBindingFinding -Findings ([ref]$errors) `
                -Code 'invalid_frontmatter' -Severity 'error'
        }
    }
    if (-not $Metadata.ContainsKey('credibility')) {
        Add-SyncBindingFinding -Findings ([ref]$warnings) `
            -Code 'optional_field_missing' -Severity 'warning'
    }
    elseif (-not (Test-SyncSafeScalarText -Value $Metadata.credibility)) {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'invalid_frontmatter' -Severity 'error'
    }
    $origin = 'unknown'
    if (-not $Metadata.ContainsKey('report_origin') -or
        $Metadata.report_origin -ceq 'unknown') {
        Add-SyncBindingFinding -Findings ([ref]$warnings) `
            -Code 'unknown_origin' -Severity 'warning'
    }
    elseif ($Metadata.report_origin -isnot [string] -or
        $Metadata.report_origin -notin @('original', 'backfill', 'diagnostic_failure')) {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'invalid_frontmatter' -Severity 'error'
    }
    else {
        $origin = $Metadata.report_origin
    }
    $isDiagnostic = $Metadata.review_status -ceq 'crawl_failed'
    if ($isDiagnostic) {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'crawl_failed' -Severity 'error'
        if ($origin -cne 'diagnostic_failure') {
            Add-SyncBindingFinding -Findings ([ref]$errors) `
                -Code 'metadata_mismatch' -Severity 'error'
        }
    }
    elseif ($origin -ceq 'diagnostic_failure') {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'metadata_mismatch' -Severity 'error'
    }
    $manual = -join @([char]0x4eba, [char]0x5de5, [char]0x8865, [char]0x5f55)
    if ($Metadata.source -ceq $manual -and $origin -ceq 'original') {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'metadata_mismatch' -Severity 'error'
    }
    return [pscustomobject]@{
        Origin = $origin; IsDiagnostic = $isDiagnostic
        Errors = @($errors); Warnings = @($warnings)
    }
}

function Get-SyncDateMatches {
    param([string]$Text)
    $found = New-Object 'Collections.Generic.List[object]'
    foreach ($match in [regex]::Matches(
        $Text,
        '(?<![0-9])(?<value>[0-9]{4}-[0-9]{2}-[0-9]{2})(?![0-9])'
    )) {
        $parsed = [datetime]::MinValue
        if ([datetime]::TryParseExact(
            $match.Groups['value'].Value,
            'yyyy-MM-dd',
            [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None,
            [ref]$parsed
        )) {
            $found.Add([pscustomobject]@{ Index = $match.Index; Value = $parsed })
        }
    }
    $monthPatterns = @(
        [pscustomobject]@{
            Regex = '(?i)(?<value>(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+[0-9]{1,2},\s+[0-9]{4})'
            Format = 'MMMM d, yyyy'
        },
        [pscustomobject]@{
            Regex = '(?i)(?<value>[0-9]{1,2}\s+(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+[0-9]{4})'
            Format = 'd MMMM yyyy'
        }
    )
    foreach ($pattern in $monthPatterns) {
        foreach ($match in [regex]::Matches($Text, $pattern.Regex)) {
            $parsed = [datetime]::MinValue
            if ([datetime]::TryParseExact(
                $match.Groups['value'].Value,
                $pattern.Format,
                [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::None,
                [ref]$parsed
            )) {
                $found.Add([pscustomobject]@{ Index = $match.Index; Value = $parsed })
            }
        }
    }
    return @($found | Sort-Object Index)
}

function ConvertTo-SyncCasefoldCodePoints {
    param([string]$Value)
    $folded = $Value.ToUpperInvariant().ToLowerInvariant()
    $folded = $folded.Replace([string][char]0x00df, 'ss')
    $folded = $folded.Replace([string][char]0x1e9e, 'ss')
    $folded = $folded.Replace([string][char]0x03c2, [string][char]0x03c3)
    $folded = $folded.Replace(
        [string][char]0x0587, (-join @([char]0x0565, [char]0x0582))
    )
    $points = New-Object 'Collections.Generic.List[int]'
    for ($index = 0; $index -lt $folded.Length; $index++) {
        $character = $folded[$index]
        if ([char]::IsHighSurrogate($character) -and
            $index + 1 -lt $folded.Length -and
            [char]::IsLowSurrogate($folded[$index + 1])) {
            $points.Add([char]::ConvertToUtf32($character, $folded[$index + 1]))
            $index++
        }
        else {
            $points.Add([int]$character)
        }
    }
    return [int[]]$points.ToArray()
}

function Find-SyncLongestSequenceMatch {
    param(
        [int[]]$First,
        [int[]]$Second,
        [int]$FirstLow,
        [int]$FirstHigh,
        [int]$SecondLow,
        [int]$SecondHigh,
        [hashtable]$SecondIndexes
    )
    $bestFirst = $FirstLow
    $bestSecond = $SecondLow
    $bestSize = 0
    $priorLengths = @{}
    for ($firstIndex = $FirstLow; $firstIndex -lt $FirstHigh; $firstIndex++) {
        $currentLengths = @{}
        $key = [string]$First[$firstIndex]
        foreach ($secondIndex in @($SecondIndexes[$key])) {
            if ($secondIndex -lt $SecondLow) { continue }
            if ($secondIndex -ge $SecondHigh) { break }
            $prior = if ($priorLengths.ContainsKey($secondIndex - 1)) {
                [int]$priorLengths[$secondIndex - 1]
            }
            else { 0 }
            $size = $prior + 1
            $currentLengths[$secondIndex] = $size
            if ($size -gt $bestSize) {
                $bestFirst = $firstIndex - $size + 1
                $bestSecond = $secondIndex - $size + 1
                $bestSize = $size
            }
        }
        $priorLengths = $currentLengths
    }
    while ($bestFirst -gt $FirstLow -and $bestSecond -gt $SecondLow -and
        $First[$bestFirst - 1] -eq $Second[$bestSecond - 1]) {
        $bestFirst--
        $bestSecond--
        $bestSize++
    }
    while ($bestFirst + $bestSize -lt $FirstHigh -and
        $bestSecond + $bestSize -lt $SecondHigh -and
        $First[$bestFirst + $bestSize] -eq $Second[$bestSecond + $bestSize]) {
        $bestSize++
    }
    return [int[]]@($bestFirst, $bestSecond, $bestSize)
}

function Get-SyncSequenceMatchRatio {
    param([string]$First, [string]$Second)
    [int[]]$firstPoints = ConvertTo-SyncCasefoldCodePoints -Value $First
    [int[]]$secondPoints = ConvertTo-SyncCasefoldCodePoints -Value $Second
    if ($firstPoints.Count + $secondPoints.Count -eq 0) { return [double]1 }
    $secondIndexes = @{}
    for ($index = 0; $index -lt $secondPoints.Count; $index++) {
        $key = [string]$secondPoints[$index]
        if (-not $secondIndexes.ContainsKey($key)) {
            $secondIndexes[$key] = New-Object 'Collections.Generic.List[int]'
        }
        $secondIndexes[$key].Add($index)
    }
    if ($secondPoints.Count -ge 200) {
        $popularLimit = [math]::Floor($secondPoints.Count / 100) + 1
        foreach ($key in @($secondIndexes.Keys)) {
            if ($secondIndexes[$key].Count -gt $popularLimit) {
                $secondIndexes.Remove($key)
            }
        }
    }
    $queue = New-Object 'Collections.Generic.List[object]'
    $queue.Add([int[]]@(0, $firstPoints.Count, 0, $secondPoints.Count))
    $blocks = New-Object 'Collections.Generic.List[object]'
    while ($queue.Count -gt 0) {
        $last = $queue.Count - 1
        [int[]]$range = $queue[$last]
        $queue.RemoveAt($last)
        [int[]]$match = Find-SyncLongestSequenceMatch `
            -First $firstPoints -Second $secondPoints `
            -FirstLow $range[0] -FirstHigh $range[1] `
            -SecondLow $range[2] -SecondHigh $range[3] `
            -SecondIndexes $secondIndexes
        if ($match[2] -le 0) { continue }
        $blocks.Add([pscustomobject]@{ First = $match[0]; Second = $match[1]; Size = $match[2] })
        if ($range[0] -lt $match[0] -and $range[2] -lt $match[1]) {
            $queue.Add([int[]]@($range[0], $match[0], $range[2], $match[1]))
        }
        if ($match[0] + $match[2] -lt $range[1] -and
            $match[1] + $match[2] -lt $range[3]) {
            $queue.Add([int[]]@(
                ($match[0] + $match[2]), $range[1],
                ($match[1] + $match[2]), $range[3]
            ))
        }
    }
    $matches = (($blocks | Measure-Object Size -Sum).Sum -as [int])
    return [double](2.0 * $matches / ($firstPoints.Count + $secondPoints.Count))
}

function ConvertTo-SyncCandidateUrl {
    param([string]$Value)
    foreach ($character in $Value.ToCharArray()) {
        $category = [Globalization.CharUnicodeInfo]::GetUnicodeCategory($character)
        if ([char]::IsWhiteSpace($character) -or [int]$character -eq 0x7f -or
            $category -in @(
                [Globalization.UnicodeCategory]::Control,
                [Globalization.UnicodeCategory]::Format
            )) {
            return $null
        }
    }
    $match = [regex]::Match(
        $Value,
        '^(?<scheme>https?)://(?<authority>[^/?#]+)(?<path>/[^?#]*)?(?:[?#].*)?$'
    )
    if (-not $match.Success -or $match.Groups['authority'].Value.Contains('@')) {
        return $null
    }
    $uri = $null
    if (-not [Uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri) -or
        [string]::IsNullOrWhiteSpace($uri.Host) -or
        -not [string]::IsNullOrEmpty($uri.UserInfo)) {
        return $null
    }
    return $match.Groups['scheme'].Value + '://' +
        $match.Groups['authority'].Value + $match.Groups['path'].Value
}

function Get-SyncReportProjection {
    param([object]$Context, [IO.FileInfo]$Report)
    $strictUtf8 = [Text.UTF8Encoding]::new($false, $true)
    [byte[]]$raw = [IO.File]::ReadAllBytes($Report.FullName)
    $text = $strictUtf8.GetString($raw)
    if ($text.StartsWith([string][char]0xfeff, [StringComparison]::Ordinal)) {
        $text = $text.Substring(1)
    }
    $text = $text.Replace("`r`n", "`n").Replace("`r", "`n")
    $lines = [regex]::Split($text, "`n")
    if ($lines.Count -lt 3 -or $lines[0] -ne '---') {
        throw "daily_report_sync_dependency_invalid"
    }
    $closing = -1
    for ($index = 1; $index -lt $lines.Count; $index++) {
        if ($lines[$index] -eq '---') { $closing = $index; break }
    }
    if ($closing -lt 0) { throw "daily_report_sync_dependency_invalid" }
    $metadata = Get-SyncFrontmatterMetadata -Lines $lines -Closing $closing
    $dateValue = $Report.Name.Substring(0, 10)
    $reportDate = [datetime]::ParseExact(
        $dateValue, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture
    )
    $metadataProjection = Get-SyncMetadataProjection `
        -Metadata $metadata -DateValue $dateValue
    $origin = $metadataProjection.Origin
    $isDiagnostic = $metadataProjection.IsDiagnostic
    $errors = @($metadataProjection.Errors)
    $warnings = @($metadataProjection.Warnings)
    $manualStatus = -join @([char]0x4eba, [char]0x5de5, [char]0x8865, [char]0x5f55)
    $failureStatus = -join @([char]0x6293, [char]0x53d6, [char]0x5931, [char]0x8d25)
    $generationStatus = if ($isDiagnostic) {
        $failureStatus
    }
    elseif ($metadata.source -ceq 'Horizon') {
        'Horizon'
    }
    elseif ($metadata.source -ceq $manualStatus) {
        $manualStatus
    }
    else {
        throw "daily_report_sync_dependency_invalid"
    }
    $h1Dates = @()
    for ($index = $closing + 1; $index -lt $lines.Count; $index++) {
        if (-not $lines[$index].StartsWith('# ')) { continue }
        $h1Match = [regex]::Match(
            $lines[$index].TrimEnd(),
            '(?<![0-9])(?<value>[0-9]{4}-[0-9]{2}-[0-9]{2})(?![0-9])'
        )
        if ($h1Match.Success -and (Test-CanonicalDate -Value $h1Match.Groups['value'].Value)) {
            $h1Dates += $h1Match.Groups['value'].Value
        }
    }
    if ($h1Dates.Count -gt 0 -and $h1Dates[-1] -cne $dateValue) {
        Add-SyncBindingFinding -Findings ([ref]$errors) `
            -Code 'published_date_mismatch' -Severity 'error'
    }
    $items = @()
    $scores = @()
    $seenUrls = @{}
    $hasSecondary = $false
    if (-not $isDiagnostic) {
        $anchors = @()
        $anchorIndexes = @{}
        $hasHeadingLike = $false
        for ($index = $closing + 1; $index -lt $lines.Count; $index++) {
            $stripped = $lines[$index].Trim()
            $anchor = [regex]::Match(
                $stripped,
                '^<a id=["'']item-(?<ordinal>[0-9]+)["'']></a>$'
            )
            if ($anchor.Success) {
                $anchors += [pscustomobject]@{
                    Index = $index; Ordinal = [int]$anchor.Groups['ordinal'].Value
                }
                $anchorIndexes[[string]$index] = $true
            }
            elseif ($stripped.StartsWith('<a id=') -and $stripped.Contains('item-')) {
                Add-SyncBindingFinding -Findings ([ref]$errors) `
                    -Code 'invalid_item' -Severity 'error'
            }
            if ($stripped -match '^##\s+\[') { $hasHeadingLike = $true }
        }
        if ($anchors.Count -gt 0) {
            $actualOrdinals = @($anchors | ForEach-Object { $_.Ordinal }) -join ','
            $expectedOrdinals = @(1..$anchors.Count) -join ','
            if ($actualOrdinals -cne $expectedOrdinals) {
                Add-SyncBindingFinding -Findings ([ref]$errors) `
                    -Code 'invalid_item' -Severity 'error'
            }
        }
        for ($index = $closing + 1; $index -lt $lines.Count; $index++) {
            if ($lines[$index].Trim() -match '^##\s+\[' -and
                -not $anchorIndexes.ContainsKey([string]($index - 1))) {
                Add-SyncBindingFinding -Findings ([ref]$errors) `
                    -Code 'invalid_item' -Severity 'error'
            }
        }
        foreach ($anchor in $anchors) {
            $ordinal = $anchor.Ordinal
            $anchorIndex = $anchor.Index
            if ($ordinal -le 0 -or $anchorIndex + 1 -ge $lines.Count) {
                $findingOrdinal = if ($ordinal -gt 0) { $ordinal } else { $null }
                Add-SyncBindingFinding -Findings ([ref]$errors) `
                    -Code 'invalid_item' -Severity 'error' -ItemOrdinal $findingOrdinal
                continue
            }
            $heading = [regex]::Match(
                $lines[$anchorIndex + 1].Trim(),
                '^##\s+\[(?<title>[^\]\r\n]+)\]\((?<url>https?://[^)\s]+)\)(?:\s+.*)?$'
            )
            if (-not $heading.Success) {
                Add-SyncBindingFinding -Findings ([ref]$errors) `
                    -Code 'invalid_item' -Severity 'error' -ItemOrdinal $ordinal
                continue
            }
            $end = $lines.Count
            for ($cursor = $anchorIndex + 2; $cursor -lt $lines.Count; $cursor++) {
                if ($lines[$cursor].Trim() -eq '---' -or
                    [regex]::IsMatch(
                        $lines[$cursor].Trim(),
                        '^<a id=["'']item-[0-9]+["'']></a>$'
                    )) {
                    $end = $cursor
                    break
                }
            }
            $sectionLines = if ($end -gt $anchorIndex + 2) {
                @($lines[($anchorIndex + 2)..($end - 1)])
            }
            else { @() }
            $section = ($sectionLines -join "`n").Trim()
            if ([string]::IsNullOrWhiteSpace($section)) {
                Add-SyncBindingFinding -Findings ([ref]$errors) `
                    -Code 'empty_candidate_section' -Severity 'error' -ItemOrdinal $ordinal
                continue
            }
            if (@($sectionLines | Where-Object { $_.Trim() -match '^##\s+\[' }).Count -gt 0) {
                Add-SyncBindingFinding -Findings ([ref]$errors) `
                    -Code 'invalid_item' -Severity 'error' -ItemOrdinal $ordinal
                continue
            }
            $title = [regex]::Replace(
                (ConvertFrom-SyncHtml -Value $heading.Groups['title'].Value).Normalize(
                    [Text.NormalizationForm]::FormKC
                ), '\s+', ' '
            ).Trim()
            $url = ConvertTo-SyncCandidateUrl -Value $heading.Groups['url'].Value
            if (-not $title -or -not $url) {
                Add-SyncBindingFinding -Findings ([ref]$errors) `
                    -Code 'invalid_item' -Severity 'error' -ItemOrdinal $ordinal
                continue
            }
            if ($seenUrls.ContainsKey($url)) {
                Add-SyncBindingFinding -Findings ([ref]$errors) `
                    -Code 'duplicate_link' -Severity 'error' -ItemOrdinal $ordinal
            }
            $seenUrls[$url] = $true
            $sourceType = Get-SyncSourceType -Url $url
            if ($sourceType -eq 'secondary') { $hasSecondary = $true }
            $relevance = Get-SyncRelevance -Title $title -Body $section
            $scores += $relevance.Score
            if ($relevance.Value -eq 'low') {
                Add-SyncBindingFinding -Findings ([ref]$warnings) `
                    -Code 'low_relevance' -Severity 'warning' -ItemOrdinal $ordinal
            }
            $timeliness = 'unknown'
            $dateMatches = @(Get-SyncDateMatches -Text ($title + ' ' + $section))
            if ($dateMatches.Count -gt 0) {
                $delta = ($reportDate - $dateMatches[0].Value).Days
                if ($delta -lt 0) {
                    Add-SyncBindingFinding -Findings ([ref]$errors) `
                        -Code 'published_date_mismatch' -Severity 'error' `
                        -ItemOrdinal $ordinal
                }
                elseif ($delta -le 30) { $timeliness = 'current' }
                else {
                    $timeliness = 'dated'
                    $staleCode = if ($delta -le 90) {
                        'stale_source_30d'
                    }
                    else { 'stale_source_90d' }
                    Add-SyncBindingFinding -Findings ([ref]$warnings) `
                        -Code $staleCode -Severity 'warning' -ItemOrdinal $ordinal
                }
            }
            $locator = '05_Review/' + $Context.DailyReviewName + '/' + $Report.Name
            $identityBytes = $strictUtf8.GetBytes(
                $locator + "`n" + $ordinal + "`n" + $title
            )
            $items += [ordered]@{
                item_id = 'dr1-' + (Get-SyncBytesSha256 -Bytes $identityBytes)
                ordinal = $ordinal
                origin = $origin
                relevance = $relevance.Value
                report_date = $dateValue
                report_locator = $locator
                source_type = $sourceType
                source_urls = @($url)
                timeliness = $timeliness
                title = $title
            }
        }
        if ($anchors.Count -eq 0 -and -not $hasHeadingLike) {
            Add-SyncBindingFinding -Findings ([ref]$errors) `
                -Code 'empty_candidate_section' -Severity 'error'
        }
        if ($scores.Count -gt 0 -and
            (($scores | Measure-Object -Average).Average) -lt 4) {
            Add-SyncBindingFinding -Findings ([ref]$warnings) `
                -Code 'overall_low_relevance' -Severity 'warning'
        }
        if ($hasSecondary) {
            Add-SyncBindingFinding -Findings ([ref]$warnings) `
                -Code 'secondary_source' -Severity 'warning'
        }
    }
    $locator = '05_Review/' + $Context.DailyReviewName + '/' + $Report.Name
    $isAdmittedDiagnostic = $errors.Count -eq 1 -and
        $errors[0].code -eq 'crawl_failed' -and
        $origin -eq 'diagnostic_failure' -and
        $generationStatus -eq $failureStatus -and $items.Count -eq 0
    [pscustomobject]@{
        DateValue = $dateValue
        ReportDate = $reportDate
        CandidateCount = $items.Count
        GenerationStatus = $generationStatus
        IsDiagnostic = $isDiagnostic
        IsValid = ($errors.Count -eq 0)
        Indexable = ($errors.Count -eq 0 -or $isAdmittedDiagnostic)
        Origin = $origin
        Locator = $locator
        ReportSha256 = Get-SyncBytesSha256 -Bytes $raw
        Items = @($items)
        Titles = @($items | ForEach-Object { $_.title })
        Errors = @($errors)
        Warnings = @($warnings)
    }
}

function Get-SyncIndexRowCells {
    param([string]$Line)
    $trimmed = $Line.Trim([char[]]@(' ', "`t"))
    if (-not $trimmed.StartsWith('|') -or -not $trimmed.EndsWith('|')) {
        return [pscustomobject]@{ IsRow = $false; IsValid = $false; Cells = @() }
    }
    $delimiters = New-Object 'Collections.Generic.List[int]'
    for ($index = 0; $index -lt $trimmed.Length; $index++) {
        if ($trimmed[$index] -ne '|') { continue }
        $backslashes = 0
        $cursor = $index - 1
        while ($cursor -ge 0 -and $trimmed[$cursor] -eq '\') {
            $backslashes++
            $cursor--
        }
        if ($backslashes % 2 -eq 0) { $delimiters.Add($index) }
    }
    if ($delimiters.Count -ne 5 -or $delimiters[0] -ne 0 -or
        $delimiters[$delimiters.Count - 1] -ne $trimmed.Length - 1) {
        return [pscustomobject]@{ IsRow = $true; IsValid = $false; Cells = @() }
    }
    $cells = @()
    for ($index = 0; $index -lt 4; $index++) {
        $start = $delimiters[$index] + 1
        $length = $delimiters[$index + 1] - $start
        $cells += $trimmed.Substring($start, $length)
    }
    return [pscustomobject]@{ IsRow = $true; IsValid = $true; Cells = @($cells) }
}

function Test-SyncIndexSeparator {
    param([object]$ParsedRow)
    if ($null -eq $ParsedRow -or -not $ParsedRow.IsValid -or
        @($ParsedRow.Cells).Count -ne 4) {
        return $false
    }
    return @($ParsedRow.Cells | Where-Object {
        $_ -notmatch '^\s*:?-+:?\s*$'
    }).Count -eq 0
}

function Get-SyncTask3ReportFiles {
    param([object]$Context)
    $namePattern = [regex]::Escape($Context.DailyReportName)
    return @(
        Get-ChildItem -LiteralPath $Context.DestinationRoot -File -Filter '*.md' |
            Where-Object {
                $_.Name -cmatch "^[0-9]{4}-[0-9]{2}-[0-9]{2} AI $namePattern\.md$" -and
                (Test-CanonicalDate -Value $_.Name.Substring(0, 10))
            } |
            Sort-Object FullName
    )
}

function Get-SyncTask3InputSnapshot {
    param([object]$Context, [string]$IndexPath)
    Assert-SyncPlainPathChain -Path $Context.VaultRoot
    Assert-SyncPlainPathChain -Path $Context.DestinationRoot
    if (-not (Test-Path -LiteralPath $IndexPath -PathType Leaf)) {
        throw "daily_report_sync_dependency_invalid"
    }
    Assert-SyncPlainPathChain -Path $IndexPath
    $indexItem = Get-Item -LiteralPath $IndexPath -Force
    $reports = @()
    foreach ($report in @(Get-SyncTask3ReportFiles -Context $Context)) {
        Assert-SyncPlainPathChain -Path $report.FullName
        $current = Get-Item -LiteralPath $report.FullName -Force
        $reports += [ordered]@{
            name = $current.Name
            identity = Get-SyncPathIdentity -Path $current.FullName
            sha256 = Get-SyncSha256 -Path $current.FullName
            length = [long]$current.Length
            creation_time_utc = [long]$current.CreationTimeUtc.Ticks
            last_write_time_utc = [long]$current.LastWriteTimeUtc.Ticks
        }
    }
    return [ordered]@{
        vault_root_identity = Get-SyncPathIdentity -Path $Context.VaultRoot
        destination_root_identity = Get-SyncPathIdentity -Path $Context.DestinationRoot
        index_identity = Get-SyncPathIdentity -Path $IndexPath
        index_sha256 = Get-SyncSha256 -Path $IndexPath
        index_length = [long]$indexItem.Length
        index_creation_time_utc = [long]$indexItem.CreationTimeUtc.Ticks
        index_last_write_time_utc = [long]$indexItem.LastWriteTimeUtc.Ticks
        reports = @($reports)
    }
}

function Assert-SyncTask3InputSnapshot {
    param([object]$Context, [string]$IndexPath, [object]$Expected)
    try {
        $current = Get-SyncTask3InputSnapshot -Context $Context -IndexPath $IndexPath
        $expectedJson = ConvertTo-SyncCanonicalJson -Value $Expected -Depth 12
        $currentJson = ConvertTo-SyncCanonicalJson -Value $current -Depth 12
        if ($currentJson -cne $expectedJson) {
            throw "task3 input changed"
        }
    }
    catch {
        throw "daily_report_sync_concurrent_change"
    }
}

function Get-SyncTask3Expectation {
    param([object]$Context, [string]$IndexPath, [string]$OriginalIndexSha256)
    $manualStatus = -join @([char]0x4eba, [char]0x5de5, [char]0x8865, [char]0x5f55)
    $failureStatus = -join @([char]0x6293, [char]0x53d6, [char]0x5931, [char]0x8d25)
    $pendingReview = ' ' + (-join @([char]0x5f85, [char]0x5ba1, [char]0x6838)) + ' '
    $reportStatName = -join @(
        [char]0x603b, [char]0x65e5, [char]0x62a5, [char]0x6570
    )
    $candidateStatName = -join @(
        [char]0x603b, [char]0x5019, [char]0x9009, [char]0x6761,
        [char]0x76ee, [char]0x6570
    )
    $reportStatLabel = '> ' + $reportStatName + ': '
    $candidateStatLabel = '> ' + $candidateStatName + ': '
    $dateHeader = -join @([char]0x65e5, [char]0x671f)
    $candidateHeader = -join @(
        [char]0x5019, [char]0x9009, [char]0x6761, [char]0x76ee
    )
    $statusHeader = -join @(
        [char]0x751f, [char]0x6210, [char]0x72b6, [char]0x6001
    )
    $reviewHeader = -join @(
        [char]0x5ba1, [char]0x6838, [char]0x7ed3, [char]0x679c
    )
    $reportFiles = @(Get-SyncTask3ReportFiles -Context $Context)
    $documents = @()
    $origins = @{ original = 0; backfill = 0; diagnostic_failure = 0; unknown = 0 }
    foreach ($report in $reportFiles) {
        Assert-SyncPlainPathChain -Path $report.FullName
        $document = Get-SyncReportProjection -Context $Context -Report $report
        $origins[$document.Origin]++
        $documents += $document
    }
    $documents = @($documents | Sort-Object DateValue)
    foreach ($document in $documents) {
        $actualOrdinals = @($document.Items | ForEach-Object { $_.ordinal }) -join ','
        $expectedOrdinals = if ($document.Items.Count -gt 0) {
            @(1..$document.Items.Count) -join ','
        }
        else { '' }
        if ($actualOrdinals -cne $expectedOrdinals) {
            throw "daily_report_sync_dependency_invalid"
        }
    }
    $strictUtf8 = [Text.UTF8Encoding]::new($false, $true)
    for ($documentIndex = 0; $documentIndex -lt $documents.Count; $documentIndex++) {
        $document = $documents[$documentIndex]
        foreach ($item in $document.Items) {
            $isDuplicate = $false
            for ($priorIndex = 0; $priorIndex -lt $documentIndex; $priorIndex++) {
                $prior = $documents[$priorIndex]
                $delta = ($document.ReportDate - $prior.ReportDate).Days
                if ($delta -ge 1 -and $delta -le 7 -and @(
                    $prior.Items | Where-Object {
                        (Get-SyncSequenceMatchRatio `
                            -First $item.title -Second $_.title) -ge 0.80
                    }
                ).Count -gt 0) {
                    $isDuplicate = $true
                    break
                }
            }
            if ($isDuplicate -and -not @($document.Warnings | Where-Object {
                $_.code -eq 'duplicate_title' -and $_.item_ordinal -eq $item.ordinal
            }).Count) {
                $document.Warnings += New-SyncBindingFinding -Code 'duplicate_title' `
                    -Severity 'warning' -ItemOrdinal $item.ordinal
            }
        }
    }
    $scanReports = @()
    foreach ($document in $documents) {
        $sortedErrors = @($document.Errors | Sort-Object code, `
            @{Expression = { if ($null -eq $_.item_ordinal) { 0 } else { 1 } }}, `
            @{Expression = { if ($null -eq $_.item_ordinal) { -1 } else { $_.item_ordinal } }}, `
            severity)
        $sortedWarnings = @($document.Warnings | Sort-Object code, `
            @{Expression = { if ($null -eq $_.item_ordinal) { 0 } else { 1 } }}, `
            @{Expression = { if ($null -eq $_.item_ordinal) { -1 } else { $_.item_ordinal } }}, `
            severity)
        $scanReports += [ordered]@{
            errors = @($sortedErrors)
            generation_status = $document.GenerationStatus
            indexable = $document.Indexable
            items = @($document.Items)
            observed_item_count = $document.Items.Count
            report_date = $document.DateValue
            report_locator = $document.Locator
            report_origin = $document.Origin
            report_sha256 = $document.ReportSha256
            warnings = @($sortedWarnings)
        }
    }
    $scanProjection = [ordered]@{
        reports = @($scanReports)
        schema = 'pkb-daily-scan-v1'
    }
    $scanBytes = $strictUtf8.GetBytes(
        (ConvertTo-SyncCanonicalJson -Value $scanProjection -Depth 12)
    )
    $indexText = [IO.File]::ReadAllText($IndexPath, $strictUtf8)
    if ($indexText.StartsWith([string][char]0xfeff, [StringComparison]::Ordinal)) {
        $indexText = $indexText.Substring(1)
        if ($indexText.StartsWith([string][char]0xfeff, [StringComparison]::Ordinal)) {
            throw "daily_report_sync_dependency_invalid"
        }
    }
    $indexText = $indexText.Replace("`r`n", "`n").Replace("`r", "`n")
    $lines = [regex]::Split($indexText, "`n")
    $headerIndexes = @()
    for ($lineIndex = 0; $lineIndex -lt $lines.Count; $lineIndex++) {
        $parsedRow = Get-SyncIndexRowCells -Line $lines[$lineIndex]
        if (-not $parsedRow.IsValid) { continue }
        $semantic = @($parsedRow.Cells | ForEach-Object { $_.Trim() })
        if (($semantic -join "`n") -ceq (@(
            $dateHeader, $candidateHeader, $statusHeader, $reviewHeader
        ) -join "`n")) {
            $headerIndexes += $lineIndex
        }
    }
    if ($headerIndexes.Count -ne 1) { throw "daily_report_sync_dependency_invalid" }
    $separatorIndex = $headerIndexes[0] + 1
    if ($separatorIndex -ge $lines.Count -or -not (
        Test-SyncIndexSeparator -ParsedRow (
            Get-SyncIndexRowCells -Line $lines[$separatorIndex]
        )
    )) {
        throw "daily_report_sync_dependency_invalid"
    }
    if ($separatorIndex + 1 -lt $lines.Count -and (
        Test-SyncIndexSeparator -ParsedRow (
            Get-SyncIndexRowCells -Line $lines[$separatorIndex + 1]
        )
    )) {
        throw "daily_report_sync_dependency_invalid"
    }
    $rows = @()
    $seenRowDates = @{}
    $bodyEnd = $separatorIndex + 1
    while ($bodyEnd -lt $lines.Count) {
        $stripped = $lines[$bodyEnd].Trim([char[]]@(' ', "`t"))
        if ($stripped -eq '') { break }
        $parsedRow = Get-SyncIndexRowCells -Line $lines[$bodyEnd]
        if (-not $parsedRow.IsRow) { break }
        if (-not $parsedRow.IsValid) { throw "daily_report_sync_dependency_invalid" }
        $dateCell = $parsedRow.Cells[0].Trim()
        $dateMatch = [regex]::Match(
            $dateCell,
            '^\[\[(?<date>[0-9]{4}-[0-9]{2}-[0-9]{2})\\\|(?<alias>[0-9]{4}-[0-9]{2}-[0-9]{2})\]\]$'
        )
        $countText = $parsedRow.Cells[1].Trim()
        $status = $parsedRow.Cells[2].Trim()
        if (-not $dateMatch.Success -or
            $dateMatch.Groups['date'].Value -cne $dateMatch.Groups['alias'].Value -or
            -not (Test-CanonicalDate -Value $dateMatch.Groups['date'].Value) -or
            $countText -notmatch '^(?:0|[1-9][0-9]*)$' -or
            $status -notin @('Horizon', $manualStatus, $failureStatus) -or
            $seenRowDates.ContainsKey($dateMatch.Groups['date'].Value)) {
            throw "daily_report_sync_dependency_invalid"
        }
        $seenRowDates[$dateMatch.Groups['date'].Value] = $true
        $rows += [pscustomobject]@{
            DateValue = $dateMatch.Groups['date'].Value
            CandidateCount = [int]$countText
            GenerationStatus = $status
            ReviewCell = $parsedRow.Cells[3]
        }
        $bodyEnd++
    }
    $reportStatMatches = @()
    $candidateStatMatches = @()
    $reportStatPattern = '^\s*>\s*' + [regex]::Escape($reportStatName) +
        ':\s*(?<value>[0-9]+)\s*$'
    $candidateStatPattern = '^\s*>\s*' + [regex]::Escape($candidateStatName) +
        ':\s*(?<value>[0-9]+)\s*$'
    for ($lineIndex = 0; $lineIndex -lt $lines.Count; $lineIndex++) {
        $reportMatch = [regex]::Match($lines[$lineIndex], $reportStatPattern)
        if ($reportMatch.Success) {
            $reportStatMatches += [pscustomobject]@{
                Index = $lineIndex
                Value = [int]$reportMatch.Groups['value'].Value
            }
        }
        $candidateMatch = [regex]::Match($lines[$lineIndex], $candidateStatPattern)
        if ($candidateMatch.Success) {
            $candidateStatMatches += [pscustomobject]@{
                Index = $lineIndex
                Value = [int]$candidateMatch.Groups['value'].Value
            }
        }
    }
    if ($reportStatMatches.Count -ne 1 -or $candidateStatMatches.Count -ne 1) {
        throw "daily_report_sync_dependency_invalid"
    }
    $reportStat = $reportStatMatches[0].Value
    $candidateStat = $candidateStatMatches[0].Value
    $documentByDate = @{}
    foreach ($document in $documents) { $documentByDate[$document.DateValue] = $document }
    $rowByDate = @{}
    foreach ($row in $rows) { $rowByDate[$row.DateValue] = $row }
    $proposedRows = @()
    foreach ($row in $rows) {
        if ($documentByDate.ContainsKey($row.DateValue)) {
            $document = $documentByDate[$row.DateValue]
            $proposedRows += [pscustomobject]@{
                DateValue = $row.DateValue
                CandidateCount = $document.CandidateCount
                GenerationStatus = $document.GenerationStatus
                ReviewCell = $row.ReviewCell
            }
        }
        else {
            $proposedRows += $row
        }
    }
    foreach ($document in $documents) {
        if (-not $rowByDate.ContainsKey($document.DateValue) -and $document.Indexable) {
            $proposedRows += [pscustomobject]@{
                DateValue = $document.DateValue
                CandidateCount = $document.CandidateCount
                GenerationStatus = $document.GenerationStatus
                ReviewCell = $pendingReview
            }
        }
    }
    $proposedRows = @($proposedRows | Sort-Object DateValue)
    $formattedRows = @($proposedRows | ForEach-Object {
        '| [[{0}\|{0}]] | {1} | {2} |{3}|' -f $_.DateValue, $_.CandidateCount,
            $_.GenerationStatus, $_.ReviewCell
    })
    $newLines = @()
    if ($separatorIndex -ge 0) { $newLines += $lines[0..$separatorIndex] }
    $newLines += $formattedRows
    if ($bodyEnd -lt $lines.Count) { $newLines += $lines[$bodyEnd..($lines.Count - 1)] }
    $bodyDelta = $formattedRows.Count - $rows.Count
    $reportStatIndex = $reportStatMatches[0].Index
    $candidateStatIndex = $candidateStatMatches[0].Index
    if ($reportStatIndex -ge $bodyEnd) { $reportStatIndex += $bodyDelta }
    if ($candidateStatIndex -ge $bodyEnd) { $candidateStatIndex += $bodyDelta }
    $newLines[$reportStatIndex] = $reportStatLabel + $proposedRows.Count
    $newLines[$candidateStatIndex] = $candidateStatLabel +
        (($proposedRows | Measure-Object CandidateCount -Sum).Sum -as [int])
    $proposedBytes = $strictUtf8.GetBytes(($newLines -join "`n"))
    $reviewFragments = @($rows | Sort-Object DateValue | ForEach-Object {
        $reviewHex = [BitConverter]::ToString(
            $strictUtf8.GetBytes($_.ReviewCell)
        ).Replace('-', '').ToLowerInvariant()
        '["' + $_.DateValue + '","' + $reviewHex + '"]'
    })
    $reviewBytes = $strictUtf8.GetBytes('[' + ($reviewFragments -join ',') + ']')
    $reportDates = @($documents | ForEach-Object { [datetime]::ParseExact(
        $_.DateValue, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture
    ) })
    $missingDates = @()
    if ($reportDates.Count -ge 2) {
        $cursor = ($reportDates | Sort-Object)[0]
        $last = ($reportDates | Sort-Object)[-1]
        $dateSet = @{}
        foreach ($reportDate in $reportDates) { $dateSet[$reportDate.ToString('yyyy-MM-dd')] = $true }
        while ($cursor -le $last) {
            $value = $cursor.ToString('yyyy-MM-dd')
            if (-not $dateSet.ContainsKey($value)) { $missingDates += $value }
            $cursor = $cursor.AddDays(1)
        }
    }
    $orphanRows = @($rows | Where-Object { -not $documentByDate.ContainsKey($_.DateValue) }).Count
    $unindexedReports = @($documents | Where-Object { -not $rowByDate.ContainsKey($_.DateValue) }).Count
    [pscustomobject]@{
        SchemaVersion = 1
        MatchedFileCount = $documents.Count
        ValidReportCount = @($documents | Where-Object { $_.IsValid }).Count
        IndexedReportCount = $rows.Count
        UnindexedReportCount = $unindexedReports
        MissingDates = @($missingDates)
        OrphanIndexRows = $orphanRows
        ObservedCandidateCount = (($documents | Measure-Object CandidateCount -Sum).Sum -as [int])
        IndexedCandidateCount = (($rows | Measure-Object CandidateCount -Sum).Sum -as [int])
        OriginCounts = $origins
        MetadataConsistent = ($reportStat -eq $rows.Count -and
            $candidateStat -eq (($rows | Measure-Object CandidateCount -Sum).Sum -as [int]))
        ReviewNotesPreserved = $true
        OriginalIndexSha256 = $OriginalIndexSha256
        ProposedIndexSha256 = Get-SyncBytesSha256 -Bytes $proposedBytes
        ReviewBindingSha256 = Get-SyncBytesSha256 -Bytes $reviewBytes
        ScanBindingSha256 = Get-SyncBytesSha256 -Bytes $scanBytes
    }
}

function Test-SyncTask3Result {
    param([object]$Payload, [object]$Expected)
    $expectedKeys = @(
        'schema_version', 'operation', 'apply_status', 'original_index_sha256',
        'proposed_index_sha256', 'scan_binding_sha256', 'review_binding_sha256',
        'matched_file_count', 'valid_report_count', 'indexed_report_count',
        'unindexed_report_count', 'missing_dates', 'orphan_index_rows',
        'observed_candidate_count', 'indexed_candidate_count', 'origin_counts',
        'metadata_consistent', 'review_notes_preserved', 'write_performed',
        'repaired_metadata_mismatch', 'errors', 'warnings', 'exit_code'
    ) | Sort-Object
    $expectedOriginKeys = @('backfill', 'diagnostic_failure', 'original', 'unknown')
    if ($null -eq $Payload -or $Payload -isnot [pscustomobject] -or
        $null -eq $Payload.origin_counts -or
        $Payload.origin_counts -isnot [pscustomobject]) {
        throw "daily_report_sync_dependency_invalid"
    }
    $actualKeys = @($Payload.PSObject.Properties.Name) | Sort-Object
    $originKeys = @($Payload.origin_counts.PSObject.Properties.Name) | Sort-Object
    $integerValues = @(
        $Payload.schema_version, $Payload.exit_code,
        $Payload.matched_file_count, $Payload.valid_report_count,
        $Payload.indexed_report_count, $Payload.unindexed_report_count,
        $Payload.orphan_index_rows, $Payload.observed_candidate_count,
        $Payload.indexed_candidate_count, $Payload.origin_counts.original,
        $Payload.origin_counts.backfill, $Payload.origin_counts.diagnostic_failure,
        $Payload.origin_counts.unknown
    )
    $hashValues = @(
        $Payload.original_index_sha256, $Payload.proposed_index_sha256,
        $Payload.scan_binding_sha256, $Payload.review_binding_sha256
    )
    if ((Compare-Object $actualKeys $expectedKeys).Count -ne 0 -or
        (Compare-Object $originKeys $expectedOriginKeys).Count -ne 0 -or
        @($integerValues | Where-Object { $_ -isnot [int] }).Count -ne 0 -or
        @($hashValues | Where-Object {
            $_ -isnot [string] -or $_ -notmatch '^[0-9a-f]{64}$'
        }).Count -ne 0 -or
        $Payload.operation -isnot [string] -or
        $Payload.apply_status -isnot [string] -or
        $Payload.write_performed -isnot [bool] -or
        $Payload.metadata_consistent -isnot [bool] -or
        $Payload.review_notes_preserved -isnot [bool] -or
        $Payload.repaired_metadata_mismatch -isnot [bool] -or
        $Payload.missing_dates -isnot [array] -or
        @($Payload.missing_dates | Where-Object {
            $_ -isnot [string] -or -not (Test-CanonicalDate -Value $_)
        }).Count -ne 0 -or
        $Payload.errors -isnot [array] -or
        $Payload.warnings -isnot [array] -or
        $Payload.schema_version -ne $Expected.SchemaVersion -or
        $Payload.operation -cne 'dry_run' -or
        $Payload.apply_status -cne 'not_attempted' -or
        $Payload.write_performed -ne $false -or
        $Payload.errors.Count -ne 0 -or
        $Payload.exit_code -ne 0 -or
        $Payload.repaired_metadata_mismatch -ne $false -or
        $Payload.original_index_sha256 -cne $Expected.OriginalIndexSha256 -or
        $Payload.proposed_index_sha256 -cne $Expected.ProposedIndexSha256 -or
        $Payload.scan_binding_sha256 -cne $Expected.ScanBindingSha256 -or
        $Payload.review_binding_sha256 -cne $Expected.ReviewBindingSha256 -or
        $Payload.matched_file_count -ne $Expected.MatchedFileCount -or
        $Payload.valid_report_count -ne $Expected.ValidReportCount -or
        $Payload.indexed_report_count -ne $Expected.IndexedReportCount -or
        $Payload.unindexed_report_count -ne $Expected.UnindexedReportCount -or
        (@($Payload.missing_dates) -join ',') -ne ($Expected.MissingDates -join ',') -or
        $Payload.orphan_index_rows -ne $Expected.OrphanIndexRows -or
        $Payload.observed_candidate_count -ne $Expected.ObservedCandidateCount -or
        $Payload.indexed_candidate_count -ne $Expected.IndexedCandidateCount -or
        $Payload.origin_counts.original -ne $Expected.OriginCounts.original -or
        $Payload.origin_counts.backfill -ne $Expected.OriginCounts.backfill -or
        $Payload.origin_counts.diagnostic_failure -ne $Expected.OriginCounts.diagnostic_failure -or
        $Payload.origin_counts.unknown -ne $Expected.OriginCounts.unknown -or
        $Payload.metadata_consistent -ne $Expected.MetadataConsistent -or
        $Payload.review_notes_preserved -ne $Expected.ReviewNotesPreserved) {
        throw "daily_report_sync_dependency_invalid"
    }
}

function Restore-SyncEntries {
    param([object[]]$Entries)
    try {
        $rollbackEntries = @($Entries | Where-Object { $_.Replaced })
        foreach ($entry in $rollbackEntries) {
            Assert-SyncRecoveryArtifact -Entry $entry
            Assert-SyncRollbackTarget -Entry $entry
        }
        foreach ($entry in @($rollbackEntries | Sort-Object Ordinal -Descending)) {
            if ($entry.OriginalExists) {
                Assert-SyncRecoveryArtifact -Entry $entry
                [byte[]]$backupBytes = [IO.File]::ReadAllBytes($entry.Backup)
                if ((Get-SyncBytesSha256 -Bytes $backupBytes) -ne $entry.OriginalSha256) {
                    throw "backup read verification failed"
                }
                Assert-SyncRecoveryArtifact -Entry $entry
                $rollbackTemp = $entry.Destination + '.rollback.' + [guid]::NewGuid().ToString('N')
                Write-SyncBytes -Path $rollbackTemp -Bytes $backupBytes
                if ((Get-SyncSha256 -Path $rollbackTemp) -ne $entry.OriginalSha256) {
                    throw "rollback temporary verification failed"
                }
                Assert-SyncRecoveryArtifact -Entry $entry
                Assert-SyncRollbackTarget -Entry $entry
                $displaced = $entry.Destination + '.displaced.' + [guid]::NewGuid().ToString('N')
                [IO.File]::Replace($rollbackTemp, $entry.Destination, $displaced, $true)
                Sync-ReportParentDirectory -Directory (Split-Path -Parent $entry.Destination)
                Assert-SyncRestoredTarget -Entry $entry
                if (-not (Test-Path -LiteralPath $displaced -PathType Leaf) -or
                    (Get-SyncSha256 -Path $displaced) -ne $entry.CandidateSha256) {
                    throw "displaced candidate verification failed"
                }
                [IO.File]::Delete($displaced)
                Sync-ReportParentDirectory -Directory (Split-Path -Parent $entry.Destination)
            }
            else {
                Assert-SyncRecoveryArtifact -Entry $entry
                Assert-SyncRollbackTarget -Entry $entry
                [IO.File]::Delete($entry.Destination)
                Sync-ReportParentDirectory -Directory (Split-Path -Parent $entry.Destination)
                Assert-SyncRestoredTarget -Entry $entry
            }
        }
    }
    catch {
        throw "daily_report_sync_rollback_failed"
    }
}

function Remove-SyncLeafArtifact {
    param([string]$Path)
    if ($Path -and (Test-Path -LiteralPath $Path -PathType Leaf)) {
        [IO.File]::Delete($Path)
    }
}

function Remove-SyncStageRoot {
    param([string]$StageRoot)
    if ($StageRoot -and (Test-Path -LiteralPath $StageRoot -PathType Container)) {
        $admission = $script:SyncStageAdmission
        if ($null -eq $admission -or -not ([IO.Path]::GetFullPath($StageRoot)).Equals(
                $admission.StageRoot, [StringComparison]::OrdinalIgnoreCase
            )) {
            if (@(Get-ChildItem -LiteralPath $StageRoot -Force).Count -ne 0) {
                throw "stage cleanup lacks frozen admission"
            }
            [IO.Directory]::Delete($StageRoot, $false)
            return
        }
        Assert-SyncStageAdmission -Admission $admission
        foreach ($path in @(
            $admission.StageRoot,
            $admission.StageReviewRoot,
            $admission.StageRoute
        )) {
            foreach ($child in @(Get-ChildItem -LiteralPath $path -Force)) {
                if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    throw "stage cleanup contains reparse content"
                }
            }
        }
        foreach ($child in @(Get-ChildItem -LiteralPath $admission.StageRoute -Force)) {
            if (-not (Test-Path -LiteralPath $child.FullName -PathType Leaf)) {
                throw "stage cleanup contains unexpected directory"
            }
        }
        [IO.Directory]::Delete($StageRoot, $true)
        $script:SyncStageAdmission = $null
    }
}

function Remove-SyncArtifacts {
    param([object[]]$Entries, [string]$StageRoot)
    try {
        Remove-SyncStageRoot -StageRoot $StageRoot
        foreach ($entry in $Entries) {
            Remove-SyncLeafArtifact -Path $entry.Temp
        }
        foreach ($entry in $Entries) {
            Remove-SyncLeafArtifact -Path $entry.Backup
            Remove-SyncLeafArtifact -Path $entry.Sentinel
        }
    }
    catch {
        throw "daily_report_sync_cleanup_failed"
    }
}

function Invoke-ReportApplyBatch {
    param(
        [object]$Context,
        [string[]]$Dates,
        [string]$Origin,
        [int]$Hours,
        [bool]$Force,
        [hashtable]$State
    )
    $entries = @()
    $stageRoot = $null
    $stageRouteHandle = [IntPtr]::Zero
    $script:SyncStageAdmission = $null
    $replaced = $false
    try {
        $preconditions = @{}
        foreach ($dateValue in $Dates) {
            $destination = Get-SyncDestinationPath -Context $Context -DateValue $dateValue
            $originalExists = Test-Path -LiteralPath $destination -PathType Leaf
            if ($originalExists -and -not $Force) {
                throw "daily_report_sync_quality_failed"
            }
            $parent = Get-Item -LiteralPath (Split-Path -Parent $destination) -Force
            if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "daily_report_sync_admission_invalid"
            }
            [byte[]]$originalBytes = if ($originalExists) {
                [IO.File]::ReadAllBytes($destination)
            }
            else {
                $null
            }
            $preconditions[$dateValue] = [pscustomobject]@{
                Exists = $originalExists
                Sha256 = if ($originalExists) {
                    Get-SyncBytesSha256 -Bytes $originalBytes
                }
                else {
                    $null
                }
                OriginalBytes = $originalBytes
                DestinationIdentity = if ($originalExists) {
                    Get-SyncPathIdentity -Path $destination
                }
                else {
                    $null
                }
                ParentIdentity = Get-SyncPathIdentity -Path $parent.FullName
                ParentCreationTimeUtc = $parent.CreationTimeUtc.Ticks
                ParentFullName = $parent.FullName
            }
        }
        $uvExecutable = Get-SyncExecutable -Name 'uv'
        $personalRagExecutable = Get-PersonalRagExecutable -VaultRoot $Context.VaultRoot
        $candidates = @()
        foreach ($dateValue in $Dates) {
            $summaryPath = Get-NewHorizonSummary -Context $Context `
                -UvExecutable $uvExecutable -DateValue $dateValue -Hours $Hours -State $State
            [byte[]]$candidateBytes = New-SyncReportBytes `
                -DateValue $dateValue -Origin $Origin -SummaryPath $summaryPath
            $candidates += [pscustomobject]@{
                DateValue = $dateValue
                Bytes = $candidateBytes
                Sha256 = ([BitConverter]::ToString(
                    ([Security.Cryptography.SHA256]::Create()).ComputeHash($candidateBytes)
                )).Replace('-', '').ToLowerInvariant()
            }
        }
        $systemTemp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
        if ($systemTemp.StartsWith('\\') -or $systemTemp.StartsWith('\\?\') -or
            $systemTemp.StartsWith('\\.\') -or
            $systemTemp -notmatch '^[A-Za-z]:\\' -or
            $systemTemp.Substring(2).Contains(':')) {
            throw "daily_report_sync_admission_invalid"
        }
        Assert-SyncPlainPathChain -Path $systemTemp
        if (@($systemTemp.Split('\')) -contains 'personal_memory') {
            throw "daily_report_sync_admission_invalid"
        }
        $stageRoot = Join-Path $systemTemp (
            'pkb-daily-sync-stage-' + [guid]::NewGuid().ToString('N')
        )
        [IO.Directory]::CreateDirectory($stageRoot) | Out-Null
        Assert-SyncPlainPathChain -Path $stageRoot
        $stageReviewRoot = Join-Path $stageRoot '05_Review'
        [IO.Directory]::CreateDirectory($stageReviewRoot) | Out-Null
        $stageRoute = Join-Path $stageReviewRoot $Context.DailyReviewName
        [IO.Directory]::CreateDirectory($stageRoute) | Out-Null
        $stageRouteHandle = Open-SyncStageRouteHandle -StageRoute $stageRoute
        $script:SyncStageAdmission = New-SyncStageAdmission `
            -StageRoot $stageRoot -StageReviewRoot $stageReviewRoot `
            -StageRoute $stageRoute -RouteHandle $stageRouteHandle
        foreach ($candidate in $candidates) {
            $stagePath = Join-Path $stageRoute (
                "{0} AI {1}.md" -f $candidate.DateValue, $Context.DailyReportName
            )
            $candidate | Add-Member -NotePropertyName StagePath `
                -NotePropertyValue $stagePath -Force
            try {
                Assert-SyncStageAdmission -Admission $script:SyncStageAdmission
                Write-SyncStageBytes -ParentHandle $stageRouteHandle `
                    -StagePath $stagePath -Bytes $candidate.Bytes
                Assert-SyncStageAdmission -Admission $script:SyncStageAdmission `
                    -CandidatePath $stagePath -CandidateSha256 $candidate.Sha256
            }
            catch {
                throw "daily_report_sync_atomic_write_failed"
            }
            $check = Invoke-PersonalRagProcess `
                -Executable $personalRagExecutable -Arguments @(
                'check-daily-report', '--report', $stagePath,
                '--candidate-root', $stageRoot, '--json'
            ) -VaultRoot $Context.VaultRoot
            $State.PublicDependencyCalls += [ordered]@{
                name = 'check_daily_report'
                ordinal = $State.PublicDependencyCalls.Count + 1
                outcome = if ($check.ExitCode -eq 0) { 'succeeded' } else { 'failed' }
            }
            if ($check.ExitCode -eq 1) { throw "daily_report_sync_quality_failed" }
            if ($check.ExitCode -ne 0) { throw "daily_report_sync_dependency_invalid" }
            $quality = ConvertFrom-SingleSyncJson -Output $check.Output
            if (@($quality.errors).Count -ne 0) { throw "daily_report_sync_quality_failed" }
            Assert-SyncStageAdmission -Admission $script:SyncStageAdmission `
                -CandidatePath $stagePath -CandidateSha256 $candidate.Sha256
            $State.CandidateValidationCount++
        }
        Close-SyncStageRouteHandle -Handle $stageRouteHandle
        $stageRouteHandle = [IntPtr]::Zero
        $ordinal = 0
        foreach ($candidate in $candidates) {
            $ordinal++
            $destination = Get-SyncDestinationPath -Context $Context `
                -DateValue $candidate.DateValue
            $expected = $preconditions[$candidate.DateValue]
            Assert-SyncDestinationPrecondition -Context $Context `
                -Destination $destination -Expected $expected
            $originalExists = $expected.Exists
            $originalSha256 = $expected.Sha256
            $token = [guid]::NewGuid().ToString('N')
            $temp = $destination + '.tmp.' + $token
            $backup = if ($originalExists) { $destination + '.bak.' + $token } else { $null }
            $sentinel = if ($originalExists) { $null } else { $destination + '.absent.' + $token }
            $entry = [pscustomobject]@{
                Ordinal = $ordinal
                Destination = $destination
                OriginalExists = $originalExists
                OriginalSha256 = $originalSha256
                OriginalBytes = $expected.OriginalBytes
                ParentIdentity = $expected.ParentIdentity
                ParentFullName = $expected.ParentFullName
                CandidateSha256 = $candidate.Sha256
                CandidateIdentity = $null
                BackupIdentity = $null
                SentinelIdentity = $null
                Replaced = $false
                Temp = $temp
                Backup = $backup
                Sentinel = $sentinel
            }
            $entries += $entry
            try {
                if (-not $originalExists) {
                    Write-SyncBytes -Path $sentinel -Bytes ([byte[]]@())
                    if ((Get-SyncSha256 -Path $sentinel) -ne (
                            Get-SyncBytesSha256 -Bytes ([byte[]]@())
                        )) {
                        throw "sentinel verification failed"
                    }
                    $entry.SentinelIdentity = Get-SyncPathIdentity -Path $sentinel
                }
                Write-SyncBytes -Path $temp -Bytes $candidate.Bytes
                if ((Get-SyncSha256 -Path $temp) -ne $candidate.Sha256) {
                    throw "temporary verification failed"
                }
                $entry.CandidateIdentity = Get-SyncPathIdentity -Path $temp
            }
            catch {
                throw "daily_report_sync_atomic_write_failed"
            }
            Assert-SyncDestinationPrecondition -Context $Context `
                -Destination $destination -Expected $expected
            try {
                if ($originalExists) {
                    [IO.File]::Replace($temp, $destination, $backup, $true)
                    $replaced = $true
                    $entry.Replaced = $true
                    Assert-SyncPlainPathChain -Path $backup
                    $entry.BackupIdentity = Get-SyncPathIdentity -Path $backup
                    if ((Get-SyncSha256 -Path $backup) -ne $originalSha256) {
                        throw "backup verification failed"
                    }
                }
                else {
                    [IO.File]::Move($temp, $destination)
                    $replaced = $true
                    $entry.Replaced = $true
                }
            }
            catch {
                throw "daily_report_sync_atomic_write_failed"
            }
            try {
                Sync-ReportParentDirectory -Directory (Split-Path -Parent $destination)
            }
            catch {
                throw "daily_report_sync_atomic_write_failed"
            }
            if ((Get-SyncSha256 -Path $destination) -ne $candidate.Sha256) {
                throw "daily_report_sync_atomic_write_failed"
            }
            $entry.CandidateIdentity = Get-SyncPathIdentity -Path $destination
        }
        $indexPath = Join-Path $Context.DestinationRoot ('AI ' + $Context.DailyReportName + [char]0x7d22 + [char]0x5f15 + '.md')
        if (-not (Test-Path -LiteralPath $indexPath -PathType Leaf)) {
            throw "daily_report_sync_dependency_invalid"
        }
        $task3InputSnapshot = Get-SyncTask3InputSnapshot `
            -Context $Context -IndexPath $indexPath
        $originalIndexSha256 = $task3InputSnapshot.index_sha256
        $task3Expected = Get-SyncTask3Expectation -Context $Context `
            -IndexPath $indexPath -OriginalIndexSha256 $originalIndexSha256
        Close-SyncHtmlNormalizer
        Assert-SyncTask3InputSnapshot -Context $Context -IndexPath $indexPath `
            -Expected $task3InputSnapshot
        $task3 = Invoke-PersonalRagProcess `
            -Executable $personalRagExecutable -Arguments @(
            'update-daily-index', '--dry-run', '--json'
        ) -VaultRoot $Context.VaultRoot
        $State.PublicDependencyCalls += [ordered]@{
            name = 'update_daily_index'
            ordinal = $State.PublicDependencyCalls.Count + 1
            outcome = if ($task3.ExitCode -eq 0) { 'succeeded' } else { 'failed' }
        }
        if ($task3.ExitCode -eq 1) { throw "daily_report_sync_quality_failed" }
        if ($task3.ExitCode -ne 0) { throw "daily_report_sync_dependency_invalid" }
        $task3Payload = ConvertFrom-SingleSyncJson -Output $task3.Output
        Test-SyncTask3Result -Payload $task3Payload -Expected $task3Expected
        Assert-SyncTask3InputSnapshot -Context $Context -IndexPath $indexPath `
            -Expected $task3InputSnapshot
        $State.ScanBindingSha256 = $task3Payload.scan_binding_sha256
        $State.WritePerformed = $true
        try {
            Remove-SyncArtifacts -Entries $entries -StageRoot $stageRoot
        }
        catch {
            throw "daily_report_sync_cleanup_failed"
        }
    }
    catch {
        $failureCode = $_.Exception.Message
        if ($stageRouteHandle -ne [IntPtr]::Zero) {
            Close-SyncStageRouteHandle -Handle $stageRouteHandle
            $stageRouteHandle = [IntPtr]::Zero
        }
        if ($replaced) {
            Restore-SyncEntries -Entries $entries
            $State.WritePerformed = $false
            $State.ScanBindingSha256 = $null
        }
        try {
            Remove-SyncArtifacts -Entries $entries -StageRoot $stageRoot
        }
        catch {
            if ($failureCode -ne 'daily_report_sync_rollback_failed') {
                $failureCode = 'daily_report_sync_cleanup_failed'
            }
        }
        throw $failureCode
    }
}

function Invoke-SyncMain {
    param([object[]]$RawArgs)
    Close-SyncHtmlNormalizer
    $script:SyncHtmlNormalizerLaunchCount = 0
    $script:SyncHtmlNormalizerRequestId = 0L
    $jsonRequested = @($RawArgs | Where-Object {
        ([string]$_).ToLowerInvariant() -eq '-json'
    }).Count -gt 0
    $mode = "dry_run"
    $state = @{
        RequestedDates = @()
        AdmittedDates = @()
        ReportOrigin = 'unknown'
        ScanBindingSha256 = $null
        CandidateValidationCount = 0
        PublicDependencyCalls = @()
        WritePerformed = $false
        Warnings = @()
    }
    try {
        $parsed = Read-SyncArguments -RawArgs $RawArgs
        $values = $parsed.Values
        $flags = $parsed.Flags
        if ($flags.ContainsKey('Apply')) { $mode = "apply" }
        if ($flags.ContainsKey('ValidateImpact')) { $mode = "validate_impact" }
        if (($flags.ContainsKey('DryRun') -and $flags.ContainsKey('Apply')) -or
            ($flags.ContainsKey('ValidateImpact') -and (
                $flags.ContainsKey('DryRun') -or $flags.ContainsKey('Apply') -or
                $flags.ContainsKey('Force')
            ))) {
            throw "daily_report_sync_invalid_arguments"
        }
        if ($mode -eq "validate_impact") {
            $required = @(
                'TraceStart', 'TraceEnd', 'ReviewRoot', 'Plan', 'Approval',
                'Receipt', 'ExpectedScanBinding'
            )
            if (-not (Test-SyncKeySet -Table $values -Allowed $required) -or
                @($required | Where-Object { -not $values.ContainsKey($_) }).Count -gt 0 -or
                -not (Test-SyncKeySet -Table $flags -Allowed @('ValidateImpact', 'Json')) -or
                -not (Test-CanonicalDate $values.TraceStart) -or
                -not (Test-CanonicalDate $values.TraceEnd) -or
                $values.TraceStart -gt $values.TraceEnd -or
                $values.ExpectedScanBinding -notmatch '^[0-9a-f]{64}$') {
                throw "daily_report_sync_invalid_arguments"
            }
            $context = Assert-ValidateImpactAdmission -Values $values
            Invoke-ValidateImpact -Context $context -Values $values -State $state
            $result = New-SyncResult -Operation "sync_horizon" -Mode "validate_impact" `
                -Status "validated" -ScanBindingSha256 $state.ScanBindingSha256 `
                -MetadataStatus "verified" -ImpactStatus "validated" `
                -PublicDependencyCalls $state.PublicDependencyCalls
            Write-SyncResult -Result $result -Json $jsonRequested
            return 0
        }
        $allowedFlags = if ($mode -eq 'apply') {
            @('Apply', 'Force', 'Json')
        } else { @('DryRun', 'Force', 'Json') }
        if (-not (Test-SyncKeySet -Table $values -Allowed @(
            'Hours', 'ReportDate', 'ReportOrigin'
        )) -or -not (Test-SyncKeySet -Table $flags -Allowed $allowedFlags)) {
            throw "daily_report_sync_invalid_arguments"
        }
        if (-not $values.ContainsKey('Hours') -or
            -not $values.ContainsKey('ReportDate')) {
            throw "daily_report_sync_invalid_arguments"
        }
        $hours = 0
        if (-not [int]::TryParse($values.Hours, [ref]$hours) -or $hours -le 0) {
            throw "daily_report_sync_invalid_arguments"
        }
        if (-not (Test-CanonicalDate $values.ReportDate)) {
            throw "daily_report_sync_invalid_arguments"
        }
        $origin = if ($values.ContainsKey('ReportOrigin')) {
            $values.ReportOrigin
        } else { "unknown" }
        if ($origin -notin @('original', 'backfill', 'diagnostic_failure', 'unknown')) {
            throw "daily_report_sync_invalid_arguments"
        }
        if ($values.ReportDate -in @('2026-07-28', '2026-07-29')) {
            throw "daily_report_sync_missing_date_prohibited"
        }
        if ($origin -eq 'original' -and
            $values.ReportDate -ge '2026-07-20' -and
            $values.ReportDate -le '2026-07-27') {
            throw "daily_report_sync_provenance_conflict"
        }
        $warnings = @()
        if (-not $values.ContainsKey('ReportOrigin')) {
            $warnings += New-SyncFinding -Code "daily_report_sync_unknown_origin" -Severity "warning"
        }
        $state.RequestedDates = @($values.ReportDate)
        $state.AdmittedDates = @($values.ReportDate)
        $state.ReportOrigin = $origin
        $state.Warnings = $warnings
        if ($mode -eq 'apply') {
            $context = Assert-ReportApplyAdmission -Dates @($values.ReportDate)
            Invoke-ReportApplyBatch -Context $context -Dates @($values.ReportDate) `
                -Origin $origin -Hours $hours -Force ($flags.ContainsKey('Force')) `
                -State $state
            $result = New-SyncResult -Operation "sync_horizon" -Mode "apply" `
                -Status "applied" -RequestedDates $state.RequestedDates `
                -AdmittedDates $state.AdmittedDates -ReportOrigin $state.ReportOrigin `
                -ScanBindingSha256 $state.ScanBindingSha256 `
                -CandidateValidationCount $state.CandidateValidationCount `
                -PublicDependencyCalls $state.PublicDependencyCalls `
                -WritePerformed $state.WritePerformed -Warnings $state.Warnings
            Write-SyncResult -Result $result -Json $jsonRequested
            return 0
        }
        $result = New-SyncResult -Operation "sync_horizon" -Mode "dry_run" `
            -Status "planned" -RequestedDates @($values.ReportDate) `
            -AdmittedDates @($values.ReportDate) -ReportOrigin $origin `
            -Warnings $warnings
        Write-SyncResult -Result $result -Json $jsonRequested
        return 0
    }
    catch {
        $knownCodes = @(
            "daily_report_sync_invalid_arguments",
            "daily_report_sync_admission_invalid",
            "daily_report_sync_missing_date_prohibited",
            "daily_report_sync_provenance_conflict",
            "daily_report_sync_quality_failed",
            "daily_report_sync_dependency_invalid",
            "daily_report_sync_concurrent_change",
            "daily_report_sync_atomic_write_failed",
            "daily_report_sync_cleanup_failed",
            "daily_report_sync_rollback_failed",
            "daily_report_sync_horizon_failed",
            "daily_report_sync_cli_failed"
        )
        $code = if ($_.Exception.Message -in $knownCodes) {
            $_.Exception.Message
        } else { "daily_report_sync_cli_failed" }
        $exitCode = if ($code -in @(
            "daily_report_sync_missing_date_prohibited",
            "daily_report_sync_provenance_conflict",
            "daily_report_sync_quality_failed",
            "daily_report_sync_concurrent_change",
            "daily_report_sync_atomic_write_failed",
            "daily_report_sync_cleanup_failed",
            "daily_report_sync_rollback_failed",
            "daily_report_sync_horizon_failed"
        )) { 1 } else { 2 }
        $result = New-SyncResult -Operation "sync_horizon" -Mode $mode `
            -Status "rejected" -RequestedDates $state.RequestedDates `
            -AdmittedDates $state.AdmittedDates -ReportOrigin $state.ReportOrigin `
            -ScanBindingSha256 $state.ScanBindingSha256 `
            -MetadataStatus "rejected" -ImpactStatus "rejected" `
            -CandidateValidationCount $state.CandidateValidationCount `
            -PublicDependencyCalls $state.PublicDependencyCalls `
            -WritePerformed $state.WritePerformed -Warnings $state.Warnings `
            -Errors @((New-SyncFinding -Code $code)) -ExitCode $exitCode
        Write-SyncResult -Result $result -Json $jsonRequested -ErrorCode $code
        return $exitCode
    }
    finally {
        Close-SyncHtmlNormalizer
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    exit (Invoke-SyncMain -RawArgs @($args))
}
