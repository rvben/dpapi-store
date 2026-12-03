# Shared by run.ps1 and logging.ps1 (Windows PowerShell 5.1). Throwaway
# distros are imported from a pinned Alpine minirootfs; the selftest
# binaries are static musl executables built in an existing distro.

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# wsl.exe writes its own messages as UTF-16 unless told otherwise.
$env:WSL_UTF8 = '1'

$script:AlpineUrl = 'https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.4-x86_64.tar.gz'
$script:AlpineSha256 = 'cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012'
$script:Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
# This run's own suffix for its tool name and distro names, so two runs
# never share a store folder or a distro. The store folder then holds only
# what this run wrote and is the only one it removes
# (DPAPI_STORE_SELFTEST_TOOL).
$script:RunId = [guid]::NewGuid().ToString('N').Substring(0, 16)
$script:Tool = "dpapi-store-selftest-$($script:RunId)"
$script:StoreDir = Join-Path $env:LOCALAPPDATA $script:Tool
if (Test-Path -LiteralPath $script:StoreDir) { throw "$($script:StoreDir) already exists; refusing to share it" }
$script:Helper = '/usr/local/bin/dpapi-store-test-helper'
# Distros this run registered; the only ones it unregisters.
$script:Imported = New-Object System.Collections.Generic.List[string]
$script:Results = New-Object System.Collections.Generic.List[object]
$script:DriverLock = $null

# One driver run at a time on this machine (run.ps1 and logging.ps1 alike):
# the runs change machine-wide state (PowerShell logging policy, WSL
# configuration), so a second run refuses to start instead of racing the
# first. The lock says nothing about a run that died: Windows destroys a
# named mutex with its last handle, so the next run usually finds a fresh
# one. What a dead run must hand on is kept durably instead (see
# Save-PolicyRecovery).
function Enter-DriverLock {
    $script:DriverLock = New-Object System.Threading.Mutex($false, 'Global\dpapi-store-selftest-driver')
    try {
        if (-not $script:DriverLock.WaitOne(0)) {
            $script:DriverLock.Dispose()
            $script:DriverLock = $null
            throw 'another dpapi-store selftest run is in progress on this machine; wait for it to finish'
        }
    } catch [System.Threading.AbandonedMutexException] {
        # Acquired: the previous holder exited while another handle kept
        # the mutex alive.
        $null = $_
    }
}

function Exit-DriverLock {
    if ($script:DriverLock) {
        $script:DriverLock.ReleaseMutex()
        $script:DriverLock.Dispose()
        $script:DriverLock = $null
    }
}

# The machine logging policy logging.ps1 changes is saved first under a
# recovery key: a copy of the policy key (Policy) when it existed, then a
# marker subkey written last (Existed or Absent) that says the save is
# whole. Both keys are passed as PowerShell paths (HKLM:\...); reg.exe gets
# them without the colon. The recovery key sits under HKLM\SOFTWARE, which
# only Administrators and SYSTEM can write, and is the same for every
# account, so neither an unelevated process nor another administrator's
# run can plant or miss it.
function ConvertTo-RegPath {
    param([string]$Path)
    return $Path -replace '^HKLM:', 'HKLM'
}

function Invoke-RegCopy {
    param([string]$From, [string]$To)
    $out = & reg.exe copy (ConvertTo-RegPath $From) (ConvertTo-RegPath $To) /s /f 2>&1
    if ($LASTEXITCODE -ne 0) { throw "reg copy $From $To failed: $out" }
}

# Saves the policy before it changes. Refuses when a recovery key is left
# over: Resolve-PolicyRecovery must have handled it first.
function Save-PolicyRecovery {
    param([string]$Recovery, [string]$Key)
    if (Test-Path -LiteralPath $Recovery) { throw "$Recovery already exists; an earlier run's recovery is pending" }
    New-Item -Force -Path $Recovery | Out-Null
    if (Test-Path -LiteralPath $Key) {
        Invoke-RegCopy -From $Key -To (Join-Path $Recovery 'Policy')
        New-Item -Path (Join-Path $Recovery 'Existed') | Out-Null
    } else {
        New-Item -Path (Join-Path $Recovery 'Absent') | Out-Null
    }
}

# Puts the policy back from the recovery key, then removes that key.
# Without a marker the save never finished, so the policy was never
# changed and is left alone. A failure keeps the recovery key for the next
# run. Returns what it did.
function Restore-LoggingPolicy {
    param([string]$Recovery, [string]$Key)
    if (Test-Path -LiteralPath (Join-Path $Recovery 'Existed')) {
        $copy = Join-Path $Recovery 'Policy'
        if (-not (Test-Path -LiteralPath $copy)) { throw "$Recovery is marked Existed but holds no Policy copy; restore the policy by hand" }
        if (Test-Path -LiteralPath $Key) { Remove-Item -LiteralPath $Key -Recurse -Force }
        Invoke-RegCopy -From $copy -To $Key
        $done = 'restored from the saved copy'
    } elseif (Test-Path -LiteralPath (Join-Path $Recovery 'Absent')) {
        if (Test-Path -LiteralPath $Key) { Remove-Item -LiteralPath $Key -Recurse -Force }
        $done = 'removed (there was no policy before)'
    } else {
        $done = 'left alone (the save had not finished, so it was never changed)'
    }
    # Markers first: a removal cut short then reads as "nothing to restore",
    # which is true once the policy is back.
    foreach ($m in @('Existed', 'Absent')) {
        $p = Join-Path $Recovery $m
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force }
    }
    Remove-Item -LiteralPath $Recovery -Recurse -Force
    return $done
}

# Restores the policy a run that died left in force. Returns what it did,
# or $null when there was nothing to recover.
function Resolve-PolicyRecovery {
    param([string]$Recovery, [string]$Key)
    if (-not (Test-Path -LiteralPath $Recovery)) { return $null }
    return 'an interrupted run left its recovery key; the logging policy was ' + (Restore-LoggingPolicy -Recovery $Recovery -Key $Key)
}

function Add-Result {
    param([string]$Item, [ValidateSet('PASS', 'FAIL', 'INCONCLUSIVE', 'INFO', 'SKIP')][string]$Outcome, [string]$Detail)
    $script:Results.Add([pscustomobject]@{ Item = $Item; Outcome = $Outcome; Detail = $Detail })
    Write-Host ('{0,-4}  {1}: {2}' -f $Outcome, $Item, $Detail)
}

# Runs one check; an exception records FAIL instead of ending the run.
function Invoke-Check {
    param([string]$Item, [scriptblock]$Body)
    try {
        & $Body
    } catch {
        Add-Result $Item 'FAIL' ("threw: " + $_.Exception.Message)
    }
}

function Write-Results {
    param([string]$Path, [string[]]$Header)
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($h in $Header) { $lines.Add($h) }
    $lines.Add('')
    $lines.Add('| item | outcome | detail |')
    $lines.Add('|------|---------|--------|')
    foreach ($r in $script:Results) {
        $detail = ($r.Detail -replace '\|', '\|') -replace "`r?`n", '<br>'
        $lines.Add(('| {0} | {1} | {2} |' -f $r.Item, $r.Outcome, $detail))
    }
    [IO.File]::WriteAllLines($Path, $lines.ToArray(), (New-Object Text.UTF8Encoding $false))
    Write-Host "results: $Path"
}

# Runs wsl.exe with the given arguments. Returns the exit code, the output
# lines (stdout and stderr together, for diagnostics) and the stdout lines
# alone (for answers: wsl.exe may warn on stderr first). Never throws on
# stderr.
function Invoke-WslRaw {
    param([string[]]$Arguments, [string]$InputText)
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        if ($PSBoundParameters.ContainsKey('InputText')) {
            $out = $InputText | & wsl.exe @Arguments 2>&1
        } else {
            $out = & wsl.exe @Arguments 2>&1
        }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $saved
    }
    $clean = { ("$_" -replace "`0", '').TrimEnd() }
    $lines = @($out | ForEach-Object $clean)
    $stdout = @($out | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] } | ForEach-Object $clean)
    return [pscustomobject]@{ Exit = $code; Lines = $lines; Stdout = $stdout; Text = ($lines -join "`n") }
}

# Runs a program inside a distro, without a shell in between.
function Invoke-InDistro {
    param([string]$Distro, [string[]]$Command, [string]$InputText)
    $arguments = @('-d', $Distro, '--exec') + $Command
    if ($PSBoundParameters.ContainsKey('InputText')) {
        return Invoke-WslRaw -Arguments $arguments -InputText $InputText
    }
    return Invoke-WslRaw -Arguments $arguments
}

# Runs a program inside a distro with this run's tool name in its
# environment.
function Get-ToolCommand {
    param([string[]]$Command)
    return @('/usr/bin/env', "DPAPI_STORE_SELFTEST_TOOL=$($script:Tool)") + $Command
}

function Get-SelftestCommand {
    param([string[]]$Step)
    return Get-ToolCommand (@($script:Helper, 'selftest') + $Step)
}

# One selftest step; returns its last output line, throws if the step
# itself failed (exit code not 0).
function Invoke-Selftest {
    param([string]$Distro, [string[]]$Step)
    $r = Invoke-InDistro $Distro (Get-SelftestCommand $Step)
    if ($r.Exit -ne 0) {
        throw "selftest $($Step -join ' ') in $Distro exited $($r.Exit): $($r.Text)"
    }
    $last = @($r.Lines | Where-Object { $_ -ne '' })
    if ($last.Count -eq 0) { return '' }
    return $last[$last.Count - 1]
}

function Get-SelftestLines {
    param([string]$Distro, [string[]]$Step)
    $r = Invoke-InDistro $Distro (Get-SelftestCommand $Step)
    if ($r.Exit -ne 0) {
        throw "selftest $($Step -join ' ') in $Distro exited $($r.Exit): $($r.Text)"
    }
    return $r.Lines
}

# A Windows path as the default automount (/mnt/<drive>) shows it.
function ConvertTo-MntPath {
    param([string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    if ($full -notmatch '^([A-Za-z]):\\(.*)$') { throw "not a drive path: $full" }
    return '/mnt/' + $Matches[1].ToLowerInvariant() + '/' + ($Matches[2] -replace '\\', '/')
}

# Throws when wsl.exe cannot list the distros: an unknown answer must not
# read as "not registered", which decides what this run owns.
function Test-DistroRegistered {
    param([string]$Name)
    $r = Invoke-WslRaw -Arguments @('--list', '--quiet')
    if ($r.Exit -ne 0) { throw "wsl --list failed ($($r.Exit)): $($r.Text)" }
    return [bool]($r.Lines | Where-Object { $_.Trim() -eq $Name })
}

function Get-Alpine {
    param([string]$Dir)
    $tar = Join-Path $Dir 'alpine-minirootfs.tar.gz'
    if (-not (Test-Path $tar)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri $script:AlpineUrl -OutFile $tar
    }
    $hash = (Get-FileHash -Algorithm SHA256 $tar).Hash.ToLowerInvariant()
    if ($hash -ne $script:AlpineSha256) {
        Remove-Item $tar
        throw "the Alpine minirootfs has SHA-256 $hash, expected $($script:AlpineSha256)"
    }
    return $tar
}

# A distro name of this run's own: dpapi-store-selftest-<role>-<run id>.
function Get-TestDistroName {
    param([string]$Role)
    return "dpapi-store-selftest-$Role-$($script:RunId)"
}

# Imports a throwaway distro and installs the selftest binaries into it.
# Refuses a name that is already registered, so it never replaces a
# distro it did not create. A successful import is recorded in Imported
# before anything else can fail. A failed import is recorded only when the
# name is registered anyway: the name carries this run's id, so no one
# else registered it.
function New-TestDistro {
    param([string]$Name, [string]$Dir, [string]$Tar, [string]$BinDir)
    if (-not $Name.EndsWith("-$($script:RunId)")) { throw "$Name is not a distro name of this run" }
    if (Test-DistroRegistered $Name) {
        throw "a distro named $Name is already registered; unregister it first (wsl --unregister $Name)"
    }
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $r = Invoke-WslRaw -Arguments @('--import', $Name, $Dir, $Tar, '--version', '2')
    if ($r.Exit -eq 0) {
        $script:Imported.Add($Name)
    } else {
        $registered = $false
        try { $registered = Test-DistroRegistered $Name } catch { $registered = $true }
        # An unknown answer counts as registered: unregistering a name only
        # this run uses is safe, leaving a half-made distro is not.
        if ($registered) { $script:Imported.Add($Name) }
        throw "wsl --import $Name failed: $($r.Text)"
    }
    $bin = ConvertTo-MntPath $BinDir
    $r = Invoke-InDistro $Name @('/bin/sh', "$bin/inside.sh", 'install', $bin)
    if ($r.Exit -ne 0) { throw "installing the selftest binaries into $Name failed: $($r.Text)" }
}

# Unregisters a distro this run imported; any other name is left alone.
function Remove-TestDistro {
    param([string]$Name)
    if (-not $script:Imported.Contains($Name)) { return }
    if (Test-DistroRegistered $Name) {
        $r = Invoke-WslRaw -Arguments @('--unregister', $Name)
        if ($r.Exit -ne 0) { throw "wsl --unregister $Name failed: $($r.Text)" }
    }
    [void]$script:Imported.Remove($Name)
}

# Writes /etc/wsl.conf in a distro (inside.sh wslconf <variant>) and
# terminates the distro so the next start reads it.
function Set-WslConf {
    param([string]$Distro, [string]$Variant)
    $r = Invoke-InDistro $Distro @('/usr/local/bin/inside.sh', 'wslconf', $Variant)
    if ($r.Exit -ne 0) { throw "wslconf $Variant in $Distro exited $($r.Exit): $($r.Text)" }
    Stop-TestDistro $Distro
}

function Stop-TestDistro {
    param([string]$Name)
    $r = Invoke-WslRaw -Arguments @('--terminate', $Name)
    if ($r.Exit -ne 0) { throw "wsl --terminate $Name failed: $($r.Text)" }
}

# A Windows path as wslpath in a distro gives it: exactly one absolute path
# on stdout, or a throw that shows everything wsl.exe printed.
function ConvertTo-WslPath {
    param([string[]]$Prefix, [string]$Path)
    $r = Invoke-WslRaw -Arguments ($Prefix + @('--exec', 'wslpath', '-u', $Path))
    $paths = @($r.Stdout | Where-Object { $_ -ne '' })
    if ($r.Exit -ne 0 -or $paths.Count -ne 1 -or -not $paths[0].StartsWith('/')) {
        throw "wslpath -u $Path exited $($r.Exit) without one absolute path: $($r.Text)"
    }
    return $paths[0]
}

# Builds the selftest binaries in an existing distro (the default one when
# $BuildDistro is empty) into $BinDir.
function Build-Selftest {
    param([string]$BuildDistro, [string]$BinDir)
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    $prefix = @()
    if ($BuildDistro) { $prefix = @('-d', $BuildDistro) }
    $repo = ConvertTo-WslPath $prefix $script:Repo
    $out = ConvertTo-WslPath $prefix $BinDir
    $build = Invoke-WslRaw -Arguments ($prefix + @('--exec', 'bash', ($repo + '/tools/real-wsl/build.sh'), $out))
    [IO.File]::WriteAllText((Join-Path $BinDir 'build.log'), $build.Text)
    if ($build.Exit -ne 0) { throw "the build failed; see $(Join-Path $BinDir 'build.log')" }
}

function Get-EntryPath {
    param([string]$EntryId)
    return Join-Path $script:StoreDir "credentials\$EntryId.dpapi"
}

# Enrolls a profile in a distro; returns the entry id.
function New-Enrollment {
    param([string]$Distro, [string]$ProfileName)
    $line = Invoke-Selftest $Distro @('enroll', $ProfileName, "/root/$ProfileName.rec")
    if ($line -notmatch '^enrolled ([0-9a-f]+) ') { throw "unexpected enroll output: $line" }
    return $Matches[1]
}

# True when this process sees the native registry. A 32-bit process on
# 64-bit Windows has HKLM\SOFTWARE redirected to WOW6432Node while
# HKLM\SOFTWARE\Policies is shared, so its recovery key would be invisible
# to a 64-bit run (and the reverse) while both change the same policy.
function Test-NativeRegistryView {
    param(
        [bool]$Is64BitOs = [Environment]::Is64BitOperatingSystem,
        [bool]$Is64BitProcess = [Environment]::Is64BitProcess
    )
    return $Is64BitProcess -or -not $Is64BitOs
}

# The throwaway distros are x86-64 Alpine running x86-64 musl binaries,
# and WSL runs distros in the machine's own architecture. The machine's
# architecture comes from the registry, which also answers truly in an
# emulated or 32-bit process.
function Assert-X64Machine {
    param(
        [string]$Machine = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
    )
    if ($Machine -ne 'AMD64') {
        throw "this check needs x64 Windows: its distros are x86-64 Alpine running x86-64 binaries, and this machine is $Machine"
    }
}

function Test-IsElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Removes this run's store folder (entries and temps it wrote). The name is
# this run's own and did not exist when the run started. The folder is
# writable without elevation, so it is removed with .NET Framework's
# Directory.Delete, which removes a junction or symbolic link (the folder
# itself included) without entering it; Remove-Item -Recurse in Windows
# PowerShell 5.1 can follow one, and in an elevated run would then delete
# whatever it points to.
function Remove-SelftestStore {
    if (Test-Path -LiteralPath $script:StoreDir) { Remove-TreeNoFollow $script:StoreDir }
}

function Remove-TreeNoFollow {
    param([string]$Path)
    [IO.Directory]::Delete($Path, $true)
}

# Checks Remove-TreeNoFollow on this machine: removes a folder holding a
# junction to $Dir\target and returns '' when the target's file survived,
# else what went wrong.
function Test-RemovalKeepsJunctionTargets {
    param([string]$Dir)
    $target = Join-Path $Dir 'target'
    $tree = Join-Path $Dir 'tree'
    New-Item -ItemType Directory -Path $target, $tree | Out-Null
    $keep = Join-Path $target 'keep'
    [IO.File]::WriteAllText($keep, 'keep')
    New-Item -ItemType Junction -Path (Join-Path $tree 'link') -Value $target | Out-Null
    Remove-TreeNoFollow $tree
    if (Test-Path -LiteralPath $tree) { return "$tree was not removed" }
    if (-not (Test-Path -LiteralPath $keep)) { return 'the removal deleted a file through the junction' }
    return ''
}

# The SIDs of BUILTIN\Administrators and LOCAL SYSTEM.
$script:AdminSid = 'S-1-5-32-544'
$script:SystemSid = 'S-1-5-18'

# Creates a folder only Administrators and SYSTEM can open, owned by
# Administrators, for what an elevated run executes or writes. The access
# list is set as the folder is made and inherits nothing. A folder that is
# already there is refused, also when it appears between the check and the
# creation (it then has another owner or access list, or holds files), so
# no unelevated process can have placed or read anything in it.
function New-AdminOnlyDirectory {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) { throw "$Path already exists; refusing to use it" }
    $sid = [Security.Principal.SecurityIdentifier]
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner((New-Object $sid $script:AdminSid))
    foreach ($who in @($script:AdminSid, $script:SystemSid)) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object $sid $who), 'FullControl', $inherit, 'None', 'Allow')))
    }
    [void][IO.Directory]::CreateDirectory($Path, $acl)
    $made = Get-Acl -LiteralPath $Path
    $problem = Get-AdminOnlyProblem -Owner $made.GetOwner($sid).Value -Protected $made.AreAccessRulesProtected `
        -Grantees @($made.GetAccessRules($true, $true, $sid) | ForEach-Object { $_.IdentityReference.Value }) `
        -EntryCount @(Get-ChildItem -Force -LiteralPath $Path).Count
    if ($problem) { throw "$Path is not admin-only: $problem" }
}

# Why a folder with this owner, access list and number of entries is not
# admin-only, or '' when it is. SIDs as strings.
function Get-AdminOnlyProblem {
    param([string]$Owner, [bool]$Protected, [string[]]$Grantees, [int]$EntryCount)
    if ($Owner -ne $script:AdminSid) { return "owned by $Owner" }
    if (-not $Protected) { return 'it inherits access rules' }
    foreach ($who in $Grantees) {
        if ($who -ne $script:AdminSid -and $who -ne $script:SystemSid) { return "it grants access to $who" }
    }
    if ($EntryCount -gt 0) { return "it already holds $EntryCount entries" }
    return ''
}

# The outcome of one logging channel. $Control and $Stored are the
# encodings of the control and the stored canary the scan found in it
# ('none' when absent, empty when the scan gave no answer); $BridgeSeen
# says whether every bridge that handled the stored canary left a trace of
# its own run, $ScanMissing whether a bridge marker scan gave no answer. Why leads the detail.
function Get-ChannelVerdict {
    param([string]$Control, [string]$Stored, [bool]$BridgeSeen, [bool]$ScanMissing)
    $v = { param($o, $w) [pscustomobject]@{ Outcome = $o; Why = $w } }
    if (-not $Control -or -not $Stored -or $ScanMissing) { return & $v 'FAIL' 'no scan result: ' }
    if ($Stored -ne 'none') { return & $v 'FAIL' 'the stored secret reached this channel: ' }
    if ($Control -eq 'none') {
        return & $v 'FAIL' 'the channel did not record the control, so a clean result proves nothing: '
    }
    if (-not $BridgeSeen) {
        return & $v 'INCONCLUSIVE' "the channel shows no trace of a bridge that handled the stored canary, so a clean result does not show it was logged: "
    }
    return & $v 'PASS' ''
}

# Copies the named files from $From into $To (an admin-only folder) and
# returns their SHA-256 sums, so an elevated run executes copies no
# unelevated process can change while it runs.
function Copy-IntoAdminOnly {
    param([string]$From, [string]$To, [string[]]$Names)
    New-Item -ItemType Directory -Path $To | Out-Null
    foreach ($n in $Names) {
        $target = Join-Path $To $n
        [IO.File]::Copy((Join-Path $From $n), $target)
        "$n $((Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLowerInvariant())"
    }
}

# The bridges among $Processes (Win32_Process records): powershell.exe
# processes whose command line holds $Marker. Owned is true only when
# process $RootId is among a bridge's ancestors; Chain is the ancestry
# walked (at most 16 steps, stopping at a cycle), for the log.
function Find-Bridges {
    param([object[]]$Processes, [string]$Marker, [int]$RootId)
    $parent = @{}
    foreach ($q in $Processes) { $parent[[int]$q.ProcessId] = [int]$q.ParentProcessId }
    foreach ($b in @($Processes | Where-Object { $_.Name -eq 'powershell.exe' -and $_.CommandLine -and $_.CommandLine.Contains($Marker) })) {
        $chain = New-Object System.Collections.Generic.List[int]
        $cur = [int]$b.ProcessId
        while ($parent.ContainsKey($cur) -and $chain.Count -lt 16 -and -not $chain.Contains($cur)) {
            $chain.Add($cur)
            $cur = $parent[$cur]
        }
        if (-not $chain.Contains($cur)) { $chain.Add($cur) }
        [pscustomobject]@{
            ProcessId = [int]$b.ProcessId
            Owned     = $chain.Contains($RootId) -and $RootId -ne [int]$b.ProcessId
            Chain     = $chain -join ' < '
        }
    }
}

# Exit code of a driver: 1 when a check failed, 2 when none failed but one
# was inconclusive, else 0.
function Get-ExitCode {
    if (@($script:Results | Where-Object { $_.Outcome -eq 'FAIL' }).Count -gt 0) { return 1 }
    if (@($script:Results | Where-Object { $_.Outcome -eq 'INCONCLUSIVE' }).Count -gt 0) { return 2 }
    return 0
}
