<#
.SYNOPSIS
Verifies the wsl-dpapi store on a real x64 Windows machine with WSL 2.

.DESCRIPTION
Run from a normal (not elevated) Windows PowerShell 5.1 window:

    powershell -NoProfile -ExecutionPolicy Bypass -File tools\real-wsl\run.ps1

It builds the selftest binaries in an existing distro (which needs Rust
and a C linker), imports two throwaway Alpine distros named
dpapi-store-selftest-a-<run id> and -b-<run id>, runs every check, writes results.md to the
work folder, and unregisters the two distros (only distros this run
imported; it refuses names that are already registered). Entries go to a
tool folder of this run's own, dpapi-store-selftest-<random> under the
local application data folder, which is removed at the end. Nothing else
is changed, except that -AllowShutdown runs `wsl --shutdown`, which stops
every running distro. The killed-bridge check kills only bridges started
below its own wsl.exe. One run.ps1 or logging.ps1 at a time: a second
one refuses to start while the first holds the machine-wide driver lock.

Exit code: 1 when a check failed, 2 when none failed but one was
inconclusive (its fault was never injected), else 0.

Afterwards, run logging.ps1 from an elevated window to check the
PowerShell logging channels.

.PARAMETER BuildDistro
The distro that builds the binaries. Default: the default distro.

.PARAMETER WorkDir
Where the binaries, logs and results go. Default:
dpapi-store-selftest\<date>-<time>-<run id> under the user profile.

.PARAMETER AllowShutdown
Use `wsl --shutdown` (stops every distro) for the restart check, instead
of terminating only the throwaway distro.

.PARAMETER AllowElevated
Run even when elevated (CI). The volume-root flush result then does not
describe a normal user.

.PARAMETER KeepDistros
Leave the throwaway distros registered, for inspection.

.PARAMETER KillRounds
How many rounds the kill-race and killed-bridge checks run. Default: 20.
#>
param(
    [string]$BuildDistro = '',
    [string]$WorkDir = '',
    [switch]$AllowShutdown,
    [switch]$AllowElevated,
    [switch]$KeepDistros,
    [int]$KillRounds = 20
)

. (Join-Path $PSScriptRoot 'common.ps1')
Assert-X64Machine

$A = Get-TestDistroName 'a'
$B = Get-TestDistroName 'b'
$elevated = Test-IsElevated
if ($elevated -and -not $AllowElevated) {
    throw 'run this from a normal (not elevated) window; the volume-root flush check must run as a standard user'
}

if (-not $WorkDir) {
    $WorkDir = Join-Path $env:USERPROFILE ('dpapi-store-selftest\' + (Get-Date -Format 'yyyyMMdd-HHmmss') + "-$($script:RunId)")
}
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path
$BinDir = Join-Path $WorkDir 'bin'
$Logs = Join-Path $WorkDir 'logs'
New-Item -ItemType Directory -Force -Path $Logs | Out-Null
$header = @(
    '# dpapi-store real-WSL results',
    '',
    "- date: $(Get-Date -Format o)",
    "- Windows: $([Environment]::OSVersion.VersionString), build $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild)",
    "- WSL: $(((Invoke-WslRaw -Arguments @('--version')).Lines | Select-Object -First 2) -join '; ')",
    "- elevated: $elevated; Administrators membership: $((whoami /groups /fo csv | Select-String 'S-1-5-32-544' | Select-Object -First 1) -replace '"', '')"
)

$commit = ''
try { $commit = (& git -C $script:Repo rev-parse --short HEAD 2>$null) } catch { }
if ($commit) { $header += "- commit: $commit" }

function Stop-AllOrOne {
    param([string]$Name)
    if ($AllowShutdown) {
        $r = Invoke-WslRaw -Arguments @('--shutdown')
        if ($r.Exit -ne 0) { throw "wsl --shutdown failed: $($r.Text)" }
        return 'wsl --shutdown'
    }
    Stop-TestDistro $Name
    return "wsl --terminate $Name"
}

Enter-DriverLock
try {
    Write-Host "building the selftest binaries into $BinDir"
    Build-Selftest -BuildDistro $BuildDistro -BinDir $BinDir
    $tar = Get-Alpine $WorkDir
    foreach ($d in @($A, $B)) {
        New-TestDistro -Name $d -Dir (Join-Path $WorkDir "distros\$d") -Tar $tar -BinDir $BinDir
    }

    Invoke-Check 'real_wsl suite' {
        $r = Invoke-InDistro $A (Get-ToolCommand @('/usr/local/bin/real_wsl', '--ignored', '--test-threads', '1', '--nocapture'))
        [IO.File]::WriteAllText((Join-Path $Logs 'real_wsl.log'), $r.Text)
        $notes = @($r.Lines | Where-Object { $_ -match '^(volume root flush|sequential|\d+-way parallel)' })
        $summary = @($r.Lines | Where-Object { $_ -match '^test result:' }) -join ' '
        if ($r.Exit -eq 0) {
            Add-Result 'real_wsl suite' 'PASS' (($summary, $notes) -join "`n")
        } else {
            Add-Result 'real_wsl suite' 'FAIL' "exit $($r.Exit), see logs\real_wsl.log. $summary"
        }
    }

    Invoke-Check 'volume root flush as this user, with a reader open' {
        $id = New-Enrollment $A 'flush'
        if ((Invoke-Selftest $A @('put', '/root/flush.rec', 'first')) -ne 'stored') { throw 'the first write was not stored' }
        $reader = [IO.File]::Open((Get-EntryPath $id), 'Open', 'Read', 'ReadWrite, Delete')
        try {
            $lines = Get-SelftestLines $A @('doctor')
            $overwrite = Invoke-Selftest $A @('put', '/root/flush.rec', 'second')
        } finally {
            $reader.Dispose()
        }
        [IO.File]::WriteAllLines((Join-Path $Logs 'doctor.log'), [string[]]$lines)
        $probe = @($lines | Where-Object { $_ -like 'probe *' }) -join ''
        if ($overwrite -ne 'stored') {
            Add-Result 'first write and overwrite return Stored' 'FAIL' "overwrite: $overwrite"
        } else {
            Add-Result 'first write and overwrite return Stored' 'PASS' 'with a reader holding the entry open'
        }
        if ($probe -match 'root_flush=true') {
            Add-Result 'volume root opens and flushes (standard user)' 'INFO' $probe
        } elseif ($probe -match 'root_flush=false') {
            Add-Result 'volume root opens and flushes (standard user)' 'INFO' "warning, not a failure: $probe"
        } else {
            Add-Result 'volume root opens and flushes (standard user)' 'FAIL' "no probe result: $($lines -join '; ')"
        }
        if ($probe -match 'posix_rename=true posix_delete=true') {
            Add-Result 'doctor reports POSIX rename and delete' 'PASS' $probe
        } else {
            Add-Result 'doctor reports POSIX rename and delete' 'FAIL' $probe
        }
    }

    Invoke-Check 'an entry survives a WSL restart' {
        New-Enrollment $A 'restart' | Out-Null
        Invoke-Selftest $A @('put', '/root/restart.rec', 'before') | Out-Null
        Invoke-Selftest $A @('put', '/root/restart.rec', 'overwritten') | Out-Null
        $how = Stop-AllOrOne $A
        $got = Invoke-Selftest $A @('get', '/root/restart.rec')
        if ($got -eq 'found overwritten') {
            Add-Result 'an entry survives a WSL restart' 'PASS' "after $how"
        } else {
            Add-Result 'an entry survives a WSL restart' 'FAIL' "after $how`: $got"
        }
    }

    Invoke-Check 'unreadable entry vs absent entry' {
        $id = New-Enrollment $A 'acl'
        Invoke-Selftest $A @('put', '/root/acl.rec', 'guarded') | Out-Null
        $path = Get-EntryPath $id
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        & icacls.exe $path /deny "*${sid}:(R)" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls /deny failed ($LASTEXITCODE)" }
        try {
            $denied = Invoke-Selftest $A @('get', '/root/acl.rec')
        } finally {
            & icacls.exe $path /remove:d "*$sid" | Out-Null
        }
        $deleted = Invoke-Selftest $A @('delete', '/root/acl.rec')
        $absent = Invoke-Selftest $A @('get', '/root/acl.rec')
        $detail = "denied read: $denied; then delete: $deleted; then get: $absent"
        if ($denied -eq 'error AccessDenied' -and $deleted -eq 'deleted' -and $absent -eq 'missing') {
            Add-Result 'unreadable entry vs absent entry' 'PASS' $detail
        } else {
            Add-Result 'unreadable entry vs absent entry' 'FAIL' $detail
        }
    }

    Invoke-Check 'a credentials folder that cannot be inspected is not missing' {
        $id = New-Enrollment $A 'hidden'
        Invoke-Selftest $A @('put', '/root/hidden.rec', 'hidden') | Out-Null
        $credentials = Split-Path (Get-EntryPath $id)
        $tool = Split-Path $credentials
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        & icacls.exe $tool /deny "*${sid}:(RD)" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls /deny failed ($LASTEXITCODE)" }
        try {
            & icacls.exe $credentials /deny "*${sid}:(F)" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls /deny failed ($LASTEXITCODE)" }
            $hidden = -not (Test-Path -LiteralPath $credentials -ErrorAction SilentlyContinue)
            $denied = Invoke-Selftest $A @('delete', '/root/hidden.rec')
        } finally {
            & icacls.exe $credentials /remove:d "*$sid" | Out-Null
            & icacls.exe $tool /remove:d "*$sid" | Out-Null
        }
        $after = Invoke-Selftest $A @('get', '/root/hidden.rec')
        Invoke-Selftest $A @('delete', '/root/hidden.rec') | Out-Null
        $detail = "folder hidden from this user: $hidden; delete: $denied; then get: $after"
        if ($hidden -and $denied -like 'error *' -and $after -eq 'found hidden') {
            Add-Result 'a credentials folder that cannot be inspected is not missing' 'PASS' $detail
        } else {
            Add-Result 'a credentials folder that cannot be inspected is not missing' 'FAIL' $detail
        }
    }

    Invoke-Check 'the bridge refuses an entry file copied to another entry' {
        $one = New-Enrollment $A 'swap-one'
        $two = New-Enrollment $A 'swap-two'
        Invoke-Selftest $A @('put', '/root/swap-one.rec', 'one') | Out-Null
        Invoke-Selftest $A @('put', '/root/swap-two.rec', 'two') | Out-Null
        $intact = Invoke-Selftest $A @('raw-get', '/root/swap-two.rec')
        Copy-Item -LiteralPath (Get-EntryPath $one) -Destination (Get-EntryPath $two) -Force
        $raw = Invoke-Selftest $A @('raw-get', '/root/swap-two.rec')
        $stored = Invoke-Selftest $A @('get', '/root/swap-two.rec')
        foreach ($rec in @('/root/swap-one.rec', '/root/swap-two.rec')) {
            Invoke-Selftest $A @('delete', $rec) | Out-Null
        }
        $detail = "intact: $intact; swapped, from the bridge: $raw; through the store: $stored"
        if ($intact -eq 'found' -and $raw -eq 'error Corrupt' -and $stored -eq 'error Corrupt') {
            Add-Result 'the bridge refuses an entry file copied to another entry' 'PASS' $detail
        } else {
            Add-Result 'the bridge refuses an entry file copied to another entry' 'FAIL' $detail
        }
    }

    Invoke-Check 'replace and delete under an open reader' {
        $id = New-Enrollment $A 'reader'
        Invoke-Selftest $A @('put', '/root/reader.rec', 'old') | Out-Null
        $reader = [IO.File]::Open((Get-EntryPath $id), 'Open', 'Read', 'ReadWrite, Delete')
        try {
            $steps = @(
                (Invoke-Selftest $A @('put', '/root/reader.rec', 'new')),
                (Invoke-Selftest $A @('get', '/root/reader.rec')),
                (Invoke-Selftest $A @('delete', '/root/reader.rec')),
                (Invoke-Selftest $A @('get', '/root/reader.rec'))
            )
        } finally {
            $reader.Dispose()
        }
        $detail = "put, get, delete, get: $($steps -join ', ')"
        if (($steps -join '|') -eq 'stored|found new|deleted|missing') {
            Add-Result 'replace and delete under an open reader' 'PASS' $detail
        } else {
            Add-Result 'replace and delete under an open reader' 'FAIL' $detail
        }

        # Informational: a reader that does not share delete access.
        Invoke-Selftest $A @('put', '/root/reader.rec', 'old') | Out-Null
        $strict = [IO.File]::Open((Get-EntryPath $id), 'Open', 'Read', 'Read')
        try {
            $put = Invoke-Selftest $A @('put', '/root/reader.rec', 'new')
        } finally {
            $strict.Dispose()
        }
        $after = Invoke-Selftest $A @('get', '/root/reader.rec')
        Add-Result 'write under a reader that does not share delete' 'INFO' "put: $put; get afterwards: $after"
        Invoke-Selftest $A @('delete', '/root/reader.rec') | Out-Null
    }

    Invoke-Check 'a killed Linux caller racing a second caller' {
        New-Enrollment $A 'race' | Out-Null
        $lines = Get-SelftestLines $A @('kill-race', '/root/race.rec', "$KillRounds")
        [IO.File]::WriteAllLines((Join-Path $Logs 'kill-race.log'), [string[]]$lines)
        $last = @($lines | Where-Object { $_ -like 'ok *' }) -join ''
        if ($last -match '^ok victim (\d+) racer (\d+)$') {
            $detail = "$last over $KillRounds rounds; every round left one whole value"
            # Both callers hold the Linux entry lock, so the racer sees
            # Changed (a victim round) only when the killed caller's orphaned
            # bridge wrote between the racer's read and its write: each
            # victim round is a race that ran. Without one, the rounds show
            # only that sequential writes work.
            if ([int]$Matches[1] -eq 0) {
                Add-Result 'a killed Linux caller racing a second caller' 'INCONCLUSIVE' "no round had the killed caller's bridge write while the second caller was in flight, so the race did not run (see logs\kill-race.log; raise -KillRounds): $detail"
            } else {
                Add-Result 'a killed Linux caller racing a second caller' 'PASS' $detail
            }
        } else {
            Add-Result 'a killed Linux caller racing a second caller' 'FAIL' ($lines -join '; ')
        }
    }

    Invoke-Check 'a bridge killed mid-write' {
        $id = New-Enrollment $A 'killed'
        Invoke-Selftest $A @('put', '/root/killed.rec', 'base') | Out-Null
        # The whole encoded bootstrap, which every bridge's command line holds.
        $marker = Invoke-Selftest $A @('bridge-marker')
        $previous = 'base'
        $dir = Split-Path (Get-EntryPath $id)
        $landed = 0; $kept = 0; $killed = 0; $midWrite = 0
        $log = New-Object System.Collections.Generic.List[string]
        for ($i = 0; $i -lt $KillRounds; $i++) {
            $before = @([IO.Directory]::GetFiles($dir, "$id.*.tmp"))
            $p = Start-Process wsl.exe -PassThru -WindowStyle Hidden -ArgumentList (
                @('-d', $A, '--exec') + (Get-SelftestCommand @('put', '/root/killed.rec', "kill-$i")))
            # Only a bridge below the wsl.exe this round started is this
            # writer's; any other match (a concurrent dpapi-store call) is
            # logged with its ancestry and left alone.
            $mine = @()
            $alone = @{}
            $found = [Diagnostics.Stopwatch]::StartNew()
            while ($mine.Count -eq 0 -and -not $p.HasExited -and $found.ElapsedMilliseconds -lt 30000) {
                foreach ($b in (Find-Bridges -Processes @(Get-CimInstance Win32_Process) -Marker $marker -RootId $p.Id)) {
                    if (-not $b.Owned) {
                        if (-not $alone.ContainsKey($b.ProcessId)) {
                            $alone[$b.ProcessId] = $true
                            $log.Add("round $i`: left bridge $($b.ProcessId) alone, not below wsl.exe $($p.Id) (ancestry $($b.Chain))")
                        }
                        continue
                    }
                    $proc = Get-Process -Id $b.ProcessId -ErrorAction SilentlyContinue
                    if ($proc) { $mine += $proc }
                }
            }
            # The write runs from staging the temp to renaming it over the
            # entry: kill the moment a new temp appears. A temp still there
            # afterwards shows the kill landed inside that window.
            $staged = [Diagnostics.Stopwatch]::StartNew()
            $seen = $false
            while (-not $seen -and $staged.ElapsedMilliseconds -lt 10000 -and @($mine | Where-Object { -not $_.HasExited }).Count -gt 0) {
                $seen = @([IO.Directory]::GetFiles($dir, "$id.*.tmp") | Where-Object { $before -notcontains $_ }).Count -gt 0
            }
            $roundKills = 0
            foreach ($proc in $mine) {
                # A bridge that finished before the kill wrote the whole value.
                if ($proc.HasExited) { continue }
                try {
                    $proc.Kill()
                } catch {
                    $log.Add("round $i`: could not kill bridge $($proc.Id): $($_.Exception.Message)")
                    continue
                }
                if ($proc.WaitForExit(5000)) {
                    $roundKills++
                } else {
                    $log.Add("round $i`: bridge $($proc.Id) still running 5 s after the kill")
                }
            }
            $killed += $roundKills
            if (-not $p.WaitForExit(60000)) {
                $p.Kill()
                throw "round $i`: the writer's wsl.exe $($p.Id) did not exit within 60 s"
            }
            $left = @([IO.Directory]::GetFiles($dir, "$id.*.tmp") | Where-Object { $before -notcontains $_ })
            $hit = $roundKills -gt 0 -and $left.Count -gt 0
            $got = Invoke-Selftest $A @('get', '/root/killed.rec')
            $log.Add("round $i`: killed $roundKills bridge(s), temp seen: $seen, temp left: $($left.Count); entry $got")
            if ($hit) {
                # Killed before the rename: the old value must stand.
                $midWrite++
                if ($got -ne "found $previous") { throw "round $i was killed before its rename but left the entry $got (expected $previous)" }
                $kept++
            }
            elseif ($got -eq "found kill-$i") { $landed++; $previous = "kill-$i" }
            elseif ($got -eq "found $previous") { $kept++ }
            else { throw "round $i left the entry $got (expected kill-$i or $previous)" }
        }
        [IO.File]::WriteAllLines((Join-Path $Logs 'killed-bridge.log'), $log.ToArray())
        $detail = "$KillRounds rounds, $killed bridges killed, $midWrite between staging and rename: $landed new values, $kept old values, never a partial one"
        if ($midWrite -eq 0) {
            Add-Result 'a bridge killed mid-write' 'INCONCLUSIVE' "no kill landed between a bridge's staging and its rename, so an interrupted write was not exercised (see logs\killed-bridge.log; raise -KillRounds): $detail"
        } else {
            Add-Result 'a bridge killed mid-write' 'PASS' $detail
        }

        $temps = @(Get-ChildItem $dir -Filter "$id.*.tmp")
        Add-Result 'temps left by killed bridges' 'INFO' "$($temps.Count)"
        $planted = Join-Path $dir "$id.0123456789abcdef.tmp"
        [IO.File]::WriteAllText($planted, 'stale')
        $old = (Get-Date).ToUniversalTime().AddMinutes(-11)
        foreach ($t in @(Get-ChildItem $dir -Filter "$id.*.tmp")) { $t.LastWriteTimeUtc = $old }
        $fresh = Join-Path $dir "$id.fedcba9876543210.tmp"
        [IO.File]::WriteAllText($fresh, 'fresh')
        Invoke-Selftest $A @('put', '/root/killed.rec', 'after-stale') | Out-Null
        $left = @(Get-ChildItem $dir -Filter "$id.*.tmp" | ForEach-Object { $_.Name })
        Remove-Item -Force -ErrorAction SilentlyContinue $fresh
        if ($left.Count -eq 1 -and $left[0] -eq (Split-Path $fresh -Leaf)) {
            Add-Result 'a later write removes stale temps only' 'PASS' 'temps older than 10 minutes removed, a fresh one kept'
        } else {
            Add-Result 'a later write removes stale temps only' 'FAIL' "left: $($left -join ', ')"
        }
    }

    Invoke-Check 'two distros with the same fields' {
        $idA = New-Enrollment $A 'shared'
        $idB = New-Enrollment $B 'shared'
        Invoke-Selftest $A @('put', '/root/shared.rec', 'from-a') | Out-Null
        Invoke-Selftest $B @('put', '/root/shared.rec', 'from-b') | Out-Null
        $gotA = Invoke-Selftest $A @('get', '/root/shared.rec')
        $gotB = Invoke-Selftest $B @('get', '/root/shared.rec')
        $detail = "entries $idA / $idB; A reads $gotA, B reads $gotB"
        if ($idA -ne $idB -and $gotA -eq 'found from-a' -and $gotB -eq 'found from-b') {
            Add-Result 'two distros with the same fields' 'PASS' $detail
        } else {
            Add-Result 'two distros with the same fields' 'FAIL' $detail
        }
    }

    Invoke-Check 'an enrollment record copied to another distro' {
        New-Enrollment $A 'copied' | Out-Null
        Invoke-Selftest $A @('put', '/root/copied.rec', 'original') | Out-Null
        $hex = (Invoke-InDistro $A @('cat', '/root/copied.rec')).Text
        $w = Invoke-InDistro $B @('/bin/sh', '-c', 'cat > /root/copied.rec') -InputText $hex
        if ($w.Exit -ne 0) { throw "cannot copy the record: $($w.Text)" }
        $got = Invoke-Selftest $B @('get', '/root/copied.rec')
        $outcome = 'FAIL'
        if ($got -eq 'error WrongEnvironment') { $outcome = 'PASS' }
        Add-Result 'an enrollment record copied to another distro' $outcome "get in $B`: $got"
    }

    Invoke-Check 'a distro re-imported under the same name' {
        New-Enrollment $B 'reimport' | Out-Null
        Invoke-Selftest $B @('put', '/root/reimport.rec', 'original') | Out-Null
        $hex = (Invoke-InDistro $B @('cat', '/root/reimport.rec')).Text
        Remove-TestDistro $B
        New-TestDistro -Name $B -Dir (Join-Path $WorkDir "distros\$B") -Tar $tar -BinDir $BinDir
        $w = Invoke-InDistro $B @('/bin/sh', '-c', 'cat > /root/reimport.rec') -InputText $hex
        if ($w.Exit -ne 0) { throw "cannot restore the record: $($w.Text)" }
        $got = Invoke-Selftest $B @('get', '/root/reimport.rec')
        $outcome = 'FAIL'
        if ($got -eq 'error WrongEnvironment') { $outcome = 'PASS' }
        Add-Result 'a distro re-imported under the same name' $outcome "get with the old record: $got"
    }

    Invoke-Check 'interop disabled' {
        # Whether interop is off shows in a launch of a known Windows
        # program, not in binfmt_misc (on WSL 2 the handler can stay
        # registered while the session has no interop): it must run before
        # the change and fail after it, or a read failure proves nothing.
        # The same record must read before the change, and after it fail
        # for the one reason interop explains: the bridge did not start.
        $probe = @((ConvertTo-MntPath (Join-Path $env:SystemRoot 'System32\whoami.exe')))
        New-Enrollment $A 'interop' | Out-Null
        if ((Invoke-Selftest $A @('put', '/root/interop.rec', 'reachable')) -ne 'stored') { throw 'the control write was not stored' }
        $gotBefore = Invoke-Selftest $A @('get', '/root/interop.rec')
        $before = (Invoke-InDistro $A $probe).Exit
        try {
            Set-WslConf $A 'interop-off'
            $after = (Invoke-InDistro $A $probe).Exit
            $doctor = Get-SelftestLines $A @('doctor')
            $got = Invoke-Selftest $A @('get', '/root/interop.rec')
        } finally {
            Set-WslConf $A 'none'
        }
        $interop = @($doctor | Where-Object { $_ -like 'interop_disabled *' }) -join ''
        $detail = "whoami.exe exit before: $before, after: $after; get before: $gotBefore, after: $got; doctor (informational): $interop"
        if ($before -ne 0 -or $gotBefore -ne 'found reachable') {
            Add-Result 'interop disabled' 'FAIL' "the controls did not work with interop on, so a failure after proves nothing: $detail"
        } elseif ($after -eq 0) {
            Add-Result 'interop disabled' 'FAIL' "interop-off did not take effect: $detail"
        } elseif ($got -eq 'error BridgeLaunch') {
            Add-Result 'interop disabled' 'PASS' $detail
        } else {
            Add-Result 'interop disabled' 'FAIL' $detail
        }
    }

    Invoke-Check 'custom automount root without the Windows PATH' {
        try {
            Set-WslConf $A 'automount'
            $doctor = Get-SelftestLines $A @('doctor')
            New-Enrollment $A 'automount' | Out-Null
            $steps = @(
                (Invoke-Selftest $A @('put', '/root/automount.rec', 'mounted')),
                (Invoke-Selftest $A @('get', '/root/automount.rec')),
                (Invoke-Selftest $A @('delete', '/root/automount.rec'))
            )
        } finally {
            Set-WslConf $A 'none'
        }
        $ps =@($doctor | Where-Object { $_ -like 'powershell *' }) -join ''
        $detail = "$ps; put, get, delete: $($steps -join ', ')"
        if ($ps -like 'powershell /win/c/*' -and ($steps -join '|') -eq 'stored|found mounted|deleted') {
            Add-Result 'custom automount root without the Windows PATH' 'PASS' $detail
        } else {
            Add-Result 'custom automount root without the Windows PATH' 'FAIL' $detail
        }
    }

    Invoke-Check 'an automount root edit before the distro restarts' {
        # wsl.conf names /win/ while the running distro keeps C: under /mnt/
        # until it restarts: the default PowerShell follows the mount. A
        # sleeping process keeps the distro running between the calls, and
        # PowerShell still under /mnt/ afterwards proves it did.
        $keeper = Start-Process wsl.exe -PassThru -WindowStyle Hidden -ArgumentList @('-d', $A, '--exec', 'sleep', '600')
        try {
            $r = Invoke-InDistro $A @('/usr/local/bin/inside.sh', 'wslconf', 'automount')
            if ($r.Exit -ne 0) { throw "wslconf automount in $A exited $($r.Exit): $($r.Text)" }
            $doctor = Get-SelftestLines $A @('doctor')
            New-Enrollment $A 'pending' | Out-Null
            $steps = @(
                (Invoke-Selftest $A @('put', '/root/pending.rec', 'pending')),
                (Invoke-Selftest $A @('get', '/root/pending.rec')),
                (Invoke-Selftest $A @('delete', '/root/pending.rec'))
            )
            $stillMounted = (Invoke-InDistro $A @('/bin/sh', '-c', 'test -f /mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe')).Exit
        } finally {
            Set-WslConf $A 'none'
            if (-not $keeper.HasExited) { $keeper.Kill() }
        }
        $ps = @($doctor | Where-Object { $_ -like 'powershell *' }) -join ''
        $detail = "$ps; put, get, delete: $($steps -join ', '); PowerShell still under /mnt/c afterwards: $($stillMounted -eq 0)"
        if ($stillMounted -ne 0) {
            Add-Result 'an automount root edit before the distro restarts' 'INCONCLUSIVE' "the distro restarted during the check: $detail"
        } elseif ($ps -like 'powershell /mnt/c/*' -and ($steps -join '|') -eq 'stored|found pending|deleted') {
            Add-Result 'an automount root edit before the distro restarts' 'PASS' $detail
        } else {
            Add-Result 'an automount root edit before the distro restarts' 'FAIL' $detail
        }
    }

    Invoke-Check 'the distro disk image holds no stored secret' {
        $storeCanary = Join-Path $WorkDir 'canary-store.txt'
        $plainCanary = Join-Path $WorkDir 'canary-plain.txt'
        New-Enrollment $A 'disk' | Out-Null
        if ((Invoke-Selftest $A @('canary', '/root/disk.rec', (ConvertTo-MntPath $storeCanary))) -ne 'ok') { throw 'the store canary failed' }
        if ((Invoke-Selftest $A @('plant', '/root/plaintext-canary', (ConvertTo-MntPath $plainCanary))) -ne 'ok') { throw 'the plaintext canary failed' }
        Invoke-InDistro $A @('/usr/local/bin/inside.sh', 'sync') | Out-Null
        Stop-TestDistro $A
        $vhdx = ConvertTo-MntPath (Join-Path $WorkDir "distros\$A\ext4.vhdx")
        $scan = $null
        for ($try = 0; $try -lt 5 -and -not $scan; $try++) {
            try {
                $scan = @{
                    store = Invoke-Selftest $B @('scan', (ConvertTo-MntPath $storeCanary), $vhdx)
                    plain = Invoke-Selftest $B @('scan', (ConvertTo-MntPath $plainCanary), $vhdx)
                }
            } catch {
                if ($try -eq 4) { throw }
                Start-Sleep -Seconds 5
            }
        }
        $storeHit = ($scan.store -split "`t")[1]
        $plainHit = ($scan.plain -split "`t")[1]
        $detail = "store canary: $storeHit; plaintext control: $plainHit"
        if ($storeHit -eq 'none' -and $plainHit -and $plainHit -ne 'none') {
            Add-Result 'the distro disk image holds no stored secret' 'PASS' $detail
        } else {
            Add-Result 'the distro disk image holds no stored secret' 'FAIL' $detail
        }
    }

    Add-Result 'an empty or relative store root' 'SKIP' 'needs an injected root; covered by the native suite (a missing store root is Unavailable)'
    Add-Result 'doctor on a volume without POSIX delete' 'SKIP' 'no such volume in this run'
    Add-Result 'power loss' 'SKIP' 'out of reach; the write-through flags are asserted on the generated script'
} catch {
    Add-Result 'setup' 'FAIL' $_.Exception.Message
} finally {
    try {
        if (-not $KeepDistros) {
            foreach ($d in @($A, $B)) {
                try { Remove-TestDistro $d } catch { Add-Result "unregister $d" 'FAIL' $_.Exception.Message }
            }
        }
        try { Remove-SelftestStore } catch { Add-Result 'remove the selftest store folder' 'FAIL' $_.Exception.Message }
        Write-Results -Path (Join-Path $WorkDir 'results.md') -Header $header
    } finally {
        Exit-DriverLock
    }
}

exit (Get-ExitCode)
