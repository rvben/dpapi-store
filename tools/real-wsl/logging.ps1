<#
.SYNOPSIS
Checks that no stored secret reaches the PowerShell logs.

.DESCRIPTION
Run from an elevated, 64-bit Windows PowerShell 5.1 window (not the
(x86) one), after run.ps1:

    powershell -NoProfile -ExecutionPolicy Bypass -File tools\real-wsl\logging.ps1 -FromRun <run.ps1 work folder>

It turns on script block logging, module logging (all modules) and
transcription by machine policy, then, in a throwaway distro, stores a
canary through the real bridge and runs a control script that holds a
second canary. Every channel must show the control canary (the channel
works), must show a trace of the bridge's own run (its C# class name or
its encoded bootstrap) from each bridge that handled the stored canary,
and must not show the stored canary. Those bridges (the set and the get)
each run alone in their own time window, with the enrollment before the
policy and the delete after it, so a trace is tied to its bridge by its
time; a channel without a trace in every window is INCONCLUSIVE, since a
clean result would not show those bridges were logged. Leave no other
dpapi-store tool running meanwhile: a window waits until no bridge runs. The previous policy is restored afterwards, also
when the run fails, including partway through setting it.

It runs elevated what this account could change without elevation: this
checkout's scripts, the binaries run.ps1 built and the throwaway
distro's registration under HKCU. Run it only on an account that runs
nothing you do not trust. It works in a new folder under %ProgramData%
that only Administrators and SYSTEM can open, and prints its path: the
results, the exported events and the transcripts stay there. It copies
the binaries and the Alpine archive run.ps1 left in its work folder into
that folder, so they cannot change from the copy on (the archive is
checked against its pinned SHA-256 there; the binaries have no reference
and are trusted as run.ps1 left them), and records the binaries' SHA-256
in the results. While the policy is in
force, PowerShell sessions started without elevation cannot write their
transcripts and say so. It holds the machine-wide driver lock from before it
reads the policy until it has restored it, so runs never overlap. Before
it changes the policy it copies it to
HKLM\SOFTWARE\dpapi-store-selftest-logging-recovery (writable only by
Administrators and SYSTEM, the same for every account) and removes that
key once restored; a run killed in between leaves it, and the next run
restores from it first. Exit code: 1 when a check failed, 2 when none
failed but one was inconclusive, else 0.
#>
param(
    [Parameter(Mandatory = $true)][string]$FromRun,
    [switch]$KeepDistro
)

. (Join-Path $PSScriptRoot 'common.ps1')
Assert-X64Machine

if (-not (Test-IsElevated)) { throw 'run this from an elevated window: it sets machine logging policy' }
if (-not (Test-NativeRegistryView)) { throw 'run this from 64-bit Windows PowerShell, not the (x86) one: a 32-bit process sees a different HKLM\SOFTWARE, where the recovery key lives' }
$FromRun = (Resolve-Path $FromRun).Path
$BinDir = Join-Path $FromRun 'bin'
$WorkDir = Join-Path $env:ProgramData ('dpapi-store-selftest-logging-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + "-$($script:RunId)")
New-AdminOnlyDirectory $WorkDir
Write-Host "working in $WorkDir (Administrators and SYSTEM only)"
$Transcripts = Join-Path $WorkDir 'transcripts'
New-Item -ItemType Directory -Path $Transcripts | Out-Null
$D = Get-TestDistroName 'log'
$PolicyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
$Recovery = 'HKLM:\SOFTWARE\dpapi-store-selftest-logging-recovery'
$header = @(
    '# dpapi-store PowerShell logging results',
    '',
    "- date: $(Get-Date -Format o)",
    "- binaries from: $BinDir"
)
$header = New-Object System.Collections.Generic.List[string] (, [string[]]$header)

function Set-LoggingPolicy {
    $sbl = Join-Path $PolicyKey 'ScriptBlockLogging'
    $ml = Join-Path $PolicyKey 'ModuleLogging'
    $mn = Join-Path $ml 'ModuleNames'
    $tr = Join-Path $PolicyKey 'Transcription'
    foreach ($k in @($sbl, $ml, $mn, $tr)) { New-Item -Force -Path $k | Out-Null }
    Set-ItemProperty -Path $sbl -Name EnableScriptBlockLogging -Value 1 -Type DWord
    Set-ItemProperty -Path $sbl -Name EnableScriptBlockInvocationLogging -Value 1 -Type DWord
    Set-ItemProperty -Path $ml -Name EnableModuleLogging -Value 1 -Type DWord
    Set-ItemProperty -Path $mn -Name '*' -Value '*' -Type String
    Set-ItemProperty -Path $tr -Name EnableTranscripting -Value 1 -Type DWord
    Set-ItemProperty -Path $tr -Name EnableInvocationHeader -Value 1 -Type DWord
    Set-ItemProperty -Path $tr -Name OutputDirectory -Value $Transcripts -Type String
}

# Writes the events (message and XML) of one channel to a file, UTF-8.
function Export-Events {
    param([hashtable]$Filter, [string]$Path)
    $events = @(Get-WinEvent -FilterHashtable $Filter -ErrorAction SilentlyContinue)
    $text = New-Object Text.StringBuilder
    foreach ($e in $events) {
        [void]$text.AppendLine($e.Message)
        [void]$text.AppendLine($e.ToXml())
    }
    [IO.File]::WriteAllText($Path, $text.ToString(), (New-Object Text.UTF8Encoding $false))
    return $events.Count
}

# Writes the bytes of $Files, one after another, to $Path.
function Write-Concatenated {
    param([object[]]$Files, [string]$Path)
    $all = New-Object IO.MemoryStream
    foreach ($f in $Files) {
        $bytes = [IO.File]::ReadAllBytes($f.FullName)
        $all.Write($bytes, 0, $bytes.Length)
    }
    [IO.File]::WriteAllBytes($Path, $all.ToArray())
}

# Waits until no bridge (a powershell.exe whose command line holds
# $Marker) is running, for at most 60 s.
function Wait-NoBridge {
    param([string]$Marker)
    $deadline = (Get-Date).AddSeconds(60)
    while (@(Find-Bridges -Processes @(Get-CimInstance Win32_Process) -Marker $Marker -RootId 0).Count -gt 0) {
        if ((Get-Date) -gt $deadline) { throw 'a dpapi-store bridge was still running after 60 s' }
        Start-Sleep -Milliseconds 200
    }
}

# Runs $Step, which launches one bridge, and returns the time window that
# holds the bridge's whole run: from when no other bridge was running
# until its own has exited too (a bridge can outlive its call while it
# flushes), so whatever a log records in the window is this bridge's.
function Invoke-BridgeWindow {
    param([scriptblock]$Step, [string]$Marker)
    Wait-NoBridge $Marker
    $from = Get-Date
    & $Step
    Wait-NoBridge $Marker
    $to = Get-Date
    # Keeps the next window from sharing a timestamp with this one.
    Start-Sleep -Seconds 1
    return @{ From = $from; To = $to }
}

Enter-DriverLock
$start = Get-Date
try {
    # Holding the lock: first undo a run that died with its test policy in
    # force, so that policy is never saved as the original.
    $recovered = Resolve-PolicyRecovery -Recovery $Recovery -Key $PolicyKey
    if ($recovered) { Add-Result 'interrupted earlier run' 'INFO' $recovered }
    # The store folder is removed elevated; it must not be followed out.
    $problem = Test-RemovalKeepsJunctionTargets (Join-Path $WorkDir 'removal-check')
    if ($problem) { throw "store removal is unsafe here: $problem" }
    Add-Result 'store removal does not follow junctions' 'PASS' ''
    if (-not (Test-Path (Join-Path $BinDir 'dpapi-store-test-helper'))) {
        throw "no selftest binaries in $BinDir; run run.ps1 first"
    }
    $ownBin = Join-Path $WorkDir 'bin'
    foreach ($line in (Copy-IntoAdminOnly -From $BinDir -To $ownBin -Names @('dpapi-store-test-helper', 'real_wsl', 'inside.sh'))) {
        $header.Add("- sha256 $line")
    }
    $sourceTar = Join-Path $FromRun 'alpine-minirootfs.tar.gz'
    if (Test-Path -LiteralPath $sourceTar) { [IO.File]::Copy($sourceTar, (Join-Path $WorkDir 'alpine-minirootfs.tar.gz')) }
    $tar = Get-Alpine $WorkDir
    New-TestDistro -Name $D -Dir (Join-Path $WorkDir "distros\$D") -Tar $tar -BinDir $ownBin
    # What the bridge's own run leaves in a channel that logged it: the
    # name of its C# class (script block text) or its encoded bootstrap
    # (the command line, in module logging context and transcript headers).
    $bridgeMarkers = @(
        @{ Name = 'class name'; Path = (Join-Path $WorkDir 'marker-class.txt'); Text = 'DpapiStoreBridge' },
        @{ Name = 'bootstrap'; Path = (Join-Path $WorkDir 'marker-bootstrap.txt'); Text = (Invoke-Selftest $D @('bridge-marker')) }
    )
    foreach ($m in $bridgeMarkers) {
        if (-not $m.Text) { throw "no bridge marker ($($m.Name))" }
        [IO.File]::WriteAllText($m.Path, $m.Text, (New-Object Text.UTF8Encoding $false))
    }

    # Before the policy: the enrollment's bridge handles no secret, and a
    # trace of it must not count for the canary's bridges.
    New-Enrollment $D 'logging' | Out-Null
    $storeCanary = Join-Path $WorkDir 'canary-store.txt'
    $controlCanary = Join-Path $WorkDir 'canary-control.txt'
    $script = Join-Path $WorkDir 'control.ps1'
    $record = '/root/logging.rec'
    $windows = [ordered]@{}

    # Saved before the try that restores: a failed save changed nothing and
    # must not set off a restore. A run killed from here on leaves the next
    # run what it needs.
    Save-PolicyRecovery -Recovery $Recovery -Key $PolicyKey
    try {
        # Inside the try: a failure partway through still restores the
        # changes already made.
        Set-LoggingPolicy
        $marker = @($bridgeMarkers | Where-Object { $_.Name -eq 'bootstrap' })[0].Text
        $windows['set'] = Invoke-BridgeWindow -Marker $marker -Step {
            if ((Invoke-Selftest $D @('canary-set', $record, (ConvertTo-MntPath $storeCanary))) -ne 'ok') {
                throw 'the store canary was not stored'
            }
        }
        $windows['get'] = Invoke-BridgeWindow -Marker $marker -Step {
            if ((Invoke-Selftest $D @('canary-get', $record, (ConvertTo-MntPath $storeCanary))) -ne 'ok') {
                throw 'the store canary did not read back'
            }
        }
        if ((Invoke-Selftest $D @('control-script', (ConvertTo-MntPath $script), (ConvertTo-MntPath $controlCanary))) -ne 'ok') {
            throw 'the control script was not written'
        }
        & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "the control script exited $LASTEXITCODE" }
        # Event delivery is asynchronous.
        Start-Sleep -Seconds 10
    } finally {
        $restored = Restore-LoggingPolicy -Recovery $Recovery -Key $PolicyKey
    }
    Add-Result 'logging policy restored' 'PASS' $restored
    try {
        if ((Invoke-Selftest $D @('canary-delete', $record)) -ne 'ok') { throw 'unexpected output' }
    } catch {
        Add-Result 'delete the store canary' 'FAIL' $_.Exception.Message
    }

    $channels = [ordered]@{
        'script block logging (4104)' = @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $start }
        'module logging (4103)'       = @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4103; StartTime = $start }
        'module logging (800)'        = @{ LogName = 'Windows PowerShell'; Id = 800; StartTime = $start }
    }
    # Per channel: the whole run (scanned for both canaries) and each
    # canary bridge's window (scanned for the bridge's trace).
    $files = [ordered]@{}
    $n = 0
    foreach ($name in $channels.Keys) {
        $path = Join-Path $WorkDir ("channel-$n.txt")
        $count = Export-Events -Filter $channels[$name] -Path $path
        $files[$name] = @{ Path = $path; Detail = "$count events"; Windows = [ordered]@{} }
        foreach ($w in $windows.Keys) {
            $filter = $channels[$name].Clone()
            $filter.StartTime = $windows[$w].From
            $filter.EndTime = $windows[$w].To
            $wpath = Join-Path $WorkDir ("channel-$n-$w.txt")
            Export-Events -Filter $filter -Path $wpath | Out-Null
            $files[$name].Windows[$w] = $wpath
        }
        $n++
    }
    $transcriptFiles = @(Get-ChildItem -Recurse -File $Transcripts)
    $tpath = Join-Path $WorkDir 'channel-transcripts.bin'
    Write-Concatenated -Files $transcriptFiles -Path $tpath
    $files['transcription'] = @{ Path = $tpath; Detail = "$($transcriptFiles.Count) transcripts"; Windows = [ordered]@{} }
    foreach ($w in $windows.Keys) {
        # A transcript is one process's, created when it starts.
        $within = @($transcriptFiles | Where-Object {
                $_.CreationTime -ge $windows[$w].From -and $_.CreationTime -le $windows[$w].To })
        $wpath = Join-Path $WorkDir "channel-transcripts-$w.bin"
        Write-Concatenated -Files $within -Path $wpath
        $files['transcription'].Windows[$w] = $wpath
    }

    # One scan per needle: file -> the encodings of the needle it holds.
    function Get-Scan {
        param([string]$NeedleFile, [string[]]$Paths)
        $found = @{}
        $mnt = @($Paths | ForEach-Object { ConvertTo-MntPath $_ })
        foreach ($line in (Get-SelftestLines $D (@('scan', (ConvertTo-MntPath $NeedleFile)) + $mnt))) {
            $parts = $line -split "`t"
            if ($parts.Count -eq 2) { $found[$parts[0]] = $parts[1] }
        }
        return $found
    }
    $whole = @($files.Values | ForEach-Object { $_.Path })
    $windowed = @($files.Values | ForEach-Object { $_.Windows.Values })
    $control = Get-Scan $controlCanary $whole
    $stored = Get-Scan $storeCanary $whole
    $marks = @($bridgeMarkers | ForEach-Object { @{ Name = $_.Name; Found = (Get-Scan $_.Path $windowed) } })
    foreach ($name in $files.Keys) {
        $key = ConvertTo-MntPath $files[$name].Path
        $c = $control[$key]
        $s = $stored[$key]
        $traces = New-Object System.Collections.Generic.List[string]
        $unseen = New-Object System.Collections.Generic.List[string]
        $missing = $false
        foreach ($w in $windows.Keys) {
            $wkey = ConvertTo-MntPath $files[$name].Windows[$w]
            $traces.Add("$w window: " + (@($marks | ForEach-Object { "$($_.Name): $($_.Found[$wkey])" }) -join ', '))
            if (@($marks | Where-Object { -not $_.Found[$wkey] }).Count -gt 0) { $missing = $true }
            if (@($marks | Where-Object { $_.Found[$wkey] -and $_.Found[$wkey] -ne 'none' }).Count -eq 0) { $unseen.Add($w) }
        }
        $b = $traces -join '; '
        if ($unseen.Count -gt 0) { $b += "; no trace in the $($unseen -join ', ') window" }
        $detail = "$($files[$name].Detail); control canary: $c; stored canary: $s; bridge trace ($b)"
        $verdict = Get-ChannelVerdict -Control $c -Stored $s -BridgeSeen ($unseen.Count -eq 0) -ScanMissing $missing
        Add-Result $name $verdict.Outcome "$($verdict.Why)$detail"
    }
} catch {
    Add-Result 'setup' 'FAIL' $_.Exception.Message
} finally {
    try {
        if (-not $KeepDistro) {
            try { Remove-TestDistro $D } catch { Add-Result "unregister $D" 'FAIL' $_.Exception.Message }
        }
        try { Remove-SelftestStore } catch { Add-Result 'remove the selftest store folder' 'FAIL' $_.Exception.Message }
        Write-Results -Path (Join-Path $WorkDir 'results.md') -Header $header.ToArray()
    } finally {
        Exit-DriverLock
    }
}

exit (Get-ExitCode)
