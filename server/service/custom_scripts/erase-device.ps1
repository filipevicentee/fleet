# CUSTOM: erase. Built into our Fleet server (server/service/custom_erase.go), which runs
# it when an admin asks for a device to be erased ("Erase device" on the device's page in
# Fleet). Not meant to be uploaded to Fleet by hand, and NOT to be run by hand: it erases
# the computer it runs on.
#
# What it does:
#   0. Checks that this is still the device, and the Windows, the erase was asked for (a
#      request can wait a long time for a device that is offline, and the device may have
#      been set up again since). Fleet writes into this text the fingerprint of the Fleet
#      agent's enrolment on the device at the time of the request, and the time itself. An
#      agent that was enrolled anew, or a Windows that was installed after that time, is
#      not erased. The same check keeps this text from erasing any other device.
#   1. Checks that Windows can erase this device at all: no other built-in drive may be
#      locked or unreadable, the system drive must have room for Windows to set itself up
#      again, Windows must offer its erase function, and the Windows Recovery Environment
#      must be on (it is what does the erasing; this script switches it on if it is off).
#      If something is in the way, the reason is printed and no erase is started.
#      Deliberately NOT checked: battery, a pending restart, pending updates. An erase is
#      asked for when it no longer matters what is on the device.
#   2. Tells Windows to erase the device with its own "remote wipe" function, the ordinary
#      kind (doWipe): everything on the device is removed, including the Fleet agent. This
#      starts one minute after the script has ended, so that the agent can still report
#      to Fleet that the device accepted it. After that the device does not report again.
#      NOT the protected kind (doWipeProtected), which has no way back when Windows cannot
#      finish: on PCs with the manufacturer's own recovery partitions after Windows' (HP
#      Sure Recover: SR_AED, SR_IMAGE) it left the device unable to start, where the
#      ordinary kind went through and left those partitions alone (tried 2026-12-04).
#
# What it answers, and Fleet goes by nothing else:
#   - "FLEET-ERASE-STARTED v1": the erase is set to start on this device.
#   - "FLEET-ERASE-NOT-STARTED v1" after the reason: it is certain that no erase is set to
#     start on this device, by this request or by an older one. Only printed when the
#     script has seen that for itself.
#   - neither (the script was stopped half-way, or it could not look): not known. Fleet
#     then says exactly that, and not that nothing happened.
#   - "older_erase: called off" besides: an erase that an earlier request had set to start
#     was found on this device and taken away.
# Runs as SYSTEM.

# Only the tests pass anything here. As parameters, and not as plain variables, so that
# nothing a PowerShell profile on the device defines can stand in for them.
param(
    [scriptblock]$ReagentcProvider,
    [scriptblock]$EraseTaskProvider,
    [string]$NodeKeyFile,
    [scriptblock]$FreeSpaceProvider,
    [int]$DelaySeconds = 60
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$TaskName = 'FleetCustomEraseDevice'
# Which request this is, when it was made (UTC), and the SHA-256 of the agent's enrolment
# key on the device it was made for. Fleet fills all three in for every request, and knows
# by the first one that a device has picked its erase up.
$RequestId = '__REQUEST_ID__'
$RequestedAt = '__REQUESTED_AT__'
$AgentKeyHash = '__AGENT_KEY_SHA256__'
if (-not $NodeKeyFile) { $NodeKeyFile = Join-Path $env:ProgramFiles 'Orbit\secret-orbit-node-key.txt' }
# The task carries the request's reference: that is how a second run for the same request
# knows the erase is already set to start, and tells it from a leftover of an older one.
$TaskNote = "Fleet erase $RequestId"

# What the scheduled task runs. Windows offers the remote wipe of its device management
# to a local program running as SYSTEM, through this class.
$EraseCommand = @'
$ErrorActionPreference = 'Stop'
$namespace = 'root\cimv2\mdm\dmmap'
$session = New-CimSession
$parameters = New-Object Microsoft.Management.Infrastructure.CimMethodParametersCollection
$parameters.Add([Microsoft.Management.Infrastructure.CimMethodParameter]::Create('param', '', 'String', 'In'))
$instance = Get-CimInstance -Namespace $namespace -ClassName 'MDM_RemoteWipe' -Filter "ParentID='./Vendor/MSFT' and InstanceID='RemoteWipe'"
$null = $session.InvokeMethod($namespace, $instance, 'doWipeMethod', $parameters)
'@

$ReagentcExe = Join-Path $env:SystemRoot 'System32\reagentc.exe'

function Invoke-Reagentc {
    param([string]$Argument)
    if ($ReagentcProvider) { return (& $ReagentcProvider $Argument) }
    # Windows PowerShell makes an error of its own of whatever a program writes to its error
    # stream, and with errors set to stop the script that would end it here. Within this
    # function they do not stop anything: the program's exit code and words are the answer.
    $ErrorActionPreference = 'Continue'
    $text = (& $ReagentcExe $Argument 2>&1 | ForEach-Object { "$_" } | Out-String)
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = $text }
}

# The place of the recovery image is only printed while the Recovery Environment is on,
# and it looks the same in every language of Windows (the words around it do not).
function Test-RecoveryEnvironment {
    $info = Invoke-Reagentc '/info'
    return ($info.Code -eq 0 -and $info.Text -match 'GLOBALROOT\\device\\harddisk\d+\\partition\d+')
}

# Other built-in drives that would make Windows give up half-way.
function Get-DriveProblems {
    $problems = @()
    foreach ($volume in @(Get-Volume | Where-Object { $_.DriveLetter -and "$($_.DriveType)" -eq 'Fixed' })) {
        $letter = "$($volume.DriveLetter):"
        if ($letter -eq $env:SystemDrive) { continue }
        try { $bus = "$((Get-Partition -DriveLetter $volume.DriveLetter | Get-Disk).BusType)" } catch { $bus = '' }
        if ($bus -eq 'USB' -or $bus -eq 'SD' -or $bus -eq 'MMC') { continue } # plugged in, not part of the device
        $locked = $false
        try { $locked = "$((Get-BitLockerVolume -MountPoint $letter).LockStatus)" -eq 'Locked' } catch { }
        if ($locked) {
            $problems += "Drive $letter is locked by BitLocker. Unlock it or take it out first."
        } elseif (-not "$($volume.FileSystemType)" -or "$($volume.FileSystemType)" -eq 'Unknown' -or "$($volume.FileSystemType)" -eq 'RAW') {
            $problems += "Drive $letter cannot be read. Format it or take it out first."
        }
    }
    return $problems
}

# Windows puts its new copy together on the system drive while the old one is still there.
# With less than this free the erase is not started. (Not known how much is free: not a
# reason to refuse.)
$MinFreeGB = 10

# Free space on the system drive in bytes, or nothing when Windows will not say.
function Get-SystemDriveFreeBytes {
    if ($FreeSpaceProvider) { return (& $FreeSpaceProvider) }
    try { return ([IO.DriveInfo]::new($env:SystemDrive)).TotalFreeSpace } catch { return $null }
}

# The three things done to Windows' list of scheduled tasks. Only these are replaced in
# the tests; what is made of their answers below is the same there and on a device.
function Get-EraseTaskNote {
    # The note on the task that starts an erase, or nothing when there is no such task.
    # An error when Windows could not say: "could not look" is never taken for "none".
    if ($EraseTaskProvider) { return (& $EraseTaskProvider 'note') }
    if ($env:FLEET_CUSTOM_TEST_RUN) { return $null }
    try {
        $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    } catch {
        # Only Windows' own "there is no task of that name". (A command that could not be
        # loaded is reported in the same category, and is not an answer.)
        if ("$($_.FullyQualifiedErrorId)" -like 'CmdletizationQuery_NotFound_TaskName*') { return $null }
        throw
    }
    if ($task) { return "$($task.Description)" }
    return $null
}

function Add-EraseTask {
    param([string]$Encoded, [datetime]$At)
    if ($EraseTaskProvider) { $null = & $EraseTaskProvider 'add' $Encoded $At $TaskNote; return }
    # A second lock on the tests: whatever else goes wrong there, nothing real is set up.
    if ($env:FLEET_CUSTOM_TEST_RUN) { throw 'This is a test run: nothing is erased.' }
    $action = New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'powershell.exe') `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $Encoded"
    $trigger = New-ScheduledTaskTrigger -Once -At $At
    # Also on battery, and as soon as possible if the device was off at that minute.
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $null = Register-ScheduledTask -TaskName $TaskName -Description $TaskNote -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force
}

function Remove-EraseTask {
    if ($EraseTaskProvider) { $null = & $EraseTaskProvider 'remove'; return }
    if ($env:FLEET_CUSTOM_TEST_RUN) { return }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
}

# Whether it is certain, at this moment, that no erase is set to start on this device.
# True from the moment the task list was read and held none (one left by an older request
# is taken away first), false while the task is being set up, true again only once the
# list was read and holds none at all.
$script:NothingSet = $true

# Sets the erase to start, and makes sure of what is on the device afterwards: what the
# command said does not count. Returns when this request's task is there. Otherwise it
# throws, and $script:NothingSet says whether it is certain that no task was left behind.
function Register-EraseTask {
    param([string]$Encoded, [datetime]$At)
    $script:NothingSet = $false
    $failure = $null
    try { Add-EraseTask $Encoded $At } catch { $failure = $_ }
    $known = $true
    $note = $null
    try { $note = Get-EraseTaskNote } catch { $known = $false; if (-not $failure) { $failure = $_ } }
    if ($known -and "$note" -eq $TaskNote) { return }
    if (-not $known -or $null -ne $note) {
        # A task that is not this request's (left by an older one), or one that could not
        # be looked at: Fleet is about to be told that no erase was started, so none may
        # be left behind. Taken away, and looked at again.
        try { Remove-EraseTask } catch { }
        $gone = $false
        try { $gone = ($null -eq (Get-EraseTaskNote)) } catch { }
        if (-not $gone) {
            throw "The erase could not be set up, and it could not be made sure that no task that starts an erase is left on this device. The device may still erase itself: look at it. ($failure)"
        }
    }
    $script:NothingSet = $true
    if ($failure) { throw $failure }
    throw 'Windows did not keep the task that starts the erase.'
}

function Write-Accepted {
    param([string]$Recovery, [string]$StartsAt)
    Write-Output 'FLEET-ERASE-STARTED v1'
    Write-Output "recovery_environment: $Recovery"
    Write-Output "starts_at: $StartsAt"
    Write-Output 'erase: accepted. This device erases itself in about a minute and will not report again.'
}

try {
    $requested = [datetime]::MinValue
    $utc = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    if ($RequestId -notmatch '^[0-9a-f]{32}$' -or $AgentKeyHash -notmatch '^[0-9a-f]{64}$' -or
        -not [datetime]::TryParse($RequestedAt, [Globalization.CultureInfo]::InvariantCulture, $utc, [ref]$requested)) {
        throw 'This script is run by Fleet, not by hand. Nothing was changed.'
    }
    # The agent runs a script again when its answer did not reach Fleet. The erase for this
    # request is then set to start already: say so again, and leave it alone. (If the list
    # of tasks cannot be read, it is not known whether it is: the answer then says neither.)
    $script:NothingSet = $false
    $found = Get-EraseTaskNote
    if ("$found" -eq $TaskNote) {
        Write-Accepted 'checked before' 'set before'
        exit 0
    }
    if ($null -ne $found) {
        # A task left by an older request (its answer never reached Fleet, and the erase
        # was asked for again). This request is the one that counts now: if it ends without
        # starting an erase, the older one must not start one behind it.
        try { Remove-EraseTask } catch { }
        $gone = $false
        try { $gone = ($null -eq (Get-EraseTaskNote)) } catch { }
        if (-not $gone) {
            throw 'A task that starts an erase, left by an earlier request, is on this device and could not be taken away. The device may still erase itself: look at it.'
        }
        Write-Output 'older_erase: called off'
    }
    $script:NothingSet = $true
    # The agent's enrolment key changes whenever the agent is enrolled anew, and no two
    # devices share one: only the device the erase was asked for, as it was then, goes on.
    $local = ''
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        $local = (($sha.ComputeHash([IO.File]::ReadAllBytes($NodeKeyFile)) | ForEach-Object { $_.ToString('x2') }) -join '')
    } catch { }
    if ($local -ne $AgentKeyHash) {
        throw 'The Fleet agent on this device was enrolled anew since this erase was asked for (the device was set up again, or this is not the device it was asked for), so it was not erased. Nothing was changed. Ask again in Fleet if it should still be erased.'
    }
    $installed = (Get-CimInstance -ClassName 'Win32_OperatingSystem').InstallDate
    if ($installed -and $installed.ToUniversalTime() -gt $requested) {
        throw "This Windows was installed (or upgraded) on $($installed.ToUniversalTime().ToString('yyyy-MM-dd')), after this erase was asked for: the device was set up again in the meantime, so it was not erased. Nothing was changed. Ask again in Fleet if it should still be erased."
    }

    $problems = @(Get-DriveProblems)
    if ($problems.Count -gt 0) { throw "Windows could not erase this device as it is. $($problems -join ' ') Nothing was changed." }

    $free = Get-SystemDriveFreeBytes
    if ($null -ne $free -and [double]$free -lt ($MinFreeGB * 1GB)) {
        # Rounded down, so that it never reads as the amount that would have been enough.
        $freeGB = [math]::Floor([double]$free / 1GB * 10) / 10
        throw "Drive $($env:SystemDrive) has only $freeGB GB free, and Windows needs room there to set itself up again, so it was not erased. Free up at least $MinFreeGB GB and ask again. Nothing was changed."
    }

    $instance = Get-CimInstance -Namespace 'root\cimv2\mdm\dmmap' -ClassName 'MDM_RemoteWipe' -Filter "ParentID='./Vendor/MSFT' and InstanceID='RemoteWipe'"
    if (-not $instance) { throw 'This Windows does not offer its erase function here (the device management bridge has no RemoteWipe). Nothing was changed.' }

    # Last of the checks, because it is the one that may change something.
    $recovery = 'on'
    if (-not (Test-RecoveryEnvironment)) {
        $enable = Invoke-Reagentc '/enable'
        if (-not (Test-RecoveryEnvironment)) {
            $why = ("$($enable.Text)" -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -First 1)
            throw "The Windows Recovery Environment is off on this device and could not be switched on, so Windows cannot erase it. Nothing was changed. (reagentc: $why)"
        }
        $recovery = 'was off, switched on'
    }

    $at = (Get-Date).AddSeconds($DelaySeconds)
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($EraseCommand))
    Register-EraseTask $encoded $at

    Write-Accepted $recovery $at.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    exit 0
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    if ($script:NothingSet) { Write-Output 'FLEET-ERASE-NOT-STARTED v1' }
    exit 1
}
