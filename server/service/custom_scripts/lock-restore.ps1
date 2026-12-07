# CUSTOM: lock. Built into our Fleet server (server/service/custom_lock.go), which runs it
# when a device that was locked from Fleet ("Lock device") reports again: someone has
# typed its recovery key at the BitLocker recovery screen. It puts the TPM key protector
# back on drive C:, so that the device starts by itself again. (Fleet then replaces the
# recovery key with the BitLocker script, because someone has seen the old one.)
#
# What it does, going by the drive and by the note the lock left in the registry
# (HKLM\SOFTWARE\FleetCustom\Lock):
#   - A TPM protector is on the drive: nothing is locked. The note is taken away.
#   - None, and the device has NOT restarted since it was locked (the restart did not
#     happen): the lock has not taken effect yet, and is left alone. The restart is set
#     again, at most three times in all.
#   - None, and the device has restarted since (or there is no note, or Windows will not
#     say when it started): the TPM protector is put back, and the note taken away.
#
# What it answers, and Fleet goes by nothing else:
#   - "FLEET-LOCK-LIFTED v1": a TPM protector is on the drive, the device starts by itself.
#     With "tpm: put back" and "note: this lock": it was this lock that had taken it off,
#     and the device has restarted since, so someone has typed the recovery key.
#   - "FLEET-LOCK-WAITING v1": locked, and not restarted since. Nothing was put back.
#   - neither: it did not work (the reason is printed), or it is not known.
# Safe to run again. Runs as SYSTEM.

# Only the tests pass anything here (see lock-device.ps1).
param(
    [scriptblock]$RestartProvider,
    [scriptblock]$BootTimeProvider,
    [string]$LockNotePath,
    [int]$DelaySeconds = 30
)

$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

# The lock this run belongs to. Fleet fills it in.
$RequestId = '__REQUEST_ID__'

$MountPoint = 'C:'
$TaskName = 'FleetCustomLockRestart'
$MaxRestartAttempts = 3
$TpmProtectorTypes = @('Tpm', 'TpmPin', 'TpmStartupKey', 'TpmPinStartupKey', 'TpmNetworkKey')
if (-not $LockNotePath) { $LockNotePath = 'HKLM:\SOFTWARE\FleetCustom\Lock' }

function Get-Note {
    param([string]$Name)
    try { return [string](Get-ItemProperty -Path $LockNotePath -Name $Name -ErrorAction Stop).$Name } catch { return '' }
}

function Set-Note {
    param([string]$Name, [string]$Value)
    if (-not (Test-Path $LockNotePath)) { $null = New-Item -Path $LockNotePath -Force }
    $null = New-ItemProperty -Path $LockNotePath -Name $Name -Value $Value -PropertyType String -Force
}

# (A loop, not Where-Object: one of the key protectors holds the recovery password, and
# what is handed to a PowerShell command can end up in Windows' event log.)
function Get-TpmProtectors {
    $found = @()
    foreach ($p in @((Get-BitLockerVolume -MountPoint $MountPoint).KeyProtector)) {
        if ($TpmProtectorTypes -contains "$($p.KeyProtectorType)") { $found += $p }
    }
    return $found
}

# When this Windows last started (UTC), or nothing when it will not say.
function Get-BootTime {
    try {
        if ($BootTimeProvider) { $boot = & $BootTimeProvider } else { $boot = (Get-CimInstance -ClassName 'Win32_OperatingSystem').LastBootUpTime }
        if ($null -ne $boot) { return ([datetime]$boot).ToUniversalTime() }
    } catch { }
    return $null
}

# The same restart as in lock-device.ps1.
function Start-Restart {
    if ($RestartProvider) { return [string](& $RestartProvider 'set' $DelaySeconds) }
    # A second lock on the tests: whatever else goes wrong there, nothing is restarted.
    if ($env:FLEET_CUSTOM_TEST_RUN) { throw 'This is a test run: nothing is restarted.' }
    $shutdown = Join-Path $env:SystemRoot 'System32\shutdown.exe'
    try {
        $action = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\cmd.exe') -Argument "/c manage-bde.exe -protectors -enable $MountPoint & shutdown.exe /r /f /t 0"
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds($DelaySeconds)
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $null = Register-ScheduledTask -TaskName $TaskName -Description "Fleet lock $RequestId" -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force
        return 'task'
    } catch {
        $first = $_
        $ErrorActionPreference = 'Continue'
        $null = & $shutdown /r /f /t $DelaySeconds 2>&1
        if ($LASTEXITCODE -eq 0) { return 'timer' }
        throw $first
    }
}

# Takes away what the lock left: its note (it is remembered which lock was lifted, so
# that a late second run of that lock does nothing) and the task that restarted the device.
function Clear-Lock {
    Set-Note 'LiftedRequestId' $RequestId
    foreach ($name in 'RequestId', 'LockedAt', 'KeyId', 'RestartAttempts') {
        Remove-ItemProperty -Path $LockNotePath -Name $name -ErrorAction SilentlyContinue
    }
    if ($RestartProvider) { $null = & $RestartProvider 'clear' 0; return }
    if ($env:FLEET_CUSTOM_TEST_RUN) { return }
    try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop } catch { }
}

try {
    if ($RequestId -notmatch '^[0-9a-f]{32}$') {
        throw 'This script is run by Fleet, not by hand. Nothing was changed.'
    }
    if (@(Get-TpmProtectors).Count -gt 0) {
        Clear-Lock
        Write-Output 'FLEET-LOCK-LIFTED v1'
        Write-Output 'tpm: was there'
        exit 0
    }

    $lockedAt = [datetime]::MinValue
    $utc = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    $boot = Get-BootTime
    if ($null -ne $boot -and [datetime]::TryParse((Get-Note 'LockedAt'), [Globalization.CultureInfo]::InvariantCulture, $utc, [ref]$lockedAt) -and $boot -le $lockedAt) {
        $attempts = 0
        $null = [int]::TryParse((Get-Note 'RestartAttempts'), [ref]$attempts)
        $restart = 'given up'
        if ($attempts -lt $MaxRestartAttempts) {
            Set-Note 'RestartAttempts' "$($attempts + 1)"
            try { $restart = Start-Restart } catch { $restart = 'failed' }
        }
        Write-Output 'FLEET-LOCK-WAITING v1'
        Write-Output "restart: $restart"
        Write-Output 'lock: this device was locked from Fleet and has not restarted since. Nothing was put back.'
        exit 0
    }

    $tpm = Get-Tpm
    if (-not $tpm.TpmPresent -or -not $tpm.TpmReady) {
        throw 'The TPM of this device is not ready, so its automatic start could not be put back. It goes on asking for its recovery key at every start. Check the TPM (tpm.msc).'
    }
    $null = Add-BitLockerKeyProtector -MountPoint $MountPoint -TpmProtector 3>$null
    if (@(Get-TpmProtectors).Count -eq 0) {
        throw "Windows did not keep the TPM key on drive ${MountPoint}. The device goes on asking for its recovery key at every start."
    }
    # Whose lock it was that had taken the TPM key off, as far as the note says.
    $note = 'none'
    $noted = Get-Note 'RequestId'
    if ($noted -eq $RequestId) { $note = 'this lock' } elseif ($noted) { $note = 'another lock' }
    Clear-Lock
    Write-Output 'FLEET-LOCK-LIFTED v1'
    Write-Output 'tpm: put back'
    Write-Output "note: $note"
    exit 0
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
