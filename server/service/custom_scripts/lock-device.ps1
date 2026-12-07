# CUSTOM: lock. Built into our Fleet server (server/service/custom_lock.go), which runs it
# when an admin asks for a device to be locked ("Lock device" on the device's page in
# Fleet). Not meant to be uploaded to Fleet by hand, and NOT to be run by hand: it makes
# the computer it runs on ask for its BitLocker recovery key, and restarts it.
#
# What it does:
#   0. Checks that this is still the device the lock was asked for: Fleet writes into this
#      text the fingerprint of the Fleet agent's enrolment on the device at the time of
#      the request. An agent that was enrolled anew is not locked.
#   1. Checks that the lock can be undone: drive C: is fully encrypted with protection on,
#      and the recovery key Fleet holds is on this drive. Fleet names the key by its ID
#      and sends a proof made from the recovery password it holds (an HMAC-SHA256 of this
#      request's reference, keyed with the password); the device makes the same from its
#      own. Only if the two are equal does it go on: then the key IT reads in Fleet opens
#      this drive. And checks that the lock would hold: the drive has a TPM key to take
#      off, and no other key besides (a password, a USB key, a second recovery key) that
#      would open it without Fleet's. If anything is in the way, the reason is printed
#      and nothing is changed.
#   2. Takes the TPM key protectors off the drive (what "manage-bde -forcerecovery" does).
#      From then on the drive only opens with the recovery password: at every start the
#      device shows the BitLocker recovery screen. Nothing else on the device is touched.
#   3. Restarts the device half a minute after the script has ended (so that the agent
#      can still tell Fleet), without a word to whoever is using it. Right before the
#      restart BitLocker's protection is switched on again, in case something suspended
#      it in that half minute (a suspended drive starts without asking for any key).
# It leaves a note in the registry (HKLM\SOFTWARE\FleetCustom\Lock). lock-restore.ps1,
# which Fleet runs when the device reports again, goes by it, and so does the BitLocker
# script: neither puts a TPM protector back before the device has restarted.
#
# What it answers, and Fleet goes by nothing else:
#   - "FLEET-LOCK-DONE v1": the TPM protectors are off the drive.
#   - "FLEET-LOCK-NOT-DONE v1" after the reason: it is certain that this request has not
#     locked the device. Nothing was changed, and it starts as it did before.
#   - neither (the script was stopped half-way, or it could not look): not known.
# Runs as SYSTEM.

# Only the tests pass anything here. As parameters, and not as plain variables, so that
# nothing a PowerShell profile on the device defines can stand in for them.
param(
    [scriptblock]$RestartProvider,
    [scriptblock]$BootTimeProvider,
    [string]$NodeKeyFile,
    [string]$LockNotePath,
    [string]$KeyNotePath,
    [int]$DelaySeconds = 30
)

$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

# Which request this is, the SHA-256 of the agent's enrolment key on the device it was
# made for, the recovery key Fleet holds for it, and the proof that Fleet can read it.
# Fleet fills all four in for every request.
$RequestId = '__REQUEST_ID__'
$AgentKeyHash = '__AGENT_KEY_SHA256__'
$KeyId = '__RECOVERY_KEY_ID__'
$KeyProof = '__RECOVERY_KEY_PROOF__'

$MountPoint = 'C:'
$TaskName = 'FleetCustomLockRestart'
$TpmProtectorTypes = @('Tpm', 'TpmPin', 'TpmStartupKey', 'TpmPinStartupKey', 'TpmNetworkKey')
if (-not $NodeKeyFile) { $NodeKeyFile = Join-Path $env:ProgramFiles 'Orbit\secret-orbit-node-key.txt' }
if (-not $LockNotePath) { $LockNotePath = 'HKLM:\SOFTWARE\FleetCustom\Lock' }
# Where the BitLocker scripts note which key Fleet confirmed, and which one is on its way.
if (-not $KeyNotePath) { $KeyNotePath = 'HKLM:\SOFTWARE\FleetCustom\RecoveryKey' }

function Get-Note {
    param([string]$Path, [string]$Name)
    try { return [string](Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return '' }
}

function Set-Note {
    param([string]$Name, [string]$Value)
    if (-not (Test-Path $LockNotePath)) { $null = New-Item -Path $LockNotePath -Force }
    $null = New-ItemProperty -Path $LockNotePath -Name $Name -Value $Value -PropertyType String -Force
}

function Clear-Note {
    foreach ($name in 'RequestId', 'LockedAt', 'KeyId', 'RestartAttempts') {
        Remove-ItemProperty -Path $LockNotePath -Name $name -ErrorAction SilentlyContinue
    }
}

function Get-Protectors { @((Get-BitLockerVolume -MountPoint $MountPoint).KeyProtector) }

# (Loops, not Where-Object, wherever key protectors are looked through: one of them holds
# the recovery password, and what is handed to a PowerShell command can end up in
# Windows' event log.)
function Select-Tpm {
    param($Protectors)
    $found = @()
    foreach ($p in @($Protectors)) {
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

# Sets the restart, and says how: 'task' (a one-time task, nobody is told) or 'timer'
# (Windows' own countdown, which tells whoever is signed in). An error when neither worked.
function Start-Restart {
    if ($RestartProvider) { return [string](& $RestartProvider 'set' $DelaySeconds) }
    # A second lock on the tests: whatever else goes wrong there, nothing is restarted.
    if ($env:FLEET_CUSTOM_TEST_RUN) { throw 'This is a test run: nothing is restarted.' }
    $shutdown = Join-Path $env:SystemRoot 'System32\shutdown.exe'
    try {
        # Protection is switched on again right before the restart: had something suspended
        # BitLocker in the meantime, the drive would start without asking for any key.
        $action = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\cmd.exe') -Argument "/c manage-bde.exe -protectors -enable $MountPoint & shutdown.exe /r /f /t 0"
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds($DelaySeconds)
        # Also on battery. Not "as soon as possible after a missed start": a restart that
        # was missed must not come later, when someone has just typed the recovery key.
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $null = Register-ScheduledTask -TaskName $TaskName -Description "Fleet lock $RequestId" -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force
        return 'task'
    } catch {
        $first = $_
        # Windows PowerShell makes an error of its own of whatever a program writes to its
        # error stream; within this function that does not stop anything.
        $ErrorActionPreference = 'Continue'
        $null = & $shutdown /r /f /t $DelaySeconds 2>&1
        if ($LASTEXITCODE -eq 0) { return 'timer' }
        throw $first
    }
}

function Write-Done {
    param([int]$Removed, [string]$Restart)
    Write-Output 'FLEET-LOCK-DONE v1'
    Write-Output "recovery_key_id: $KeyId"
    Write-Output "tpm_protectors_removed: $Removed"
    Write-Output "restart: $Restart"
    Write-Output 'lock: done. This device asks for its BitLocker recovery key at every start, until Fleet puts the TPM key back.'
}

# Whether it is certain, at this moment, that this request has not locked the device (it
# starts as it did before). Not known until the drive was looked at, and not while the
# protectors are being taken off.
$script:NotLocked = $false

try {
    if ($RequestId -notmatch '^[0-9a-f]{32}$' -or $AgentKeyHash -notmatch '^[0-9a-f]{64}$' -or
        $KeyProof -notmatch '^[0-9a-f]{64}$' -or $KeyId -notmatch '^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$') {
        throw 'This script is run by Fleet, not by hand. Nothing was changed.'
    }
    $protectors = Get-Protectors
    # (In @(): a function hands a single object back as itself, which has no count.)
    $tpm = @(Select-Tpm $protectors)
    $script:NotLocked = ($tpm.Count -gt 0)

    if ((Get-Note $LockNotePath 'LiftedRequestId') -eq $RequestId) {
        throw 'This lock was lifted already (the device was unlocked with its recovery key). Nothing was changed. Ask again in Fleet if it should be locked again.'
    }
    if ($tpm.Count -eq 0 -and (Get-Note $LockNotePath 'RequestId') -eq $RequestId) {
        # A second run for the same request: the answer of the first did not reach Fleet.
        # The device is locked already. It is only restarted again if it has not restarted
        # since: after a restart someone has typed the recovery key to get this far.
        $restart = 'done before'
        $lockedAt = [datetime]::MinValue
        $utc = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
        $boot = Get-BootTime
        if ($null -ne $boot -and [datetime]::TryParse((Get-Note $LockNotePath 'LockedAt'), [Globalization.CultureInfo]::InvariantCulture, $utc, [ref]$lockedAt) -and $boot -le $lockedAt) {
            try { $restart = Start-Restart } catch { $restart = 'failed' }
        }
        Write-Done 0 $restart
        exit 0
    }
    # From here on, until the protectors are taken off: not locked by this request,
    # whatever is on the drive.
    $script:NotLocked = $true

    # The agent's enrolment key changes whenever the agent is enrolled anew, and no two
    # devices share one: only the device the lock was asked for, as it was then, goes on.
    $local = ''
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        $local = (($sha.ComputeHash([IO.File]::ReadAllBytes($NodeKeyFile)) | ForEach-Object { $_.ToString('x2') }) -join '')
    } catch { }
    if ($local -ne $AgentKeyHash) {
        throw 'The Fleet agent on this device was enrolled anew since this lock was asked for, so it was not locked. Nothing was changed. Ask again in Fleet if it should still be locked.'
    }

    $vol = Get-BitLockerVolume -MountPoint $MountPoint
    if ("$($vol.VolumeStatus)" -ne 'FullyEncrypted') {
        throw "Drive $MountPoint is not fully encrypted ($($vol.VolumeStatus)), so it was not locked. Nothing was changed. Let the BitLocker script finish, then ask again."
    }
    if ("$($vol.ProtectionStatus)" -ne 'On') {
        throw "BitLocker protection is off on drive $MountPoint, so the device would start without asking for a key. It was not locked. Nothing was changed. Let the BitLocker script run, then ask again."
    }
    if ($tpm.Count -eq 0) {
        throw "Drive $MountPoint has no TPM key to take off: this device does not start by itself as it is, so there is nothing for Fleet to lock. Nothing was changed. Let the BitLocker script run, then ask again."
    }
    # What would be left on the drive: the recovery key Fleet holds, and whatever else opens it.
    $pending = Get-Note $KeyNotePath 'PendingKeyId'
    $pendingOnDrive = $false
    $mine = @()
    $otherRecovery = 0
    $otherKinds = @()
    foreach ($p in $protectors) {
        $kind = "$($p.KeyProtectorType)"
        if ($TpmProtectorTypes -contains $kind) { continue }
        if ($kind -ne 'RecoveryPassword') { $otherKinds += $kind; continue }
        if ($p.KeyProtectorId -eq $KeyId) { $mine += $p; continue }
        $otherRecovery++
        if ($pending -and $p.KeyProtectorId -eq $pending) { $pendingOnDrive = $true }
    }
    if ($pendingOnDrive) {
        throw 'A new recovery key is on its way to Fleet for this device, so it was not locked. Nothing was changed. Ask again in a few minutes.'
    }
    if ($mine.Count -ne 1 -or -not $mine[0].RecoveryPassword) {
        throw "The recovery key Fleet holds is not on this device's drive, so Fleet could not unlock it again. It was not locked. Nothing was changed. Let the BitLocker script run, then ask again."
    }
    if ($otherKinds.Count -gt 0) {
        $kinds = (@($otherKinds | Sort-Object -Unique) -join ', ')
        throw "Drive $MountPoint also opens with a key Fleet does not hold ($kinds), so a lock would not keep out whoever has it. It was not locked. Nothing was changed."
    }
    if ($otherRecovery -gt 0) {
        throw "Drive $MountPoint has another recovery key besides the one Fleet holds, so it was not locked. Nothing was changed. Use `"Replace key`" on the device's page in Fleet, then ask again."
    }
    # The recovery password is only touched by plain .NET calls, never handed to a
    # PowerShell command (commands and their arguments can end up in Windows' event log).
    $hmac = [Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($mine[0].RecoveryPassword))
    $proof = (($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($RequestId)) | ForEach-Object { $_.ToString('x2') }) -join '')
    $hmac.Dispose()
    $mine = $null
    if ($proof -ne $KeyProof) {
        throw "The recovery key Fleet holds does not open this device's drive (same ID, another key), so it was not locked. Nothing was changed. Replace the key on the device's page, then ask again."
    }

    # The note first: whatever happens next, what looks at this device later knows of the lock.
    Set-Note 'RequestId' $RequestId
    Set-Note 'LockedAt' ((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
    Set-Note 'KeyId' $KeyId
    Remove-ItemProperty -Path $LockNotePath -Name 'RestartAttempts' -ErrorAction SilentlyContinue

    $script:NotLocked = $false
    $failure = $null
    foreach ($protector in $tpm) {
        try { $null = Remove-BitLockerKeyProtector -MountPoint $MountPoint -KeyProtectorId $protector.KeyProtectorId 3>$null } catch { $failure = $_ }
    }
    # What is on the drive now is what counts, not what the commands said.
    $left = @(Select-Tpm (Get-Protectors))
    if ($left.Count -gt 0) {
        $script:NotLocked = $true
        Clear-Note
        $why = 'Windows kept it.'
        if ($failure) { $why = "$($failure.Exception.Message)" }
        throw "The TPM key could not be taken off drive ${MountPoint}, so the device still starts by itself: it was not locked. ($why)"
    }

    $restart = 'failed'
    try { $restart = Start-Restart } catch { $restart = 'failed' }
    Write-Done $tpm.Count $restart
    exit 0
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    if ($script:NotLocked) { Write-Output 'FLEET-LOCK-NOT-DONE v1' }
    exit 1
}
