# CUSTOM: onboarding. Built into our Fleet server (server/service/custom_new_password.go),
# which fills in the account above this text and runs it. Not meant to be uploaded to Fleet
# by hand.
#
# Makes Windows ask one local account for a new password at its next sign-in ("Force
# password change on next sign-in" when a device is handed over). The password itself is
# not touched: the person signs in with the one they were given, and Windows lets them in
# once they have chosen their own.
#
# Windows does not ask an account whose password never expires, so that setting is switched
# off, and a small scheduled task on this device switches it back on once the person has
# chosen a password. The task then deletes itself. It needs neither Fleet nor the internet.
#
# Fleet puts above this text, for every run:
#   $Rid      the account's number on this device (the last part of its SID). It stays the
#             same when the account is renamed, also while this run is on its way.
#   $UserB64  the account name, for what is said about it: base64 of its UTF-8 bytes (so
#             that no name, whatever characters it has, can ever be read as PowerShell).
# Runs as SYSTEM.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if ($null -eq $Rid) { $Rid = 0 }
if ($null -eq $UserB64) { $UserB64 = '' }

# The account flag, as Windows names it.
$DontExpirePassword = 0x10000

# The account's directory entry: for its flags, and for "must change at next sign-in",
# which no Windows cmdlet can set. $AccountEntryProvider is only set by the tests.
function Get-AccountEntry {
    param([string]$Name)
    if ($AccountEntryProvider) { return (& $AccountEntryProvider $Name) }
    if ($env:FLEET_CUSTOM_TEST_RUN) { throw 'This is a test run: no account is changed.' }
    return [ADSI]"WinNT://$env:COMPUTERNAME/$Name,user"
}

# The three things done with the task. $TaskProvider is only set by the tests, and on a
# test run the real ones refuse.
function Test-BackTask {
    param([string]$TaskName)
    if ($TaskProvider) { return [bool](& $TaskProvider 'find' $TaskName '') }
    if ($env:FLEET_CUSTOM_TEST_RUN) { throw 'This is a test run: no task is looked for.' }
    try {
        $null = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        return $true
    } catch {
        # Only Windows' own "there is no task of that name".
        if ("$($_.FullyQualifiedErrorId)" -like 'CmdletizationQuery_NotFound_TaskName*') { return $false }
        throw
    }
}

function Set-BackTask {
    param([string]$TaskName, [string]$Command)
    if ($TaskProvider) { $null = & $TaskProvider 'set' $TaskName $Command; return }
    if ($env:FLEET_CUSTOM_TEST_RUN) { throw 'This is a test run: no task is set up.' }
    $action = New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'powershell.exe') `
        -Argument "-NoProfile -NonInteractive -Command `"$Command`""
    # At a sign-in: that is right after the new password was chosen. Every hour as well, for
    # a password that was changed without one.
    $triggers = @(
        (New-ScheduledTaskTrigger -AtLogOn),
        (New-ScheduledTaskTrigger -Once -At (Get-Date).AddHours(1) -RepetitionInterval (New-TimeSpan -Hours 1))
    )
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $null = Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $triggers -Settings $settings -Principal $principal -Force `
        -Description 'Fleet: switches "Password never expires" back on once a new password was chosen.'
}

function Remove-BackTask {
    param([string]$TaskName)
    if ($TaskProvider) { $null = & $TaskProvider 'remove' $TaskName ''; return }
    if ($env:FLEET_CUSTOM_TEST_RUN) { return }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
}

# What the task runs, on one line. Everything in it is fixed text, but for the account's SID, the task's
# name (made from it) and a number. No double quotes, "%" or "$(": the task scheduler and
# the command line have their own ideas about those.
#   __BEFORE__ is when the password was last set, before the person was asked. Windows gives
#   no date while an account still has to choose one, so a date, and another one, means it
#   was chosen.
$BackCommand = @'
$ErrorActionPreference = 'Stop'; $done = $false;
try { $account = Get-LocalUser -SID '__SID__'; $set = $account.PasswordLastSet;
if ($set -and $set.ToFileTimeUtc() -ne __BEFORE__) { Set-LocalUser -SID '__SID__' -PasswordNeverExpires $true; $done = $true } }
catch { $done = $_.FullyQualifiedErrorId -like 'UserNotFound*' };
if ($done) { Unregister-ScheduledTask -TaskName '__TASK__' -Confirm:$false }
'@

try {
    $User = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($UserB64))
    if (-not $User -or $Rid -lt 1) { throw 'No account was named.' }

    $account = @(Get-LocalUser | Where-Object { "$($_.SID)" -match "^S-[0-9-]+-$Rid$" })
    if ($account.Count -ne 1) { throw "The account '$User' is not on this device any more." }
    $account = $account[0]
    $User = $account.Name
    if ("$($account.PrincipalSource)" -ne 'Local') {
        throw "'$User' is not a local account (it is a $($account.PrincipalSource) account), so Windows cannot ask it for a new password."
    }
    if (-not $account.UserMayChangePassword) {
        throw "'$User' is not allowed to change its password on this device, so Windows cannot ask it for a new one."
    }

    $sid = "$($account.SID)"
    $taskName = "FleetCustomPassword $sid"
    $entry = Get-AccountEntry $account.Name
    $flags = [int]$entry.Get('UserFlags')
    $neverExpires = ($flags -band $DontExpirePassword) -ne 0
    # A task that is still there belongs to an earlier request nobody has followed yet: the
    # setting was on before that one, so it still has to come back.
    $waiting = Test-BackTask $taskName
    if ($neverExpires -or $waiting) {
        $before = 0
        if ($account.PasswordLastSet) { $before = $account.PasswordLastSet.ToFileTimeUtc() }
        # First, so that the setting is never off with nothing there to switch it back on.
        $command = $BackCommand.Replace('__SID__', $sid).Replace('__TASK__', $taskName).Replace('__BEFORE__', "$before")
        Set-BackTask $taskName ($command -replace '\r?\n', ' ')
    }
    $switchedOff = $false
    try {
        if ($neverExpires) {
            $entry.Put('UserFlags', ($flags -band (-bnot $DontExpirePassword)))
            $entry.SetInfo()
            $switchedOff = $true
        }
        $entry.Put('PasswordExpired', 1)
        $entry.SetInfo()
    } catch {
        $why = $_.Exception.Message
        # Nobody will be asked, so everything goes back to how it was.
        try {
            if ($switchedOff) {
                $entry = Get-AccountEntry $account.Name
                $entry.Put('UserFlags', $flags)
                $entry.SetInfo()
            }
            if ($neverExpires -and -not $waiting) { Remove-BackTask $taskName }
        } catch {
            $why += " 'Password never expires' may be off for this account now."
        }
        throw "Windows did not accept that '$User' must choose a new password: $why"
    }

    if ($neverExpires -or $waiting) { Write-Output "'Password never expires' is off for '$User' until a new password was chosen." }
    Write-Output "new_password_asked: $User"
    exit 0
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
