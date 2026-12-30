# CUSTOM: onboarding. Built into our Fleet server (server/service/custom_account_name.go),
# which puts the three lines it needs above this text and runs it. Not meant to be uploaded
# to Fleet by hand.
#
# Changes the two names of one local account, as Windows' own user settings (netplwiz) do
# ("Change name" on a device in onboarding): the username, and the full name, which Windows
# shows on the sign-in screen and in the Start menu. The account's folder keeps its name.
#
# Fleet puts above this text, all as base64 of their UTF-8 bytes (so that no name,
# whatever characters it has, can ever be read as PowerShell):
#   $UserB64     the account
#   $NewUserB64  its username from now on (the same one to leave it)
#   $NameB64     the full name
# Runs as SYSTEM.

$ErrorActionPreference = 'Stop'

try {
    $user = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("$UserB64"))
    $newUser = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("$NewUserB64"))
    $name = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("$NameB64"))
    if (-not $user -or -not $newUser -or -not $name) { throw 'This script is run by Fleet, not by hand.' }

    # Exact name (Get-LocalUser -Name would take wildcards).
    $account = @(Get-LocalUser | Where-Object { $_.Name -eq $user })
    if ($account.Count -ne 1) { throw "There is no local account named '$user' on this device." }
    if ("$($account[0].PrincipalSource)" -ne 'Local') {
        throw "'$user' is not a local account (it is a $($account[0].PrincipalSource) account), so its name is not changed here."
    }
    $sid = "$($account[0].SID)"
    $rename = "$($account[0].Name)" -cne $newUser
    $show = "$($account[0].FullName)" -cne $name

    # Accounts and groups share their names on Windows. Looked at before anything is changed.
    if ($rename) {
        if (@(Get-LocalUser | Where-Object { $_.Name -eq $newUser -and "$($_.SID)" -ne $sid }).Count) {
            throw "There is another account named '$newUser' on this device. Nothing was changed."
        }
        if (@(Get-LocalGroup | Where-Object { $_.Name -eq $newUser }).Count) {
            throw "There is a group named '$newUser' on this device. Nothing was changed."
        }
    }
    if (-not $rename -and -not $show) {
        Write-Output "Nothing to do: '$user' has these names already."
        exit 0
    }

    if ($show) {
        Set-LocalUser -SID $account[0].SID -FullName $name
    }
    if ($rename) {
        try { Rename-LocalUser -SID $account[0].SID -NewName $newUser }
        catch { throw "The full name is right, but the username is still '$user': $($_.Exception.Message)" }
    }

    $now = @(Get-LocalUser | Where-Object { "$($_.SID)" -eq $sid })
    if ("$($now[0].FullName)" -cne $name) { throw 'Windows did not keep the new full name.' }
    if ("$($now[0].Name)" -cne $newUser) { throw 'Windows did not keep the new username.' }
    if ($rename) { $what = "The account '$user' is '$newUser' now." } else { $what = "Name changed for '$user'." }
    Write-Output "$what Whoever is signed in sees it after signing in again."
    exit 0
}
catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
