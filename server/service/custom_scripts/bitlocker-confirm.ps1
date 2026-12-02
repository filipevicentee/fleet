# CUSTOM: bitlocker. Built into our Fleet server (server/service/custom_scripts.go), which
# runs it after it has stored a recovery key sent by bitlocker-escrow.ps1 and checked
# that it can open it. Fleet sets two values above this text:
#   $KeyId       the recovery key Fleet now holds
#   $Enrollment  the enrolment (fingerprint of the agent's enrolment key) it holds it for
#
# Only now are the other recovery passwords removed, and the device notes which key Fleet
# confirmed. The "Recovery key is stored in Fleet" policy reads that note.
# One other key is kept: a newer one that the device has sent since and that Fleet has not
# confirmed yet (its own confirmation is on its way, and removes this one in turn).
# Runs as SYSTEM. Safe to run again.

$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

if (-not $MountPoint) { $MountPoint = 'C:' }
if (-not $NotePath) { $NotePath = 'HKLM:\SOFTWARE\FleetCustom\RecoveryKey' }
if (-not $NodeKeyFile) { $NodeKeyFile = Join-Path $env:ProgramFiles 'Orbit\secret-orbit-node-key.txt' }

function Set-Note {
    param([string]$Name, [string]$Value)
    if (-not (Test-Path $NotePath)) { $null = New-Item -Path $NotePath -Force }
    $null = New-ItemProperty -Path $NotePath -Name $Name -Value $Value -PropertyType String -Force
}

try {
    if (-not $KeyId -or -not $Enrollment) { throw 'Fleet did not say which key it holds.' }

    $sha = [Security.Cryptography.SHA256]::Create()
    $local = (($sha.ComputeHash([IO.File]::ReadAllBytes($NodeKeyFile)) | ForEach-Object { $_.ToString('x2') }) -join '')
    if ($local -ne $Enrollment) {
        throw 'This device has been enrolled again since the key was sent. Nothing was changed.'
    }

    $ids = @((Get-BitLockerVolume -MountPoint $MountPoint).KeyProtector |
            Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' } | ForEach-Object { $_.KeyProtectorId })
    if ($ids -notcontains $KeyId) {
        throw "Recovery key $KeyId is not on this device. Nothing was changed."
    }

    $pending = ''
    try { $pending = [string](Get-ItemProperty -Path $NotePath -Name 'PendingKeyId' -ErrorAction Stop).PendingKeyId } catch { }

    $removed = 0
    foreach ($id in ($ids | Where-Object { $_ -ne $KeyId -and $_ -ne $pending })) {
        $null = Remove-BitLockerKeyProtector -MountPoint $MountPoint -KeyProtectorId $id 3>$null
        $removed++
    }

    Set-Note 'KeyId' $KeyId
    Set-Note 'Enrollment' $Enrollment
    Set-Note 'ConfirmedAt' ((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
    if ($pending -eq $KeyId -or $ids -notcontains $pending) {
        Remove-ItemProperty -Path $NotePath -Name 'PendingKeyId' -ErrorAction SilentlyContinue
    }

    Write-Output 'FLEET-BITLOCKER-CONFIRMED v1'
    Write-Output "recovery_key_id: $KeyId"
    Write-Output "removed_other_recovery_passwords: $removed"
    exit 0
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
