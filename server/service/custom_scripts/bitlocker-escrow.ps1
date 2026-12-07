# CUSTOM: bitlocker. Built into our Fleet server (server/service/custom_scripts.go), which
# fills in the escrow certificate and runs it. Not meant to be uploaded to Fleet by hand.
#
# Turns on BitLocker for C: (TPM, XTS-AES 256, full disk) and makes sure Fleet holds the
# recovery key. It only acts when something is wrong:
#   - Fleet already confirmed that it holds this device's key: nothing is sent. Recovery
#     passwords that are not ours are removed.
#   - Otherwise the key is printed, encrypted to the escrow certificate (Fleet only ever
#     stores ciphertext). No older key is removed here: that happens in
#     bitlocker-confirm.ps1, which Fleet runs once it has stored the key.
# A new key is only made when there is none of ours, or when Fleet asks for a replacement
# ($ReplaceKey, set by the "Replace key" button).
# Fleet puts a one-time value above this text for every run ($Nonce). It goes inside the
# encrypted part, which is how Fleet knows that a key was made in the run it arrived with.
# Runs as SYSTEM. Safe to run again at any time.

$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue' # BitLocker cmdlets print new recovery passwords as warnings
$ProgressPreference = 'SilentlyContinue'

if ($null -eq $ReplaceKey) { $ReplaceKey = $false }
if ($null -eq $Nonce) { $Nonce = '' }
if (-not $MountPoint) { $MountPoint = 'C:' }
# Where the device remembers which key Fleet confirmed. Only administrators can write here.
if (-not $NotePath) { $NotePath = 'HKLM:\SOFTWARE\FleetCustom\RecoveryKey' }
# The agent's enrolment key. It changes when the device is enrolled afresh.
if (-not $NodeKeyFile) { $NodeKeyFile = Join-Path $env:ProgramFiles 'Orbit\secret-orbit-node-key.txt' }
# Where "Lock device" notes that it took the TPM protector off this drive (lock-device.ps1).
if (-not $LockNotePath) { $LockNotePath = 'HKLM:\SOFTWARE\FleetCustom\Lock' }
$EncryptionMethod = 'XtsAes256'
$TpmProtectorTypes = @('Tpm', 'TpmPin', 'TpmStartupKey', 'TpmPinStartupKey')
$EscrowCertificate = @'
__ESCROW_CERTIFICATE__
'@

function Get-OsVolume { Get-BitLockerVolume -MountPoint $MountPoint }

function Get-RecoveryPasswords {
    @((Get-OsVolume).KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' })
}

function Get-Note {
    param([string]$Name)
    try { return [string](Get-ItemProperty -Path $NotePath -Name $Name -ErrorAction Stop).$Name } catch { return '' }
}

function Set-Note {
    param([string]$Name, [string]$Value)
    if (-not (Test-Path $NotePath)) { $null = New-Item -Path $NotePath -Force }
    $null = New-ItemProperty -Path $NotePath -Name $Name -Value $Value -PropertyType String -Force
}

function Get-Enrollment {
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        return (($sha.ComputeHash([IO.File]::ReadAllBytes($NodeKeyFile)) | ForEach-Object { $_.ToString('x2') }) -join '')
    } catch { return '' }
}

# True while this device was locked from Fleet and has not restarted since: the lock is
# exactly that the drive has no TPM protector, and it only takes effect at a restart.
# (Cannot tell when Windows started: taken for locked, the lock is left alone.)
function Test-LockedFromFleet {
    try { $noted = [string](Get-ItemProperty -Path $LockNotePath -Name 'LockedAt' -ErrorAction Stop).LockedAt } catch { return $false }
    $lockedAt = [datetime]::MinValue
    $utc = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    if (-not [datetime]::TryParse($noted, [Globalization.CultureInfo]::InvariantCulture, $utc, [ref]$lockedAt)) { return $false }
    try {
        if ($BootTimeProvider) { $boot = & $BootTimeProvider } else { $boot = (Get-CimInstance -ClassName 'Win32_OperatingSystem').LastBootUpTime }
        return (([datetime]$boot).ToUniversalTime() -le $lockedAt)
    } catch { return $true }
}

function New-RecoveryPassword {
    $before = @(Get-RecoveryPasswords | ForEach-Object { $_.KeyProtectorId })
    $null = Add-BitLockerKeyProtector -MountPoint $MountPoint -RecoveryPasswordProtector 3>$null
    $new = @(Get-RecoveryPasswords | Where-Object { $before -notcontains $_.KeyProtectorId })
    if ($new.Count -ne 1) { throw "Expected 1 new recovery password, found $($new.Count)." }
    return $new[0].KeyProtectorId
}

function Get-Status($Volume) {
    $types = ($Volume.KeyProtector | ForEach-Object { $_.KeyProtectorType }) -join ','
    "status: volume=$($Volume.VolumeStatus) protection=$($Volume.ProtectionStatus) method=$($Volume.EncryptionMethod) encrypted=$($Volume.EncryptionPercentage)% protectors=$types"
}

try {
    $tpm = Get-Tpm
    if (-not $tpm.TpmPresent) { throw 'No TPM found. Turn on TPM 2.0 in the firmware settings.' }
    if (-not $tpm.TpmReady) { throw 'The TPM is present but not ready. Check the TPM in the firmware settings / tpm.msc.' }

    $vol = Get-OsVolume
    if ($vol.VolumeStatus -eq 'FullyDecrypted') {
        # Whole disk (no -UsedSpaceOnly). Encryption runs in the background, no reboot needed.
        $null = Enable-BitLocker -MountPoint $MountPoint -EncryptionMethod $EncryptionMethod -TpmProtector -SkipHardwareTest 3>$null
    } elseif (-not ($vol.KeyProtector | Where-Object { $TpmProtectorTypes -contains $_.KeyProtectorType })) {
        # Already encrypted (e.g. Windows device encryption) without a TPM protector.
        if (Test-LockedFromFleet) {
            throw 'This device was locked from Fleet and has not restarted since. It stays locked: nothing was changed.'
        }
        $null = Add-BitLockerKeyProtector -MountPoint $MountPoint -TpmProtector 3>$null
    }

    $ids = @(Get-RecoveryPasswords | ForEach-Object { $_.KeyProtectorId })
    $enrollment = Get-Enrollment
    $noteKey = Get-Note 'KeyId'
    if ($ids -notcontains $noteKey) { $noteKey = '' }
    $pendingKey = Get-Note 'PendingKeyId'
    if ($ids -notcontains $pendingKey) { $pendingKey = '' }
    # Fleet confirmed that it holds $noteKey, and for the record this device is enrolled as now.
    $confirmed = $noteKey -and $enrollment -and ((Get-Note 'Enrollment') -eq $enrollment)

    $send = ''
    if ($ReplaceKey) {
        $send = New-RecoveryPassword
        $reason = 'new key, replacement requested'
    } elseif ($pendingKey) {
        $send = $pendingKey
        $reason = 'sent again, Fleet has not confirmed it yet'
    } elseif ($confirmed) {
        $removed = 0
        foreach ($id in ($ids | Where-Object { $_ -ne $noteKey })) {
            $null = Remove-BitLockerKeyProtector -MountPoint $MountPoint -KeyProtectorId $id 3>$null
            $removed++
        }
        Write-Output "recovery_key: unchanged, Fleet holds $noteKey"
        if ($removed -gt 0) { Write-Output "removed_other_recovery_passwords: $removed" }
    } elseif ($noteKey) {
        $send = $noteKey
        $reason = 'existing key, this enrolment of the device does not hold it yet'
    } else {
        $send = New-RecoveryPassword
        $reason = 'new key'
    }

    if ($send) {
        Set-Note 'PendingKeyId' $send
        $protector = Get-RecoveryPasswords | Where-Object { $_.KeyProtectorId -eq $send }
        if (-not $protector -or -not $protector.RecoveryPassword) { throw "Could not read recovery password $send." }
        $createdAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

        # From here to the end of the encryption the recovery password is only touched by
        # plain .NET calls and string operators, never handed to a PowerShell command:
        # commands and their arguments can end up in Windows' event log (PowerShell module
        # logging), these do not.
        $computer = $env:COMPUTERNAME.Replace('\', '\\').Replace('"', '\"')
        $json = '{"computer":"' + $computer + '","volume":"' + $MountPoint + '","recovery_key_id":"' + $send +
            '","recovery_password":"' + $protector.RecoveryPassword + '","created_at":"' + $createdAt +
            '","nonce":"' + $Nonce + '"}'
        Add-Type -AssemblyName System.Security
        $der = [Convert]::FromBase64String(($EscrowCertificate -replace '-----[A-Z ]+-----', '' -replace '\s', ''))
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
        $content = [System.Security.Cryptography.Pkcs.ContentInfo]::new([Text.Encoding]::UTF8.GetBytes($json))
        # AES-256-CBC explicitly: .NET Framework would otherwise default to 3DES.
        $aes256 = [System.Security.Cryptography.Pkcs.AlgorithmIdentifier]::new([System.Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.1.42'))
        $envelope = [System.Security.Cryptography.Pkcs.EnvelopedCms]::new($content, $aes256)
        $envelope.Encrypt([System.Security.Cryptography.Pkcs.CmsRecipient]::new($cert))
        $b64 = [Convert]::ToBase64String($envelope.Encode())
        $json = $null
        $content = $null
        $protector = $null
        $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }
        $cms = (@('-----BEGIN CMS-----') + $lines + @('-----END CMS-----')) -join "`n"

        # Fleet keeps this output. The key ID is not secret: it's shown on the BitLocker recovery screen.
        Write-Output 'FLEET-BITLOCKER-ESCROW v1'
        Write-Output "computer: $env:COMPUTERNAME"
        Write-Output "volume: $MountPoint"
        Write-Output "recovery_key_id: $send"
        Write-Output "created_at: $createdAt"
        Write-Output $cms
        Write-Output "recovery_key: $reason; waiting for Fleet to confirm"
    }

    $vol = Get-OsVolume
    if ($vol.ProtectionStatus -eq 'Off' -and $vol.VolumeStatus -ne 'FullyDecrypted') {
        # Windows' automatic device encryption (and a suspended BitLocker) keeps the disk key
        # unprotected until protection is switched on explicitly; it does not happen by itself,
        # even at 100%. Safe to do now that the TPM and recovery password protectors exist.
        # A drive that is still encrypting keeps reporting Off until it reaches 100%.
        try {
            $null = Resume-BitLocker -MountPoint $MountPoint 3>$null
            Write-Output 'protection_enable: requested'
        } catch {
            Write-Output "protection_enable: FAILED: $($_.Exception.Message)"
        }
        $vol = Get-OsVolume
    }
    Write-Output (Get-Status $vol)
    exit 0
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    try { Write-Output (Get-Status (Get-OsVolume)) } catch { }
    exit 1
}
