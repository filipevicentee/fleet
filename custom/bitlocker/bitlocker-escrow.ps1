# CUSTOM: bitlocker
# Turns on BitLocker for C: (TPM, XTS-AES 256, full disk) and escrows a new recovery
# password encrypted to our escrow certificate. Fleet only ever stores the ciphertext.
#
# Every run rotates the key: a new recovery password is added and printed (encrypted),
# then all older recovery passwords are removed. The plaintext password is never written
# to the output. Recover a key with custom/bitlocker/fleet-bitlocker-recovery.
# Runs as SYSTEM through Fleet's "Run script". Safe to run again at any time.

$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue' # BitLocker cmdlets print new recovery passwords as warnings
$ProgressPreference = 'SilentlyContinue'

$MountPoint = 'C:'
$EncryptionMethod = 'XtsAes256'
$TpmProtectorTypes = @('Tpm', 'TpmPin', 'TpmStartupKey', 'TpmPinStartupKey')
$EscrowCertificate = @'
-----BEGIN CERTIFICATE-----
MIIFfTCCA2WgAwIBAgIUEPat5npuQuNQQJwoa9EG4h2i8UswDQYJKoZIhvcNAQEL
BQAwTTEzMDEGA1UEAwwqSW5kaWUgQ2FtcGVycyBGbGVldCBEaXNrIEVuY3J5cHRp
b24gRXNjcm93MRYwFAYDVQQKDA1JbmRpZSBDYW1wZXJzMB4XDTI2MTExMzE1MTEy
OVoXDTM2MTExMDE1MTEyOVowTTEzMDEGA1UEAwwqSW5kaWUgQ2FtcGVycyBGbGVl
dCBEaXNrIEVuY3J5cHRpb24gRXNjcm93MRYwFAYDVQQKDA1JbmRpZSBDYW1wZXJz
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAhrC9I0JfFcVKgmTzQf0R
LOB99Mu3T0jyk99OtV6bdyN4k9GXW7ou2ndKVGaZuOZ3sijHCDGPBplWVqeSB3ab
LWewU7NQn822qTIktTrBF0tb7z6arYpFfvx/HUae/p8y7E56etuYmAwEp1KkHpWd
g6BYJF2910iOEUxy4P/cbgaBsFpRIHbCIYNu+JJsM3yJHYGXvtNSwoTm/kcGttLa
tkGvV7wDdcjeJfeKDMi6/Otocn5NWGFWrBBIosfvpav2/KaRlY9Pb7pFCP0+60vh
E64XD0RAsK1fhb7LwfY7Rc5lIiWgwAc5zc20PI2VZE6nvnGMVrtNmYqWOaeN7iMi
ci0if6ZZw8d2Ubi0lSIXJ9Z17F6nmVF+xaXMQ+0rC1Jh5RU9ZP3oC7RISApJAbSq
SlJMa5vsKGn4sX2mD1vBw1tisvqF3/QQudItbeMgRkZjYVatrNBpMXwKyL9nQlej
SIw2lDTdVNBX/9WWEoXP1441aH1Gc35vG5sIkIoq2UnWUUQeaS1DFjDMctmgc9Sc
cBU4ky8GmvHGLAMYfBNPRVarKGqRWpW9fXdb/LGTUgZeOg8c0ZDSU392wi7cXaU1
DY4fJctaYBIkr5ZXmPQIq5JX5X07oXCSWUKsWQ/tt3cLmuFFsAvigbOrNYRsee2m
mgKDFfgiE+uLcBASEEk5XxUCAwEAAaNVMFMwDAYDVR0TAQH/BAIwADAOBgNVHQ8B
Af8EBAMCBDAwFAYDVR0lBA0wCwYJKwYBBAGCN1ABMB0GA1UdDgQWBBQjFbCbEfB0
/AG096wV01wiNEMu2TANBgkqhkiG9w0BAQsFAAOCAgEAQHjLeytTmP14jJWreWJa
O23fA2tyzeGAcett2XbHYzxF0s5OnhUBk/IcKcXLYIClCN25pW7hWR9sUYz15ak7
HVc/maojZBTPitR8ylAWATlUPKhym+ZVYT0vx5o8YfNzACBKSvKWtAyOjvS0Movx
ZHouGFK6Mb2J3JVTyJO/kEdS1ppWJEWsIJGJ+JvqxCCH8ZSMFwZDlQdWXs25vrxd
ZSAr6Mqu55vfSv2h/WxyZb4z6eRY0fwha3j3KbEMRqp3J9ybRyqi1OeuibJbDeev
QgR3XVp29+tjwgKp1pj02YGJrXpRW1ZW0vbz65QuphQAEX1BB1dheWHjArEmkcTQ
VewmtGZYFDNMytqKeG9OS9BYTZLHxiiK6QPArw9ZDlS8Ih9uPQlmIMJgixkpq03j
KJw5QV7Zm7j+ptF0QBxchW0vv5TPkdr5xVyi0Xwzz2u7qA+yU/xMB03LAJqS7Fsr
FrQ8o4vwmo+mr5EsIxbRpBV/eutCr4kaXggRt3FE03tAVZw02oTV4X/+uQEedUSe
ZiBxszdcMLYJepH5nEFC0+JMAdgIvv2XlEb6BoWHOKcRhEhLIA+Mb9DduI0k8X0I
gLdFcPRQop6hN+3DKwCIeLPCra8UysAKtsOiaHXbkZ1A99DmQLBqMnBQ3njFQRKi
ZHZYl3p6ZQ95cA6TZdbsOeM=
-----END CERTIFICATE-----
'@

function Protect-ForEscrow {
    param([Parameter(Mandatory = $true)][string]$Text)
    Add-Type -AssemblyName System.Security
    $der = [Convert]::FromBase64String(($EscrowCertificate -replace '-----[A-Z ]+-----', '' -replace '\s', ''))
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der)
    $content = New-Object System.Security.Cryptography.Pkcs.ContentInfo -ArgumentList (, [Text.Encoding]::UTF8.GetBytes($Text))
    # AES-256-CBC explicitly: .NET Framework would otherwise default to 3DES.
    $aes256 = New-Object System.Security.Cryptography.Pkcs.AlgorithmIdentifier -ArgumentList (New-Object System.Security.Cryptography.Oid -ArgumentList '2.16.840.1.101.3.4.1.42')
    $cms = New-Object System.Security.Cryptography.Pkcs.EnvelopedCms -ArgumentList $content, $aes256
    $cms.Encrypt((New-Object System.Security.Cryptography.Pkcs.CmsRecipient -ArgumentList $cert))
    $b64 = [Convert]::ToBase64String($cms.Encode())
    $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }
    return ((@('-----BEGIN CMS-----') + $lines + @('-----END CMS-----')) -join "`n")
}

function Get-OsVolume { Get-BitLockerVolume -MountPoint $MountPoint }

function Get-RecoveryPasswordIds($Volume) {
    @($Volume.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' } | ForEach-Object { $_.KeyProtectorId })
}

function Get-Status($Volume) {
    $types = ($Volume.KeyProtector | ForEach-Object { $_.KeyProtectorType }) -join ','
    "status: volume=$($Volume.VolumeStatus) protection=$($Volume.ProtectionStatus) method=$($Volume.EncryptionMethod) encrypted=$($Volume.EncryptionPercentage)% protectors=$types"
}

if (-not $Testing) {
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
            $null = Add-BitLockerKeyProtector -MountPoint $MountPoint -TpmProtector 3>$null
        }

        $oldIds = @(Get-RecoveryPasswordIds (Get-OsVolume))
        $null = Add-BitLockerKeyProtector -MountPoint $MountPoint -RecoveryPasswordProtector 3>$null
        $new = @((Get-OsVolume).KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' -and $oldIds -notcontains $_.KeyProtectorId })
        if ($new.Count -ne 1) { throw "Expected 1 new recovery password, found $($new.Count)." }
        $new = $new[0]

        $createdAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        $payload = [ordered]@{
            computer          = $env:COMPUTERNAME
            volume            = $MountPoint
            recovery_key_id   = $new.KeyProtectorId
            recovery_password = $new.RecoveryPassword
            created_at        = $createdAt
        } | ConvertTo-Json -Compress
        $cms = Protect-ForEscrow -Text $payload
        $payload = $null

        # Fleet keeps this output. The key ID is not secret: it's shown on the BitLocker recovery screen.
        Write-Output 'FLEET-BITLOCKER-ESCROW v1'
        Write-Output "computer: $env:COMPUTERNAME"
        Write-Output "volume: $MountPoint"
        Write-Output "recovery_key_id: $($new.KeyProtectorId)"
        Write-Output "created_at: $createdAt"
        Write-Output $cms

        # Only after the new key is escrowed: remove older recovery passwords so only ours works.
        foreach ($id in $oldIds) {
            $null = Remove-BitLockerKeyProtector -MountPoint $MountPoint -KeyProtectorId $id 3>$null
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
        if ($oldIds.Count -gt 0) { Write-Output "removed_old_recovery_passwords: $($oldIds.Count)" }
        exit 0
    } catch {
        Write-Output "ERROR: $($_.Exception.Message)"
        try { Write-Output (Get-Status (Get-OsVolume)) } catch { }
        exit 1
    }
}
