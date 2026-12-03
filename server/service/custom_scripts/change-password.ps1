# CUSTOM: passwords. Built into our Fleet server (server/service/custom_passwords.go), which
# fills in the escrow certificate and the lines above this text, and runs it. Not meant to
# be uploaded to Fleet by hand.
#
# Sets a new password for one local account ("Change password" on the device's page in
# Fleet). Optionally Windows is told to ask the user for a new password at the next
# sign-in. Two ways, chosen in Fleet:
#   - A random password, made here on the device and printed only encrypted to the escrow
#     certificate: Fleet's database never holds it in readable form, and neither does this
#     script's text.
#   - A password IT typed in Fleet ($TypedSealed). It arrives sealed with a key made from
#     this device's own agent key (a file only SYSTEM and administrators can read), so
#     what is in this script's text, and so in Windows' PowerShell log, is of no use to
#     anyone else on the device. Nothing is sent back: IT knows the password.
#
# Fleet puts above this text, for every run:
#   $Nonce       a one-time value. It goes inside the encrypted part, which is how Fleet
#                knows that a password was made in the run it arrived with.
#   $UserB64     the account name, base64 of its UTF-8 bytes (so that no name, whatever
#                characters it has, can ever be read as PowerShell).
#   $ForceChange $true: the user must choose a new password at the next sign-in.
#   $TypedSealed only for a typed password: base64 of IV + AES-256-CBC ciphertext +
#                HMAC-SHA256 tag.
# Runs as SYSTEM.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if ($null -eq $Nonce) { $Nonce = '' }
if ($null -eq $UserB64) { $UserB64 = '' }
if ($null -eq $ForceChange) { $ForceChange = $true }
if ($null -eq $TypedSealed) { $TypedSealed = '' }
# The agent's enrolment key. It changes when the device is enrolled afresh.
if (-not $NodeKeyFile) { $NodeKeyFile = Join-Path $env:ProgramFiles 'Orbit\secret-orbit-node-key.txt' }
$EscrowCertificate = @'
__ESCROW_CERTIFICATE__
'@

# Account flags, as Windows names them.
$DontExpirePassword = 0x10000

# The account's directory entry: for its flags, and for "must change at next sign-in",
# which no Windows cmdlet can set. $AccountEntryProvider is only set by the tests.
function Get-AccountEntry {
    param([string]$Name)
    if ($AccountEntryProvider) { return (& $AccountEntryProvider $Name) }
    return [ADSI]"WinNT://$env:COMPUTERNAME/$Name,user"
}

# 12 random characters in three groups: letters and digits only, none that look alike
# (0/O, 1/l/I), because it is read from a screen and typed by hand. Always has a small
# letter, a capital and a digit, and the dashes count as symbols, so it also passes
# Windows' "must meet complexity requirements" setting.
function New-TemporaryPassword {
    $alphabet = 'abcdefghijkmnpqrstuvwxyz' + 'ABCDEFGHJKLMNPQRSTUVWXYZ' + '23456789'
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $one = [byte[]]::new(1)
    $limit = 256 - (256 % $alphabet.Length) # bytes above it would favour some characters
    while ($true) {
        $chars = [char[]]::new(12)
        $i = 0
        while ($i -lt 12) {
            $rng.GetBytes($one)
            if ($one[0] -lt $limit) {
                $chars[$i] = $alphabet[$one[0] % $alphabet.Length]
                $i++
            }
        }
        $text = [string]::new($chars)
        if ($text -cmatch '[a-z]' -and $text -cmatch '[A-Z]' -and $text -cmatch '[0-9]') {
            return $text.Substring(0, 4) + '-' + $text.Substring(4, 4) + '-' + $text.Substring(8, 4)
        }
    }
}

# Opens what Fleet sealed for this device and returns it as a SecureString. The two keys
# are made from the agent's key and this run's one-time value, so a sealed password only
# opens on the device, and in the run, it was made for.
function Open-Sealed {
    param([string]$Sealed)
    try { $agentKey = [IO.File]::ReadAllBytes($NodeKeyFile) } catch { $agentKey = @() }
    if ($agentKey.Length -eq 0) { throw "This device's agent key could not be read, so the password Fleet sent cannot be opened." }
    # The agent's key is what makes the sealed password useless to everyone else on this
    # device, as long as ordinary users cannot read that file. The agent writes it that way.
    # Should it not be so here, a typed password is not safe on this device: stop before
    # anything is opened. (Everyone, Authenticated Users, Users, Interactive, Anonymous,
    # Guests; "read data", or one of the generic rights that include it.)
    $anyone = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4', 'S-1-5-7', 'S-1-5-32-546')
    try {
        $rules = [IO.File]::GetAccessControl($NodeKeyFile).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    } catch {
        throw "The permissions of this device's agent key could not be checked, so a typed password is not set here: $($_.Exception.Message)"
    }
    foreach ($rule in $rules) {
        $rights = [long][int]$rule.FileSystemRights -band 0xFFFFFFFFL
        if ("$($rule.AccessControlType)" -eq 'Allow' -and $anyone -contains $rule.IdentityReference.Value -and ($rights -band 0x90000001L) -ne 0) {
            throw "On this device ordinary users can read the agent's key, so a password typed in Fleet would not be safe here. Leave the password empty in Fleet and the device makes one."
        }
    }
    $blob = [Convert]::FromBase64String($Sealed)
    if ($blob.Length -lt 64 -or (($blob.Length - 48) % 16) -ne 0) { throw 'The password Fleet sent has an unexpected form.' }
    $derive = [Security.Cryptography.HMACSHA256]::new($agentKey)
    $encKey = $derive.ComputeHash([Text.Encoding]::UTF8.GetBytes('fleet-custom-seal-enc:' + $Nonce))
    $macKey = $derive.ComputeHash([Text.Encoding]::UTF8.GetBytes('fleet-custom-seal-mac:' + $Nonce))
    $body = [byte[]]::new($blob.Length - 32)
    [Array]::Copy($blob, 0, $body, 0, $body.Length)
    $expected = [Security.Cryptography.HMACSHA256]::new($macKey).ComputeHash($body)
    $differ = 0
    for ($i = 0; $i -lt 32; $i++) { $differ = $differ -bor ($expected[$i] -bxor $blob[$body.Length + $i]) }
    if ($differ -ne 0) {
        throw 'The password Fleet sent was made for another enrolment of this device, or was changed on the way. Ask for the change again in Fleet.'
    }
    $aes = [Security.Cryptography.Aes]::Create()
    $aes.Mode = [Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = $encKey
    $iv = [byte[]]::new(16)
    [Array]::Copy($blob, 0, $iv, 0, 16)
    $aes.IV = $iv
    $plain = $aes.CreateDecryptor().TransformFinalBlock($body, 16, $body.Length - 16)
    $chars = [Text.Encoding]::UTF8.GetChars($plain)
    $secure = [Security.SecureString]::new()
    foreach ($c in $chars) { $secure.AppendChar($c) }
    $secure.MakeReadOnly()
    [Array]::Clear($plain, 0, $plain.Length)
    [Array]::Clear($chars, 0, $chars.Length)
    if ($secure.Length -eq 0) { throw 'The password Fleet sent is empty.' }
    return $secure
}

try {
    if ($Nonce -notmatch '^[0-9a-f]{32}$') { throw 'This script is run by Fleet, not by hand.' }
    $User = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($UserB64))
    if (-not $User) { throw 'No account was named.' }

    # Exact name (Get-LocalUser -Name would take wildcards).
    $account = @(Get-LocalUser | Where-Object { $_.Name -eq $User })
    if ($account.Count -ne 1) { throw "There is no local account named '$User' on this device." }
    $account = $account[0]
    if ("$($account.PrincipalSource)" -ne 'Local') {
        throw "'$User' is not a local account (it is a $($account.PrincipalSource) account), so its password is not changed here."
    }
    $notes = @()
    $warning = ''
    # Remarks go to Fleet as keywords; Fleet has the words for them.
    if (-not $account.Enabled) { $notes += 'account_disabled' }

    # From here on the password is only touched by plain .NET calls and string operators,
    # and handed to Windows as a SecureString. It is never an argument of a PowerShell
    # command: commands and their arguments can end up in Windows' event log (PowerShell
    # module logging), these do not.
    $typed = [bool]$TypedSealed
    $changed = $false
    $lastError = ''
    $b64 = ''
    if ($typed) {
        $secure = Open-Sealed $TypedSealed
        try {
            Set-LocalUser -SID $account.SID -Password $secure
            $changed = $true
        } catch {
            throw "Windows did not accept the password typed in Fleet for '$User': $($_.Exception.Message)"
        }
    } else {
        Add-Type -AssemblyName System.Security
        $der = [Convert]::FromBase64String(($EscrowCertificate -replace '-----[A-Z ]+-----', '' -replace '\s', ''))
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
        # AES-256-CBC explicitly: .NET Framework would otherwise default to 3DES.
        $aes256 = [System.Security.Cryptography.Pkcs.AlgorithmIdentifier]::new([System.Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.1.42'))

        # A password Windows refuses (say, it happens to contain the account's name) is
        # replaced by another one; a setting no password of this kind can meet ends the run.
        for ($try = 0; $try -lt 3 -and -not $changed; $try++) {
            $password = New-TemporaryPassword
            # Encrypted before the account is touched: if that fails, nothing has changed.
            $json = '{"password":"' + $password + '","nonce":"' + $Nonce + '"}'
            $content = [System.Security.Cryptography.Pkcs.ContentInfo]::new([Text.Encoding]::UTF8.GetBytes($json))
            $envelope = [System.Security.Cryptography.Pkcs.EnvelopedCms]::new($content, $aes256)
            $envelope.Encrypt([System.Security.Cryptography.Pkcs.CmsRecipient]::new($cert))
            $b64 = [Convert]::ToBase64String($envelope.Encode())
            $secure = [Security.SecureString]::new()
            foreach ($c in $password.ToCharArray()) { $secure.AppendChar($c) }
            $secure.MakeReadOnly()
            $password = $null
            $json = $null
            $content = $null
            try {
                Set-LocalUser -SID $account.SID -Password $secure
                $changed = $true
            } catch {
                $lastError = $_.Exception.Message
            }
        }
        if (-not $changed) { throw "Windows did not accept a new password for '$User': $lastError" }
    }

    $mustChange = $false
    if ($ForceChange) {
        if (-not $account.UserMayChangePassword) {
            $notes += 'may_not_change'
        } else {
            try {
                $entry = Get-AccountEntry $account.Name
                $flags = [int]$entry.Get('UserFlags')
                if (($flags -band $DontExpirePassword) -ne 0) {
                    # Windows does not ask an account whose password never expires.
                    $entry.Put('UserFlags', ($flags -band (-bnot $DontExpirePassword)))
                    $entry.SetInfo()
                    $notes += 'never_expires_off'
                }
                $entry.Put('PasswordExpired', 1)
                $entry.SetInfo()
                $mustChange = $true
            } catch {
                $notes += 'must_change_failed'
                $warning = "warning: could not set 'must change at next sign-in': $($_.Exception.Message)"
            }
        }
    }

    if ($typed) {
        Write-Output 'FLEET-PASSWORD-SET v1'
    } else {
        $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }
        # Fleet keeps this output. Nothing in it is readable without the escrow key.
        Write-Output 'FLEET-TEMP-PASSWORD v1'
        Write-Output ((@('-----BEGIN CMS-----') + $lines + @('-----END CMS-----')) -join "`n")
    }
    if ($warning) { Write-Output $warning }
    foreach ($note in $notes) { Write-Output "note: $note" }
    if ($mustChange) {
        Write-Output "password_changed: $($account.Name), a new one must be chosen at the next sign-in"
    } else {
        Write-Output "password_changed: $($account.Name)"
    }
    exit 0
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
