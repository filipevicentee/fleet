# CUSTOM: passwords. Built into our Fleet server (server/service/custom_passwords.go), which
# fills in the escrow certificate and the lines above this text, and runs it. Not meant to
# be uploaded to Fleet by hand.
#
# Sets a new password for one local account ("Change password" on the device's page in
# Fleet). Optionally Windows is told to ask the user for a new password at the next
# sign-in, and optionally the account is signed out of the device right after the change
# (so that the new password is needed at once; what the user had open is lost). Two ways,
# chosen in Fleet:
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
#   $SignOut     $true: sign the account out of this device once the password is set.
#   $TypedSealed only for a typed password: base64 of IV + AES-256-CBC ciphertext +
#                HMAC-SHA256 tag.
# Runs as SYSTEM.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if ($null -eq $Nonce) { $Nonce = '' }
if ($null -eq $UserB64) { $UserB64 = '' }
if ($null -eq $ForceChange) { $ForceChange = $true }
if ($null -eq $SignOut) { $SignOut = $false }
# How long to wait for Windows to finish signing the account out before answering Fleet.
if ($null -eq $SignOutWaitSeconds) { $SignOutWaitSeconds = 20 }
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

# Who is signed in to this device, as Windows' session manager has it: one
# "session number|domain|user" for every session someone is signed in to, and
# "session number|?" for one Windows would not tell about. This only reads.
$SessionListSource = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class FleetCustomSessionList {
    [StructLayout(LayoutKind.Sequential)]
    private struct Info { public int SessionId; public IntPtr StationName; public int State; }
    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "WTSEnumerateSessionsW")]
    private static extern bool Enumerate(IntPtr server, int reserved, int version, out IntPtr list, out int count);
    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "WTSQuerySessionInformationW")]
    private static extern bool Query(IntPtr server, int session, int what, out IntPtr buffer, out int bytes);
    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);
    private static string Text(int session, int what) {
        IntPtr buffer; int bytes;
        if (!Query(IntPtr.Zero, session, what, out buffer, out bytes)) { return null; }
        try { return Marshal.PtrToStringUni(buffer) ?? ""; } finally { WTSFreeMemory(buffer); }
    }
    public static string[] Read() {
        IntPtr list; int count;
        if (!Enumerate(IntPtr.Zero, 0, 1, out list, out count)) {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
        List<string> found = new List<string>();
        try {
            int size = Marshal.SizeOf(typeof(Info));
            for (int i = 0; i < count; i++) {
                Info info = (Info)Marshal.PtrToStructure(new IntPtr(list.ToInt64() + (long)i * size), typeof(Info));
                if (info.State == 6) { continue; }       // WTSListen: waits for a connection, nobody is signed in
                string user = Text(info.SessionId, 5);   // WTSUserName
                string domain = Text(info.SessionId, 7); // WTSDomainName
                if (user == null || domain == null) { found.Add(info.SessionId + "|?"); continue; }
                if (user.Length == 0) { continue; }      // nobody is signed in to it
                found.Add(info.SessionId + "|" + domain + "|" + user);
            }
        } finally { WTSFreeMemory(list); }
        return found.ToArray();
    }
}
'@

# Which of Windows' sessions (lines as above) are this local account's. $Own is the session
# this script runs in, never one to sign out; neither is session 0, the services' own.
# The account is told by its SID, not by its name: a session keeps the name its account
# had when it signed in. An error when that cannot be told for sure: "could not tell" is
# never taken for "not signed in".
function Select-AccountSessions {
    param([string[]]$Lines, [string]$Sid, [int]$Own)
    $ids = @()
    $unknown = 0
    foreach ($line in $Lines) {
        # Neither a computer's name nor an account's can have a "|" in it.
        $parts = "$line".Split('|')
        if ($parts.Count -ne 3) { $unknown++; continue }
        $id = [int]$parts[0]
        if ($id -eq 0 -or $id -eq $Own) { continue }
        # A local account is signed in as "<this computer>\<name>".
        if ($parts[1] -ne $env:COMPUTERNAME) { continue }
        try {
            $found = [Security.Principal.NTAccount]::new($parts[1], $parts[2]).Translate([Security.Principal.SecurityIdentifier]).Value
        } catch {
            # A name that is no local account's any more: it may be this one's old name.
            $unknown++
            continue
        }
        if ($found -eq $Sid) { $ids += $id }
    }
    if ($ids.Count -eq 0 -and $unknown -gt 0) { throw 'Windows would not say who is signed in to some of its sessions.' }
    return $ids
}

# The two things done about the account's sessions. Only these are replaced in the tests
# ($SessionProvider is only set there), and on a test run the real ones refuse.
function Get-AccountSessions {
    # The numbers of the sessions this local account is signed in to (also one left behind
    # by "switch user").
    param([string]$Name, [string]$Sid)
    if ($SessionProvider) { return @(& $SessionProvider 'list' $Name) }
    if ($env:FLEET_CUSTOM_TEST_RUN) { throw 'This is a test run: nobody is signed out.' }
    if (-not ('FleetCustomSessionList' -as [type])) { Add-Type -TypeDefinition $SessionListSource }
    return @(Select-AccountSessions ([FleetCustomSessionList]::Read()) $Sid ([Diagnostics.Process]::GetCurrentProcess().SessionId))
}

function Stop-AccountSession {
    # Tells Windows to sign that session out, and comes back at once: Windows closes what
    # is open in it in its own time.
    param([int]$Id)
    if ($SessionProvider) { $null = & $SessionProvider 'signout' $Id; return }
    if ($env:FLEET_CUSTOM_TEST_RUN) { throw 'This is a test run: nobody is signed out.' }
    if ($Id -eq 0 -or $Id -eq [Diagnostics.Process]::GetCurrentProcess().SessionId) { throw "Session $Id is not signed out." }
    if (-not ('FleetCustom.SessionEnd' -as [type])) {
        Add-Type -Namespace 'FleetCustom' -Name 'SessionEnd' -MemberDefinition '[DllImport("wtsapi32.dll", SetLastError = true)] public static extern bool WTSLogoffSession(IntPtr server, int session, bool wait);'
    }
    if (-not [FleetCustom.SessionEnd]::WTSLogoffSession([IntPtr]::Zero, $Id, $false)) { throw "Windows refused to sign session $Id out." }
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

    # Last, and only now that the password is set and what Fleet needs is printed: whatever
    # goes wrong here, the change stands and Fleet knows the password.
    $signedOut = ''
    if ($SignOut) {
        try {
            $sessions = @(Get-AccountSessions $account.Name "$($account.SID)")
            if ($sessions.Count -eq 0) {
                $signedOut = 'not_signed_in'
            } else {
                foreach ($id in $sessions) { Stop-AccountSession $id }
                # Looked at again for a while, to be able to say that it is done.
                $signedOut = 'started'
                for ($i = 0; $i -lt $SignOutWaitSeconds -and $signedOut -eq 'started'; $i++) {
                    Start-Sleep -Seconds 1
                    try { if (@(Get-AccountSessions $account.Name "$($account.SID)").Count -eq 0) { $signedOut = 'done' } } catch { break }
                }
            }
        } catch {
            $signedOut = 'failed'
            Write-Output "warning: could not sign '$($account.Name)' out: $($_.Exception.Message)"
        }
        Write-Output "signout: $signedOut"
    }

    $summary = "password_changed: $($account.Name)"
    if ($mustChange) { $summary += ', a new one must be chosen at the next sign-in' }
    if ($signedOut -eq 'done') { $summary += ', signed out' }
    Write-Output $summary
    exit 0
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
