# CUSTOM: appcatalog. Built into our Fleet server (server/service/custom_app_installs.go),
# which runs it when someone presses "Install" on the device's App catalog page, or when
# IT installs an app on the device from Fleet. Not meant to be uploaded to Fleet by hand.
#
# What it does:
#   1. If the app has a vendor's download link: downloads the installer from there, into
#      a folder that only SYSTEM and administrators can write to, and checks that Windows
#      accepts its vendor signature and that the signer is who signed it when IT saved
#      the link (a link gives the vendor's current version, so there is no SHA-256).
#   2. If the link gave nothing usable, or the app has none: downloads the file kept on
#      the Fleet server, with the Fleet agent's own key (the server hands a file only to
#      the device it is being installed on), and checks that it is the one in the catalog
#      (SHA-256) and signed by the publisher the catalog expects.
#   3. Installs it without asking anything (.msi: msiexec /qn; .exe: with the options IT
#      set for the app), and removes the downloaded file.
#
# What it answers, and Fleet goes by nothing else: "FLEET-APP-INSTALL v1", then
# "result: installed" or "result: failed" with "reason: <keyword>". The words people read
# are the server's; this script never prints text of its own making into that answer.
# Runs as SYSTEM.

# Only the tests pass anything here. As parameters, and not as plain variables, so that
# nothing a PowerShell profile on the device defines can stand in for them.
param(
    [scriptblock]$DownloadProvider,
    [scriptblock]$LinkProvider,
    [scriptblock]$SignatureProvider,
    [scriptblock]$InstallProvider,
    [string]$NodeKeyFile,
    [string]$CertificateFile,
    [string]$WorkRoot,
    [switch]$StopAfterDownload
)

$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

# Which install this is, where the server is, and what the file must be. Fleet fills
# these in for every request.
# __REQUEST__

$Marker = 'FLEET-APP-INSTALL v1'
if (-not $NodeKeyFile) { $NodeKeyFile = Join-Path $env:ProgramFiles 'Orbit\secret-orbit-node-key.txt' }
# The certificate the agent was told to trust the server by (installers built with
# --fleet-certificate). Without it, Windows' own list of trusted authorities decides.
if (-not $CertificateFile) { $CertificateFile = Join-Path $env:ProgramFiles 'Orbit\fleet.pem' }
# Under Program Files: ordinary users cannot put or change files there, so nobody can
# swap the installer between the check and the install.
if (-not $WorkRoot) { $WorkRoot = Join-Path $env:ProgramFiles 'FleetCustom\Installers' }
$WorkDir = Join-Path $WorkRoot "install-$InstallId"

function Finish {
    param([string]$Result, [string]$Reason, $InstallerExit, [bool]$Restart)
    try { if (Test-Path -LiteralPath $WorkDir) { Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue } } catch { }
    Write-Output $Marker
    Write-Output "install: $InstallId"
    Write-Output "result: $Result"
    if ($Reason) { Write-Output "reason: $Reason" }
    if ($null -ne $InstallerExit) { Write-Output "installer_exit: $InstallerExit" }
    if ($Restart) { Write-Output 'restart: needed' }
    if ($script:Source) { Write-Output "source: $($script:Source)" }
    if ($script:UrlProblem) { Write-Output "url_problem: $($script:UrlProblem)" }
    if ($Result -eq 'installed') { exit 0 }
    exit 1
}

# Checks the server's certificate against the agent's own certificate file when Windows
# itself does not know the authority (a private one). Nothing else is waved through: a
# wrong name, or a chain that does not end in one of the file's certificates, fails.
$TlsSource = @'
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class FleetCustomTls {
    public static X509Certificate2Collection Roots = new X509Certificate2Collection();
    public static bool Check(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) {
        if (errors == SslPolicyErrors.None) { return true; }
        if (errors != SslPolicyErrors.RemoteCertificateChainErrors || Roots.Count == 0 || certificate == null) { return false; }
        X509Chain own = new X509Chain();
        own.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        own.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
        own.ChainPolicy.ExtraStore.AddRange(Roots);
        if (!own.Build(new X509Certificate2(certificate))) { return false; }
        string top = own.ChainElements[own.ChainElements.Count - 1].Certificate.Thumbprint;
        foreach (X509Certificate2 root in Roots) {
            if (string.Equals(root.Thumbprint, top, StringComparison.OrdinalIgnoreCase)) { return true; }
        }
        return false;
    }
    public static void Attach(HttpWebRequest request) {
        request.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(Check);
    }
}
'@

function Read-PemCertificates {
    param([string]$Path)
    $found = @()
    $text = [IO.File]::ReadAllText($Path)
    foreach ($m in [regex]::Matches($text, '-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----')) {
        $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))
        $found += , (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, $der))
    }
    return $found
}

# The three things done to the device. Only these are replaced in the tests (the
# providers are only set there), and on a test run the real install refuses.
function Get-Installer {
    # Downloads the file. Returns '' when it is there, else the keyword why not.
    # The agent's key is read here and never handed to a function or a command: with
    # PowerShell's module logging on, what is handed over is written to a log that
    # ordinary users can read.
    param([string]$Destination)
    $url = "$ServerUrl/api/fleet/orbit/custom/app_installer"
    $k = ([IO.File]::ReadAllText($NodeKeyFile)).Trim()
    if ($DownloadProvider) { return [string]$DownloadProvider.Invoke($url, $k, $Destination)[0] }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $request = [Net.HttpWebRequest][Net.WebRequest]::Create($url)
    $request.Method = 'POST'
    $request.ContentType = 'application/json'
    $request.Timeout = 60000
    $request.ReadWriteTimeout = 300000
    $request.AllowAutoRedirect = $false
    if (Test-Path -LiteralPath $CertificateFile) {
        if (-not ('FleetCustomTls' -as [type])) { Add-Type -TypeDefinition $TlsSource }
        [FleetCustomTls]::Roots.Clear()
        foreach ($c in @(Read-PemCertificates $CertificateFile)) { $null = [FleetCustomTls]::Roots.Add($c) }
        [FleetCustomTls]::Attach($request)
    }
    # The agent's key is made of letters and digits; it goes into the body as it is.
    $body = [Text.Encoding]::UTF8.GetBytes('{"orbit_node_key":"' + $k + '","install_id":' + $InstallId + '}')
    $k = $null
    $request.ContentLength = $body.Length
    try {
        $out = $request.GetRequestStream()
        try { $out.Write($body, 0, $body.Length) } finally { $out.Close() }
        $response = $request.GetResponse()
    } catch [Net.WebException] {
        if ($_.Exception.Response) { return 'download_refused' }
        return 'download_failed'
    } catch {
        return 'download_failed'
    }
    try {
        if ([int]$response.StatusCode -ne 200) { return 'download_refused' }
        $in = $response.GetResponseStream()
        $file = [IO.File]::Open($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $in.CopyTo($file) } finally { $file.Close(); $in.Close() }
    } catch {
        return 'download_failed'
    } finally {
        $response.Close()
    }
    return ''
}

function Get-FromLink {
    # Downloads what the vendor's link gives. Returns '' when it is there, else the keyword.
    param([string]$Url, [string]$Destination)
    if ($LinkProvider) { return [string]$LinkProvider.Invoke($Url, $Destination)[0] }
    # Redirects are followed by hand: every address on the way must be https.
    $response = $null
    $next = $Url
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        for ($hop = 0; $hop -lt 10; $hop++) {
            $address = [Uri]$next
            if (-not $address.IsAbsoluteUri -or $address.Scheme -cne 'https') { return 'url_download_failed' }
            $request = [Net.HttpWebRequest][Net.WebRequest]::Create($address)
            $request.Method = 'GET'
            $request.AllowAutoRedirect = $false
            $request.Timeout = 60000
            $request.ReadWriteTimeout = 300000
            # Some vendors' sites answer nothing useful to a client that names no browser.
            $request.UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) FleetAppCatalog'
            $response = $request.GetResponse()
            $code = [int]$response.StatusCode
            if ($code -lt 300 -or $code -ge 400) { break }
            $location = [string]$response.Headers['Location']
            $response.Close()
            $response = $null
            if (-not $location) { return 'url_download_failed' }
            $next = ([Uri]::new($address, $location)).AbsoluteUri
        }
    } catch {
        if ($response) { $response.Close() }
        return 'url_download_failed'
    }
    if (-not $response) { return 'url_download_failed' }
    try {
        if ([int]$response.StatusCode -ne 200) { return 'url_download_failed' }
        $in = $response.GetResponseStream()
        $file = [IO.File]::Open($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $in.CopyTo($file) } finally { $file.Close(); $in.Close() }
    } catch {
        return 'url_download_failed'
    } finally {
        $response.Close()
    }
    return ''
}

function Test-InstallerKind {
    # Whether the file starts the way an installer of that kind does.
    param([string]$Path, [string]$Wanted)
    $head = New-Object byte[] 8
    $stream = [IO.File]::OpenRead($Path)
    try { $got = $stream.Read($head, 0, 8) } finally { $stream.Close() }
    if ($Wanted -eq 'exe') { return ($got -ge 2 -and $head[0] -eq 0x4D -and $head[1] -eq 0x5A) }
    return ($got -ge 8 -and [BitConverter]::ToString($head) -eq 'D0-CF-11-E0-A1-B1-1A-E1')
}

function Get-InstallerSignature {
    # What Windows says about the file's signature: its verdict, the signer's thumbprint, and
    # the SHA-256 of the signer's whole subject as the certificate has it (the same for a
    # renewed certificate of the same vendor).
    param([string]$Path)
    if ($SignatureProvider) { return (& $SignatureProvider $Path) }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    $thumbprint = ''
    if ($sig.SignerCertificate) { $thumbprint = [string]$sig.SignerCertificate.Thumbprint }
    $subjectId = ''
    if ($sig.SignerCertificate) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $subjectId = ([BitConverter]::ToString($sha.ComputeHash($sig.SignerCertificate.SubjectName.RawData))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
    }
    return [pscustomobject]@{ Status = [string]$sig.Status; Thumbprint = $thumbprint; SubjectId = $subjectId }
}

function Invoke-Installer {
    # Runs the installer and returns its exit code.
    param([string]$Program, [string]$ArgumentLine)
    if ($InstallProvider) { return [int](& $InstallProvider $Program $ArgumentLine) }
    if ($env:FLEET_CUSTOM_TEST_RUN) { throw 'This is a test run: nothing is installed.' }
    $started = @{ FilePath = $Program; Wait = $true; PassThru = $true; WindowStyle = 'Hidden' }
    if ($ArgumentLine) { $started.ArgumentList = $ArgumentLine }
    $process = Start-Process @started
    return [int]$process.ExitCode
}

# 1. The agent's key, and a folder of our own.
$keyOk = $false
try { $keyOk = ([IO.File]::ReadAllText($NodeKeyFile)).Trim() -match '^[A-Za-z0-9+/=_-]{8,}$' } catch { }
if (-not $keyOk) { Finish 'failed' 'no_agent_key' }
try {
    if (Test-Path -LiteralPath $WorkDir) { Remove-Item -LiteralPath $WorkDir -Recurse -Force }
    $null = New-Item -ItemType Directory -Path $WorkDir -Force
    # SYSTEM's own temporary folder (C:\Windows\Temp) can be written to by ordinary users,
    # and installers unpack and run things from there. Ours is under Program Files.
    $tmp = Join-Path $WorkDir 'tmp'
    $null = New-Item -ItemType Directory -Path $tmp -Force
    $env:TEMP = $tmp
    $env:TMP = $tmp
} catch {
    Finish 'failed' 'cannot_prepare'
}
$installer = Join-Path $WorkDir "installer.$Kind"

# 2. The vendor's link first. It gives the vendor's current version, so there is no
# SHA-256 to compare: Windows must accept the file's signature, and the signer must be
# who signed it when IT saved the link.
$script:Source = ''
$script:UrlProblem = ''
$sourceUrl = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($SourceUrlB64))
if ($sourceUrl) {
    $why = ''
    try {
        $why = Get-FromLink $sourceUrl $installer
        if (-not $why -and -not (Test-Path -LiteralPath $installer)) { $why = 'url_download_failed' }
        if (-not $why -and -not (Test-InstallerKind $installer $Kind)) { $why = 'url_not_installer' }
        if (-not $why) {
            $sig = Get-InstallerSignature $installer
            if ("$($sig.Status)" -eq 'NotSigned') { $why = 'url_not_signed' }
            elseif ("$($sig.Status)" -ne 'Valid') { $why = 'url_signature_invalid' }
            elseif (-not $UrlSignerId -or "$($sig.SubjectId)" -cne $UrlSignerId) { $why = 'url_signer_mismatch' }
        }
    } catch {
        if (-not $why) { $why = 'url_signature_invalid' }
    }
    if ($why) {
        $script:UrlProblem = $why
        try { if (Test-Path -LiteralPath $installer) { Remove-Item -LiteralPath $installer -Force } } catch { Finish 'failed' 'cannot_prepare' }
        if (-not $HasFile) { Finish 'failed' $why }
    } else {
        $script:Source = 'url'
    }
}

# 3. Else the file kept on the Fleet server: download, and check what arrived.
if (-not $script:Source) {
$script:Source = 'file'
$problem = Get-Installer $installer
if ($problem) { Finish 'failed' $problem }
if (-not (Test-Path -LiteralPath $installer)) { Finish 'failed' 'download_failed' }
$hash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash
if ($hash -ne $Sha256) { Finish 'failed' 'hash_mismatch' }
if ($StopAfterDownload) { Finish 'failed' 'installer_not_run' }

if ($SignerThumbprint) {
    $sig = $null
    try { $sig = Get-InstallerSignature $installer } catch { Finish 'failed' 'signature_invalid' }
    if ("$($sig.Status)" -eq 'NotSigned') { Finish 'failed' 'not_signed' }
    if ("$($sig.Status)" -ne 'Valid') { Finish 'failed' 'signature_invalid' }
    if ("$($sig.Thumbprint)" -ne $SignerThumbprint) { Finish 'failed' 'signer_mismatch' }
}
}

# 4. Install.
$arguments = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ArgumentsB64))
if ($Kind -eq 'msi') {
    $program = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    $line = ('/i "{0}" /qn /norestart {1}' -f $installer, $arguments).Trim()
} else {
    $program = $installer
    $line = $arguments
}
$code = $null
try { $code = Invoke-Installer $program $line } catch { Finish 'failed' 'installer_not_run' }
# 3010 and 1641: installed, and Windows wants a restart to finish.
if ($code -eq 0) { Finish 'installed' '' $code $false }
if ($code -eq 3010 -or $code -eq 1641) { Finish 'installed' '' $code $true }
Finish 'failed' 'installer_failed' $code
