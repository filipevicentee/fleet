# CUSTOM: erase. Test tool, NOT part of Fleet. Starts Windows' own remote wipe inside a
# Hyper-V test VM the same way server/service/custom_scripts/erase-device.ps1 does (a
# one-time scheduled task running as SYSTEM), so the ordinary and the protected wipe can be
# compared without going through Fleet. Refuses on anything that is not a Hyper-V VM.
#
# In PowerShell as administrator, inside the VM:
#   powershell -ExecutionPolicy Bypass -File .\vm-wipe-test.ps1 -Info              changes nothing
#   powershell -ExecutionPolicy Bypass -File .\vm-wipe-test.ps1 -Mode Ordinary     doWipeMethod
#   powershell -ExecutionPolicy Bypass -File .\vm-wipe-test.ps1 -Mode Protected    doWipeProtectedMethod (custom11)

[CmdletBinding(DefaultParameterSetName = 'Info')]
param(
    [Parameter(ParameterSetName = 'Info')][switch]$Info,
    [Parameter(ParameterSetName = 'Wipe', Mandatory = $true)][ValidateSet('Ordinary', 'Protected')][string]$Mode,
    [Parameter(ParameterSetName = 'Wipe')][ValidateRange(10, 3600)][int]$DelaySeconds = 30
)

$ErrorActionPreference = 'Stop'
$TaskName = 'FleetCustomVmWipeTest'
$ResultFile = Join-Path $env:ProgramData 'vm-wipe-test.txt'

# The VM check comes first, so that it also holds in a shell without administrator rights.
$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.Manufacturer -ne 'Microsoft Corporation' -or $cs.Model -ne 'Virtual Machine') {
    Write-Output "This is not a Hyper-V virtual machine ($($cs.Manufacturer) $($cs.Model)). Nothing was changed."
    exit 1
}
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Output 'Run this in PowerShell as administrator. Nothing was changed.'
    exit 1
}

function Invoke-Program {
    param([string]$Path, [string[]]$Arguments)
    # Windows PowerShell turns a program's error stream into errors; they must not stop this.
    $ErrorActionPreference = 'Continue'
    return (& $Path @Arguments 2>&1 | ForEach-Object { "$_" } | Where-Object { $_.Trim() -and $_ -ne 'System.Management.Automation.RemoteException' })
}

function Show-Info {
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    Write-Output '== Windows'
    Write-Output "$($os.Caption) $($cv.DisplayVersion), build $($cv.CurrentBuild).$($cv.UBR), installed $($os.InstallDate.ToString('yyyy-MM-dd HH:mm'))"
    Write-Output ("C: free: {0:N1} GB" -f ((Get-PSDrive C).Free / 1GB))

    Write-Output ''
    Write-Output '== BitLocker (C:)'
    try {
        $bl = Get-BitLockerVolume -MountPoint 'C:'
        Write-Output "Protection: $($bl.ProtectionStatus), status: $($bl.VolumeStatus) $($bl.EncryptionPercentage)%, method: $($bl.EncryptionMethod)"
        Write-Output "Protectors: $(@($bl.KeyProtector | ForEach-Object { "$($_.KeyProtectorType)" }) -join ', ')"
    } catch { Write-Output "Could not read: $($_.Exception.Message)" }

    Write-Output ''
    Write-Output '== Recovery Environment (reagentc /info)'
    Invoke-Program (Join-Path $env:SystemRoot 'System32\reagentc.exe') @('/info') | ForEach-Object { Write-Output "  $($_.Trim())" }

    Write-Output ''
    Write-Output '== Partitions'
    $recoveryType = '{de94bba4-06d1-4d40-a16a-bfd50179d6ac}'
    Get-Partition | Sort-Object DiskNumber, PartitionNumber | ForEach-Object {
        $free = ''
        try {
            $v = $_ | Get-Volume -ErrorAction Stop
            if ($v.Size) { $free = "{0:N0} MB free, {1}" -f ($v.SizeRemaining / 1MB), $v.FileSystemType }
        } catch { }
        $tag = if ("$($_.GptType)" -eq $recoveryType) { 'Recovery' } else { "$($_.Type)" }
        Write-Output ("  disk {0} part {1}  {2,-10} {3,8:N0} MB  {4} {5}" -f $_.DiskNumber, $_.PartitionNumber, $tag, ($_.Size / 1MB), $(if ($_.DriveLetter) { "$($_.DriveLetter):" } else { '  ' }), $free)
    }

    Write-Output ''
    Write-Output '== Restart pending'
    $pending = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'servicing' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update' }
    if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue).PendingFileRenameOperations) { $pending += 'file renames' }
    Write-Output $(if ($pending.Count) { "Yes: $($pending -join ', ')" } else { 'No' })

    Write-Output ''
    Write-Output '== Remote wipe offered (MDM bridge)'
    try {
        $rw = Get-CimInstance -Namespace 'root\cimv2\mdm\dmmap' -ClassName 'MDM_RemoteWipe' -Filter "ParentID='./Vendor/MSFT' and InstanceID='RemoteWipe'"
        Write-Output $(if ($rw) { 'Yes' } else { 'No' })
    } catch { Write-Output "Could not ask (the bridge only answers SYSTEM on some builds): $($_.Exception.Message)" }

    Write-Output ''
    Write-Output '== Component store (DISM /CheckHealth)'
    Invoke-Program (Join-Path $env:SystemRoot 'System32\dism.exe') @('/Online', '/Cleanup-Image', '/CheckHealth') |
        Where-Object { $_ -notmatch '^(Deployment Image|Version:|Image Version:)' } | Select-Object -Last 2 | ForEach-Object { Write-Output "  $($_.Trim())" }
}

Show-Info
if ($PSCmdlet.ParameterSetName -eq 'Info') { exit 0 }

$method = if ($Mode -eq 'Protected') { 'doWipeProtectedMethod' } else { 'doWipeMethod' }
Write-Output ''
Write-Host "This ERASES this virtual machine ($env:COMPUTERNAME) with $method, $DelaySeconds seconds from now." -ForegroundColor Yellow
Write-Host 'Take a photo or screenshot of the information above first: it is gone afterwards.'
$typed = Read-Host 'Type the computer name to go on'
if ($typed -ne $env:COMPUTERNAME) {
    Write-Output 'That is not the computer name. Nothing was changed.'
    exit 1
}

# What the task runs: the same call as erase-device.ps1, plus a note of how it went (gone
# with everything else if the wipe goes ahead, there to read if Windows refused).
$command = @"
`$ErrorActionPreference = 'Stop'
try {
    `$namespace = 'root\cimv2\mdm\dmmap'
    `$session = New-CimSession
    `$parameters = New-Object Microsoft.Management.Infrastructure.CimMethodParametersCollection
    `$parameters.Add([Microsoft.Management.Infrastructure.CimMethodParameter]::Create('param', '', 'String', 'In'))
    `$instance = Get-CimInstance -Namespace `$namespace -ClassName 'MDM_RemoteWipe' -Filter "ParentID='./Vendor/MSFT' and InstanceID='RemoteWipe'"
    `$null = `$session.InvokeMethod(`$namespace, `$instance, '$method', `$parameters)
    "`$(Get-Date -Format s) $method called: Windows accepted it." | Set-Content -Path '$ResultFile'
} catch {
    "`$(Get-Date -Format s) $method FAILED: `$(`$_.Exception.Message)" | Set-Content -Path '$ResultFile'
}
"@

Remove-Item $ResultFile -ErrorAction SilentlyContinue
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
$action = New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'powershell.exe') `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded"
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds($DelaySeconds)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$null = Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force

Write-Output "Set: $method starts at $((Get-Date).AddSeconds($DelaySeconds).ToString('HH:mm:ss')). Waiting for Windows' answer..."
$deadline = (Get-Date).AddSeconds($DelaySeconds + 90)
while ((Get-Date) -lt $deadline -and -not (Test-Path $ResultFile)) { Start-Sleep -Seconds 2 }
if (Test-Path $ResultFile) {
    Get-Content $ResultFile
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
} else {
    Write-Output "No answer from the task yet: it is still set. Look at it in Task Scheduler ($TaskName), and delete it there to call the wipe off."
}
Write-Output 'If Windows accepted it, the VM restarts into the Recovery Environment within a few minutes.'
