# Switches Windows' location services on for the whole device. Runs as SYSTEM
# (Fleet script). Changes nothing else; apps still ask each person for access.
$ErrorActionPreference = 'Stop'
$failed = $false

function Step([string]$What, [scriptblock]$Do) {
    try { & $Do; Write-Output "ok: $What" }
    catch { Write-Output "FAILED: $What ($($_.Exception.Message))"; $script:failed = $true }
}

Step 'a rule that switches location off is taken away' {
    $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors'
    if (Test-Path $key) {
        $v = (Get-ItemProperty -Path $key -Name DisableLocation -ErrorAction SilentlyContinue).DisableLocation
        if ($v -eq 1) { Remove-ItemProperty -Path $key -Name DisableLocation }
    }
}

Step 'location services allowed' {
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'
    if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
    Set-ItemProperty -Path $key -Name Value -Value 'Allow' -Type String
}

Step 'location service switched on' {
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration'
    if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
    Set-ItemProperty -Path $key -Name Status -Value 1 -Type DWord
}

Step 'location service started' {
    $svc = Get-Service -Name lfsvc
    if ($svc.StartType -eq 'Disabled') { Set-Service -Name lfsvc -StartupType Manual }
    if ($svc.Status -ne 'Running') { Start-Service -Name lfsvc }
}

if ($failed) { Write-Output 'ERROR: location could not be switched on completely.'; exit 1 }
Write-Output 'Location is on.'
exit 0
