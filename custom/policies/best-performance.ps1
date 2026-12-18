# Sets Windows' power mode (Settings > System > Power & battery > Power mode) to
# "Best performance", plugged in and on battery. Runs as SYSTEM (Fleet script).
$ErrorActionPreference = 'Stop'
$Best = 'ded574b5-45a0-4f42-8737-46345c09c238'
$key  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes'

if (-not (Test-Path (Join-Path $key $Best))) {
    Write-Output 'ERROR: this device has no "Best performance" power mode.'
    exit 1
}

try {
    Set-ItemProperty -Path $key -Name ActiveOverlayAcPowerScheme -Value $Best -Type String
    Set-ItemProperty -Path $key -Name ActiveOverlayDcPowerScheme -Value $Best -Type String
}
catch {
    Write-Output "ERROR: the power mode could not be saved ($($_.Exception.Message))."
    exit 1
}

# The saved values count from the next restart; this makes it count now as well.
try {
    Add-Type -Namespace FleetCustom -Name Power -MemberDefinition '[DllImport("powrprof.dll")] public static extern uint PowerSetActiveOverlayScheme(Guid OverlaySchemeGuid);'
    $r = [FleetCustom.Power]::PowerSetActiveOverlayScheme([guid]$Best)
    if ($r -eq 0) { Write-Output 'Power mode is "Best performance" now.' }
    else { Write-Output "Saved; Windows answered $r to switching at once, it counts from the next restart." }
}
catch { Write-Output 'Saved; it counts from the next restart.' }
exit 0
