# Takes administrator rights away from the person who is signed in at the device. Their
# account, files and password stay as they are. IT runs it by hand, once per device.
# Runs as SYSTEM (Fleet script). What is open keeps its rights until the person signs out,
# so they are signed out right away, without being asked: WORK THAT IS NOT SAVED IS LOST.
$ErrorActionPreference = 'Stop'

try {
    # Everyone with a desktop open, and in which of Windows' sessions.
    $desktops = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'explorer.exe'" | ForEach-Object {
        $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
        if ($owner.User) { [pscustomobject]@{ Name = "$($owner.Domain)\$($owner.User)"; Session = $_.SessionId } }
    })
    # The one at the screen. Windows names nobody there when the person came in over Remote
    # Desktop, which the window of a Hyper-V machine is too: then whoever has a desktop open.
    $names = @((Get-CimInstance -ClassName Win32_ComputerSystem).UserName | Where-Object { $_ })
    if (-not $names) { $names = @($desktops | ForEach-Object { $_.Name } | Sort-Object -Unique) }
    if (-not $names) { Write-Output 'ERROR: nobody is signed in at the device. Nothing was changed.'; exit 1 }
    if ($names.Count -gt 1) {
        Write-Output "ERROR: more than one person is signed in ($($names -join ', ')). Nothing was changed."
        exit 1
    }
    $name = $names[0]

    $computer, $account = $name -split '\\', 2
    if ($computer -ne $env:COMPUTERNAME) {
        Write-Output "ERROR: $name is not an account of this device. Nothing was changed."
        exit 1
    }
    $user = Get-LocalUser -Name $account
    if ($user.SID.Value -like '*-500') {
        Write-Output "ERROR: $account is Windows' own administrator account, which always is one. Nothing was changed."
        exit 1
    }

    # The groups go by their numbers: their names depend on the language of Windows.
    # First an ordinary user: an account in neither group could not sign in any more.
    try { Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user }
    catch { if ($_.FullyQualifiedErrorId -notlike 'MemberExists*') { throw } }

    try { Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $user }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'MemberNotFound*') { throw }
        Write-Output "Nothing to do: $account is not an administrator."
        exit 0
    }
    Write-Output "$account is not an administrator any more."

    try {
        Add-Type -Namespace 'FleetCustom' -Name 'SessionEnd' -MemberDefinition '[DllImport("wtsapi32.dll", SetLastError = true)] public static extern bool WTSLogoffSession(IntPtr server, int session, bool wait);'
        $own = [Diagnostics.Process]::GetCurrentProcess().SessionId
        $sessions = @($desktops | Where-Object { $_.Name -eq $name -and $_.Session -notin 0, $own } | ForEach-Object { $_.Session } | Sort-Object -Unique)
        if (-not $sessions) { throw 'their session was not found' }
        foreach ($id in $sessions) {
            if (-not [FleetCustom.SessionEnd]::WTSLogoffSession([IntPtr]::Zero, $id, $false)) { throw 'Windows refused' }
        }
        Write-Output "$account was signed out, so that it counts from now on."
    }
    catch { Write-Output "$account could not be signed out ($($_.Exception.Message)). What is open keeps its rights until they sign out." }
    exit 0
}
catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
