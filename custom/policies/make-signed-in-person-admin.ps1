# Makes the person who is signed in at the device an administrator of it. For a device
# whose group may have admin rights (engineering, say); IT runs it by hand, once per device.
# Runs as SYSTEM (Fleet script). It counts from the person's next sign-in.
$ErrorActionPreference = 'Stop'

try {
    # The one at the screen. Windows names nobody there when the person came in over Remote
    # Desktop, which the window of a Hyper-V machine is too: then whoever has a desktop open.
    $names = @((Get-CimInstance -ClassName Win32_ComputerSystem).UserName | Where-Object { $_ })
    if (-not $names) {
        $names = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'explorer.exe'" | ForEach-Object {
            $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
            if ($owner.User) { "$($owner.Domain)\$($owner.User)" }
        } | Sort-Object -Unique)
    }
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

    # The group goes by its number: its name depends on the language of Windows.
    try { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $user }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'MemberExists*') { throw }
        Write-Output "Nothing to do: $account is an administrator already."
        exit 0
    }
    Write-Output "$account is an administrator now, from the next sign-in on."
    exit 0
}
catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
