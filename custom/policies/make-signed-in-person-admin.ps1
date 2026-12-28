# Makes the person who is signed in at the device an administrator of it. For a device
# whose group may have admin rights (engineering, say); IT runs it by hand, once per device.
# Runs as SYSTEM (Fleet script). It counts from the person's next sign-in.
$ErrorActionPreference = 'Stop'

try {
    # The one at the screen; empty when nobody is signed in there.
    $name = (Get-CimInstance -ClassName Win32_ComputerSystem).UserName
    if (-not $name) { Write-Output 'ERROR: nobody is signed in at the device. Nothing was changed.'; exit 1 }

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
