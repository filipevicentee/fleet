package service

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomLikelyAccount(t *testing.T) {
	user, ana, it, boss := fleet.HostUser{Username: "user", GroupName: "Users"}, fleet.HostUser{Username: "Ana.Silva", GroupName: "Administrators"},
		fleet.HostUser{Username: "it", GroupName: "Administrators"}, fleet.HostUser{Username: "boss", GroupName: "Users"}
	for _, tc := range []struct {
		what     string
		accounts []fleet.HostUser
		email    string
		want     string
	}{
		{"none", nil, "ana.silva@example.com", ""},
		{"the only one, though an administrator", []fleet.HostUser{it}, "", "it"},
		{"the only one that is no administrator", []fleet.HostUser{it, user}, "ana.silva@example.com", "user"},
		{"named like the email", []fleet.HostUser{it, ana, user}, "ana.silva@example.com", "Ana.Silva"},
		{"two administrators", []fleet.HostUser{it, ana}, "", ""},
		{"two that are none", []fleet.HostUser{it, user, boss}, "", ""},
		{"no handle", []fleet.HostUser{user, boss}, "@example.com", ""},
	} {
		assert.Equal(t, tc.want, customLikelyAccount(tc.accounts, tc.email), tc.what)
	}
}

// Stand-ins for the device's accounts and its tasks. The command the script gives to the
// task is run here too, as Windows would at a sign-in. Nothing on the machine running the
// test is touched: without the stand-ins the script's own lock for test runs refuses.
const customPSNewPasswordHarness = `param([string]$StateFile, [string]$ScriptFile)
$ErrorActionPreference = 'Stop'
$env:FLEET_CUSTOM_TEST_RUN = '1'
$global:Fake = Get-Content -Raw -Encoding UTF8 -Path $StateFile | ConvertFrom-Json
$global:Fake.accounts = @($global:Fake.accounts)
$global:Fake.log = @()
function Get-LocalUser {
    [CmdletBinding()] param($SID)
    $found = @($global:Fake.accounts | Where-Object { -not $SID -or $_.sid -eq $SID })
    if ($SID -and $found.Count -eq 0) { Write-Error -Message 'no such account' -ErrorId 'UserNotFound' -Category ObjectNotFound }
    $found | ForEach-Object {
        # Like Windows: no date while a new password has to be chosen.
        $set = $null
        if ($_.set -and -not $_.passwordExpired) { $set = [DateTime]::FromFileTimeUtc([long]$_.set).ToLocalTime() }
        [pscustomobject]@{ Name = $_.name; SID = $_.sid; PrincipalSource = $_.source; UserMayChangePassword = $_.mayChange; PasswordLastSet = $set }
    }
}
function Set-LocalUser {
    param($SID, [bool]$PasswordNeverExpires)
    $account = $global:Fake.accounts | Where-Object { $_.sid -eq $SID }
    if (-not $PasswordNeverExpires) { throw 'only ever switched on by the task' }
    $account.flags = $account.flags -bor 0x10000
    $global:Fake.log += 'never expires on'
}
function Unregister-ScheduledTask { [CmdletBinding(SupportsShouldProcess = $true)] param($TaskName)
    if ($TaskName -ne $global:Fake.taskName) { throw "another task: $TaskName" }
    $global:Fake.taskName = ''
    $global:Fake.log += 'task gone'
}
$AccountEntryProvider = {
    param($Name)
    $entry = [pscustomobject]@{ account = ($global:Fake.accounts | Where-Object { $_.name -eq $Name }); pending = @{} }
    $entry | Add-Member ScriptMethod Get { param($p) return [int]$this.account.flags }
    $entry | Add-Member ScriptMethod Put { param($p, $v) $this.pending[$p] = $v }
    $entry | Add-Member ScriptMethod SetInfo {
        if ($this.pending.ContainsKey('PasswordExpired') -and $global:Fake.refuse) { $this.pending = @{}; throw 'Access is denied.' }
        if ($this.pending.ContainsKey('UserFlags')) { $this.account.flags = [int]$this.pending['UserFlags']; $global:Fake.log += 'flags' }
        # Like Windows: this does not take while the password never expires.
        if ($this.pending.ContainsKey('PasswordExpired') -and (($this.account.flags -band 0x10000) -eq 0)) {
            $this.account.passwordExpired = 1
            $global:Fake.log += 'must change'
        }
        $this.pending = @{}
    }
    return $entry
}
$TaskProvider = {
    param($What, $Name, $Command)
    if ($What -eq 'find') { return ($global:Fake.taskName -eq $Name) }
    if ($What -eq 'set') {
        if ($global:Fake.noTasks) { throw 'The task scheduler is off.' }
        $global:Fake.taskName = $Name; $global:Fake.command = $Command
    }
    if ($What -eq 'remove') { $global:Fake.taskName = '' }
    $global:Fake.log += "task $What"
}
if ($global:Fake.noStandIns) { $AccountEntryProvider = $null; $TaskProvider = $null }
if ($global:Fake.runTask) { Invoke-Expression $global:Fake.command; $code = 0 } else { & $ScriptFile; $code = $LASTEXITCODE }
Set-Content -Path $StateFile -Value ($global:Fake | ConvertTo-Json -Depth 6 -Compress) -Encoding UTF8
Write-Output "HARNESS-EXIT $code"
`

type customPSNewPasswordAccount struct {
	Name            string `json:"name"`
	SID             string `json:"sid"`
	Source          string `json:"source"`
	MayChange       bool   `json:"mayChange"`
	Flags           int    `json:"flags"`
	PasswordExpired int    `json:"passwordExpired"`
	Set             int64  `json:"set"` // when the password was last set, as a Windows file time
}

type customPSNewPassword struct {
	Accounts   []customPSNewPasswordAccount `json:"accounts"`
	Log        []string                     `json:"log"`
	TaskName   string                       `json:"taskName"`
	Command    string                       `json:"command"`
	RunTask    bool                         `json:"runTask"`
	Refuse     bool                         `json:"refuse"`
	NoTasks    bool                         `json:"noTasks"`
	NoStandIns bool                         `json:"noStandIns"`
}

func TestCustomAskNewPasswordScriptInPowerShell(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found: the script is only exercised where Windows PowerShell is available")
	}
	const (
		neverExpires = 0x10000
		normal       = 0x200
		firstSet     = int64(134387881840756415)
		task         = "FleetCustomPassword S-1-5-21-1-2-3-1002"
	)
	device := func() *customPSNewPassword {
		return &customPSNewPassword{Accounts: []customPSNewPasswordAccount{
			{Name: "it", SID: "S-1-5-21-1-2-3-11002", Source: "Local", MayChange: true, Flags: normal | neverExpires, Set: firstSet},
			{Name: "user", SID: "S-1-5-21-1-2-3-1002", Source: "Local", MayChange: true, Flags: normal | neverExpires, Set: firstSet},
		}}
	}
	ask := func(d *customPSNewPassword, name string) (string, int) {
		t.Helper()
		d.RunTask = false
		output, code := customRunPSWithState(t, powershell, customPSNewPasswordHarness, customRenderAskNewPassword(fleet.HostUser{Uid: 1002, Username: name}), d)
		assert.Equal(t, device().Accounts[0], d.Accounts[0], "nobody else is touched")
		return output, code
	}
	runTask := func(d *customPSNewPassword) {
		t.Helper()
		d.RunTask = true
		customRunPSWithState(t, powershell, customPSNewPasswordHarness, "", d)
	}

	// The whole way: asked, a sign-in of someone else, asked once more, chosen.
	d := device()
	output, code := ask(d, "user")
	require.Equal(t, 0, code, output)
	assert.Contains(t, customScriptSummary(output, 0), "new_password_asked: user")
	assert.Equal(t, []string{"task set", "flags", "must change"}, d.Log, "the task first")
	user := &d.Accounts[1]
	assert.Equal(t, normal, user.Flags)
	assert.Equal(t, 1, user.PasswordExpired)
	assert.Equal(t, task, d.TaskName)
	assert.NotContains(t, d.Command, "\n")
	assert.NotContains(t, d.Command, `"`, "it goes between quotes on a command line")
	assert.NotContains(t, d.Command, "$(")
	assert.NotContains(t, d.Command, "%")
	runTask(d)
	assert.Empty(t, d.Log, "not chosen yet: the task waits")

	output, code = ask(d, "user")
	require.Equal(t, 0, code, output)
	assert.Equal(t, []string{"task set", "must change"}, d.Log, "the setting was on before the first time: the task stays")

	user = &d.Accounts[1]
	user.PasswordExpired, user.Set = 0, firstSet+1
	runTask(d)
	assert.Equal(t, []string{"never expires on", "task gone"}, d.Log)
	assert.Equal(t, normal|neverExpires, d.Accounts[1].Flags)

	// The task ran before the script got to the account: the old password is not a new one.
	d = device()
	_, _ = ask(d, "user")
	d.Accounts[1] = device().Accounts[1]
	runTask(d)
	assert.Empty(t, d.Log)
	// The account was deleted: the task goes too.
	d.Accounts = d.Accounts[:1]
	runTask(d)
	assert.Equal(t, []string{"task gone"}, d.Log)

	// Its password did expire before, by IT's own choice: that stays, and no task is needed.
	d = device()
	d.Accounts[1].Flags = normal
	output, code = ask(d, "user")
	require.Equal(t, 0, code, output)
	assert.Equal(t, []string{"must change"}, d.Log)
	assert.NotContains(t, output, "Password never expires")

	// Renamed after Fleet last heard: found all the same.
	d = device()
	d.Accounts[1].Name = "maria.joão"
	output, code = ask(d, "user")
	require.Equal(t, 0, code, output)
	assert.Equal(t, 1, d.Accounts[1].PasswordExpired)

	for _, tc := range []struct {
		what   string
		change func(d *customPSNewPassword)
		says   string
		log    []string
	}{
		{"gone", func(d *customPSNewPassword) { d.Accounts = d.Accounts[:1] }, "The account 'user' is not on this device any more.", nil},
		{"not a local account", func(d *customPSNewPassword) { d.Accounts[1].Source = "MicrosoftAccount" }, "is not a local account", nil},
		{"may not change it", func(d *customPSNewPassword) { d.Accounts[1].MayChange = false }, "is not allowed to change its password", nil},
		{"no tasks", func(d *customPSNewPassword) { d.NoTasks = true }, "The task scheduler is off.", nil},
		{"Windows refuses", func(d *customPSNewPassword) { d.Refuse = true }, "Access is denied.", []string{"task set", "flags", "flags", "task remove"}},
		{"no stand-ins", func(d *customPSNewPassword) { d.NoStandIns = true }, "This is a test run", nil},
	} {
		d := device()
		tc.change(d)
		before := slices.Clone(d.Accounts)
		output, code := ask(d, "user")
		assert.Equal(t, 1, code, tc.what)
		assert.Contains(t, customScriptSummary(output, 1), tc.says, tc.what)
		assert.Equal(t, before, d.Accounts, "%s: everything is as it was", tc.what)
		assert.Empty(t, d.TaskName, tc.what)
		assert.Equal(t, strings.Join(tc.log, ","), strings.Join(d.Log, ","), tc.what)
	}
}
