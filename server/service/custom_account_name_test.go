package service

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomPersonNameProblem(t *testing.T) {
	for _, name := range []string{"Ana Silva", "João D'Ávila-Conceição", "李雷", strings.Repeat("é", customPersonNameMaxLen)} {
		assert.Empty(t, customPersonNameProblem(name), name)
	}
	for _, name := range []string{"", "Ana\nSilva", "Ana\x00", "Ana\u202eavliS", "\xff", strings.Repeat("é", customPersonNameMaxLen+1)} {
		assert.NotEmpty(t, customPersonNameProblem(name), "%q", name)
	}
}

func TestCustomNewUsernameProblem(t *testing.T) {
	for _, name := range []string{"maria.joao", "Maria João", "user", strings.Repeat("é", customNewUsernameMaxLen)} {
		assert.Empty(t, customNewUsernameProblem(name), name)
	}
	for name, says := range map[string]string{
		"":                        "characters",
		"maria.joao.":             "ends with a dot",
		"maria.joao@example.com":  "at most 20",
		"maria@joao":              "characters",
		`corp\maria`:              "characters",
		"maria\njoao":             "characters",
		"maria\u200bjoao":         "characters",
		"maria.joao.goncalves.sa": "at most 20",
		strings.Repeat("😀", 11):   "at most 20", // two of Windows' characters each
		"\xff":                    "at most 20",
	} {
		assert.Contains(t, customNewUsernameProblem(name), says, "%q", name)
	}
}

// The script in Windows' own PowerShell, with stand-ins for the commands that would touch
// an account.
const customPSNameHarness = `param([string]$StateFile, [string]$ScriptFile)
$ErrorActionPreference = 'Stop'
$global:Fake = Get-Content -Raw -Encoding UTF8 -Path $StateFile | ConvertFrom-Json
$global:Fake.accounts = @($global:Fake.accounts)
function Get-LocalUser {
    $global:Fake.accounts | ForEach-Object { [pscustomobject]@{ Name = $_.name; SID = $_.sid; PrincipalSource = $_.source; FullName = $_.fullName } }
}
function Set-LocalUser {
    param($SID, [string]$FullName)
    $global:Fake.changes++
    if ($global:Fake.refuse) { throw 'Access is denied.' }
    ($global:Fake.accounts | Where-Object { $_.sid -eq $SID }).fullName = $FullName
}
function Get-LocalGroup { [pscustomobject]@{ Name = 'Users' } }
function Rename-LocalUser {
    param($SID, [string]$NewName)
    $global:Fake.renames++
    if ($global:Fake.keepName) { throw 'Windows says no.' }
    ($global:Fake.accounts | Where-Object { $_.sid -eq $SID }).name = $NewName
}
& $ScriptFile
$code = $LASTEXITCODE
Set-Content -Path $StateFile -Value ($global:Fake | ConvertTo-Json -Depth 6 -Compress) -Encoding UTF8
Write-Output "HARNESS-EXIT $code"
`

type customPSNameAccount struct {
	Name     string `json:"name"`
	SID      string `json:"sid"`
	Source   string `json:"source"`
	FullName string `json:"fullName"`
}

type customPSNames struct {
	Accounts []customPSNameAccount `json:"accounts"`
	Changes  int                   `json:"changes"`
	Renames  int                   `json:"renames"`
	Refuse   bool                  `json:"refuse"`
	KeepName bool                  `json:"keepName"`
}

func TestCustomChangeNameScriptInPowerShell(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found: the script is only exercised where Windows PowerShell is available")
	}
	run := func(d *customPSNames, user, newUser, name string) (string, int) {
		t.Helper()
		d.Accounts = []customPSNameAccount{
			{Name: "user", SID: "S-1-5-21-1-2-3-1001", Source: "Local", FullName: "User"},
			{Name: "user2", SID: "S-1-5-21-1-2-3-1002", Source: "Local"},
			{Name: "cloud", SID: "S-1-5-21-1-2-3-1003", Source: "MicrosoftAccount", FullName: "Cloud"},
		}
		return customRunPSWithState(t, powershell, customPSNameHarness, customRenderChangeName(user, newUser, name), d)
	}
	for _, name := range []string{"João D'Ávila-Conceição", `$(whoami) "x" ` + "`n €", "user"} {
		d := &customPSNames{}
		output, code := run(d, "user", "user", name)
		require.Equal(t, 0, code, output)
		assert.Equal(t, name, d.Accounts[0].FullName, "exactly what was typed")
		assert.Equal(t, "user", d.Accounts[0].Name, "the username stays")
		assert.Empty(t, d.Accounts[1].FullName, "nobody else was touched")
		assert.Equal(t, 1, d.Changes)
		assert.Zero(t, d.Renames)
		assert.Contains(t, customScriptSummary(output, 0), "Name changed for 'user'")
	}
	for _, tc := range []struct {
		what, user, newUser, name string
		device                    customPSNames
		code, changes, renames    int
		says, username, fullName  string
	}{
		{"both names", "user", "maria.joao", "Maria João", customPSNames{}, 0, 1, 1, "The account 'user' is 'maria.joao' now.", "maria.joao", "Maria João"},
		{"the username only", "user", "maria.joao", "User", customPSNames{}, 0, 0, 1, "The account 'user' is 'maria.joao' now.", "maria.joao", "User"},
		{"only its capitals", "user", "User", "User", customPSNames{}, 0, 0, 1, "is 'User' now", "User", "User"},
		{"nothing PowerShell could read", "user", "$(whoami)'", "User", customPSNames{}, 0, 0, 1, "is '$(whoami)'' now", "$(whoami)'", "User"},
		{"has the names already", "user", "user", "User", customPSNames{}, 0, 0, 0, "Nothing to do", "user", "User"},
		{"no such account", "us*", "us*", "Ana", customPSNames{}, 1, 0, 0, "There is no local account named 'us*' on this device.", "user", "User"},
		{"not a local account", "cloud", "ana", "Ana", customPSNames{}, 1, 0, 0, "is not a local account", "user", "User"},
		{"someone else's username", "user", "USER2", "Ana", customPSNames{}, 1, 0, 0, "There is another account named 'USER2'", "user", "User"},
		{"a group's name", "user", "users", "Ana", customPSNames{}, 1, 0, 0, "There is a group named 'users'", "user", "User"},
		{"Windows refuses", "user", "ana", "Ana", customPSNames{Refuse: true}, 1, 1, 0, "Access is denied.", "user", "User"},
		{"Windows refuses the username", "user", "ana", "Ana", customPSNames{KeepName: true}, 1, 1, 1, "the username is still 'user': Windows says no.", "user", "Ana"},
	} {
		d := tc.device
		output, code := run(&d, tc.user, tc.newUser, tc.name)
		assert.Equal(t, tc.code, code, tc.what)
		assert.Equal(t, tc.changes, d.Changes, tc.what)
		assert.Equal(t, tc.renames, d.Renames, tc.what)
		assert.Contains(t, customScriptSummary(output, int64(code)), tc.says, tc.what)
		assert.Equal(t, tc.username, d.Accounts[0].Name, tc.what)
		assert.Equal(t, tc.fullName, d.Accounts[0].FullName, tc.what)
		assert.Equal(t, "user2", d.Accounts[1].Name, tc.what)
	}
}
