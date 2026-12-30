package service

// CUSTOM: passwords. Tests that need no database: the account list, the script text, what
// the server reads from a script's output, and the built-in script itself, run in real
// Windows PowerShell against pretend accounts (skipped where there is no powershell.exe).

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/smallstep/pkcs7"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// customTestTempPasswordOutput builds output like change-password.ps1 prints; notes are
// the script's remark keywords.
func customTestTempPasswordOutput(t *testing.T, k *customEscrowKey, password, nonce string, notes ...string) string {
	t.Helper()
	payload, err := json.Marshal(customTempPasswordSecret{Password: password, Nonce: nonce})
	require.NoError(t, err)
	der, err := pkcs7.Encrypt(payload, []*x509.Certificate{k.cert})
	require.NoError(t, err)
	b64 := base64.StdEncoding.EncodeToString(der)
	var lines []string
	for len(b64) > 64 {
		lines, b64 = append(lines, b64[:64]), b64[64:]
	}
	lines = append(lines, b64)
	out := customTempPasswordMarker + "\r\n-----BEGIN CMS-----\n" + strings.Join(lines, "\n") + "\n-----END CMS-----\r\n"
	for _, n := range notes {
		out += "note: " + n + "\r\n"
	}
	return out + "password_changed: maria\r\n"
}

func TestCustomPasswordAccounts(t *testing.T) {
	host := &fleet.Host{Users: []fleet.HostUser{
		{Uid: 1002, Username: "maria", Type: "local"},
		{Uid: 500, Username: "Administrator", Type: "local"},
		{Uid: 501, Username: "Guest", Type: "local"},
		{Uid: 503, Username: "DefaultAccount", Type: "local"},
		{Uid: 504, Username: "WDAGUtilityAccount", Type: "local"},
		{Uid: 1000, Username: "defaultuser0", Type: "local"},
		{Uid: 1003, Username: "Maria", Type: "local"},        // the same account, reported twice
		{Uid: 18, Username: "SYSTEM", Type: "special"},       // not a local account
		{Uid: 2001, Username: "CORP\\joao", Type: "roaming"}, // not a local account
		{Uid: 1004, Username: "it admin", Type: "LOCAL"},
		{Uid: 1005, Username: "bad\nname", Type: "local"},
	}}
	assert.Equal(t, []string{"Administrator", "it admin", "maria"}, customPasswordAccounts(host))
	assert.Empty(t, customPasswordAccounts(&fleet.Host{}))

	for name, ok := range map[string]bool{
		"maria": true, "it admin": true, "O'Neil": true, "user$1": true, "José": true,
		"": false, " maria": false, "maria ": false, "a/b": false, `a\b`: false, `a"b`: false, "a*b": false,
		"a\tb": false, strings.Repeat("x", 64): true, strings.Repeat("x", 65): false,
	} {
		assert.Equal(t, ok, customPasswordUsernameOK(name), "%q", name)
	}
}

func TestCustomChangePasswordScriptRendering(t *testing.T) {
	old := customRecoveryKeys
	t.Cleanup(func() { customRecoveryKeys = old })
	nonce := strings.Repeat("ab", 16)

	customRecoveryKeys.key = nil
	_, err := customRenderChangePassword("maria", true, false, nonce, "")
	var cannot customScriptCannotRun
	require.ErrorAs(t, err, &cannot, "no escrow key: nothing to keep the password safe with")

	customRecoveryKeys.key = newCustomTestEscrowKey(t)
	script, err := customRenderChangePassword("maria", true, false, nonce, "")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(script, "$Nonce = '"+nonce+"'\n$UserB64 = 'bWFyaWE='\n$ForceChange = $true\n"), script[:120])
	assert.Contains(t, script, "-----BEGIN CERTIFICATE-----")
	assert.NotContains(t, script, customEscrowCertificatePlaceholder)

	script, err = customRenderChangePassword("maria", false, false, nonce, "")
	require.NoError(t, err)
	assert.Contains(t, script, "$ForceChange = $false\n")

	// A name never appears as text in the script, whatever is in it.
	tricky := "x'; Remove-Item C:\\ -Recurse #"
	require.False(t, customPasswordUsernameOK(tricky))
	_, err = customRenderChangePassword(tricky, true, false, nonce, "")
	require.Error(t, err)
	quoted := "it's $(whoami) `n"
	script, err = customRenderChangePassword(quoted, true, false, nonce, "")
	require.NoError(t, err)
	assert.NotContains(t, script, "whoami")
	assert.Contains(t, script, "$UserB64 = '"+base64.StdEncoding.EncodeToString([]byte(quoted))+"'\n")

	_, err = customRenderChangePassword("maria", true, false, "not-a-nonce", "")
	require.Error(t, err)
	_, err = customRenderChangePassword("", true, false, nonce, "")
	require.Error(t, err)

	// The script is known to the runner, for Windows, and no policy can be set to run it.
	builtin, ok := customBuiltinScripts[customScriptChangePassword]
	require.True(t, ok)
	assert.Equal(t, "windows", builtin.Platform)
	assert.False(t, builtin.Offered)
}

func TestCustomParseTempPassword(t *testing.T) {
	key := newCustomTestEscrowKey(t)
	nonce := strings.Repeat("0f", 16)
	// Remarks are keywords; the words come from the server. Whatever else a device writes
	// there (it could be anything, and the remark is shown to everyone) is ignored.
	out := customTestTempPasswordOutput(t, key, "Abcd-2345-wxyz", nonce,
		"never_expires_off", "IT: please call +351 000 000 000 and read out your password", "account_disabled", "never_expires_off")

	cms, note := customParseTempPassword("some noise\r\n" + out)
	require.NotNil(t, cms)
	assert.Equal(t, customPasswordRemarks["never_expires_off"]+" "+customPasswordRemarks["account_disabled"], note)
	assert.NotContains(t, note, "please call")
	for keyword, remark := range customPasswordRemarks {
		assert.NotEmpty(t, remark, keyword)
		assert.LessOrEqual(t, len(remark), 400, keyword)
	}
	secret, err := key.openTempPassword(cms)
	require.NoError(t, err)
	assert.Equal(t, "Abcd-2345-wxyz", secret.Password)
	assert.Equal(t, nonce, secret.Nonce)

	// Another server's key cannot open it.
	_, err = newCustomTestEscrowKey(t).openTempPassword(cms)
	require.Error(t, err)

	for name, output := range map[string]string{
		"nothing":            "",
		"an error":           "ERROR: There is no local account named 'x' on this device.\r\n",
		"no marker":          strings.Replace(out, customTempPasswordMarker, "SOMETHING ELSE", 1),
		"marker but no body": customTempPasswordMarker + "\r\npassword_changed: maria\r\n",
		"not base64":         customTempPasswordMarker + "\n-----BEGIN CMS-----\n!!!\n-----END CMS-----\n",
	} {
		cms, _ := customParseTempPassword(output)
		assert.Nil(t, cms, name)
	}

	// An empty or oversized password is not a password.
	for _, password := range []string{"", strings.Repeat("x", customPasswordMaxLen+1)} {
		cms, _ := customParseTempPassword(customTestTempPasswordOutput(t, key, password, nonce))
		require.NotNil(t, cms)
		_, err := key.openTempPassword(cms)
		require.Error(t, err)
	}
}

func TestCustomPasswordChangeStatus(t *testing.T) {
	now := time.Now()
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	code := func(c int64) *int64 { return &c }
	for name, tc := range map[string]struct {
		change customPasswordChange
		status string
		detail string
	}{
		"just asked, run not on record yet": {customPasswordChange{RequestedAt: now.Add(-time.Second)}, customPasswordPending, ""},
		"never queued":                      {customPasswordChange{RequestedAt: now.Add(-time.Hour)}, customPasswordFailed, "never reached"},
		"waiting for the device":            {customPasswordChange{RequestedAt: now.Add(-time.Hour), HasRun: true}, customPasswordPending, ""},
		"canceled in Fleet": {customPasswordChange{RequestedAt: now.Add(-time.Hour), HasRun: true, RunFinished: at(-time.Minute),
			RunHandled: at(-time.Minute)}, customPasswordCanceled, "was not changed"},
		"result being read": {customPasswordChange{RequestedAt: now.Add(-time.Hour), HasRun: true, RunFinished: at(-time.Second),
			RunExitCode: code(0)}, customPasswordPending, ""},
		"the script failed": {customPasswordChange{RequestedAt: now.Add(-time.Hour), HasRun: true, RunFinished: at(-time.Minute),
			RunHandled: at(-time.Minute), RunExitCode: code(1), RunSummary: "There is no local account named 'x' on this device."},
			customPasswordFailed, "no local account"},
		"ran, but nothing readable came back": {customPasswordChange{RequestedAt: now.Add(-time.Hour), HasRun: true, RunFinished: at(-time.Minute),
			RunHandled: at(-time.Minute), RunExitCode: code(0)}, customPasswordFailed, "no password that this server could read"},
		"ready": {customPasswordChange{RequestedAt: now.Add(-time.Hour), HasRun: true, RunFinished: at(-time.Minute),
			RunHandled: at(-time.Minute), RunExitCode: code(0), HasSecret: true, StoredAt: at(-time.Minute), ExpiresAt: at(time.Hour)},
			customPasswordReady, ""},
		"kept long enough, not removed yet": {customPasswordChange{RequestedAt: now.Add(-48 * time.Hour), HasRun: true, HasSecret: true,
			StoredAt: at(-25 * time.Hour), ExpiresAt: at(-time.Hour)}, customPasswordExpired, ""},
		"removed": {customPasswordChange{RequestedAt: now.Add(-48 * time.Hour), HasRun: true, StoredAt: at(-25 * time.Hour),
			ExpiresAt: at(-time.Hour)}, customPasswordExpired, ""},
	} {
		c := tc.change
		c.resolve(now)
		assert.Equal(t, tc.status, c.Status, name)
		if tc.detail == "" {
			assert.Empty(t, c.Detail, name)
		} else {
			assert.Contains(t, c.Detail, tc.detail, name)
		}
	}
}

////////////////////////////////////////////////////////////////////////////////
// The script in real Windows PowerShell
////////////////////////////////////////////////////////////////////////////////

// customPSPasswordHarness stands in for the device's accounts. $StateFile holds them;
// Get-LocalUser and Set-LocalUser are replaced by stand-ins, and so is the account's
// directory entry (flags, "must change at next sign-in"). Nothing on the machine running
// the test is touched.
//
// Nobody is ever signed out by a test (it would be the person running it): $SessionProvider
// stands in for Windows' sessions; without it the script's own lock for test runs refuses
// ($env:FLEET_CUSTOM_TEST_RUN); and the calls into Windows cannot even be loaded here
// (Add-Type only gives out assemblies).
const customPSPasswordHarness = `param([string]$StateFile, [string]$ScriptFile)
$ErrorActionPreference = 'Stop'
$global:Fake = Get-Content -Raw -Encoding UTF8 -Path $StateFile | ConvertFrom-Json
$global:Fake.accounts = @($global:Fake.accounts)
if ($global:Fake.nodeKeyFile) { $NodeKeyFile = $global:Fake.nodeKeyFile }

function Get-LocalUser {
    $global:Fake.accounts | ForEach-Object {
        [pscustomobject]@{ Name = $_.name; SID = $_.sid; Enabled = $_.enabled; PrincipalSource = $_.source; UserMayChangePassword = $_.mayChange }
    }
}
function Set-LocalUser {
    param($SID, [Security.SecureString]$Password)
    $account = $global:Fake.accounts | Where-Object { $_.sid -eq $SID }
    if (-not $account) { throw "no account with SID $SID" }
    $global:Fake.attempts++
    if ($global:Fake.rejectFirst -gt 0) {
        $global:Fake.rejectFirst--
        throw 'The password does not meet the password policy requirements.'
    }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
    $account.password = [Runtime.InteropServices.Marshal]::PtrToStringUni($bstr)
    $account.passwordExpired = 0
}
$AccountEntryProvider = {
    param($Name)
    $entry = [pscustomobject]@{ account = ($global:Fake.accounts | Where-Object { $_.name -eq $Name }); pending = @{} }
    $entry | Add-Member ScriptMethod Get { param($p) if ($p -eq 'UserFlags') { return [int]$this.account.flags } else { return [int]$this.account.passwordExpired } }
    $entry | Add-Member ScriptMethod Put { param($p, $v) $this.pending[$p] = $v }
    $entry | Add-Member ScriptMethod SetInfo {
        if ($global:Fake.failSetInfo) { throw 'Access is denied.' }
        if ($this.pending.ContainsKey('UserFlags')) { $this.account.flags = [int]$this.pending['UserFlags'] }
        # Like Windows: "must change" does not take while the password never expires.
        if ($this.pending.ContainsKey('PasswordExpired') -and (($this.account.flags -band 0x10000) -eq 0)) {
            $this.account.passwordExpired = [int]$this.pending['PasswordExpired']
        }
        $this.pending = @{}
    }
    return $entry
}

$env:FLEET_CUSTOM_TEST_RUN = '1'
$SignOutWaitSeconds = 2
$global:Fake.sessions = @($global:Fake.sessions | Where-Object { $_ })
$global:Fake.sessionCalls = @($global:Fake.sessionCalls | Where-Object { $_ })
if (-not $global:Fake.noSessionStandIn) {
    $SessionProvider = {
        param($What, $Value)
        $askedBefore = @($global:Fake.sessionCalls | Where-Object { $_ -like 'signout *' }).Count -gt 0
        $global:Fake.sessionCalls += "$What $Value"
        if ($What -eq 'list') {
            if ($global:Fake.failSessionList -or ($global:Fake.failSecondLook -and $askedBefore)) { throw 'Access is denied.' }
            return @($global:Fake.sessions | Where-Object { $_.user -eq $Value } | ForEach-Object { [int]$_.id })
        }
        if ($global:Fake.failSignOut) { throw "Windows refused to sign session $Value out." }
        if (-not $global:Fake.sessionsStay) {
            $global:Fake.sessions = @($global:Fake.sessions | Where-Object { [int]$_.id -ne [int]$Value })
        }
    }
}
function Add-Type {
    param([string]$AssemblyName, [string]$TypeDefinition, [string]$MemberDefinition, [string]$Namespace, [string]$Name)
    if (-not $AssemblyName) { throw 'A test run does not load calls into Windows.' }
    Microsoft.PowerShell.Utility\Add-Type -AssemblyName $AssemblyName
}

& $ScriptFile
$code = $LASTEXITCODE
Set-Content -Path $StateFile -Value ($global:Fake | ConvertTo-Json -Depth 6 -Compress) -Encoding UTF8
Write-Output "HARNESS-EXIT $code"
`

type customPSAccount struct {
	Name            string `json:"name"`
	SID             string `json:"sid"`
	Enabled         bool   `json:"enabled"`
	Source          string `json:"source"`
	MayChange       bool   `json:"mayChange"`
	Flags           int    `json:"flags"`
	Password        string `json:"password"`
	PasswordExpired int    `json:"passwordExpired"`
}

// customPSAccounts is the pretend device between script runs.
type customPSAccounts struct {
	Accounts    []customPSAccount `json:"accounts"`
	Attempts    int               `json:"attempts"`
	RejectFirst int               `json:"rejectFirst"`
	FailSetInfo bool              `json:"failSetInfo"`
	// NodeKeyFile is the pretend device's agent key file (for a typed password).
	NodeKeyFile string `json:"nodeKeyFile"`
	// Who is signed in, and what the script asked of Windows' sessions ("list <account>",
	// "signout <session>"). A session that is signed out is gone at once, unless SessionsStay.
	Sessions         []customPSSession `json:"sessions"`
	SessionCalls     []string          `json:"sessionCalls"`
	FailSessionList  bool              `json:"failSessionList"`
	FailSecondLook   bool              `json:"failSecondLook"`
	FailSignOut      bool              `json:"failSignOut"`
	SessionsStay     bool              `json:"sessionsStay"`
	NoSessionStandIn bool              `json:"noSessionStandIn"`
}

type customPSSession struct {
	ID   int    `json:"id"`
	User string `json:"user"`
}

func (d *customPSAccounts) account(name string) *customPSAccount {
	for i := range d.Accounts {
		if d.Accounts[i].Name == name {
			return &d.Accounts[i]
		}
	}
	return nil
}

// customRunPSWithState runs a script under a harness in powershell.exe; the harness reads
// the pretend device from a JSON file and writes it back.
func customRunPSWithState(t *testing.T, powershell, harness, script string, state any) (string, int) {
	t.Helper()
	dir := t.TempDir()
	harnessPath, statePath, scriptPath := filepath.Join(dir, "harness.ps1"), filepath.Join(dir, "state.json"), filepath.Join(dir, "script.ps1")
	raw, err := json.Marshal(state)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(harnessPath, []byte(harness), 0o600))
	require.NoError(t, os.WriteFile(statePath, raw, 0o600))
	require.NoError(t, os.WriteFile(scriptPath, []byte(script), 0o600))

	cmd := exec.Command(powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", //nolint:gosec // test only
		customPSPath(t, harnessPath), "-StateFile", customPSPath(t, statePath), "-ScriptFile", customPSPath(t, scriptPath))
	out, err := cmd.CombinedOutput()
	output := strings.ReplaceAll(string(out), "\r\n", "\n")
	require.NoError(t, err, output)
	at := strings.LastIndex(output, "HARNESS-EXIT ")
	require.GreaterOrEqual(t, at, 0, "the script did not hand back to the harness:\n%s", output)
	var code int
	_, err = fmt.Sscanf(output[at:], "HARNESS-EXIT %d", &code)
	require.NoError(t, err, output)
	raw, err = os.ReadFile(statePath)
	require.NoError(t, err)
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")) // Windows PowerShell writes UTF-8 with a byte order mark
	require.NoError(t, json.Unmarshal(raw, state), string(raw))
	return output[:at], code
}

// customPSWindowsTempDir makes a folder on a Windows disk (removed after the test) and
// returns its path as this process sees it.
func customPSWindowsTempDir(t *testing.T, powershell string) string {
	t.Helper()
	base := os.TempDir()
	if runtime.GOOS != "windows" {
		out, err := exec.Command(powershell, "-NoProfile", "-Command", "[IO.Path]::GetTempPath()").Output() //nolint:gosec // test only
		require.NoError(t, err)
		unix, err := exec.Command("wslpath", "-u", strings.TrimSpace(string(out))).Output() //nolint:gosec // test only
		require.NoError(t, err)
		base = strings.TrimSpace(string(unix))
	}
	dir, err := os.MkdirTemp(base, "fleet-custom-test-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// customTestUnseal opens what customSealForDevice made, the way the device does.
func customTestUnseal(t *testing.T, agentKey, nonce, sealed string) (string, bool) {
	t.Helper()
	blob, err := base64.StdEncoding.DecodeString(sealed)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(blob), 64)
	derive := func(purpose string) []byte {
		mac := hmac.New(sha256.New, []byte(agentKey))
		mac.Write([]byte("fleet-custom-seal-" + purpose + ":" + nonce))
		return mac.Sum(nil)
	}
	body, tag := blob[:len(blob)-32], blob[len(blob)-32:]
	mac := hmac.New(sha256.New, derive("mac"))
	mac.Write(body)
	if !hmac.Equal(mac.Sum(nil), tag) {
		return "", false
	}
	block, err := aes.NewCipher(derive("enc"))
	require.NoError(t, err)
	plain := make([]byte, len(body)-aes.BlockSize)
	cipher.NewCBCDecrypter(block, body[:aes.BlockSize]).CryptBlocks(plain, body[aes.BlockSize:])
	pad := int(plain[len(plain)-1])
	require.True(t, pad >= 1 && pad <= aes.BlockSize)
	return string(plain[:len(plain)-pad]), true
}

func TestCustomTypedPassword(t *testing.T) {
	for password, problem := range map[string]string{
		"Summer-2026":                  "",
		"a":                            "",
		"with space inside":            "",
		"Pa$$w'ord \"x\" ção €":        "",
		strings.Repeat("x", 127):       "",
		strings.Repeat("é", 127):       "",
		"":                             "Enter a password",
		strings.Repeat("x", 128):       "at most 127 characters",
		" leading":                     "Remove the space",
		"trailing ":                    "Remove the space",
		"tab\tinside":                  "without line breaks or tabs",
		"line\nbreak":                  "without line breaks or tabs",
		string([]byte{'a', 0xff, 'b'}): "at most 127 characters",
	} {
		got := customTypedPasswordProblem(password)
		if problem == "" {
			assert.Empty(t, got, "%q", password)
		} else {
			assert.Contains(t, got, problem, "%q", password)
		}
	}

	// Sealed for one device and one run: it opens with that device's agent key and that
	// run's one-time value, and with nothing else.
	nonce, other := strings.Repeat("ab", 16), strings.Repeat("cd", 16)
	for _, password := range []string{"a", "Summer-2026", "exactly16chars!!", "Pa$$w'ord \"x\" ção €", strings.Repeat("é", 127)} {
		sealed, err := customSealForDevice("agent-key-1", nonce, []byte(password))
		require.NoError(t, err)
		if len(password) > 8 {
			assert.NotContains(t, sealed, password)
		}
		opened, ok := customTestUnseal(t, "agent-key-1", nonce, sealed)
		require.True(t, ok)
		assert.Equal(t, password, opened)
		_, ok = customTestUnseal(t, "agent-key-2", nonce, sealed)
		assert.False(t, ok, "another device")
		_, ok = customTestUnseal(t, "agent-key-1", other, sealed)
		assert.False(t, ok, "another run")
		again, err := customSealForDevice("agent-key-1", nonce, []byte(password))
		require.NoError(t, err)
		assert.NotEqual(t, sealed, again, "never the same twice")
	}
	_, err := customSealForDevice("", nonce, []byte("x"))
	require.Error(t, err)
	_, err = customSealForDevice("agent-key-1", "not-a-nonce", []byte("x"))
	require.Error(t, err)

	// The script names the secret variable; the password, sealed or not, is not in it.
	old := customRecoveryKeys
	t.Cleanup(func() { customRecoveryKeys = old })
	customRecoveryKeys.key = newCustomTestEscrowKey(t)
	script, err := customRenderChangePassword("maria", true, false, nonce, "CUSTOM_PW_ABAB")
	require.NoError(t, err)
	assert.Contains(t, script, "$ForceChange = $true\n$SignOut = $false\n$TypedSealed = '$FLEET_SECRET_CUSTOM_PW_ABAB'\n")
	assert.Equal(t, []string{"CUSTOM_PW_ABAB"}, fleet.ContainsPrefixVars(script, fleet.ServerSecretPrefix),
		"exactly one thing for Fleet to fill in")
	_, err = customRenderChangePassword("maria", true, false, nonce, "lower case; or worse'")
	require.Error(t, err)
	// And a script for a random password has nothing for Fleet to fill in.
	script, err = customRenderChangePassword("maria", true, false, nonce, "")
	require.NoError(t, err)
	assert.NotContains(t, script, "$TypedSealed = '$")
	assert.Empty(t, fleet.ContainsPrefixVars(script, fleet.ServerSecretPrefix))
}

func TestCustomPasswordSignOut(t *testing.T) {
	old := customRecoveryKeys
	t.Cleanup(func() { customRecoveryKeys = old })
	customRecoveryKeys.key = newCustomTestEscrowKey(t)
	nonce := strings.Repeat("ab", 16)

	// Signing out is something the script is told to do, never something it does by itself.
	script, err := customRenderChangePassword("maria", true, false, nonce, "")
	require.NoError(t, err)
	assert.Contains(t, script, "$ForceChange = $true\n$SignOut = $false\n# CUSTOM: passwords.")
	script, err = customRenderChangePassword("maria", false, true, nonce, "")
	require.NoError(t, err)
	assert.Contains(t, script, "$ForceChange = $false\n$SignOut = $true\n# CUSTOM: passwords.")
	script, err = customRenderChangePassword("maria", true, true, nonce, "CUSTOM_PW_ABAB")
	require.NoError(t, err)
	assert.Contains(t, script, "$SignOut = $true\n$TypedSealed = '$FLEET_SECRET_CUSTOM_PW_ABAB'\n# CUSTOM: passwords.")
	// And a script nobody put anything above signs nobody out.
	assert.Contains(t, customChangePasswordPS1, "if ($null -eq $SignOut) { $SignOut = $false }")

	// What the device says about it: one of four keywords, anything else is nothing said.
	for said, want := range map[string]string{
		"signout: done":                           customPasswordSignOutDone,
		"signout:not_signed_in\r":                 customPasswordSignOutNotSignedIn,
		"  signout:  started  ":                   customPasswordSignOutStarted,
		"signout: failed":                         customPasswordSignOutFailed,
		"":                                        customPasswordSignOutUnknown,
		"signout: <b>whatever a device says</b>":  customPasswordSignOutUnknown,
		"signout: failed\nsignout: done":          customPasswordSignOutDone,
		"note: signout: done":                     customPasswordSignOutUnknown,
		"signout: done\nsignout: something else":  customPasswordSignOutDone,
		"warning: could not sign 'maria' out: no": customPasswordSignOutUnknown,
	} {
		output := customTypedPasswordMarker + "\n" + said + "\npassword_changed: maria\n"
		rest, _ := customParseRemarks(output)
		assert.Equal(t, want, customParseSignOut(rest), "%q", said)
	}
	// Every outcome that is not plainly fine has words for IT, and the fine ones have none.
	for _, outcome := range []string{customPasswordSignOutStarted, customPasswordSignOutFailed, customPasswordSignOutUnknown} {
		assert.NotEmpty(t, customPasswordSignOutRemarks[outcome], outcome)
	}
	assert.Empty(t, customPasswordSignOutRemarks[customPasswordSignOutDone])
	assert.Empty(t, customPasswordSignOutRemarks[customPasswordSignOutNotSignedIn])
}

// The part of the script that finds out who is signed in, run for real: it only reads.
// (What signs a session out is never run by a test; see TestCustomChangePasswordScriptNeverSignsOutInATest.)
func TestCustomChangePasswordScriptReadsSessions(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found")
	}
	source := regexp.MustCompile(`(?s)\n\$SessionListSource = @'\n.*?\n'@\n`).FindString(customChangePasswordPS1)
	require.Contains(t, source, "WTSEnumerateSessionsW", "the session list as the script has it")
	pick := regexp.MustCompile(`(?s)\nfunction Select-AccountSessions \{.*?\n\}\n`).FindString(customChangePasswordPS1)
	require.Contains(t, pick, "Translate([Security.Principal.SecurityIdentifier])", "the function as the script has it")
	list := regexp.MustCompile(`(?s)\nfunction Get-AccountSessions \{.*?\n\}\n`).FindString(customChangePasswordPS1)
	require.Contains(t, list, "[FleetCustomSessionList]::Read()", "the function as the script has it")
	// Nothing in what is run here can sign anyone out; if that ever changes, nothing is run.
	for _, part := range []string{source, pick, list} {
		require.NotContains(t, strings.ToLower(part), "logoff")
		require.NotContains(t, part, "Stop-AccountSession")
		require.NotContains(t, part, "MemberDefinition")
	}

	dir := customPSWindowsTempDir(t, powershell)
	script := filepath.Join(dir, "sessions.ps1")
	lines := []string{
		"$ErrorActionPreference = 'Stop'",
		"Remove-Item Env:FLEET_CUSTOM_TEST_RUN -ErrorAction SilentlyContinue",
		"$SessionProvider = $null",
		// Only the list that reads can be loaded here.
		"function Add-Type { param([string]$TypeDefinition, [string]$MemberDefinition, [string]$Namespace, [string]$Name, [string]$AssemblyName)",
		"    if ($MemberDefinition -or $AssemblyName -or -not $TypeDefinition -or $TypeDefinition -match 'Logoff') { throw 'This test only loads what reads.' }",
		"    Microsoft.PowerShell.Utility\\Add-Type -TypeDefinition $TypeDefinition }",
		strings.TrimSpace(source),
		strings.TrimSpace(pick),
		strings.TrimSpace(list),
		"$own = [Diagnostics.Process]::GetCurrentProcess().SessionId",
		"$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
		`Write-Output "OWN-SESSION=$own"`,
		// The function first: it is what loads the list, as on a device.
		`try { Write-Output "OWN-RETURNED=$(@(Get-AccountSessions $env:USERNAME $me) -contains $own)" } catch { Write-Output "OWN-RETURNED=threw $($_.Exception.Message)" }`,
		`try { Write-Output "NOBODY=$(@(Get-AccountSessions 'fleet-no-such-account' 'S-1-5-21-1-2-3-9999').Count)" } catch { Write-Output "NOBODY=threw $($_.Exception.Message)" }`,
		"$all = @([FleetCustomSessionList]::Read())",
		`Write-Output "OWN-LISTED=$($all -contains "$own|$env:USERDOMAIN|$env:USERNAME")"`,
		`Write-Output "UNREADABLE=$(@($all | Where-Object { "$_".Split('|').Count -ne 3 }).Count)"`,
		`Write-Output "OTHERS-OF-THIS-PC=$(@($all | Where-Object { $p = "$_".Split('|'); $p.Count -eq 3 -and [int]$p[0] -ne $own -and [int]$p[0] -ne 0 -and $p[1] -eq $env:COMPUTERNAME }).Count)"`,
	}
	require.NoError(t, os.WriteFile(script, []byte(strings.ReplaceAll(strings.Join(lines, "\n"), "\n", "\r\n")+"\r\n"), 0o600))
	out, err := exec.Command(powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", customPSPath(t, script)).CombinedOutput() //nolint:gosec // test only
	output := strings.ReplaceAll(string(out), "\r\n", "\n")
	require.NoError(t, err, output)
	if strings.Contains(output, "OWN-SESSION=0\n") {
		t.Skip("run as a service: there is no signed-in session to look for")
	}
	assert.Contains(t, output, "OWN-LISTED=True\n", "Windows lists the session this test runs in as <computer or domain>|<user>")
	assert.Contains(t, output, "OWN-RETURNED=False\n", "the script's own session is never one to sign out")
	if strings.Contains(output, "UNREADABLE=0\n") && strings.Contains(output, "OTHERS-OF-THIS-PC=0\n") {
		assert.Contains(t, output, "NOBODY=0\n", "an account that is not signed in")
	}
}

// Which sessions are an account's is told by the account's SID, looked up for real (that
// only reads): this test's own account stands in for the one whose password is changed.
func TestCustomChangePasswordScriptTellsSessionsBySID(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found")
	}
	pick := regexp.MustCompile(`(?s)\nfunction Select-AccountSessions \{.*?\n\}\n`).FindString(customChangePasswordPS1)
	require.Contains(t, pick, "Translate([Security.Principal.SecurityIdentifier])", "the function as the script has it")
	require.NotContains(t, strings.ToLower(pick), "logoff")
	require.NotContains(t, pick, "Add-Type")

	dir := customPSWindowsTempDir(t, powershell)
	script := filepath.Join(dir, "pick.ps1")
	lines := []string{
		"$ErrorActionPreference = 'Stop'",
		strings.TrimSpace(pick),
		"$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
		"$other = 'S-1-5-21-1-2-3-9999'",
		"$pc = $env:COMPUTERNAME",
		"$user = $env:USERNAME",
		`Write-Output "LOCAL=$($env:USERDOMAIN -eq $pc)"`,
		"function Show([string]$Label, [string[]]$Lines, [string]$Sid) {",
		`    try { Write-Output "$Label=[$(@(Select-AccountSessions $Lines $Sid 5) -join ',')]" } catch { Write-Output "$Label=threw $($_.Exception.Message)" }`,
		"}",
		`Show 'MINE' @("7|$pc|$user", "9|$($pc.ToLower())|$($user.ToUpper())", "0|$pc|$user", "5|$pc|$user", "11|ELSEWHERE|$user") $me`,
		`Show 'SOMEONE-ELSE' @("7|$pc|$user") $other`,
		`Show 'NOBODY' @() $me`,
		`Show 'OTHER-DOMAIN' @("11|ELSEWHERE|fleet-no-such-account", "12|ELSEWHERE|$user") $me`,
		`Show 'OLD-NAME' @("7|$pc|$user", "8|$pc|fleet-no-such-account") $other`,
		`Show 'OLD-NAME-AND-MINE' @("8|$pc|fleet-no-such-account", "7|$pc|$user") $me`,
		`Show 'UNREADABLE' @("12|?") $me`,
		`Show 'UNREADABLE-AND-MINE' @("12|?", "7|$pc|$user") $me`,
	}
	require.NoError(t, os.WriteFile(script, []byte(strings.ReplaceAll(strings.Join(lines, "\n"), "\n", "\r\n")+"\r\n"), 0o600))
	out, err := exec.Command(powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", customPSPath(t, script)).CombinedOutput() //nolint:gosec // test only
	output := strings.ReplaceAll(string(out), "\r\n", "\n")
	require.NoError(t, err, output)
	if !strings.Contains(output, "LOCAL=True\n") {
		t.Skip("this test's own account is not a local account of this computer")
	}
	const wouldNotSay = "threw Windows would not say who is signed in to some of its sessions.\n"
	assert.Contains(t, output, "MINE=[7,9]\n", "its sessions, however the name is spelt; not session 0, not the script's own (5), not another domain's")
	assert.Contains(t, output, "SOMEONE-ELSE=[]\n", "a session of another local account")
	assert.Contains(t, output, "NOBODY=[]\n")
	assert.Contains(t, output, "OTHER-DOMAIN=[]\n", "sessions that are not local accounts are none of ours, whatever they are called")
	assert.Contains(t, output, "OLD-NAME="+wouldNotSay, "a local name that is no account's any more may be this account's old name: not 'not signed in'")
	assert.Contains(t, output, "OLD-NAME-AND-MINE=[7]\n")
	assert.Contains(t, output, "UNREADABLE="+wouldNotSay)
	assert.Contains(t, output, "UNREADABLE-AND-MINE=[7]\n")
}

// The script's own lock: on a test run the function that signs a session out refuses
// before it has loaded anything of Windows. Belt and braces around it here: loading is
// refused too, and the session number is one Windows does not have.
func TestCustomChangePasswordScriptNeverSignsOutInATest(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found")
	}
	stop := regexp.MustCompile(`(?s)\nfunction Stop-AccountSession \{.*?\n\}\n`).FindString(customChangePasswordPS1)
	require.Contains(t, stop, "WTSLogoffSession", "the function as the script has it")
	lock := strings.Index(stop, "if ($env:FLEET_CUSTOM_TEST_RUN) { throw")
	require.Positive(t, lock)
	assert.Less(t, lock, strings.Index(stop, "Add-Type"), "the lock comes before anything of Windows is loaded")
	// The same lock is on the look at the sessions.
	list := regexp.MustCompile(`(?s)\nfunction Get-AccountSessions \{.*?\n\}\n`).FindString(customChangePasswordPS1)
	lock = strings.Index(list, "if ($env:FLEET_CUSTOM_TEST_RUN) { throw")
	require.Positive(t, lock)
	assert.Less(t, lock, strings.Index(list, "Add-Type"))

	dir := customPSWindowsTempDir(t, powershell)
	script := filepath.Join(dir, "lock.ps1")
	lines := []string{
		"$ErrorActionPreference = 'Stop'",
		"$env:FLEET_CUSTOM_TEST_RUN = '1'",
		"$SessionProvider = $null",
		"function Add-Type { throw 'A test run does not load calls into Windows.' }",
		strings.TrimSpace(stop),
		`try { Stop-AccountSession 64999; Write-Output 'LOCK=none' } catch { Write-Output "LOCK=$($_.Exception.Message)" }`,
	}
	require.NoError(t, os.WriteFile(script, []byte(strings.ReplaceAll(strings.Join(lines, "\n"), "\n", "\r\n")+"\r\n"), 0o600))
	out, err := exec.Command(powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", customPSPath(t, script)).CombinedOutput() //nolint:gosec // test only
	output := strings.ReplaceAll(string(out), "\r\n", "\n")
	require.NoError(t, err, output)
	assert.Contains(t, output, "LOCK=This is a test run: nobody is signed out.\n")
}

// Windows PowerShell 5.1 reads a script file without a byte order mark in the system's
// code page: anything but plain ASCII in a built-in script could arrive garbled.
func TestCustomBuiltinScriptsAreASCII(t *testing.T) {
	for name, script := range map[string]string{
		"change-password.ps1":   customChangePasswordPS1,
		"change-name.ps1":       customChangeNamePS1,
		"ask-new-password.ps1":  customAskNewPasswordPS1,
		"bitlocker-escrow.ps1":  customBitLockerEscrowPS1,
		"bitlocker-confirm.ps1": customBitLockerConfirmPS1,
		"lock-device.ps1":       customLockDevicePS1,
		"lock-restore.ps1":      customLockRestorePS1,
	} {
		for i, r := range script {
			if r > 126 || (r < 32 && r != '\n' && r != '\r' && r != '\t') {
				t.Errorf("%s: character %q at byte %d is not plain ASCII", name, r, i)
				break
			}
		}
	}
}

// A generated password: three groups of four, no look-alike characters.
var customTestPasswordFormRE = regexp.MustCompile(`^[a-km-np-zA-HJ-NP-Z2-9]{4}-[a-km-np-zA-HJ-NP-Z2-9]{4}-[a-km-np-zA-HJ-NP-Z2-9]{4}$`)

func TestCustomChangePasswordScriptInPowerShell(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found: the script is only exercised where Windows PowerShell is available")
	}
	old := customRecoveryKeys
	t.Cleanup(func() { customRecoveryKeys = old })
	key := newCustomTestEscrowKey(t)
	customRecoveryKeys.key = key

	const (
		normal       = 0x0201  // a normal account
		neverExpires = 0x10201 // ... whose password never expires, as Windows setup makes them
	)
	nonces := 0
	newDevice := func() *customPSAccounts {
		return &customPSAccounts{Accounts: []customPSAccount{
			{Name: "maria", SID: "S-1-5-21-1-2-3-1001", Enabled: true, Source: "Local", MayChange: true, Flags: neverExpires, Password: "old-maria"},
			{Name: "joao", SID: "S-1-5-21-1-2-3-1002", Enabled: true, Source: "Local", MayChange: true, Flags: normal, Password: "old-joao"},
			{Name: "it's $(whoami) `n", SID: "S-1-5-21-1-2-3-1003", Enabled: true, Source: "Local", MayChange: true, Flags: normal, Password: "old-odd"},
			{Name: "cloud", SID: "S-1-5-21-1-2-3-1004", Enabled: true, Source: "MicrosoftAccount", MayChange: true, Flags: normal, Password: "old-cloud"},
			{Name: "kiosk", SID: "S-1-5-21-1-2-3-1005", Enabled: false, Source: "Local", MayChange: false, Flags: normal, Password: "old-kiosk"},
		}}
	}
	// change runs the script the way the server would, and returns what the server reads from it.
	run := func(d *customPSAccounts, user string, force, signOut bool) (output string, code int, secret *customTempPasswordSecret, note, nonce string) {
		t.Helper()
		nonces++
		nonce = fmt.Sprintf("%032x", nonces)
		script, err := customRenderChangePassword(user, force, signOut, nonce, "")
		require.NoError(t, err)
		output, code = customRunPSWithState(t, powershell, customPSPasswordHarness, script, d)
		cms, note := customParseTempPassword(output)
		if cms != nil {
			secret, err = key.openTempPassword(cms)
			require.NoError(t, err, output)
		}
		return output, code, secret, note, nonce
	}
	change := func(d *customPSAccounts, user string, force bool) (string, int, *customTempPasswordSecret, string, string) {
		t.Helper()
		output, code, secret, note, nonce := run(d, user, force, false)
		assert.Empty(t, d.SessionCalls, "nobody asked for a sign-out: Windows' sessions are not even looked at")
		assert.NotContains(t, output, "signout:")
		return output, code, secret, note, nonce
	}

	t.Run("new password, to be changed at next sign-in", func(t *testing.T) {
		d := newDevice()
		output, code, secret, note, nonce := change(d, "maria", true)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		maria := d.account("maria")
		assert.Equal(t, maria.Password, secret.Password, "Fleet is sent the password the account really got")
		assert.Regexp(t, customTestPasswordFormRE, secret.Password)
		assert.Equal(t, nonce, secret.Nonce)
		assert.NotContains(t, output, secret.Password, "the password is never printed in the clear")
		assert.Equal(t, 1, maria.PasswordExpired, "Windows asks for a new password at the next sign-in")
		assert.Equal(t, normal, maria.Flags, "'password never expires' had to go for that")
		assert.Equal(t, customPasswordRemarks["never_expires_off"], note)
		assert.Equal(t, "password_changed: maria, a new one must be chosen at the next sign-in",
			customScriptSummary(output, 0))
		// Nobody else was touched.
		assert.Equal(t, "old-joao", d.account("joao").Password)
		assert.Equal(t, 1, d.Attempts)
	})

	t.Run("new password that stays", func(t *testing.T) {
		d := newDevice()
		output, code, secret, note, _ := change(d, "maria", false)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		maria := d.account("maria")
		assert.Equal(t, maria.Password, secret.Password)
		assert.Equal(t, 0, maria.PasswordExpired)
		assert.Equal(t, neverExpires, maria.Flags, "the account's settings are left alone")
		assert.Empty(t, note)
		assert.Equal(t, "password_changed: maria", customScriptSummary(output, 0))
	})

	t.Run("an account whose password already expires keeps its settings", func(t *testing.T) {
		d := newDevice()
		output, code, secret, note, _ := change(d, "JOAO", true) // Windows names ignore case
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		joao := d.account("joao")
		assert.Equal(t, joao.Password, secret.Password)
		assert.Equal(t, 1, joao.PasswordExpired)
		assert.Equal(t, normal, joao.Flags)
		assert.Empty(t, note)
	})

	t.Run("each run makes another password", func(t *testing.T) {
		d := newDevice()
		_, _, first, _, _ := change(d, "joao", false)
		_, _, second, _, _ := change(d, "joao", false)
		require.NotNil(t, first)
		require.NotNil(t, second)
		assert.NotEqual(t, first.Password, second.Password)
		assert.Equal(t, second.Password, d.account("joao").Password)
	})

	t.Run("a name full of PowerShell is only ever a name", func(t *testing.T) {
		d := newDevice()
		odd := "it's $(whoami) `n"
		output, code, secret, _, _ := change(d, odd, false)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		assert.Equal(t, d.account(odd).Password, secret.Password)
		assert.Contains(t, output, "password_changed: "+odd)
	})

	t.Run("no such account: nothing happens", func(t *testing.T) {
		d := newDevice()
		output, code, secret, _, _ := change(d, "nobody", true)
		assert.Equal(t, 1, code, output)
		assert.Nil(t, secret)
		assert.Equal(t, "There is no local account named 'nobody' on this device.", customScriptSummary(output, 1))
		assert.Equal(t, 0, d.Attempts)
	})

	t.Run("not a local account: nothing happens", func(t *testing.T) {
		d := newDevice()
		output, code, secret, _, _ := change(d, "cloud", true)
		assert.Equal(t, 1, code, output)
		assert.Nil(t, secret)
		assert.Contains(t, customScriptSummary(output, 1), "is not a local account")
		assert.Equal(t, "old-cloud", d.account("cloud").Password)
	})

	t.Run("Windows refuses one password: another is tried, and that one is sent", func(t *testing.T) {
		d := newDevice()
		d.RejectFirst = 1
		output, code, secret, _, _ := change(d, "joao", false)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		assert.Equal(t, 2, d.Attempts)
		assert.Equal(t, d.account("joao").Password, secret.Password)
	})

	t.Run("Windows refuses every password: an error, and no password is sent", func(t *testing.T) {
		d := newDevice()
		d.RejectFirst = 10
		output, code, secret, _, _ := change(d, "joao", true)
		assert.Equal(t, 1, code, output)
		assert.Nil(t, secret, "a password that was not set must not reach Fleet")
		assert.Equal(t, 3, d.Attempts)
		assert.Equal(t, "old-joao", d.account("joao").Password)
		assert.Contains(t, customScriptSummary(output, 1), "does not meet the password policy")
	})

	t.Run("password set, but 'must change' could not be: the password still reaches Fleet", func(t *testing.T) {
		d := newDevice()
		d.FailSetInfo = true
		output, code, secret, note, _ := change(d, "joao", true)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		joao := d.account("joao")
		assert.Equal(t, joao.Password, secret.Password)
		assert.Equal(t, 0, joao.PasswordExpired)
		assert.Equal(t, customPasswordRemarks["must_change_failed"], note)
		assert.Contains(t, output, "warning: could not set 'must change at next sign-in': ", "Windows' own words stay in the script's output")
		assert.Equal(t, "password_changed: joao", customScriptSummary(output, 0))
	})

	t.Run("a disabled account that may not change its password", func(t *testing.T) {
		d := newDevice()
		output, code, secret, note, _ := change(d, "kiosk", true)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		kiosk := d.account("kiosk")
		assert.Equal(t, kiosk.Password, secret.Password)
		assert.Equal(t, 0, kiosk.PasswordExpired, "it would lock the account out")
		assert.Equal(t, customPasswordRemarks["account_disabled"]+" "+customPasswordRemarks["may_not_change"], note)
	})

	// --- A password typed in Fleet ---

	// The agent's key file is on a Windows disk, as on a device: the script looks at who
	// may read it, and only Windows knows that.
	const agentKey = "the-agent-key-of-this-pc"
	windowsDir := customPSWindowsTempDir(t, powershell)
	keyFile := filepath.Join(windowsDir, "secret-orbit-node-key.txt")
	require.NoError(t, os.WriteFile(keyFile, []byte(agentKey), 0o600))
	// typed runs the script the way the server and Fleet would for a typed password: the
	// stored script names a secret variable, and Fleet puts the sealed password in its place
	// when the device fetches it. seal lets a case send something else.
	typedRun := func(d *customPSAccounts, user string, force, signOut bool, password string, seal func(nonce string) string) (string, int) {
		t.Helper()
		nonces++
		nonce := fmt.Sprintf("%032x", nonces)
		script, err := customRenderChangePassword(user, force, signOut, nonce, "CUSTOM_PW_TEST")
		require.NoError(t, err)
		require.NotContains(t, script, password)
		sealed, err := customSealForDevice(agentKey, nonce, []byte(password))
		require.NoError(t, err)
		if seal != nil {
			sealed = seal(nonce)
		}
		delivered := strings.Replace(script, "$FLEET_SECRET_CUSTOM_PW_TEST", sealed, 1)
		require.NotEqual(t, script, delivered)
		if d.NodeKeyFile == "" {
			d.NodeKeyFile = customPSPath(t, keyFile)
		}
		output, code := customRunPSWithState(t, powershell, customPSPasswordHarness, delivered, d)
		assert.NotContains(t, output, password, "a typed password is never printed")
		assert.NotContains(t, output, customTempPasswordMarker, "and nothing is sent back")
		return output, code
	}
	typed := func(d *customPSAccounts, user string, force bool, password string, seal func(nonce string) string) (string, int) {
		t.Helper()
		output, code := typedRun(d, user, force, false, password, seal)
		assert.Empty(t, d.SessionCalls)
		return output, code
	}
	const oddPassword = `Pa$$w'ord "x" ` + "`n $(whoami) ção €"

	t.Run("typed password, to be changed at next sign-in", func(t *testing.T) {
		d := newDevice()
		output, code := typed(d, "maria", true, oddPassword, nil)
		require.Equal(t, 0, code, output)
		assert.Contains(t, output, customTypedPasswordMarker)
		maria := d.account("maria")
		assert.Equal(t, oddPassword, maria.Password, "exactly what was typed, whatever characters it has")
		assert.Equal(t, 1, maria.PasswordExpired)
		assert.Equal(t, normal, maria.Flags)
		_, note := customParseRemarks(output)
		assert.Equal(t, customPasswordRemarks["never_expires_off"], note)
		assert.Equal(t, "password_changed: maria, a new one must be chosen at the next sign-in", customScriptSummary(output, 0))
		assert.Equal(t, 1, d.Attempts)
		assert.Equal(t, "old-joao", d.account("joao").Password)
	})

	t.Run("typed password that stays", func(t *testing.T) {
		d := newDevice()
		output, code := typed(d, "maria", false, "Summer-2026", nil)
		require.Equal(t, 0, code, output)
		maria := d.account("maria")
		assert.Equal(t, "Summer-2026", maria.Password)
		assert.Equal(t, 0, maria.PasswordExpired)
		assert.Equal(t, neverExpires, maria.Flags)
		assert.Equal(t, "password_changed: maria", customScriptSummary(output, 0))
	})

	t.Run("typed password of exactly one block and of the longest kind", func(t *testing.T) {
		for _, password := range []string{"exactly16chars!!", strings.Repeat("x", 127)} {
			d := newDevice()
			output, code := typed(d, "joao", false, password, nil)
			require.Equal(t, 0, code, output)
			assert.Equal(t, password, d.account("joao").Password)
		}
	})

	t.Run("typed password made for another enrolment of the device: nothing happens", func(t *testing.T) {
		d := newDevice()
		output, code := typed(d, "maria", true, "Summer-2026", func(nonce string) string {
			sealed, err := customSealForDevice("the-key-before-it-was-enrolled-again", nonce, []byte("Summer-2026"))
			require.NoError(t, err)
			return sealed
		})
		assert.Equal(t, 1, code, output)
		assert.Contains(t, customScriptSummary(output, 1), "made for another enrolment of this device")
		assert.Equal(t, "old-maria", d.account("maria").Password)
		assert.Equal(t, 0, d.Attempts)
		assert.Equal(t, neverExpires, d.account("maria").Flags)
	})

	t.Run("typed password changed on the way, or from another run: nothing happens", func(t *testing.T) {
		for name, seal := range map[string]func(string) string{
			"one character changed": func(nonce string) string {
				sealed, err := customSealForDevice(agentKey, nonce, []byte("Summer-2026"))
				require.NoError(t, err)
				flipped := []byte(sealed)
				if flipped[20] == 'A' {
					flipped[20] = 'B'
				} else {
					flipped[20] = 'A'
				}
				return string(flipped)
			},
			"sealed for another run": func(string) string {
				sealed, err := customSealForDevice(agentKey, strings.Repeat("9", 32), []byte("Summer-2026"))
				require.NoError(t, err)
				return sealed
			},
			"not a sealed password at all": func(string) string { return "AAAA" },
		} {
			d := newDevice()
			output, code := typed(d, "maria", false, "Summer-2026", seal)
			assert.Equal(t, 1, code, name+": "+output)
			assert.Equal(t, "old-maria", d.account("maria").Password, name)
			assert.Equal(t, 0, d.Attempts, name)
		}
	})

	t.Run("Windows refuses the typed password: an error, and no other password is tried", func(t *testing.T) {
		d := newDevice()
		d.RejectFirst = 1
		output, code := typed(d, "joao", true, "short", nil)
		assert.Equal(t, 1, code, output)
		assert.Contains(t, customScriptSummary(output, 1), "Windows did not accept the password typed in Fleet for 'joao'")
		assert.Contains(t, customScriptSummary(output, 1), "does not meet the password policy")
		assert.Equal(t, 1, d.Attempts)
		assert.Equal(t, "old-joao", d.account("joao").Password)
		assert.Equal(t, 0, d.account("joao").PasswordExpired)
	})

	t.Run("typed password on a device where ordinary users can read the agent's key: nothing happens", func(t *testing.T) {
		// What makes a sealed password useless to others on the device is that they cannot
		// read the agent's key. Where they can, the script must not go on.
		exposed := filepath.Join(windowsDir, "exposed-node-key.txt")
		require.NoError(t, os.WriteFile(exposed, []byte(agentKey), 0o600))
		out, err := exec.Command("icacls.exe", customPSPath(t, exposed), "/grant", "*S-1-5-32-545:R").CombinedOutput() //nolint:gosec // test only
		require.NoError(t, err, string(out))
		d := newDevice()
		d.NodeKeyFile = customPSPath(t, exposed)
		output, code := typed(d, "maria", false, "Summer-2026", nil)
		assert.Equal(t, 1, code, output)
		assert.Contains(t, customScriptSummary(output, 1), "ordinary users can read the agent's key")
		assert.Equal(t, "old-maria", d.account("maria").Password)
		assert.Equal(t, 0, d.Attempts)
	})

	t.Run("typed password, but the agent's key cannot be read: nothing happens", func(t *testing.T) {
		d := newDevice()
		d.NodeKeyFile = customPSPath(t, filepath.Join(windowsDir, "no-such-file.txt"))
		output, code := typed(d, "maria", false, "Summer-2026", nil)
		assert.Equal(t, 1, code, output)
		assert.Contains(t, customScriptSummary(output, 1), "agent key could not be read")
		assert.Equal(t, "old-maria", d.account("maria").Password)
	})

	// --- Signing the account out right after the change ---

	// signedOut is what the server reads from the output about the sign-out.
	signedOut := func(output string) string {
		rest, _ := customParseRemarks(output)
		return customParseSignOut(rest)
	}
	signedIn := func(d *customPSAccounts) *customPSAccounts {
		d.Sessions = []customPSSession{{ID: 2, User: "maria"}, {ID: 3, User: "joao"}, {ID: 5, User: "maria"}}
		return d
	}

	t.Run("signed in twice: both sessions are signed out, and nobody else's", func(t *testing.T) {
		d := signedIn(newDevice())
		output, code, secret, note, _ := run(d, "MARIA", true, true)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		assert.Equal(t, d.account("maria").Password, secret.Password)
		assert.Equal(t, []customPSSession{{ID: 3, User: "joao"}}, d.Sessions)
		assert.Equal(t, []string{"list maria", "signout 2", "signout 5", "list maria"}, d.SessionCalls)
		assert.Equal(t, customPasswordSignOutDone, signedOut(output))
		assert.Equal(t, customPasswordRemarks["never_expires_off"], note)
		assert.Equal(t, "password_changed: maria, a new one must be chosen at the next sign-in, signed out", customScriptSummary(output, 0))
		// The password is set and on its way to Fleet before anyone is signed out.
		assert.Less(t, strings.Index(output, "-----END CMS-----"), strings.Index(output, "signout:"))
	})

	t.Run("not signed in: nothing to sign out", func(t *testing.T) {
		d := signedIn(newDevice())
		d.Sessions = d.Sessions[1:2] // only joao
		output, code, secret, _, _ := run(d, "maria", false, true)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		assert.Equal(t, []string{"list maria"}, d.SessionCalls)
		assert.Len(t, d.Sessions, 1)
		assert.Equal(t, customPasswordSignOutNotSignedIn, signedOut(output))
		assert.Equal(t, "password_changed: maria", customScriptSummary(output, 0))
	})

	t.Run("Windows will not say who is signed in: the password still reaches Fleet", func(t *testing.T) {
		d := signedIn(newDevice())
		d.FailSessionList = true
		output, code, secret, _, _ := run(d, "maria", true, true)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		assert.Equal(t, d.account("maria").Password, secret.Password)
		assert.Len(t, d.Sessions, 3, "nobody was signed out")
		assert.Equal(t, customPasswordSignOutFailed, signedOut(output), "'could not look' is never 'not signed in'")
		assert.Contains(t, output, "warning: could not sign 'maria' out: Access is denied.")
		assert.Equal(t, "password_changed: maria, a new one must be chosen at the next sign-in", customScriptSummary(output, 0))
	})

	t.Run("Windows refuses the sign-out: the password still reaches Fleet", func(t *testing.T) {
		d := signedIn(newDevice())
		d.FailSignOut = true
		output, code, secret, _, _ := run(d, "maria", false, true)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		assert.Equal(t, d.account("maria").Password, secret.Password)
		assert.Len(t, d.Sessions, 3)
		assert.Equal(t, customPasswordSignOutFailed, signedOut(output))
		assert.Contains(t, output, "warning: could not sign 'maria' out: Windows refused to sign session 2 out.")
	})

	t.Run("Windows takes its time: asked, not finished", func(t *testing.T) {
		d := signedIn(newDevice())
		d.SessionsStay = true
		output, code, secret, _, _ := run(d, "maria", false, true)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		assert.Equal(t, customPasswordSignOutStarted, signedOut(output))
		assert.Equal(t, []string{"list maria", "signout 2", "signout 5", "list maria", "list maria"}, d.SessionCalls,
			"looked again for as long as it waits (two seconds here)")
		assert.Equal(t, "password_changed: maria", customScriptSummary(output, 0), "not called signed out before it is")
	})

	t.Run("asked, and then Windows will not say: asked, not finished", func(t *testing.T) {
		d := signedIn(newDevice())
		d.FailSecondLook = true
		output, code, secret, _, _ := run(d, "maria", false, true)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		assert.Equal(t, customPasswordSignOutStarted, signedOut(output))
		assert.Equal(t, []string{"list maria", "signout 2", "signout 5", "list maria"}, d.SessionCalls)
	})

	t.Run("the password was not changed: nobody is signed out", func(t *testing.T) {
		d := signedIn(newDevice())
		d.RejectFirst = 10
		output, code, secret, _, _ := run(d, "maria", true, true)
		assert.Equal(t, 1, code, output)
		assert.Nil(t, secret)
		assert.Empty(t, d.SessionCalls)
		assert.Len(t, d.Sessions, 3)
		assert.NotContains(t, output, "signout:")

		d = signedIn(newDevice())
		output, code, _, _, _ = run(d, "nobody", true, true)
		assert.Equal(t, 1, code, output)
		assert.Empty(t, d.SessionCalls)
	})

	t.Run("typed password, and signed out", func(t *testing.T) {
		d := signedIn(newDevice())
		output, code := typedRun(d, "maria", true, true, oddPassword, nil)
		require.Equal(t, 0, code, output)
		assert.Contains(t, output, customTypedPasswordMarker)
		assert.Equal(t, oddPassword, d.account("maria").Password)
		assert.Equal(t, []customPSSession{{ID: 3, User: "joao"}}, d.Sessions)
		assert.Equal(t, customPasswordSignOutDone, signedOut(output))
		assert.Equal(t, "password_changed: maria, a new one must be chosen at the next sign-in, signed out", customScriptSummary(output, 0))

		// A typed password that did not open: nothing changed, nobody signed out.
		d = signedIn(newDevice())
		output, code = typedRun(d, "maria", true, true, "Summer-2026", func(string) string { return "AAAA" })
		assert.Equal(t, 1, code, output)
		assert.Empty(t, d.SessionCalls)
		assert.Len(t, d.Sessions, 3)
	})

	t.Run("without the stand-in the script's own lock holds: a test never signs anyone out", func(t *testing.T) {
		d := signedIn(newDevice())
		d.NoSessionStandIn = true
		output, code, secret, _, _ := run(d, "maria", false, true)
		require.Equal(t, 0, code, output)
		require.NotNil(t, secret, output)
		assert.Equal(t, customPasswordSignOutFailed, signedOut(output))
		assert.Contains(t, output, "This is a test run: nobody is signed out.")
		assert.Empty(t, d.SessionCalls)
	})

	t.Run("run by hand, without what Fleet puts above it", func(t *testing.T) {
		d := newDevice()
		script := strings.Replace(customChangePasswordPS1, customEscrowCertificatePlaceholder, "", 1)
		output, code := customRunPSWithState(t, powershell, customPSPasswordHarness, script, d)
		assert.Equal(t, 1, code, output)
		assert.Contains(t, output, "ERROR: This script is run by Fleet, not by hand.")
		assert.Equal(t, 0, d.Attempts)
	})
}
