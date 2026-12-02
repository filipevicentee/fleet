package service

// CUSTOM: bitlocker. Runs the two built-in BitLocker scripts in real Windows PowerShell,
// the way a device would, against a pretend disk: the BitLocker and TPM commands are
// replaced by stand-ins that keep the "disk" (its key protectors) in a JSON file, the
// device's note goes to a throwaway registry key of the current user, and the agent's
// enrolment key is a temporary file. Nothing on the machine running the test is touched.
//
// What it proves is the order of things on the device: no key is removed before Fleet
// confirmed its replacement, nothing is sent when nothing is wrong, and what the scripts
// print is what the server reads. It is skipped where there is no powershell.exe (it runs
// on Windows, and on WSL through powershell.exe).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// customPSHarness stands in for the device. $StateFile holds the pretend disk; the script
// under test is called like Fleet's agent calls it: as a file.
const customPSHarness = `param([string]$StateFile, [string]$ScriptFile)
$ErrorActionPreference = 'Stop'
$global:Fake = Get-Content -Raw -Path $StateFile | ConvertFrom-Json
$global:Fake.protectors = @($global:Fake.protectors)
$global:Fake.removed = @($global:Fake.removed)

function Get-Tpm { [pscustomobject]@{ TpmPresent = $global:Fake.tpmPresent; TpmReady = $global:Fake.tpmReady } }
function Get-BitLockerVolume {
    param($MountPoint)
    [pscustomobject]@{
        VolumeStatus = $global:Fake.volumeStatus; ProtectionStatus = $global:Fake.protectionStatus
        EncryptionMethod = 'XtsAes256'; EncryptionPercentage = 100
        KeyProtector = @($global:Fake.protectors | ForEach-Object {
            [pscustomobject]@{ KeyProtectorId = $_.id; KeyProtectorType = $_.type; RecoveryPassword = $_.password } })
    }
}
function Add-BitLockerKeyProtector {
    param($MountPoint, [switch]$RecoveryPasswordProtector, [switch]$TpmProtector)
    if ($TpmProtector) {
        $global:Fake.protectors += [pscustomobject]@{ id = '{00000000-AAAA-AAAA-AAAA-000000000000}'; type = 'Tpm'; password = $null }
    } else {
        $global:Fake.counter++
        $n = $global:Fake.counter
        $global:Fake.protectors += [pscustomobject]@{
            id = ('{' + ('{0:X8}' -f $n) + '-BBBB-BBBB-BBBB-000000000000}'); type = 'RecoveryPassword'
            password = ((1..8 | ForEach-Object { '{0:D6}' -f $n }) -join '-')
        }
    }
}
function Remove-BitLockerKeyProtector {
    param($MountPoint, $KeyProtectorId)
    $global:Fake.protectors = @($global:Fake.protectors | Where-Object { $_.id -ne $KeyProtectorId })
    $global:Fake.removed += $KeyProtectorId
}
function Enable-BitLocker {
    param($MountPoint, $EncryptionMethod, [switch]$TpmProtector, [switch]$SkipHardwareTest)
    $global:Fake.volumeStatus = 'EncryptionInProgress'
    $global:Fake.enabled = $true
    $global:Fake.protectors += [pscustomobject]@{ id = '{00000000-AAAA-AAAA-AAAA-000000000000}'; type = 'Tpm'; password = $null }
}
function Resume-BitLocker { param($MountPoint) $global:Fake.protectionStatus = 'On' }

$NotePath = $global:Fake.notePath
$NodeKeyFile = $global:Fake.nodeKeyFile
& $ScriptFile
$code = $LASTEXITCODE

$note = [ordered]@{}
if (Test-Path $NotePath) {
    $item = Get-ItemProperty -Path $NotePath
    foreach ($name in 'KeyId', 'Enrollment', 'PendingKeyId', 'ConfirmedAt') { $note[$name] = [string]$item.$name }
}
$global:Fake | Add-Member -NotePropertyName note -NotePropertyValue $note -Force
Set-Content -Path $StateFile -Value ($global:Fake | ConvertTo-Json -Depth 6 -Compress) -Encoding ASCII
Write-Output "HARNESS-EXIT $code"
`

type customPSProtector struct {
	ID       string  `json:"id"`
	Type     string  `json:"type"`
	Password *string `json:"password"`
}

// customPSDevice is the pretend device between script runs.
type customPSDevice struct {
	TPMPresent       bool                `json:"tpmPresent"`
	TPMReady         bool                `json:"tpmReady"`
	VolumeStatus     string              `json:"volumeStatus"`
	ProtectionStatus string              `json:"protectionStatus"`
	Protectors       []customPSProtector `json:"protectors"`
	Removed          []string            `json:"removed"`
	Counter          int                 `json:"counter"`
	Enabled          bool                `json:"enabled"`
	NotePath         string              `json:"notePath"`
	NodeKeyFile      string              `json:"nodeKeyFile"`
	Note             map[string]string   `json:"note"`
}

func (d *customPSDevice) recoveryIDs() []string {
	ids := []string{}
	for _, p := range d.Protectors {
		if p.Type == "RecoveryPassword" {
			ids = append(ids, p.ID)
		}
	}
	return ids
}

func (d *customPSDevice) password(id string) string {
	for _, p := range d.Protectors {
		if p.ID == id && p.Password != nil {
			return *p.Password
		}
	}
	return ""
}

type customPSRunner struct {
	t          *testing.T
	powershell string
	dir        string
	device     customPSDevice
	runs       int
}

// customPSPath gives a path the way powershell.exe wants it (WSL paths are translated).
func customPSPath(t *testing.T, path string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return path
	}
	out, err := exec.Command("wslpath", "-w", path).Output()
	require.NoError(t, err)
	return strings.TrimSpace(string(out))
}

func newCustomPSRunner(t *testing.T) *customPSRunner {
	t.Helper()
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found: the BitLocker scripts are only exercised where Windows PowerShell is available")
	}
	r := &customPSRunner{t: t, powershell: powershell, dir: t.TempDir()}
	require.NoError(t, os.WriteFile(filepath.Join(r.dir, "harness.ps1"), []byte(customPSHarness), 0o600))
	note := fmt.Sprintf(`HKCU:\Software\FleetCustomTest\%d`, time.Now().UnixNano())
	r.device = customPSDevice{
		TPMPresent: true, TPMReady: true, VolumeStatus: "FullyEncrypted", ProtectionStatus: "On",
		Protectors: []customPSProtector{}, Removed: []string{}, NotePath: note,
		NodeKeyFile: customPSPath(t, filepath.Join(r.dir, "node-key.txt")),
	}
	r.enroll("first-enrolment-key")
	t.Cleanup(func() {
		_ = exec.Command(powershell, "-NoProfile", "-Command", //nolint:gosec // fixed command, test only
			fmt.Sprintf("Remove-Item -Path '%s' -Recurse -Force -ErrorAction SilentlyContinue", note)).Run()
	})
	return r
}

// enroll gives the pretend device a new enrolment key, as a fresh enrolment does, and
// returns the fingerprint the server would compute for it.
func (r *customPSRunner) enroll(nodeKey string) string {
	r.t.Helper()
	require.NoError(r.t, os.WriteFile(filepath.Join(r.dir, "node-key.txt"), []byte(nodeKey), 0o600))
	sum := sha256.Sum256([]byte(nodeKey))
	return hex.EncodeToString(sum[:])
}

// run executes a script on the pretend device and returns its output and exit code.
func (r *customPSRunner) run(script string) (string, int) {
	r.t.Helper()
	r.runs++
	statePath := filepath.Join(r.dir, "state.json")
	scriptPath := filepath.Join(r.dir, fmt.Sprintf("script-%d.ps1", r.runs))
	state, err := json.Marshal(r.device)
	require.NoError(r.t, err)
	require.NoError(r.t, os.WriteFile(statePath, state, 0o600))
	require.NoError(r.t, os.WriteFile(scriptPath, []byte(script), 0o600))

	cmd := exec.Command(r.powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", //nolint:gosec // test only
		customPSPath(r.t, filepath.Join(r.dir, "harness.ps1")),
		"-StateFile", customPSPath(r.t, statePath), "-ScriptFile", customPSPath(r.t, scriptPath))
	raw, err := cmd.CombinedOutput()
	output := strings.ReplaceAll(string(raw), "\r\n", "\n")
	require.NoError(r.t, err, output)

	at := strings.LastIndex(output, "HARNESS-EXIT ")
	require.GreaterOrEqual(r.t, at, 0, "the script did not hand back to the harness:\n%s", output)
	var code int
	_, err = fmt.Sscanf(output[at:], "HARNESS-EXIT %d", &code)
	require.NoError(r.t, err, output)

	state, err = os.ReadFile(statePath)
	require.NoError(r.t, err)
	r.device = customPSDevice{}
	require.NoError(r.t, json.Unmarshal(state, &r.device), string(state))
	return output[:at], code
}

func TestCustomBitLockerScriptsInPowerShell(t *testing.T) {
	old := customRecoveryKeys
	t.Cleanup(func() { customRecoveryKeys = old })
	key := newCustomTestEscrowKey(t)
	customRecoveryKeys.key = key

	// Every run gets its own one-time value, as on the server.
	var nonce string
	runs := 0
	escrowScript := func(replace bool) string {
		runs++
		nonce = fmt.Sprintf("%032x", runs)
		script, err := customRenderBitLockerEscrow(replace, nonce)
		require.NoError(t, err)
		return script
	}
	confirmScript := func(keyID, enrollment string) string {
		script, err := customRenderBitLockerConfirm(keyID, enrollment)
		require.NoError(t, err)
		return script
	}
	// sent returns the key a run printed for Fleet, read and opened the way the server does.
	sent := func(output string) (string, string) {
		escrow := customParseEscrow(output)
		require.NotNil(t, escrow, output)
		require.Regexp(t, customBitLockerKeyIDRE, escrow.KeyID)
		secret, err := key.open(escrow.KeyID, escrow.cms)
		require.NoError(t, err)
		assert.Equal(t, nonce, secret.Nonce, "the run's one-time value is inside the encrypted part")
		assert.NotContains(t, output, nonce, "and nowhere in the clear output, where it could be copied from")
		assert.Equal(t, "C:", secret.Volume)
		assert.NotEmpty(t, secret.Computer)
		return escrow.KeyID, secret.RecoveryPassword
	}

	r := newCustomPSRunner(t)
	enrollment := r.enroll("first-enrolment-key")
	// The disk as Windows 11 leaves it after setup: encrypted, a recovery password nobody
	// escrowed, a TPM protector, protection off.
	windowsOwn := "{0000FFFF-CCCC-CCCC-CCCC-000000000000}"
	userKnows := "999999-999999-999999-999999-999999-999999-999999-999999"
	r.device.ProtectionStatus = "Off"
	r.device.Protectors = []customPSProtector{
		{ID: "{00000000-AAAA-AAAA-AAAA-000000000000}", Type: "Tpm"},
		{ID: windowsOwn, Type: "RecoveryPassword", Password: &userKnows},
	}

	// 1. First run: a new key of ours is sent. The key that was there is NOT removed yet.
	out, code := r.run(escrowScript(false))
	require.Zero(t, code, out)
	first, firstPassword := sent(out)
	assert.Equal(t, r.device.password(first), firstPassword, "the key that was sent is the one on the disk")
	assert.ElementsMatch(t, []string{windowsOwn, first}, r.device.recoveryIDs())
	assert.Empty(t, r.device.Removed)
	assert.Equal(t, first, r.device.Note["PendingKeyId"])
	assert.Empty(t, r.device.Note["KeyId"], "nothing is noted as held by Fleet before Fleet said so")
	assert.Equal(t, "On", r.device.ProtectionStatus, "protection is switched on")
	assert.Contains(t, out, "waiting for Fleet to confirm")
	assert.NotContains(t, out, firstPassword, "the recovery password never appears in the output")

	// 2. Run again before Fleet confirmed (the policy still fails): the same key is sent
	// again, no second one is made.
	out, code = r.run(escrowScript(false))
	require.Zero(t, code, out)
	again, _ := sent(out)
	assert.Equal(t, first, again)
	assert.Len(t, r.device.recoveryIDs(), 2)

	// 3. A confirmation for another enrolment, or for a key that is not there, changes nothing.
	out, code = r.run(confirmScript(first, strings.Repeat("0", 64)))
	assert.Equal(t, 1, code, out)
	assert.Contains(t, out, "ERROR: This device has been enrolled again")
	out, code = r.run(confirmScript("{12345678-DDDD-DDDD-DDDD-000000000000}", enrollment))
	assert.Equal(t, 1, code, out)
	assert.Contains(t, out, "is not on this device")
	assert.Len(t, r.device.recoveryIDs(), 2)
	assert.Empty(t, r.device.Note["KeyId"])

	// 4. Fleet confirms: only now the other recovery password goes, and the note is written.
	out, code = r.run(confirmScript(first, enrollment))
	require.Zero(t, code, out)
	assert.Contains(t, out, customEscrowConfirmedMarker)
	assert.Contains(t, out, "recovery_key_id: "+first)
	assert.Equal(t, []string{first}, r.device.recoveryIDs())
	assert.Equal(t, []string{windowsOwn}, r.device.Removed)
	assert.Equal(t, first, r.device.Note["KeyId"])
	assert.Equal(t, enrollment, r.device.Note["Enrollment"])
	assert.Empty(t, r.device.Note["PendingKeyId"])

	// 5. Everything in order: the script sends nothing and changes nothing.
	out, code = r.run(escrowScript(false))
	require.Zero(t, code, out)
	assert.Nil(t, customParseEscrow(out), "no key is sent when Fleet holds the current one")
	assert.Contains(t, out, "recovery_key: unchanged, Fleet holds "+first)
	assert.Equal(t, []string{first}, r.device.recoveryIDs())

	// 6. A recovery password added outside Fleet is removed; ours stays.
	foreign := "{0000EEEE-CCCC-CCCC-CCCC-000000000000}"
	r.device.Protectors = append(r.device.Protectors, customPSProtector{ID: foreign, Type: "RecoveryPassword", Password: &userKnows})
	out, code = r.run(escrowScript(false))
	require.Zero(t, code, out)
	assert.Nil(t, customParseEscrow(out))
	assert.Equal(t, []string{first}, r.device.recoveryIDs())

	// 7. "Replace key": a new key is sent, and the current one keeps working until Fleet confirms.
	out, code = r.run(escrowScript(true))
	require.Zero(t, code, out)
	second, secondPassword := sent(out)
	assert.NotEqual(t, first, second)
	assert.NotEqual(t, firstPassword, secondPassword)
	assert.ElementsMatch(t, []string{first, second}, r.device.recoveryIDs())
	assert.Equal(t, first, r.device.Note["KeyId"])
	out, code = r.run(confirmScript(second, enrollment))
	require.Zero(t, code, out)
	assert.Equal(t, []string{second}, r.device.recoveryIDs())
	assert.Equal(t, second, r.device.Note["KeyId"])

	// 8. The device is enrolled afresh (deleted in Fleet and added again): Fleet's new
	// record does not hold the key, so the same key is sent again. No new key is made.
	reEnrollment := r.enroll("second-enrolment-key")
	out, code = r.run(escrowScript(false))
	require.Zero(t, code, out)
	resent, resentPassword := sent(out)
	assert.Equal(t, second, resent)
	assert.Equal(t, secondPassword, resentPassword)
	assert.Equal(t, []string{second}, r.device.recoveryIDs())
	assert.Contains(t, out, "this enrolment of the device does not hold it yet")
	// The note still names the old enrolment until the new record's confirmation arrives.
	assert.Equal(t, enrollment, r.device.Note["Enrollment"])
	out, code = r.run(confirmScript(second, reEnrollment))
	require.Zero(t, code, out)
	assert.Equal(t, reEnrollment, r.device.Note["Enrollment"])
	out, code = r.run(escrowScript(false))
	require.Zero(t, code, out)
	assert.Nil(t, customParseEscrow(out))

	// 9. Two key changes under way at once (the buttons and the engine never do this, but a
	// device must not lose a key if it happens): the confirmation of the older key leaves
	// the newer one alone, and the newer one's own confirmation finishes the job.
	out, code = r.run(escrowScript(true))
	require.Zero(t, code, out)
	third, _ := sent(out)
	out, code = r.run(escrowScript(true))
	require.Zero(t, code, out)
	fourth, _ := sent(out)
	assert.ElementsMatch(t, []string{second, third, fourth}, r.device.recoveryIDs())
	out, code = r.run(confirmScript(third, reEnrollment))
	require.Zero(t, code, out)
	assert.ElementsMatch(t, []string{third, fourth}, r.device.recoveryIDs(), "the newest key, still waiting for Fleet, is kept")
	assert.Equal(t, third, r.device.Note["KeyId"])
	assert.Equal(t, fourth, r.device.Note["PendingKeyId"])
	// In between, a run of the script sends the waiting key again and makes no new one.
	out, code = r.run(escrowScript(false))
	require.Zero(t, code, out)
	resentPending, _ := sent(out)
	assert.Equal(t, fourth, resentPending)
	out, code = r.run(confirmScript(fourth, reEnrollment))
	require.Zero(t, code, out)
	assert.Equal(t, []string{fourth}, r.device.recoveryIDs())
	assert.Equal(t, fourth, r.device.Note["KeyId"])
	assert.Empty(t, r.device.Note["PendingKeyId"])

	// 10. A disk that is not encrypted at all: BitLocker is switched on and a key is sent.
	fresh := newCustomPSRunner(t)
	fresh.device.VolumeStatus, fresh.device.ProtectionStatus = "FullyDecrypted", "Off"
	out, code = fresh.run(escrowScript(false))
	require.Zero(t, code, out)
	assert.True(t, fresh.device.Enabled)
	freshKey, _ := sent(out)
	assert.Equal(t, []string{freshKey}, fresh.device.recoveryIDs())

	// 11. No usable TPM: the script says so and ends with an error, having changed nothing.
	noTPM := newCustomPSRunner(t)
	noTPM.device.TPMReady = false
	out, code = noTPM.run(escrowScript(false))
	assert.Equal(t, 1, code, out)
	assert.Contains(t, out, "ERROR: The TPM is present but not ready")
	assert.Empty(t, noTPM.device.Protectors)
	assert.Equal(t, "The TPM is present but not ready. Check the TPM in the firmware settings / tpm.msc.",
		customScriptSummary(out, 1), "what the Notifications page would show")
}
