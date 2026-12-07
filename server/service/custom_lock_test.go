package service

// CUSTOM: lock. What the server makes of a lock (without a database), and the three device
// scripts that have a part in it, run in real Windows PowerShell against a pretend disk.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomLockScriptRendering(t *testing.T) {
	const nonce, keyID = "0123456789abcdef0123456789abcdef", "{11111111-BBBB-BBBB-BBBB-000000000000}"
	agent := strings.Repeat("a", 64)
	proof := customLockKeyProof("111111-222222-333333-444444-555555-666666-777777-888888", nonce)
	require.Regexp(t, customSHA256HexRE, proof)
	// RFC 4231, test case 2: the proof is a plain HMAC-SHA256, keyed with the recovery password.
	assert.Equal(t, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
		customLockKeyProof("Jefe", "what do ya want for nothing?"))
	assert.NotEqual(t, proof, customLockKeyProof("111111-222222-333333-444444-555555-666666-777777-888889", nonce))
	assert.NotEqual(t, proof, customLockKeyProof("111111-222222-333333-444444-555555-666666-777777-888888", strings.Repeat("0", 32)),
		"a proof is for one request")

	script, err := customRenderLock(nonce, agent, keyID, proof)
	require.NoError(t, err)
	for _, line := range []string{
		"$RequestId = '" + nonce + "'", "$AgentKeyHash = '" + agent + "'", "$KeyId = '" + keyID + "'", "$KeyProof = '" + proof + "'",
	} {
		assert.Contains(t, script, "\n"+line)
	}
	for _, placeholder := range []string{
		customLockRequestIDPlaceholder, customLockAgentKeyPlaceholder, customLockKeyIDPlaceholder, customLockKeyProofPlaceholder,
	} {
		assert.NotContains(t, script, placeholder)
	}
	assert.NotContains(t, script, "111111-222222", "the recovery password is not in the script")

	// All four values end up inside PowerShell text.
	for _, bad := range [][4]string{
		{"0123", agent, keyID, proof},
		{nonce + "'; Restart-Computer #", agent, keyID, proof},
		{nonce, "A" + agent[1:], keyID, proof},
		{nonce, agent, "11111111-BBBB-BBBB-BBBB-000000000000", proof},
		{nonce, agent, keyID[:37] + "'}", proof},
		{nonce, agent, keyID, proof[:63] + "'"},
		{nonce, agent, keyID, ""},
	} {
		_, err := customRenderLock(bad[0], bad[1], bad[2], bad[3])
		require.Error(t, err, "%v", bad)
	}

	restore, err := customRenderLockRestore(nonce)
	require.NoError(t, err)
	assert.Contains(t, restore, "\n$RequestId = '"+nonce+"'")
	assert.NotContains(t, restore, customLockRequestIDPlaceholder)
	_, err = customRenderLockRestore("'; Restart-Computer #")
	require.Error(t, err)

	// Which script texts the hand-over hook takes for a lock: the script of a request, and
	// nothing else.
	got, ok := customLockRequestID(script)
	require.True(t, ok)
	assert.Equal(t, nonce, got)
	_, ok = customLockRequestID(strings.ReplaceAll(script, "\n", "\r\n"))
	assert.True(t, ok, "also with Windows line ends")
	for name, other := range map[string]string{
		"the text as it lies in the repository": customLockDevicePS1,
		"the follow-up script":                  restore,
		"an erase":                              customRenderErase(nonce, time.Now(), agent),
		"the BitLocker script":                  customBitLockerEscrowPS1,
		"the confirm script":                    customBitLockerConfirmPS1,
		"change password":                       customChangePasswordPS1,
		"something else":                        "Write-Output 'hello'",
	} {
		_, ok := customLockRequestID(other)
		assert.False(t, ok, name)
	}
	_, ok = customEraseRequestID(script)
	assert.False(t, ok, "a lock is not taken for an erase")
	_, ok = customEraseRequestID(restore)
	assert.False(t, ok)

	for ref, name := range map[string]string{customScriptLockDevice: "Lock device", customScriptLockRestore: "Lock device: put the automatic start back"} {
		builtin, ok := customBuiltinScripts[ref]
		require.True(t, ok, ref)
		assert.Equal(t, name, builtin.Name)
		assert.Equal(t, "windows", builtin.Platform)
		assert.False(t, builtin.Offered, "never offered as a policy's script")
		assert.True(t, customScriptAnswerAlwaysCounts(ref))
	}
	assert.True(t, customScriptAnswerAlwaysCounts(customScriptEraseDevice))
	assert.False(t, customScriptAnswerAlwaysCounts(customScriptBitLocker))
	assert.False(t, customScriptAnswerAlwaysCounts(customScriptChangePassword))
}

func TestCustomLockWords(t *testing.T) {
	for output, want := range map[string]string{
		"FLEET-LOCK-DONE v1\r\nrestart: task\r\nlock: done.":    "task",
		"FLEET-LOCK-DONE v1\nrestart: timer\n":                  "timer",
		"restart: failed":                                       "failed",
		"FLEET-LOCK-DONE v1\nrestart: done before\n":            "done before",
		"FLEET-LOCK-WAITING v1\nrestart: given up\n":            "given up",
		"restart: <b>now</b>":                                   "",
		"restart: whatever":                                     "",
		"the restart: task":                                     "",
		"restart: task and more":                                "",
		"":                                                      "",
		"restart: task\nrestart: failed":                        "task",
		"ERROR: restart: task":                                  "",
		"restart: Task":                                         "",
		"FLEET-LOCK-DONE v1\nrecovery_key_id: {x}\nrestart: \n": "",
	} {
		assert.Equal(t, want, customLockRestartWord(output), "%q", output)
	}

	assert.Equal(t, 5*time.Minute, customLockRestoreWait(0))
	assert.Equal(t, 5*time.Minute, customLockRestoreWait(1))
	assert.Equal(t, 15*time.Minute, customLockRestoreWait(2))
	assert.Equal(t, time.Hour, customLockRestoreWait(3))
	assert.Equal(t, time.Hour, customLockRestoreWait(40))

	assert.Equal(t, "lock:7", customLockOpenKey(7))
	assert.Equal(t, "lock:7:unclear", customLockUnclearOpenKey(7))
	assert.Equal(t, "lock:7:restart", customLockRestartOpenKey(7))
}

// The follow-up script's word for "this lock had taken the TPM key off, and the device has
// restarted since": only that, in those two lines, counts as "unlocked with the key".
func TestCustomLockUnlockedWord(t *testing.T) {
	for output, want := range map[string]bool{
		customLockLiftedMarker + "\r\ntpm: put back\r\nnote: this lock\r\n":    true,
		customLockLiftedMarker + "\ntpm: put back\nnote: this lock\n":          true,
		customLockLiftedMarker + "\r\ntpm: put back\r\nnote: none\r\n":         false,
		customLockLiftedMarker + "\r\ntpm: put back\r\nnote: another lock\r\n": false,
		customLockLiftedMarker + "\r\ntpm: was there\r\nnote: this lock\r\n":   false,
		customLockLiftedMarker + "\r\ntpm: put back\r\n":                       false,
		"note: this lock\r\ntpm: put back\r\n":                                 false,
		"x tpm: put back\r\nnote: this lock\r\n":                               false,
	} {
		assert.Equal(t, want, customLockUnlockedRE.MatchString(output), "%q", output)
	}
}

func TestCustomLockStatus(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) *time.Time { return new(now.Add(-d)) }
	cases := []struct {
		name        string
		lock        customLock
		status      string
		live        bool
		canWithdraw bool
		notRestart  bool
		detail      string // part of it; "" means none at all
	}{
		{name: "just asked for", lock: customLock{}, status: customLockPending, live: true, canWithdraw: true},
		{
			name: "picked up", lock: customLock{PickedUpAt: ago(time.Minute)},
			status: customLockPending, live: true, detail: "has picked the lock up. It can no longer be withdrawn",
		},
		{
			// Not known from then on. (The lock is still in the device's queue.)
			name: "picked up and silent", lock: customLock{PickedUpAt: ago(customLockNoAnswerAfter + time.Minute)},
			status: customLockUnclear, live: true, detail: "has not answered since. It may have locked itself",
		},
		{
			name: "picked up and silent: it says what became of it when it is back", lock: customLock{PickedUpAt: ago(24 * time.Hour)},
			status: customLockUnclear, live: true, detail: "it says what became of the lock (and locks itself then, if it had not)",
		},
		{
			name: "withdrawn because the key changed", lock: customLock{CanceledAt: ago(time.Minute), CanceledBy: customLockClosedByKey},
			status: customLockCanceled, detail: "Fleet could no longer show the recovery key the lock was asked with. Nothing was locked.",
		},
		{
			name: "withdrawn", lock: customLock{CanceledAt: ago(time.Minute), CanceledBy: "admin@example.com"},
			status: customLockCanceled, detail: "Withdrawn before the device picked it up. Nothing was locked.",
		},
		{
			name: "withdrawn at enrolment", lock: customLock{CanceledAt: ago(time.Minute), CanceledBy: customLockClosedByEnrollment},
			status: customLockCanceled, detail: "enrolled afresh",
		},
		{
			name: "never queued", lock: customLock{CanceledAt: ago(time.Minute), CanceledBy: customLockNotQueued},
			status: customLockFailed, detail: "could not be put in the device's queue. Nothing was locked.",
		},
		{
			name: "canceled in Fleet before pick-up", lock: customLock{CanceledAt: ago(time.Minute), CanceledBy: customLockCanceledInFleet, RunFinished: ago(time.Minute)},
			status: customLockCanceled, detail: "Canceled in Fleet before the device picked it up. Nothing was locked.",
		},
		{
			name:   "canceled in Fleet after pick-up, no answer",
			lock:   customLock{PickedUpAt: ago(5 * time.Minute), UnclearAt: ago(time.Minute), RunFinished: ago(2 * time.Minute)},
			status: customLockUnclear, live: true, detail: "when it was canceled in Fleet's activity list, and it has not answered",
		},
		{
			name:   "canceled in Fleet after pick-up, the sweep has not been there yet",
			lock:   customLock{PickedUpAt: ago(5 * time.Minute), RunFinished: ago(time.Minute)},
			status: customLockUnclear, live: true, detail: "It may ask for its recovery key at its next start",
		},
		{
			name: "the answer is being read", lock: customLock{PickedUpAt: ago(time.Minute), RunExitCode: new(int64(0)), RunFinished: ago(time.Second)},
			status: customLockPending, live: true,
		},
		{
			name: "refused",
			lock: customLock{
				PickedUpAt: ago(time.Minute), RefusedAt: ago(time.Second), RunExitCode: new(int64(1)), RunHandled: ago(time.Second), RunFinished: ago(time.Second),
				RunSummary: "BitLocker protection is off on drive C:",
			},
			status: customLockFailed, detail: "BitLocker protection is off on drive C:",
		},
		{
			name: "refused, nothing said", lock: customLock{RefusedAt: ago(time.Second), RunExitCode: new(int64(-2)), RunHandled: ago(time.Second)},
			status: customLockFailed, detail: "The device reported that it was not locked.",
		},
		{
			name: "answered with neither word",
			lock: customLock{
				PickedUpAt: ago(time.Minute), UnclearAt: ago(time.Second), RunExitCode: new(int64(1)), RunHandled: ago(time.Second), RunFinished: ago(time.Second),
				RunSummary: "The BitLocker service is not available.",
			},
			status: customLockUnclear, live: true, detail: "did not say whether it locked itself",
		},
		{
			name:   "unclear, and since made sure of",
			lock:   customLock{PickedUpAt: ago(time.Hour), UnclearAt: ago(time.Hour), UnlockedAt: ago(time.Minute), RunExitCode: new(int64(1)), RunHandled: ago(time.Hour)},
			status: customLockUnclear, detail: "Fleet made sure that it starts by itself",
		},
		{
			name: "locked", lock: customLock{PickedUpAt: ago(time.Minute), LockedAt: ago(time.Second), Restart: "task", RunExitCode: new(int64(0)), RunHandled: ago(time.Second)},
			status: customLockLocked, live: true,
		},
		{
			name: "locked though withdrawn", lock: customLock{CanceledAt: ago(time.Minute), LockedAt: ago(time.Second), Restart: "task"},
			status: customLockLocked, live: true, detail: "the device already had it",
		},
		{
			name: "locked, restart not set", lock: customLock{LockedAt: ago(time.Second), Restart: customLockRestartFailed},
			status: customLockLocked, live: true, notRestart: true, detail: "could not set its own restart",
		},
		{
			name: "locked, not restarted", lock: customLock{LockedAt: ago(10 * time.Minute), WaitingAt: ago(time.Minute), Restart: "task"},
			status: customLockLocked, live: true, notRestart: true, detail: "has not restarted since it was locked",
		},
		{
			name: "unlocked again", lock: customLock{LockedAt: ago(time.Hour), WaitingAt: ago(50 * time.Minute), UnlockedAt: ago(time.Minute), Restart: customLockRestartFailed},
			status: customLockLocked,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lock := c.lock
			lock.resolve(now)
			assert.Equal(t, c.status, lock.Status)
			assert.Equal(t, c.live, lock.live())
			assert.Equal(t, c.canWithdraw, lock.CanWithdraw)
			assert.Equal(t, c.notRestart, lock.NotRestarted)
			if c.detail == "" {
				assert.Empty(t, lock.Detail)
			} else {
				assert.Contains(t, lock.Detail, c.detail)
			}
			// "Nothing was locked" is only ever said of a request no device fetched.
			if strings.Contains(lock.Detail, "Nothing was locked") {
				assert.Nil(t, lock.PickedUpAt)
			}
		})
	}
}

// The stand-ins of the tests are parameters of the scripts: a variable of the same name,
// as a PowerShell profile on a device could define one, cannot take their place. And a
// test run restarts nothing, whatever else goes wrong: the scripts' own lock comes before
// anything that would.
func TestCustomLockScriptsNeverRestartInATest(t *testing.T) {
	for name, script := range map[string]string{"lock-device.ps1": customLockDevicePS1, "lock-restore.ps1": customLockRestorePS1} {
		params := script[strings.Index(script, "\nparam("):]
		params = params[:strings.Index(params, "\n)")]
		for _, standIn := range []string{"[scriptblock]$RestartProvider", "[scriptblock]$BootTimeProvider", "[string]$LockNotePath"} {
			assert.Contains(t, params, standIn, name)
		}

		start := strings.Index(script, "\nfunction Start-Restart {")
		require.Positive(t, start, name)
		restart := script[start:]
		restart = restart[:strings.Index(restart, "\n}\n")]
		lock := strings.Index(restart, "if ($env:FLEET_CUSTOM_TEST_RUN) { throw")
		require.Positive(t, lock, name)
		for _, call := range []string{"shutdown", "ScheduledTask", "manage-bde"} {
			at := strings.Index(restart, call)
			require.Positive(t, at, "%s: %s", name, call)
			assert.Greater(t, at, lock, "%s: %s comes after the lock for test runs", name, call)
		}
		// The task switches BitLocker's protection on again right before it restarts the
		// device: a drive that something suspended in the meantime would start without a key.
		assert.Contains(t, restart, `-Argument "/c manage-bde.exe -protectors -enable $MountPoint & shutdown.exe /r /f /t 0"`, name)
		// Nothing outside that function restarts the device or sets a task up.
		rest := script[:start] + script[start+len(restart):]
		code := ""
		for line := range strings.SplitSeq(rest, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") {
				code += line + "\n"
			}
		}
		for _, call := range []string{"shutdown", "Restart-Computer", "Stop-Computer", "Register-ScheduledTask", "New-ScheduledTask", "manage-bde"} {
			assert.NotContains(t, code, call, name)
		}
		// Key protectors (one of them holds the recovery password) are never handed to a
		// PowerShell command that could log them: they are looked through in loops.
		assert.NotContains(t, code, "Where-Object", name)
		assert.NotContains(t, code, "KeyProtector |", name)
	}
	// The follow-up script takes the task away again: not in a test run either.
	tidy := customLockRestorePS1[strings.Index(customLockRestorePS1, "\nfunction Clear-Lock {"):]
	tidy = tidy[:strings.Index(tidy, "\n}\n")]
	lock := strings.Index(tidy, "if ($env:FLEET_CUSTOM_TEST_RUN) { return }")
	require.Positive(t, lock)
	assert.Greater(t, strings.Index(tidy, "Unregister-ScheduledTask"), lock)
	assert.Equal(t, 1, strings.Count(customLockRestorePS1, "Unregister-ScheduledTask"))
	assert.NotContains(t, customLockDevicePS1, "Unregister-ScheduledTask")
}

// customPSLockHarness stands in for the device: its drive (the key protectors), its TPM,
// when it last started, and what restarts it. The notes the scripts keep in the registry
// go to throwaway keys of the current user. Three scripts run under it: lock-device.ps1
// and lock-restore.ps1, which get their stand-ins as parameters, and bitlocker-escrow.ps1,
// which reads plain variables.
//
// What keeps a test run from touching the machine it runs on: every BitLocker and TPM
// command is a stand-in; the harness refuses in a shell with administrator rights (without
// them Windows lets nobody change a drive's key protectors or set up a task that runs as
// SYSTEM); and the scripts have their own lock for test runs. shutdown.exe needs no
// administrator rights, and the scripts fall back on it when no task can be set up: so
// the commands that set up a task are replaced by ones that do nothing and do not fail
// (they only write down that they were reached, which fails the test).
const customPSLockHarness = `param([string]$StateFile, [string]$ScriptFile)
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if ($me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Output 'HARNESS-ELEVATED'
    Write-Output 'HARNESS-EXIT 99'
    exit 0
}
$env:FLEET_CUSTOM_TEST_RUN = '1'
$global:Fake = Get-Content -Raw -Encoding UTF8 -Path $StateFile | ConvertFrom-Json
foreach ($list in 'protectors', 'removed', 'restartCalls', 'realCalls') { $global:Fake.$list = @($global:Fake.$list) }
$keyFile = "$StateFile.key"
[IO.File]::WriteAllBytes($keyFile, [Text.Encoding]::ASCII.GetBytes([string]$global:Fake.nodeKey))

function Set-TestNote {
    param($Path, $Values)
    if ($null -eq $Values) { return }
    if (-not (Test-Path $Path)) { $null = New-Item -Path $Path -Force }
    foreach ($p in $Values.PSObject.Properties) {
        if ("$($p.Value)" -eq '') { Remove-ItemProperty -Path $Path -Name $p.Name -ErrorAction SilentlyContinue }
        else { $null = New-ItemProperty -Path $Path -Name $p.Name -Value ([string]$p.Value) -PropertyType String -Force }
    }
}
function Get-TestNote {
    param($Path)
    $note = [ordered]@{}
    if (Test-Path $Path) {
        $item = Get-ItemProperty -Path $Path
        if ($null -ne $item) {
            foreach ($p in $item.PSObject.Properties) { if ($p.Name -notlike 'PS*') { $note[$p.Name] = [string]$p.Value } }
        }
    }
    return $note
}
Set-TestNote $global:Fake.lockNotePath $global:Fake.setLockNote
Set-TestNote $global:Fake.keyNotePath $global:Fake.setKeyNote
$global:Fake.setLockNote = $null
$global:Fake.setKeyNote = $null

function Get-Tpm { [pscustomobject]@{ TpmPresent = $global:Fake.tpmPresent; TpmReady = $global:Fake.tpmReady } }
function Get-BitLockerVolume {
    param($MountPoint)
    $global:Fake.volumeReads = [int]$global:Fake.volumeReads + 1
    if ([int]$global:Fake.volumeFailsFrom -gt 0 -and $global:Fake.volumeReads -ge [int]$global:Fake.volumeFailsFrom) {
        throw 'The BitLocker service is not available.'
    }
    [pscustomobject]@{
        VolumeStatus = $global:Fake.volumeStatus; ProtectionStatus = $global:Fake.protectionStatus
        EncryptionMethod = 'XtsAes128'; EncryptionPercentage = 100
        KeyProtector = @($global:Fake.protectors | ForEach-Object {
            [pscustomobject]@{ KeyProtectorId = $_.id; KeyProtectorType = $_.type; RecoveryPassword = $_.password } })
    }
}
function Add-BitLockerKeyProtector {
    param($MountPoint, [switch]$RecoveryPasswordProtector, [switch]$TpmProtector)
    if ($TpmProtector) {
        if ($global:Fake.tpmAddFails) { throw 'The TPM is defending against dictionary attacks.' }
        if ($global:Fake.tpmAddNotKept) { return }
        $global:Fake.protectors += [pscustomobject]@{ id = '{00000000-AAAA-AAAA-AAAA-000000000000}'; type = 'Tpm'; password = $null }
        $global:Fake.tpmAdded = [int]$global:Fake.tpmAdded + 1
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
    if ($global:Fake.removeFails) { throw 'Access is denied.' }
    if ($global:Fake.removeNotKept) { return }
    $global:Fake.protectors = @($global:Fake.protectors | Where-Object { $_.id -ne $KeyProtectorId })
    $global:Fake.removed += $KeyProtectorId
}
function Enable-BitLocker { param($MountPoint, $EncryptionMethod, [switch]$TpmProtector, [switch]$SkipHardwareTest) throw 'stand-in: nothing is encrypted in these tests' }
function Resume-BitLocker { param($MountPoint) $global:Fake.protectionStatus = 'On' }

# What restarts the device, and what takes that back.
$restart = {
    param($What, $Delay)
    $global:Fake.restartCalls += "$What $Delay"
    if ($What -eq 'set') {
        if ($global:Fake.restartFails) { throw 'Access is denied.' }
        if ($global:Fake.restartWord) { return $global:Fake.restartWord }
        return 'task'
    }
}
# When the device last started: local time, as Windows gives it.
$boot = {
    if ($global:Fake.bootFails) { throw 'WMI is not available.' }
    if (-not $global:Fake.bootTime) { return $null }
    return [datetime]::Parse($global:Fake.bootTime, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal).ToLocalTime()
}
# Whatever happens, Windows' own task commands are out of reach of a test run. They do
# not fail: a script that got this far must not go on to its fallback, shutdown.exe.
foreach ($name in 'Register-ScheduledTask', 'Unregister-ScheduledTask', 'Get-ScheduledTask', 'New-ScheduledTaskAction',
    'New-ScheduledTaskTrigger', 'New-ScheduledTaskSettingsSet', 'New-ScheduledTaskPrincipal') {
    Set-Item -Path "function:global:$name" -Value ([scriptblock]::Create("` + "`$global:Fake.realCalls += '$name'; [pscustomobject]@{ StandIn = '$name' }" + `"))
}

if ($global:Fake.script -eq 'escrow') {
    $NotePath = $global:Fake.keyNotePath
    $NodeKeyFile = $keyFile
    $LockNotePath = $global:Fake.lockNotePath
    $BootTimeProvider = $boot
    & $ScriptFile
    $code = $LASTEXITCODE
} else {
    $arguments = @{ BootTimeProvider = $boot; LockNotePath = $global:Fake.lockNotePath }
    if ($global:Fake.script -eq 'lock') {
        $arguments.NodeKeyFile = $keyFile
        $arguments.KeyNotePath = $global:Fake.keyNotePath
    }
    if ($global:Fake.noRestartStandIn) {
        # A variable of that name, as a PowerShell profile on a device could define one: the
        # script must not take it for its own.
        $global:RestartProvider = $restart
        $RestartProvider = $restart
    } else {
        $arguments.RestartProvider = $restart
    }
    & $ScriptFile @arguments
    $code = $LASTEXITCODE
}

$global:Fake | Add-Member -NotePropertyName lockNote -NotePropertyValue (Get-TestNote $global:Fake.lockNotePath) -Force
$global:Fake | Add-Member -NotePropertyName keyNote -NotePropertyValue (Get-TestNote $global:Fake.keyNotePath) -Force
Set-Content -Path $StateFile -Value ($global:Fake | ConvertTo-Json -Depth 6 -Compress) -Encoding UTF8
Write-Output "HARNESS-EXIT $code"
`

// customPSLockDevice is the pretend device between script runs.
type customPSLockDevice struct {
	// Script says which script is run next: "lock", "restore" or "escrow".
	Script           string              `json:"script"`
	TPMPresent       bool                `json:"tpmPresent"`
	TPMReady         bool                `json:"tpmReady"`
	VolumeStatus     string              `json:"volumeStatus"`
	ProtectionStatus string              `json:"protectionStatus"`
	Protectors       []customPSProtector `json:"protectors"`
	Removed          []string            `json:"removed"`
	Counter          int                 `json:"counter"`
	TPMAdded         int                 `json:"tpmAdded"`
	TPMAddFails      bool                `json:"tpmAddFails"`
	TPMAddNotKept    bool                `json:"tpmAddNotKept"`
	RemoveFails      bool                `json:"removeFails"`
	RemoveNotKept    bool                `json:"removeNotKept"`
	// Reading the drive fails from the VolumeFailsFrom-th time on (counted over all runs).
	VolumeReads     int    `json:"volumeReads"`
	VolumeFailsFrom int    `json:"volumeFailsFrom"`
	NodeKey         string `json:"nodeKey"`
	LockNotePath    string `json:"lockNotePath"`
	KeyNotePath     string `json:"keyNotePath"`
	// SetLockNote and SetKeyNote are written to the notes before the run ("" takes a value away).
	SetLockNote map[string]string `json:"setLockNote"`
	SetKeyNote  map[string]string `json:"setKeyNote"`
	// LockNote and KeyNote are the notes as the run left them.
	LockNote map[string]string `json:"lockNote"`
	KeyNote  map[string]string `json:"keyNote"`
	// BootTime is when the device last started; "" when Windows will not say.
	BootTime         string   `json:"bootTime"`
	BootFails        bool     `json:"bootFails"`
	RestartCalls     []string `json:"restartCalls"`
	RestartFails     bool     `json:"restartFails"`
	RestartWord      string   `json:"restartWord"`
	NoRestartStandIn bool     `json:"noRestartStandIn"`
	RealCalls        []string `json:"realCalls"`
}

func (d *customPSLockDevice) ids(types ...string) []string {
	ids := []string{}
	for _, p := range d.Protectors {
		for _, typ := range types {
			if p.Type == typ {
				ids = append(ids, p.ID)
			}
		}
	}
	return ids
}

func TestCustomLockScriptsInPowerShell(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found: the scripts are only exercised where Windows PowerShell is available")
	}
	oldKeys := customRecoveryKeys
	t.Cleanup(func() { customRecoveryKeys = oldKeys })
	escrowKey := newCustomTestEscrowKey(t)
	customRecoveryKeys.key = escrowKey

	const (
		requestID = "0123456789abcdef0123456789abcdef"
		nodeKey   = "3c2f6f0e-test-orbit-node-key"
		tpmID     = "{00000000-AAAA-AAAA-AAAA-000000000000}"
		keyID     = "{11111111-BBBB-BBBB-BBBB-000000000000}"
		password  = "111111-222222-333333-444444-555555-666666-777777-888888"
	)
	fingerprint := func(key string) string {
		sum := sha256.Sum256([]byte(key))
		return hex.EncodeToString(sum[:])
	}
	lockScript, err := customRenderLock(requestID, fingerprint(nodeKey), keyID, customLockKeyProof(password, requestID))
	require.NoError(t, err)
	restoreScript, err := customRenderLockRestore(requestID)
	require.NoError(t, err)
	before, after := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

	devices := 0
	root := fmt.Sprintf(`HKCU:\Software\FleetCustomTest\%d`, time.Now().UnixNano())
	t.Cleanup(func() {
		_ = exec.Command(powershell, "-NoProfile", "-Command", //nolint:gosec // fixed command, test only
			fmt.Sprintf("Remove-Item -Path '%s' -Recurse -Force -ErrorAction SilentlyContinue", root)).Run()
	})
	// A device as the BitLocker script leaves it: encrypted, protection on, a TPM protector
	// and the one recovery password Fleet holds. It last started an hour ago.
	newDevice := func() *customPSLockDevice {
		devices++
		return &customPSLockDevice{
			TPMPresent: true, TPMReady: true, VolumeStatus: "FullyEncrypted", ProtectionStatus: "On",
			Protectors: []customPSProtector{{ID: tpmID, Type: "Tpm"}, {ID: keyID, Type: "RecoveryPassword", Password: new(password)}},
			Removed:    []string{}, RestartCalls: []string{}, RealCalls: []string{},
			NodeKey: nodeKey, BootTime: before,
			LockNotePath: fmt.Sprintf(`%s\%d\Lock`, root, devices), KeyNotePath: fmt.Sprintf(`%s\%d\RecoveryKey`, root, devices),
			SetKeyNote: map[string]string{"KeyId": keyID, "Enrollment": fingerprint(nodeKey)},
		}
	}
	run := func(d *customPSLockDevice, kind, script string) (string, int) {
		t.Helper()
		d.Script = kind
		// Read afresh after the run: unmarshalling into a map that is there keeps what was in it.
		d.LockNote, d.KeyNote = nil, nil
		output, code := customRunPSWithState(t, powershell, customPSLockHarness, script, d)
		if strings.Contains(output, "HARNESS-ELEVATED") {
			t.Skip("this shell has administrator rights: the lock scripts are not run here, not even against stand-ins")
		}
		assert.Empty(t, d.RealCalls, "Windows' own task commands were never reached")
		assert.NotContains(t, output, password, "the recovery password is never in the output")
		return output, code
	}
	lock := func(d *customPSLockDevice) (string, int) { t.Helper(); return run(d, "lock", lockScript) }
	restore := func(d *customPSLockDevice) (string, int) { t.Helper(); return run(d, "restore", restoreScript) }
	// What the server makes of a lock script's answer (see customLockAnswered).
	said := func(output string, code int) string {
		switch {
		case code == 0 && strings.Contains(output, customLockDoneMarker):
			return "done"
		case !strings.Contains(output, customLockDoneMarker) && strings.Contains(output, customLockNotDoneMarker):
			return "not done"
		}
		return "unclear"
	}
	locked := func(t *testing.T, d *customPSLockDevice, output string, code int, removed int, restart string) {
		t.Helper()
		require.Zero(t, code, output)
		assert.Equal(t, "done", said(output, code), output)
		assert.Contains(t, output, "recovery_key_id: "+keyID+"\n")
		assert.Contains(t, output, fmt.Sprintf("tpm_protectors_removed: %d\n", removed))
		assert.Equal(t, restart, customLockRestartWord(output), output)
		assert.Empty(t, d.ids("Tpm", "TpmPin"), "no TPM protector is left on the drive")
		assert.Equal(t, []string{keyID}, d.ids("RecoveryPassword"), "the recovery password stays")
		assert.Equal(t, requestID, d.LockNote["RequestId"])
		assert.Equal(t, keyID, d.LockNote["KeyId"])
		at, err := time.Parse(time.RFC3339, d.LockNote["LockedAt"])
		require.NoError(t, err, d.LockNote["LockedAt"])
		assert.WithinDuration(t, time.Now(), at, 5*time.Minute)
	}
	// refused: the device said that it is certainly not locked, and it is as it was.
	refused := func(t *testing.T, d *customPSLockDevice, output string, code int, why string) {
		t.Helper()
		assert.Equal(t, 1, code, output)
		assert.Equal(t, "not done", said(output, code), output)
		assert.True(t, strings.HasSuffix(strings.TrimSpace(output), "\n"+customLockNotDoneMarker), "%q", output)
		assert.Contains(t, customScriptSummary(output, 1), why)
		assert.Equal(t, []string{tpmID}, d.ids("Tpm"), "the TPM protector is still on the drive")
		assert.Empty(t, d.Removed)
		assert.Empty(t, d.RestartCalls, "nothing is restarted")
		assert.Empty(t, d.LockNote["RequestId"], "no note of a lock is left")
		assert.Empty(t, d.LockNote["LockedAt"])
	}

	t.Run("lock", func(t *testing.T) {
		d := newDevice()
		out, code := lock(d)
		locked(t, d, out, code, 1, "task")
		assert.Equal(t, []string{tpmID}, d.Removed)
		assert.Equal(t, []string{"set 30"}, d.RestartCalls, "restarted half a minute after the script, once")
		assert.Contains(t, out, "lock: done.")

		// The answer did not reach Fleet, and the script is run again for the same request
		// before the device restarted: it says the same, and sets the restart again.
		out, code = lock(d)
		locked(t, d, out, code, 0, "task")
		assert.Equal(t, []string{"set 30", "set 30"}, d.RestartCalls)
		assert.Equal(t, []string{tpmID}, d.Removed)

		// The same after the device restarted (someone typed the recovery key to get this
		// far): it is not restarted under them again.
		d.BootTime = after
		out, code = lock(d)
		locked(t, d, out, code, 0, "done before")
		assert.Len(t, d.RestartCalls, 2)
		// Nor when Windows will not say when it started.
		d.BootTime, d.BootFails = "", true
		out, code = lock(d)
		locked(t, d, out, code, 0, "done before")
		assert.Len(t, d.RestartCalls, 2)
	})

	t.Run("lock: every kind of TPM protector goes", func(t *testing.T) {
		d := newDevice()
		d.Protectors = append(d.Protectors, customPSProtector{ID: "{22222222-AAAA-AAAA-AAAA-000000000000}", Type: "TpmPin"})
		out, code := lock(d)
		locked(t, d, out, code, 2, "task")
		assert.Len(t, d.Removed, 2)
	})

	t.Run("lock: the restart", func(t *testing.T) {
		// Windows' own countdown had to do (it tells whoever is signed in).
		d := newDevice()
		d.RestartWord = "timer"
		out, code := lock(d)
		locked(t, d, out, code, 1, "timer")

		// It could not be set at all: locked all the same, and the device says so.
		d = newDevice()
		d.RestartFails = true
		out, code = lock(d)
		locked(t, d, out, code, 1, "failed")
		assert.Equal(t, []string{"set 30"}, d.RestartCalls)

		// No stand-in was passed, and a variable of its name is lying around: the script
		// does not take it for its own. What it then reaches is its lock for test runs.
		d = newDevice()
		d.NoRestartStandIn = true
		out, code = lock(d)
		locked(t, d, out, code, 1, "failed")
		assert.Empty(t, d.RestartCalls, "the variable was not called")
	})

	t.Run("lock refused", func(t *testing.T) {
		// The text as it lies in the repository does nothing at all.
		d := newDevice()
		out, code := run(d, "lock", customLockDevicePS1)
		assert.Equal(t, 1, code, out)
		assert.Contains(t, out, "ERROR: This script is run by Fleet, not by hand. Nothing was changed.")
		assert.Zero(t, d.VolumeReads, "it did not even look at the drive")
		assert.Equal(t, []string{tpmID}, d.ids("Tpm"))
		assert.Empty(t, d.RestartCalls)

		for name, c := range map[string]struct {
			change func(d *customPSLockDevice)
			why    string
		}{
			"the agent was enrolled anew": {
				func(d *customPSLockDevice) { d.NodeKey = "another-enrolment-key" },
				"was enrolled anew since this lock was asked for, so it was not locked. Nothing was changed.",
			},
			"the drive is still being encrypted": {
				func(d *customPSLockDevice) { d.VolumeStatus = "EncryptionInProgress" },
				"Drive C: is not fully encrypted (EncryptionInProgress), so it was not locked. Nothing was changed.",
			},
			"protection is off": {
				func(d *customPSLockDevice) { d.ProtectionStatus = "Off" },
				"BitLocker protection is off on drive C:",
			},
			"a new key is on its way to Fleet": {
				func(d *customPSLockDevice) {
					other := "{33333333-BBBB-BBBB-BBBB-000000000000}"
					d.Protectors = append(d.Protectors, customPSProtector{ID: other, Type: "RecoveryPassword", Password: new("999999-999999-999999-999999-999999-999999-999999-999999")})
					d.SetKeyNote["PendingKeyId"] = other
				},
				"A new recovery key is on its way to Fleet for this device, so it was not locked. Nothing was changed.",
			},
			"Fleet's key is not on the drive": {
				func(d *customPSLockDevice) { d.Protectors[1].ID = "{33333333-BBBB-BBBB-BBBB-000000000000}" },
				"The recovery key Fleet holds is not on this device's drive, so Fleet could not unlock it again. It was not locked. Nothing was changed.",
			},
			"the drive has no recovery password at all": {
				func(d *customPSLockDevice) { d.Protectors = d.Protectors[:1] },
				"The recovery key Fleet holds is not on this device's drive",
			},
			"the same ID, another key": {
				func(d *customPSLockDevice) {
					d.Protectors[1].Password = new("111111-222222-333333-444444-555555-666666-777777-888889")
				},
				"does not open this device's drive (same ID, another key), so it was not locked. Nothing was changed.",
			},
			// What else opens the drive would get round the lock: Fleet's key has to be the only one left.
			"a password and a USB key open the drive too": {
				func(d *customPSLockDevice) {
					d.Protectors = append(d.Protectors,
						customPSProtector{ID: "{44444444-CCCC-CCCC-CCCC-000000000000}", Type: "Password"},
						customPSProtector{ID: "{55555555-CCCC-CCCC-CCCC-000000000000}", Type: "ExternalKey"},
						customPSProtector{ID: "{66666666-CCCC-CCCC-CCCC-000000000000}", Type: "Password"})
				},
				"Drive C: also opens with a key Fleet does not hold (ExternalKey, Password), so a lock would not keep out whoever has it. It was not locked. Nothing was changed.",
			},
			"a second recovery key that Fleet does not hold": {
				func(d *customPSLockDevice) {
					d.Protectors = append(d.Protectors, customPSProtector{
						ID: "{33333333-BBBB-BBBB-BBBB-000000000000}", Type: "RecoveryPassword", Password: new("999999-999999-999999-999999-999999-999999-999999-999999"),
					})
				},
				"Drive C: has another recovery key besides the one Fleet holds, so it was not locked. Nothing was changed.",
			},
		} {
			t.Run(name, func(t *testing.T) {
				d := newDevice()
				c.change(d)
				out, code := lock(d)
				refused(t, d, out, code, c.why)
				assert.NotContains(t, out, "999999-999999")
				assert.NotContains(t, out, "777777-888889")
			})
		}

		// A drive without a TPM key does not start by itself as it is: there is nothing to
		// lock, and that is certain too. Nothing is taken off, noted or restarted.
		d = newDevice()
		d.Protectors = d.Protectors[1:]
		out, code = lock(d)
		assert.Equal(t, 1, code, out)
		assert.Equal(t, "not done", said(out, code), out)
		assert.Contains(t, customScriptSummary(out, 1), "Drive C: has no TPM key to take off: this device does not start by itself as it is, so there is nothing for Fleet to lock. Nothing was changed.")
		assert.Empty(t, d.Removed)
		assert.Empty(t, d.RestartCalls)
		assert.Empty(t, d.LockNote["RequestId"])
		assert.Equal(t, []string{keyID}, d.ids("RecoveryPassword"))
		// The same for whatever else is in the way on such a drive.
		d = newDevice()
		d.Protectors = d.Protectors[1:]
		d.ProtectionStatus = "Off"
		out, code = lock(d)
		assert.Equal(t, "not done", said(out, code), out)
		assert.Contains(t, out, "BitLocker protection is off on drive C:")

		// A key that was on its way and is gone from the drive is nobody's business any more.
		d = newDevice()
		d.SetKeyNote["PendingKeyId"] = "{33333333-BBBB-BBBB-BBBB-000000000000}"
		out, code = lock(d)
		locked(t, d, out, code, 1, "task")

		// Windows will not take the TPM protector off: not locked, and no note is left
		// that would make the BitLocker script think so.
		for name, change := range map[string]func(d *customPSLockDevice){
			"Access is denied.": func(d *customPSLockDevice) { d.RemoveFails = true },
			"Windows kept it.":  func(d *customPSLockDevice) { d.RemoveNotKept = true },
		} {
			d = newDevice()
			change(d)
			out, code = lock(d)
			refused(t, d, out, code, "The TPM key could not be taken off drive C:, so the device still starts by itself: it was not locked. ("+name+")")
		}

		// A lock that was lifted is not done a second time by a late run of its script.
		d = newDevice()
		d.SetLockNote = map[string]string{"LiftedRequestId": requestID}
		out, code = lock(d)
		refused(t, d, out, code, "This lock was lifted already")
		assert.Equal(t, requestID, d.LockNote["LiftedRequestId"])
	})

	t.Run("lock: when the device cannot say", func(t *testing.T) {
		// It could not look at the drive: nothing was changed, but it does not claim to know.
		d := newDevice()
		d.VolumeFailsFrom = 1
		out, code := lock(d)
		assert.Equal(t, 1, code, out)
		assert.Equal(t, "unclear", said(out, code), out)
		assert.Contains(t, out, "ERROR: The BitLocker service is not available.")
		assert.Equal(t, []string{tpmID}, d.ids("Tpm"))
		assert.Empty(t, d.RestartCalls)

		// The TPM protector is off and it could not look afterwards: it says neither word.
		// The note is there, so what looks at the device later knows of the lock.
		d = newDevice()
		d.VolumeFailsFrom = 3
		out, code = lock(d)
		assert.Equal(t, 1, code, out)
		assert.Equal(t, "unclear", said(out, code), out)
		assert.Empty(t, d.ids("Tpm"))
		assert.Equal(t, requestID, d.LockNote["RequestId"])
		assert.NotEmpty(t, d.LockNote["LockedAt"])
		assert.Empty(t, d.RestartCalls)
		// The follow-up script finishes it: the device is restarted, and then asks for its key.
		d.VolumeFailsFrom = 0
		out, code = restore(d)
		require.Zero(t, code, out)
		assert.Contains(t, out, customLockWaitingMarker)
		assert.Equal(t, []string{"set 30"}, d.RestartCalls)
	})

	t.Run("follow-up", func(t *testing.T) {
		// Never locked (the lock was refused, or its answer was unclear): nothing to do.
		d := newDevice()
		out, code := restore(d)
		require.Zero(t, code, out)
		assert.Contains(t, out, customLockLiftedMarker+"\ntpm: was there\n")
		assert.Zero(t, d.TPMAdded)
		assert.Equal(t, requestID, d.LockNote["LiftedRequestId"])
		assert.Equal(t, []string{"clear 0"}, d.RestartCalls)

		// Locked, and the device has not restarted: nothing is put back. It is restarted
		// again, three times in all.
		d = newDevice()
		out, code = lock(d)
		locked(t, d, out, code, 1, "task")
		for attempt := 1; attempt <= 4; attempt++ {
			out, code = restore(d)
			require.Zero(t, code, out)
			assert.Contains(t, out, customLockWaitingMarker)
			assert.NotContains(t, out, customLockLiftedMarker)
			assert.Zero(t, d.TPMAdded, "the lock is left alone")
			assert.Empty(t, d.ids("Tpm"))
			assert.Equal(t, requestID, d.LockNote["RequestId"])
			if attempt <= 3 {
				assert.Equal(t, "task", customLockRestartWord(out), out)
				assert.Equal(t, fmt.Sprint(attempt), d.LockNote["RestartAttempts"])
				assert.Len(t, d.RestartCalls, 1+attempt)
			} else {
				assert.Equal(t, "given up", customLockRestartWord(out), out)
				assert.Len(t, d.RestartCalls, 4, "not a fourth time")
			}
		}
		// The BitLocker script does not put the TPM protector back either (a policy's
		// automatic run, say), and changes nothing else.
		escrow, err := customRenderBitLockerEscrow(false, strings.Repeat("1", 32))
		require.NoError(t, err)
		out, code = run(d, "escrow", escrow)
		assert.Equal(t, 1, code, out)
		assert.Contains(t, out, "ERROR: This device was locked from Fleet and has not restarted since. It stays locked: nothing was changed.")
		assert.Zero(t, d.TPMAdded)
		assert.Equal(t, []string{keyID}, d.ids("RecoveryPassword"))
		assert.Nil(t, customParseEscrow(out))
		// Not when Windows will not say when it started, either.
		d.BootFails = true
		out, code = run(d, "escrow", escrow)
		assert.Equal(t, 1, code, out)
		assert.Zero(t, d.TPMAdded)
		d.BootFails = false

		// Someone typed the recovery key and Windows started: the TPM protector is put
		// back, and what the lock left is taken away.
		d.BootTime = after
		out, code = restore(d)
		require.Zero(t, code, out)
		assert.Contains(t, out, customLockLiftedMarker+"\ntpm: put back\nnote: this lock\n")
		assert.True(t, customLockUnlockedRE.MatchString(out), "what the server takes for \"unlocked with the key\": %q", out)
		assert.Equal(t, 1, d.TPMAdded)
		assert.Equal(t, []string{tpmID}, d.ids("Tpm"))
		assert.Equal(t, []string{keyID}, d.ids("RecoveryPassword"))
		assert.Equal(t, map[string]string{"LiftedRequestId": requestID}, d.LockNote)
		assert.Equal(t, "clear 0", d.RestartCalls[len(d.RestartCalls)-1])
		// Run again (its answer did not reach Fleet): the same answer, nothing done twice.
		out, code = restore(d)
		require.Zero(t, code, out)
		assert.Contains(t, out, customLockLiftedMarker+"\ntpm: was there\n")
		assert.False(t, customLockUnlockedRE.MatchString(out))
		assert.Equal(t, 1, d.TPMAdded)
		// A late second run of the lock itself does not lock the device again.
		calls := len(d.RestartCalls)
		out, code = lock(d)
		assert.Equal(t, 1, code, out)
		assert.Equal(t, "not done", said(out, code), out)
		assert.Contains(t, out, "This lock was lifted already")
		assert.Equal(t, []string{tpmID}, d.ids("Tpm"))
		assert.Len(t, d.RestartCalls, calls)

		// Then the recovery key is replaced, as after every "Replace key": a new one is
		// sent, and the one that was typed keeps working until Fleet confirmed the new one.
		replace, err := customRenderBitLockerEscrow(true, strings.Repeat("2", 32))
		require.NoError(t, err)
		out, code = run(d, "escrow", replace)
		require.Zero(t, code, out)
		sent := customParseEscrow(out)
		require.NotNil(t, sent, out)
		assert.NotEqual(t, keyID, sent.KeyID)
		assert.ElementsMatch(t, []string{keyID, sent.KeyID}, d.ids("RecoveryPassword"))
		assert.Equal(t, sent.KeyID, d.KeyNote["PendingKeyId"])
		secret, err := escrowKey.open(sent.KeyID, sent.cms)
		require.NoError(t, err)
		assert.Equal(t, strings.Repeat("2", 32), secret.Nonce)
	})

	t.Run("follow-up: the BitLocker script was there first", func(t *testing.T) {
		// Unlocked with the key, and a policy's BitLocker run comes before the follow-up:
		// it puts the TPM protector back as it always did, and the follow-up finds it there.
		d := newDevice()
		out, code := lock(d)
		locked(t, d, out, code, 1, "task")
		d.BootTime = after
		escrow, err := customRenderBitLockerEscrow(false, strings.Repeat("3", 32))
		require.NoError(t, err)
		out, code = run(d, "escrow", escrow)
		require.Zero(t, code, out)
		assert.Equal(t, 1, d.TPMAdded)
		out, code = restore(d)
		require.Zero(t, code, out)
		assert.Contains(t, out, customLockLiftedMarker+"\ntpm: was there\n")
		assert.Equal(t, 1, d.TPMAdded)
		assert.Equal(t, map[string]string{"LiftedRequestId": requestID}, d.LockNote)
	})

	t.Run("follow-up: what it does not know", func(t *testing.T) {
		// No TPM protector and no note of a lock (someone took it off by hand), or Windows
		// will not say when it started: it is put back. A device that starts by itself is
		// the safe side: its recovery key is replaced afterwards in any case.
		d := newDevice()
		d.Protectors = d.Protectors[1:]
		out, code := restore(d)
		require.Zero(t, code, out)
		assert.Contains(t, out, customLockLiftedMarker+"\ntpm: put back\nnote: none\n")
		assert.False(t, customLockUnlockedRE.MatchString(out), "not this lock's doing: nobody is said to have typed a key")
		assert.Equal(t, 1, d.TPMAdded)
		// The note of another request's lock: not this one's doing either.
		d = newDevice()
		d.Protectors = d.Protectors[1:]
		d.SetLockNote = map[string]string{"RequestId": strings.Repeat("f", 32)}
		out, code = restore(d)
		require.Zero(t, code, out)
		assert.Contains(t, out, customLockLiftedMarker+"\ntpm: put back\nnote: another lock\n")
		assert.False(t, customLockUnlockedRE.MatchString(out))

		d = newDevice()
		out, code = lock(d)
		locked(t, d, out, code, 1, "task")
		d.BootFails = true
		out, code = restore(d)
		require.Zero(t, code, out)
		assert.Contains(t, out, customLockLiftedMarker+"\ntpm: put back\n")

		// The restart cannot be set: it says so, and still puts nothing back.
		d = newDevice()
		out, code = lock(d)
		locked(t, d, out, code, 1, "task")
		d.RestartFails = true
		out, code = restore(d)
		require.Zero(t, code, out)
		assert.Contains(t, out, customLockWaitingMarker)
		assert.Equal(t, "failed", customLockRestartWord(out))
		assert.Zero(t, d.TPMAdded)
	})

	t.Run("follow-up: it does not work", func(t *testing.T) {
		for why, change := range map[string]func(d *customPSLockDevice){
			"The TPM of this device is not ready":                func(d *customPSLockDevice) { d.TPMReady = false },
			"Windows did not keep the TPM key on drive C:":       func(d *customPSLockDevice) { d.TPMAddNotKept = true },
			"The TPM is defending against dictionary attacks.":   func(d *customPSLockDevice) { d.TPMAddFails = true },
			"The BitLocker service is not available.":            func(d *customPSLockDevice) { d.VolumeFailsFrom = d.VolumeReads + 1 },
			"This script is run by Fleet, not by hand. Nothing ": nil,
		} {
			d := newDevice()
			out, code := lock(d)
			locked(t, d, out, code, 1, "task")
			d.BootTime = after
			script := restoreScript
			if change == nil {
				script = customLockRestorePS1
			} else {
				change(d)
			}
			out, code = run(d, "restore", script)
			assert.Equal(t, 1, code, out)
			assert.Contains(t, customScriptSummary(out, 1), why)
			assert.NotContains(t, out, customLockLiftedMarker)
			assert.NotContains(t, out, customLockWaitingMarker)
			assert.Empty(t, d.ids("Tpm"))
			assert.Equal(t, requestID, d.LockNote["RequestId"], "the note of the lock stays until it is lifted")
		}
	})
}
