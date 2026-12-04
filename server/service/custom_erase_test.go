package service

// CUSTOM: erase. Tests that need no database: the statuses, and the built-in script run in
// real Windows PowerShell against a pretend device (skipped where there is no
// powershell.exe). Everything the script would do to a device is replaced by stand-ins,
// and the script has a second lock of its own for test runs: nothing is ever erased here.

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomEraseStatus(t *testing.T) {
	now := time.Now()
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	code := func(c int64) *int64 { return &c }
	for name, tc := range map[string]struct {
		erase    customErase
		status   string
		detail   string
		withdraw bool
	}{
		// On its way until it is withdrawn, picked up or answered, whatever else is on
		// record or missing: a request whose script run was never written down is NOT
		// said to have come to nothing (the script may be in the device's queue).
		"just asked":        {customErase{RequestedAt: now.Add(-time.Second)}, customErasePending, "", true},
		"asked an hour ago": {customErase{RequestedAt: now.Add(-time.Hour)}, customErasePending, "", true},
		"canceled in Fleet's list, not yet seen by us": {customErase{RequestedAt: now.Add(-time.Hour), RunFinished: at(-time.Minute), RunHandled: at(-time.Minute)},
			customErasePending, "", true},
		"withdrawn by an admin": {customErase{RequestedAt: now.Add(-time.Hour), CanceledAt: at(-time.Minute), CanceledBy: "it@example.com"},
			customEraseCanceled, "Withdrawn before the device picked it up. Nothing was erased", false},
		"could not be queued": {customErase{RequestedAt: now.Add(-time.Hour), CanceledAt: at(-time.Hour), CanceledBy: customEraseNotQueued},
			customEraseFailed, "could not be put in the device's queue. Nothing was erased", false},
		"canceled in Fleet's list, never picked up": {customErase{RequestedAt: now.Add(-time.Hour), CanceledAt: at(-time.Minute),
			CanceledBy: customEraseCanceledInFleet, RunFinished: at(-time.Minute), RunHandled: at(-time.Minute)}, customEraseCanceled, "Canceled in Fleet before the device picked it up. Nothing was erased", false},
		"withdrawn at a fresh enrolment, never picked up": {customErase{RequestedAt: now.Add(-time.Hour), CanceledAt: at(-time.Minute),
			CanceledBy: customEraseClosedByEnrollment}, customEraseCanceled, "enrolled afresh", false},
		"result being read": {customErase{RequestedAt: now.Add(-time.Hour), RunExitCode: code(0)}, customErasePending, "", false},
		"the device refused": {customErase{RequestedAt: now.Add(-time.Hour), RunHandled: at(-time.Minute), RefusedAt: at(-time.Minute),
			RunExitCode: code(1), RunSummary: "The Windows Recovery Environment is off on this device."}, customEraseFailed, "Recovery Environment is off", false},
		"the agent has scripts switched off": {customErase{RequestedAt: now.Add(-time.Hour), RunHandled: at(-time.Minute), RefusedAt: at(-time.Minute),
			RunExitCode: code(-2)}, customEraseFailed, "reported that the erase was not started", false},

		// An answer that says neither "started" nor "not started" is not taken for either.
		"ran, but did not say whether it started": {customErase{RequestedAt: now.Add(-time.Hour),
			RunHandled: at(-time.Minute), RunExitCode: code(0), RunSummary: "something else"}, customEraseUnclear, "What it answered: something else", false},
		"stopped half-way (the agent's time limit)": {customErase{RequestedAt: now.Add(-time.Hour), PickedUpAt: at(-10 * time.Minute),
			RunHandled: at(-time.Minute), RunExitCode: code(-1)}, customEraseUnclear, "It may be erasing itself", false},
		"accepted": {customErase{RequestedAt: now.Add(-time.Hour), RunHandled: at(-time.Minute),
			RunExitCode: code(0), AcceptedAt: at(-time.Minute)}, customEraseAccepted, "", false},

		// Once the device has the script, nothing may say that nothing was erased.
		"picked up": {customErase{RequestedAt: now.Add(-time.Hour), PickedUpAt: at(-time.Minute)},
			customErasePending, "has picked the erase up. It can no longer be withdrawn", false},
		"picked up, and silent since": {customErase{RequestedAt: now.Add(-time.Hour), PickedUpAt: at(-30 * time.Minute)},
			customErasePending, "may have erased itself without being able to say so", false},
		"picked up, then canceled in the device's activity": {customErase{RequestedAt: now.Add(-time.Hour), PickedUpAt: at(-time.Minute),
			RunFinished: at(-time.Second), RunHandled: at(-time.Second)}, customEraseUnclear, "when it was canceled in Fleet's activity list", false},
		"picked up, silent, then enrolled afresh": {customErase{RequestedAt: now.Add(-time.Hour), PickedUpAt: at(-30 * time.Minute),
			CanceledAt: at(-time.Minute), CanceledBy: customEraseClosedByEnrollment}, customEraseCanceled, "Most likely it was erased", false},
		"canceled in Fleet, and carried out all the same": {customErase{RequestedAt: now.Add(-time.Hour), PickedUpAt: at(-2 * time.Minute),
			CanceledAt: at(-time.Minute), AcceptedAt: at(-time.Minute), RunHandled: at(-time.Minute), RunExitCode: code(0)},
			customEraseAccepted, "the device already had it", false},
		"picked up, and the device refused": {customErase{RequestedAt: now.Add(-time.Hour), PickedUpAt: at(-2 * time.Minute),
			RunHandled: at(-time.Minute), RefusedAt: at(-time.Minute), RunExitCode: code(1), RunSummary: "Drive D: is locked by BitLocker."},
			customEraseFailed, "Drive D: is locked", false},
	} {
		e := tc.erase
		e.resolve(now)
		assert.Equal(t, tc.status, e.Status, name)
		assert.Equal(t, tc.withdraw, e.CanWithdraw, name)
		if tc.detail == "" {
			assert.Empty(t, e.Detail, name)
		} else {
			assert.Contains(t, e.Detail, tc.detail, name)
		}
		// The one rule: "Nothing was erased" needs a recorded withdrawal and no pick-up.
		if strings.Contains(e.Detail, "Nothing was erased") {
			assert.NotNil(t, e.CanceledAt, name)
			assert.Nil(t, e.PickedUpAt, name)
			assert.Nil(t, e.AcceptedAt, name)
		}
		// "Did not go through" needs the device's own word for it, or a request that was
		// never in the device's queue.
		if e.Status == customEraseFailed {
			assert.True(t, e.RefusedAt != nil || e.CanceledBy == customEraseNotQueued, name)
		}
		if e.Status == customEraseUnclear {
			assert.Contains(t, e.Detail, "It may be erasing itself", name)
		}
		if e.CanWithdraw {
			assert.Equal(t, customErasePending, e.Status, name)
		}
	}

	// Every request gets its own copy of the script, with its reference, its time, and the
	// fingerprint of the agent enrolment it is for.
	asked := time.Date(2026, 12, 3, 9, 30, 15, 0, time.FixedZone("WET+1", 3600))
	agent := strings.Repeat("ab", 32)
	rendered := customRenderErase("0123456789abcdef0123456789abcdef", asked, agent)
	assert.Contains(t, rendered, "\n$RequestId = '0123456789abcdef0123456789abcdef'\n")
	assert.Contains(t, rendered, "\n$RequestedAt = '2026-12-03T08:30:15Z'\n")
	assert.Contains(t, rendered, "\n$AgentKeyHash = '"+agent+"'\n")
	for _, placeholder := range []string{customEraseRequestIDPlaceholder, customEraseRequestedAtPlaceholder, customEraseAgentKeyPlaceholder} {
		assert.NotContains(t, rendered, placeholder)
		assert.Equal(t, 1, strings.Count(customEraseDevicePS1, placeholder), placeholder)
	}
	id, ours := customEraseRequestID(rendered)
	assert.True(t, ours)
	assert.Equal(t, "0123456789abcdef0123456789abcdef", id)
	_, ours = customEraseRequestID(customEraseDevicePS1)
	assert.False(t, ours, "the text as it is in the repository is nobody's request")
	_, ours = customEraseRequestID("$RequestId = '0123456789abcdef0123456789abcdef'\nWrite-Output 'hello'")
	assert.False(t, ours, "nor is some other script")
	// The test seams are parameters of the script, the first thing in it: a variable of the
	// same name that something else defined on the device cannot stand in for them.
	body := customEraseDevicePS1[strings.Index(customEraseDevicePS1, "\nparam("):]
	assert.Less(t, strings.Index(body, "[scriptblock]$EraseTaskProvider"), strings.Index(body, "$ErrorActionPreference"))
	for _, line := range strings.Split(customEraseDevicePS1[:strings.Index(customEraseDevicePS1, "\nparam(")], "\n") {
		assert.True(t, line == "" || strings.HasPrefix(line, "#"), "only comments before param(): %q", line)
	}

	// The script is known to the runner, for Windows, and no policy can be set to run it.
	builtin, ok := customBuiltinScripts[customScriptEraseDevice]
	require.True(t, ok)
	assert.Equal(t, "windows", builtin.Platform)
	assert.False(t, builtin.Offered, "erasing a device is never something a failing policy starts")
	for i, r := range customEraseDevicePS1 {
		if r > 126 || (r < 32 && r != '\n' && r != '\r' && r != '\t') {
			t.Fatalf("erase-device.ps1: character %q at byte %d is not plain ASCII", r, i)
		}
	}
}

// customPSEraseHarness stands in for the device. Everything the script asks of Windows is
// answered from $StateFile, and what it would set in motion is only written down there.
// Three things keep a test run from ever touching the machine it runs on: the harness
// refuses in a shell with administrator rights (without them Windows lets nobody set up
// such a task or switch the Recovery Environment), the commands that would set up a task
// are replaced by ones that only fail, and the script has its own lock for test runs.
const customPSEraseHarness = `param([string]$StateFile, [string]$ScriptFile)
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if ($me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Output 'HARNESS-ELEVATED'
    Write-Output 'HARNESS-EXIT 99'
    exit 0
}
$env:FLEET_CUSTOM_TEST_RUN = '1'
$global:Fake = Get-Content -Raw -Encoding UTF8 -Path $StateFile | ConvertFrom-Json
$global:Fake.volumes = @($global:Fake.volumes)
$global:Fake.reagentc = @($global:Fake.reagentc)
$global:Fake.realTaskCalls = @($global:Fake.realTaskCalls)
$global:Fake.taskCalls = @($global:Fake.taskCalls)
# The agent's enrolment key, as the agent keeps it in a file on the device.
$keyFile = "$StateFile.key"
if (-not $global:Fake.noKeyFile) { [IO.File]::WriteAllBytes($keyFile, [Text.Encoding]::ASCII.GetBytes([string]$global:Fake.nodeKey)) }

$reagentc = {
    param($Argument)
    $global:Fake.reagentc += $Argument
    if ($Argument -eq '/enable') {
        if ($global:Fake.recoveryCanBeEnabled) { $global:Fake.recovery = $true; return [pscustomobject]@{ Code = 0; Text = 'REAGENTC.EXE: Operation Successful.' } }
        return [pscustomobject]@{ Code = 2; Text = "REAGENTC.EXE: The Windows RE image was not found.` + "`n" + `more words" }
    }
    $place = ''
    if ($global:Fake.recovery) { $place = '\\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE' }
    # The words differ from one language of Windows to the next; the place does not.
    return [pscustomobject]@{ Code = 0; Text = "Estado do Windows RE:   ...` + "`n" + `Localizacao do Windows RE: $place` + "`n" + `" }
}
# How much is free on the system drive, in bytes as Windows gives it; nothing when it will not say.
$free = {
    $global:Fake.freeAsked = [int]$global:Fake.freeAsked + 1
    if ($null -eq $global:Fake.freeBytes) { return $null }
    return [long]$global:Fake.freeBytes
}
# Windows' list of scheduled tasks, as far as the script is concerned: one task, known by its note.
$task = {
    param($What, $Encoded, $At, $Note)
    $global:Fake.taskCalls += $What
    if ($What -eq 'note') {
        $global:Fake.noteCalls = [int]$global:Fake.noteCalls + 1
        $from = [int]$global:Fake.taskNoteFailsFrom
        if ($from -gt 0 -and $global:Fake.noteCalls -ge $from -and $global:Fake.noteCalls -lt ($from + [int]$global:Fake.taskNoteFailsCount)) {
            throw 'The Task Scheduler service is not available.'
        }
        return $global:Fake.taskNote
    }
    if ($What -eq 'remove') {
        if ($global:Fake.taskRemoveFails) { throw 'The task is in use.' }
        $global:Fake.taskNote = $null
        return
    }
    if ($global:Fake.taskFails) { throw 'Access is denied.' }
    if ($global:Fake.taskNotKept) { return }
    $global:Fake.taskCommand = $Encoded
    $global:Fake.taskAt = $At.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $global:Fake.taskNote = $Note
    if ($global:Fake.taskFailsAfterwards) { throw 'The task was registered, but something else went wrong.' }
}
function Get-Volume { $global:Fake.volumes | ForEach-Object { [pscustomobject]@{ DriveLetter = $_.letter; DriveType = $_.driveType; FileSystemType = $_.fileSystem } } }
function Get-Partition { param($DriveLetter) [pscustomobject]@{ DriveLetter = $DriveLetter } }
function Get-Disk {
    param([Parameter(ValueFromPipeline = $true)]$Partition)
    process { [pscustomobject]@{ BusType = ($global:Fake.volumes | Where-Object { $_.letter -eq $Partition.DriveLetter }).bus } }
}
function Get-BitLockerVolume {
    param($MountPoint)
    $v = $global:Fake.volumes | Where-Object { ($_.letter + ':') -eq $MountPoint }
    [pscustomobject]@{ MountPoint = $MountPoint; LockStatus = $(if ($v.locked) { 'Locked' } else { 'Unlocked' }) }
}
function Get-CimInstance {
    param($Namespace, $ClassName, $Filter)
    if ($ClassName -eq 'Win32_OperatingSystem') {
        $installed = [datetime]::Parse($global:Fake.installedAt, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
        return [pscustomobject]@{ InstallDate = $installed.ToLocalTime() }
    }
    if ($ClassName -eq 'MDM_RemoteWipe' -and $global:Fake.bridge) { return [pscustomobject]@{ InstanceID = 'RemoteWipe' } }
}
# Whatever happens, Windows' own task commands are out of reach of a test run.
foreach ($name in 'Register-ScheduledTask', 'Unregister-ScheduledTask', 'Get-ScheduledTask', 'New-ScheduledTaskAction',
    'New-ScheduledTaskTrigger', 'New-ScheduledTaskSettingsSet', 'New-ScheduledTaskPrincipal') {
    Set-Item -Path "function:global:$name" -Value ([scriptblock]::Create("` + "`$global:Fake.realTaskCalls += '$name'; throw 'stand-in for ${name}: tests set up no task'" + `"))
}

$arguments = @{ ReagentcProvider = $reagentc; NodeKeyFile = $keyFile; FreeSpaceProvider = $free }
if ($global:Fake.noTaskStandIn) {
    # A variable of that name, as a PowerShell profile on a device could define one: the
    # script must not take it for its own.
    $global:EraseTaskProvider = $task
    $EraseTaskProvider = $task
} else {
    $arguments.EraseTaskProvider = $task
}
& $ScriptFile @arguments
$code = $LASTEXITCODE
Set-Content -Path $StateFile -Value ($global:Fake | ConvertTo-Json -Depth 6 -Compress) -Encoding UTF8
Write-Output "HARNESS-EXIT $code"
`

type customPSVolume struct {
	Letter     string `json:"letter"`
	DriveType  string `json:"driveType"`
	FileSystem string `json:"fileSystem"`
	Bus        string `json:"bus"`
	Locked     bool   `json:"locked"`
}

// customPSEraseDevice is the pretend device, and what the script set in motion on it.
type customPSEraseDevice struct {
	Recovery             bool             `json:"recovery"`
	RecoveryCanBeEnabled bool             `json:"recoveryCanBeEnabled"`
	Volumes              []customPSVolume `json:"volumes"`
	Bridge               bool             `json:"bridge"`
	// FreeBytes is what is free on the system drive; nil when Windows will not say.
	FreeBytes *int64 `json:"freeBytes"`
	FreeAsked int    `json:"freeAsked"`
	// InstalledAt is when the device's Windows was installed.
	InstalledAt string `json:"installedAt"`
	// NodeKey is the agent's enrolment key on the device (NoKeyFile: there is none).
	NodeKey   string `json:"nodeKey"`
	NoKeyFile bool   `json:"noKeyFile"`
	// TaskNote is the note on the task that starts an erase; nil when there is no task.
	TaskNote *string `json:"taskNote"`
	// Reading the task list fails from the TaskNoteFailsFrom-th time on, TaskNoteFailsCount times.
	TaskNoteFailsFrom   int      `json:"taskNoteFailsFrom"`
	TaskNoteFailsCount  int      `json:"taskNoteFailsCount"`
	NoteCalls           int      `json:"noteCalls"`
	TaskFails           bool     `json:"taskFails"`
	TaskFailsAfterwards bool     `json:"taskFailsAfterwards"`
	TaskNotKept         bool     `json:"taskNotKept"`
	TaskRemoveFails     bool     `json:"taskRemoveFails"`
	NoTaskStandIn       bool     `json:"noTaskStandIn"`
	Reagentc            []string `json:"reagentc"`
	RealTaskCalls       []string `json:"realTaskCalls"`
	TaskCalls           []string `json:"taskCalls"`
	TaskCommand         string   `json:"taskCommand"`
	TaskAt              string   `json:"taskAt"`
}

// command decodes what the script handed to the scheduled task (powershell -EncodedCommand).
func (d *customPSEraseDevice) command(t *testing.T) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(d.TaskCommand)
	require.NoError(t, err)
	require.Zero(t, len(raw)%2)
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(units))
}

func TestCustomEraseScriptInPowerShell(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found: the script is only exercised where Windows PowerShell is available")
	}
	asked := time.Now().UTC().Truncate(time.Second)
	const requestID, nodeKey = "0123456789abcdef0123456789abcdef", "3c2f6f0e-test-orbit-node-key"
	theScript := customRenderErase(requestID, asked, customEnrollmentFingerprint(&fleet.Host{OrbitNodeKey: new(nodeKey)}))
	ourNote, olderNote := "Fleet erase "+requestID, "Fleet erase ffffffffffffffffffffffffffffffff"
	const gb = int64(1) << 30
	newDevice := func() *customPSEraseDevice {
		return &customPSEraseDevice{
			Recovery: true, Bridge: true, Reagentc: []string{}, RealTaskCalls: []string{}, TaskCalls: []string{},
			FreeBytes:   new(100 * gb),
			InstalledAt: asked.AddDate(-1, 0, 0).Format(time.RFC3339), NodeKey: nodeKey,
			Volumes: []customPSVolume{{Letter: "C", DriveType: "Fixed", FileSystem: "NTFS", Bus: "NVMe"}},
		}
	}
	runScript := func(d *customPSEraseDevice, script string) (string, int) {
		t.Helper()
		// The system drive of the machine running the test stands for the device's.
		output, code := customRunPSWithState(t, powershell, customPSEraseHarness, script, d)
		if strings.Contains(output, "HARNESS-ELEVATED") {
			t.Skip("this shell has administrator rights: the erase script is not run here, not even against stand-ins")
		}
		assert.Empty(t, d.RealTaskCalls, "Windows' own task commands were never reached")
		return output, code
	}
	run := func(d *customPSEraseDevice) (string, int) {
		t.Helper()
		return runScript(d, theScript)
	}
	refused := func(t *testing.T, d *customPSEraseDevice, output string, code int, why string) {
		t.Helper()
		assert.Equal(t, 1, code, output)
		assert.NotContains(t, output, customEraseMarker)
		assert.True(t, strings.HasSuffix(strings.TrimSpace(output), "\n"+customEraseNotStartedMarker), "it says that no erase was started: %q", output)
		assert.Contains(t, customScriptSummary(output, 1), why)
		assert.Contains(t, customScriptSummary(output, 1), "Nothing was changed")
		assert.Empty(t, d.TaskCommand, "nothing was set in motion")
		assert.NotContains(t, d.TaskCalls, "add")
		assert.Nil(t, d.TaskNote)
	}

	t.Run("a device Windows can erase: the wipe is set to start in a minute", func(t *testing.T) {
		d := newDevice()
		output, code := run(d)
		require.Equal(t, 0, code, output)
		assert.Contains(t, output, customEraseMarker)
		assert.Contains(t, output, "recovery_environment: on\n")
		assert.Equal(t, "erase: accepted. This device erases itself in about a minute and will not report again.", customScriptSummary(output, 0))
		command := d.command(t)
		assert.Contains(t, command, "'MDM_RemoteWipe'")
		assert.Contains(t, command, "'doWipeMethod'", "Windows' ordinary wipe")
		// The protected kind left PCs with HP's recovery partitions unable to start.
		assert.NotContains(t, command, "Protected")
		assert.Equal(t, 1, d.FreeAsked, "the room on the system drive was looked at")
		at, err := time.Parse(time.RFC3339, d.TaskAt)
		require.NoError(t, err)
		assert.WithinDuration(t, time.Now().Add(time.Minute), at, 45*time.Second, "late enough for the agent to report first")
		assert.Equal(t, []string{"/info"}, d.Reagentc, "the Recovery Environment is only looked at")
		require.NotNil(t, d.TaskNote)
		assert.Equal(t, ourNote, *d.TaskNote, "the task carries the request's reference")
		assert.Equal(t, []string{"note", "add", "note"}, d.TaskCalls, "set up once, and then looked at")
	})

	t.Run("another device, or this one with its agent enrolled anew: refused before anything is looked at", func(t *testing.T) {
		d := newDevice()
		d.NodeKey = "another-agent-enrolment-key"
		output, code := run(d)
		refused(t, d, output, code, "The Fleet agent on this device was enrolled anew since this erase was asked for")
		assert.Empty(t, d.Reagentc)
		assert.Equal(t, []string{"note"}, d.TaskCalls, "only looked whether this request's erase is set already")

		// One character more (a line end, say) is another key.
		d = newDevice()
		d.NodeKey = nodeKey + "\n"
		output, code = run(d)
		refused(t, d, output, code, "enrolled anew since this erase was asked for")

		// No agent key on the device at all.
		d = newDevice()
		d.NoKeyFile = true
		output, code = run(d)
		refused(t, d, output, code, "enrolled anew since this erase was asked for")
		assert.Equal(t, []string{"note"}, d.TaskCalls)
	})

	t.Run("run again for the same request (its answer did not reach Fleet): accepted again, and nothing is set up twice", func(t *testing.T) {
		d := newDevice()
		d.TaskNote = new(ourNote)
		// Even if the device could not be erased as it is now: the erase is already set.
		d.Recovery = false
		output, code := run(d)
		require.Equal(t, 0, code, output)
		assert.Contains(t, output, customEraseMarker)
		assert.Equal(t, "erase: accepted. This device erases itself in about a minute and will not report again.", customScriptSummary(output, 0))
		assert.Equal(t, []string{"note"}, d.TaskCalls)
		assert.Empty(t, d.TaskCommand)
		assert.Empty(t, d.Reagentc)
	})

	t.Run("a task left behind by an older request is taken away first, and this request's set in its place", func(t *testing.T) {
		d := newDevice()
		d.TaskNote = new(olderNote)
		output, code := run(d)
		require.Equal(t, 0, code, output)
		assert.Contains(t, output, customEraseMarker)
		assert.Equal(t, ourNote, *d.TaskNote)
		assert.Equal(t, []string{"note", "remove", "note", "add", "note"}, d.TaskCalls)
		assert.Contains(t, output, customEraseOlderCalledOffLine+"\n")
	})

	t.Run("an older request's task is there and this request is refused: the older one does not erase the device behind it", func(t *testing.T) {
		// Whatever the reason for refusing: the older task is gone before any of them.
		for why, change := range map[string]func(d *customPSEraseDevice){
			"Drive D: is locked by BitLocker": func(d *customPSEraseDevice) {
				d.Volumes = append(d.Volumes, customPSVolume{Letter: "D", DriveType: "Fixed", FileSystem: "NTFS", Bus: "SATA", Locked: true})
			},
			"has only 2 GB free":                             func(d *customPSEraseDevice) { d.FreeBytes = new(2 * gb) },
			"enrolled anew since this erase was asked for":   func(d *customPSEraseDevice) { d.NodeKey = "another-agent-enrolment-key" },
			"after this erase was asked for":                 func(d *customPSEraseDevice) { d.InstalledAt = asked.Add(2 * time.Hour).Format(time.RFC3339) },
			"does not offer its erase function":              func(d *customPSEraseDevice) { d.Bridge = false },
			"Recovery Environment is off on this device and": func(d *customPSEraseDevice) { d.Recovery = false },
		} {
			d := newDevice()
			d.TaskNote = new(olderNote)
			change(d)
			output, code := run(d)
			refused(t, d, output, code, why)
			assert.Contains(t, output, customEraseOlderCalledOffLine+"\n", "and it says that there was one")
			assert.Equal(t, []string{"note", "remove", "note"}, d.TaskCalls, why)
		}

		// The same when it is the setting up that fails.
		d := newDevice()
		d.TaskNote, d.TaskFails = new(olderNote), true
		output, code := run(d)
		assert.Equal(t, 1, code, output)
		assert.NotContains(t, output, customEraseMarker)
		assert.Contains(t, customScriptSummary(output, 1), "Access is denied.")
		assert.NotContains(t, customScriptSummary(output, 1), "may still erase itself")
		assert.Contains(t, output, customEraseNotStartedMarker)
		assert.Nil(t, d.TaskNote, "no task is left that would erase the device")
		assert.Equal(t, []string{"note", "remove", "note", "add", "note"}, d.TaskCalls)

		// And when the older task cannot be taken away, the device says so in as many
		// words, checks nothing further, and does not say that nothing was started.
		d = newDevice()
		d.TaskNote, d.TaskRemoveFails = new(olderNote), true
		d.Volumes = append(d.Volumes, customPSVolume{Letter: "D", DriveType: "Fixed", FileSystem: "NTFS", Bus: "SATA", Locked: true})
		output, code = run(d)
		assert.Equal(t, 1, code, output)
		assert.NotContains(t, output, customEraseMarker)
		assert.Contains(t, customScriptSummary(output, 1), "left by an earlier request, is on this device and could not be taken away. The device may still erase itself: look at it.")
		assert.NotContains(t, customScriptSummary(output, 1), "Nothing was changed")
		assert.NotContains(t, output, customEraseOlderCalledOffLine)
		assert.NotContains(t, output, customEraseNotStartedMarker, "it does not say that nothing was started")
		require.NotNil(t, d.TaskNote)
		assert.Equal(t, olderNote, *d.TaskNote)
		assert.Equal(t, []string{"note", "remove", "note"}, d.TaskCalls)

		// Taken away, but the list cannot be read afterwards: not known either.
		d = newDevice()
		d.TaskNote = new(olderNote)
		d.TaskNoteFailsFrom, d.TaskNoteFailsCount = 2, 99
		output, code = run(d)
		assert.Equal(t, 1, code, output)
		assert.Contains(t, customScriptSummary(output, 1), "could not be taken away. The device may still erase itself")
		assert.NotContains(t, output, customEraseNotStartedMarker)
		assert.NotContains(t, d.TaskCalls, "add")
	})

	t.Run("Windows cannot say what tasks there are: 'could not look' is never taken for 'none'", func(t *testing.T) {
		// Before anything was done: a run before this one may have set the erase already.
		d := newDevice()
		d.TaskNoteFailsFrom, d.TaskNoteFailsCount = 1, 99
		output, code := run(d)
		assert.Equal(t, 1, code, output)
		assert.Contains(t, customScriptSummary(output, 1), "The Task Scheduler service is not available.")
		assert.NotContains(t, output, customEraseMarker)
		assert.NotContains(t, output, customEraseNotStartedMarker, "neither answer: it is not known")
		assert.Equal(t, []string{"note"}, d.TaskCalls, "and nothing was set up")
		assert.Empty(t, d.Reagentc)

		// Right after the task was set up: it cannot be seen, so it is taken away again,
		// and only when the list can be read and is empty does the device say "not started".
		d = newDevice()
		d.TaskNoteFailsFrom, d.TaskNoteFailsCount = 2, 1
		output, code = run(d)
		assert.Equal(t, 1, code, output)
		assert.NotContains(t, output, customEraseMarker)
		assert.Contains(t, output, customEraseNotStartedMarker)
		assert.Contains(t, customScriptSummary(output, 1), "The Task Scheduler service is not available.")
		assert.Nil(t, d.TaskNote, "no task is left that would erase the device")
		assert.Equal(t, []string{"note", "add", "note", "remove", "note"}, d.TaskCalls)

		// And if it still cannot be read: the task may be there. The device says so.
		d = newDevice()
		d.TaskNoteFailsFrom, d.TaskNoteFailsCount, d.TaskRemoveFails = 2, 99, true
		output, code = run(d)
		assert.Equal(t, 1, code, output)
		assert.NotContains(t, output, customEraseMarker)
		assert.NotContains(t, output, customEraseNotStartedMarker)
		assert.Contains(t, customScriptSummary(output, 1), "The device may still erase itself: look at it.")
		require.NotNil(t, d.TaskNote, "it is there, in fact")
	})

	t.Run("what counts is what is on the device, not what the command said", func(t *testing.T) {
		// The command complained, but the task is there: the device will erase itself.
		d := newDevice()
		d.TaskFailsAfterwards = true
		output, code := run(d)
		require.Equal(t, 0, code, output)
		assert.Contains(t, output, customEraseMarker)
		assert.Equal(t, ourNote, *d.TaskNote)

		// The command said nothing, and there is no task: not accepted.
		d = newDevice()
		d.TaskNotKept = true
		output, code = run(d)
		assert.Equal(t, 1, code, output)
		assert.NotContains(t, output, customEraseMarker)
		assert.Contains(t, customScriptSummary(output, 1), "Windows did not keep the task that starts the erase.")
		assert.Contains(t, output, customEraseNotStartedMarker)
		assert.Nil(t, d.TaskNote)
	})

	t.Run("the text as it lies in the repository, run by hand: refused", func(t *testing.T) {
		d := newDevice()
		output, code := runScript(d, customEraseDevicePS1)
		refused(t, d, output, code, "This script is run by Fleet, not by hand")
		assert.Empty(t, d.Reagentc, "it did not even look")

		d = newDevice()
		output, code = runScript(d, strings.Replace(theScript, "$RequestedAt = '"+asked.Format(time.RFC3339)+"'", "$RequestedAt = 'soon'", 1))
		refused(t, d, output, code, "This script is run by Fleet, not by hand")

		// A text that names no agent enrolment is for no device.
		d = newDevice()
		noAgent := customRenderErase(requestID, asked, "")
		require.Contains(t, noAgent, "$AgentKeyHash = ''")
		output, code = runScript(d, noAgent)
		refused(t, d, output, code, "This script is run by Fleet, not by hand")
		assert.Empty(t, d.TaskCalls)
	})

	t.Run("a Windows that was installed after the erase was asked for: the device was set up again, refused", func(t *testing.T) {
		d := newDevice()
		d.InstalledAt = asked.Add(2 * time.Hour).Format(time.RFC3339)
		output, code := run(d)
		refused(t, d, output, code, "This Windows was installed (or upgraded) on "+asked.Add(2*time.Hour).Format("2006-01-02")+", after this erase was asked for")
		assert.Empty(t, d.Reagentc)

		// Installed the hour before the request: that is the Windows the request is about.
		d = newDevice()
		d.InstalledAt = asked.Add(-time.Hour).Format(time.RFC3339)
		output, code = run(d)
		require.Equal(t, 0, code, output)
		assert.NotEmpty(t, d.TaskCommand)
	})

	t.Run("Recovery Environment off: switched on first", func(t *testing.T) {
		d := newDevice()
		d.Recovery, d.RecoveryCanBeEnabled = false, true
		output, code := run(d)
		require.Equal(t, 0, code, output)
		assert.Contains(t, output, "recovery_environment: was off, switched on\n")
		assert.Equal(t, []string{"/info", "/enable", "/info"}, d.Reagentc)
		assert.NotEmpty(t, d.TaskCommand)
	})

	t.Run("Recovery Environment off and it cannot be switched on: refused, with Windows' reason", func(t *testing.T) {
		d := newDevice()
		d.Recovery = false
		output, code := run(d)
		refused(t, d, output, code, "The Windows Recovery Environment is off on this device and could not be switched on")
		assert.Contains(t, customScriptSummary(output, 1), "The Windows RE image was not found.")
	})

	t.Run("another built-in drive is locked or unreadable: refused", func(t *testing.T) {
		d := newDevice()
		d.Volumes = append(d.Volumes, customPSVolume{Letter: "D", DriveType: "Fixed", FileSystem: "Unknown", Bus: "SATA", Locked: true})
		output, code := run(d)
		refused(t, d, output, code, "Drive D: is locked by BitLocker")

		d = newDevice()
		d.Volumes = append(d.Volumes, customPSVolume{Letter: "E", DriveType: "Fixed", FileSystem: "", Bus: "SATA"})
		output, code = run(d)
		refused(t, d, output, code, "Drive E: cannot be read")
	})

	t.Run("the system drive is nearly full: refused, with how much is free", func(t *testing.T) {
		d := newDevice()
		d.FreeBytes = new(3*gb + gb/4) // 3.25 GB
		output, code := run(d)
		refused(t, d, output, code, "has only 3.2 GB free, and Windows needs room there to set itself up again")
		assert.Contains(t, customScriptSummary(output, 1), "Free up at least 10 GB and ask again.")
		assert.Regexp(t, `^Drive [A-Z]: has only `, customScriptSummary(output, 1), "the system drive, by its letter")

		// A little under what is asked for never reads as the amount that would do.
		d = newDevice()
		d.FreeBytes = new(10*gb - 20<<20)
		output, code = run(d)
		refused(t, d, output, code, "has only 9.9 GB free")

		// Nothing at all free.
		d = newDevice()
		d.FreeBytes = new(int64(0))
		output, code = run(d)
		refused(t, d, output, code, "has only 0 GB free")

		// Exactly enough.
		d = newDevice()
		d.FreeBytes = new(10 * gb)
		output, code = run(d)
		require.Equal(t, 0, code, output)
		assert.Contains(t, output, customEraseMarker)

		// Windows will not say how much is free: that is not a reason to refuse.
		d = newDevice()
		d.FreeBytes = nil
		output, code = run(d)
		require.Equal(t, 0, code, output)
		assert.Contains(t, output, customEraseMarker)
		assert.Equal(t, 1, d.FreeAsked)
	})

	t.Run("when it refuses, it has changed nothing: the Recovery Environment is only switched on once all else is fine", func(t *testing.T) {
		d := newDevice()
		d.Recovery, d.RecoveryCanBeEnabled = false, true
		d.FreeBytes = new(2 * gb)
		output, code := run(d)
		refused(t, d, output, code, "has only 2 GB free")
		assert.Empty(t, d.Reagentc)
		assert.False(t, d.Recovery)

		d = newDevice()
		d.Recovery, d.RecoveryCanBeEnabled = false, true
		d.Volumes = append(d.Volumes, customPSVolume{Letter: "D", DriveType: "Fixed", FileSystem: "NTFS", Bus: "SATA", Locked: true})
		output, code = run(d)
		refused(t, d, output, code, "Drive D: is locked by BitLocker")
		assert.Empty(t, d.Reagentc)
		assert.False(t, d.Recovery)

		d = newDevice()
		d.Recovery, d.RecoveryCanBeEnabled, d.Bridge = false, true, false
		output, code = run(d)
		refused(t, d, output, code, "does not offer its erase function")
		assert.Empty(t, d.Reagentc)
	})

	t.Run("drives that are only plugged in do not count, nor does a second drive that is fine", func(t *testing.T) {
		d := newDevice()
		d.Volumes = append(d.Volumes,
			customPSVolume{Letter: "F", DriveType: "Fixed", FileSystem: "Unknown", Bus: "USB", Locked: true},
			customPSVolume{Letter: "G", DriveType: "Removable", FileSystem: "", Bus: "USB"},
			customPSVolume{Letter: "D", DriveType: "Fixed", FileSystem: "NTFS", Bus: "SATA"})
		output, code := run(d)
		require.Equal(t, 0, code, output)
		assert.NotEmpty(t, d.TaskCommand)
	})

	t.Run("a Windows that does not offer its erase to a script: refused", func(t *testing.T) {
		d := newDevice()
		d.Bridge = false
		output, code := run(d)
		refused(t, d, output, code, "does not offer its erase function")
	})

	t.Run("the task cannot be set up: an error, and the device is not said to have accepted", func(t *testing.T) {
		d := newDevice()
		d.TaskFails = true
		output, code := run(d)
		assert.Equal(t, 1, code, output)
		assert.NotContains(t, output, customEraseMarker)
		assert.Contains(t, customScriptSummary(output, 1), "Access is denied.")
		assert.Contains(t, output, customEraseNotStartedMarker)
		assert.Nil(t, d.TaskNote)
		assert.Equal(t, []string{"note", "add", "note"}, d.TaskCalls)
	})

	t.Run("a stand-in that is only a variable is not used, and the script's own lock on test runs holds", func(t *testing.T) {
		d := newDevice()
		d.NoTaskStandIn = true
		output, code := run(d)
		assert.Equal(t, 1, code, output)
		assert.Contains(t, customScriptSummary(output, 1), "This is a test run: nothing is erased.")
		assert.NotContains(t, output, customEraseMarker)
		assert.False(t, strings.Contains(output, "accepted"))
		assert.Empty(t, d.TaskCommand, "the variable of the same name was not taken for the script's parameter")
		assert.Empty(t, d.TaskCalls)
	})
}

// The script's own call of reagentc.exe, with a stand-in program in its place: Windows
// PowerShell ends a script whose errors are set to stop it as soon as a program it runs
// writes to its error stream. The function must come back with the program's exit code
// and words all the same.
func TestCustomEraseScriptCallsReagentc(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found")
	}
	function := regexp.MustCompile(`(?s)\nfunction Invoke-Reagentc \{.*?\n\}\n`).FindString(customEraseDevicePS1)
	require.Contains(t, function, "& $ReagentcExe $Argument", "the function as the script has it")
	require.Contains(t, customEraseDevicePS1, "\n$ReagentcExe = Join-Path $env:SystemRoot 'System32\\reagentc.exe'\n", "on a device it is Windows' own, and nothing else")

	dir := customPSWindowsTempDir(t, powershell)
	standIn, script := filepath.Join(dir, "reagentc-stand-in.cmd"), filepath.Join(dir, "call.ps1")
	require.NoError(t, os.WriteFile(standIn, []byte("@echo off\r\necho REAGENTC.EXE: said on the error stream 1>&2\r\necho Windows RE status asked with %1\r\nexit /b 5\r\n"), 0o600))
	require.NoError(t, os.WriteFile(script, []byte("$ErrorActionPreference = 'Stop'\r\n$ReagentcProvider = $null\r\n$ReagentcExe = '"+
		customPSPath(t, standIn)+"'\r\n"+strings.ReplaceAll(function, "\n", "\r\n")+
		"$r = Invoke-Reagentc '/info'\r\nWrite-Output \"CODE=$($r.Code)\"\r\nWrite-Output \"TEXT=$($r.Text)\"\r\nWrite-Output \"AFTERWARDS=$ErrorActionPreference\"\r\n"), 0o600))
	out, err := exec.Command(powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", customPSPath(t, script)).CombinedOutput() //nolint:gosec // test only
	output := strings.ReplaceAll(string(out), "\r\n", "\n")
	require.NoError(t, err, output)
	assert.Contains(t, output, "CODE=5\n", "the program's exit code")
	assert.Contains(t, output, "REAGENTC.EXE: said on the error stream")
	assert.Contains(t, output, "Windows RE status asked with /info")
	assert.Contains(t, output, "AFTERWARDS=Stop", "errors stop the rest of the script as before")
}

// The script's own look at Windows' list of scheduled tasks, on the Windows the tests run
// on (it only reads): "there is no such task" is Windows' answer to exactly that question
// and to nothing else. An error of the same kind for another reason (a command that could
// not be loaded is reported in the same category) is "could not look", not "none".
func TestCustomEraseScriptLooksForItsTask(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found")
	}
	function := regexp.MustCompile(`(?s)\nfunction Get-EraseTaskNote \{.*?\n\}\n`).FindString(customEraseDevicePS1)
	require.Contains(t, function, "Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop", "the function as the script has it")

	dir := customPSWindowsTempDir(t, powershell)
	script := filepath.Join(dir, "look.ps1")
	lines := []string{
		"$ErrorActionPreference = 'Stop'",
		"Remove-Item Env:FLEET_CUSTOM_TEST_RUN -ErrorAction SilentlyContinue",
		"$EraseTaskProvider = $null",
		// A name no task has: nothing on this machine is looked at but its absence.
		"$TaskName = 'FleetCustomEraseNoSuchTask-" + hex.EncodeToString([]byte(t.Name()))[:16] + "'",
		strings.TrimSpace(function),
		"$note = Get-EraseTaskNote",
		`Write-Output "FIRST=$($null -eq $note)"`,
		"function Get-ScheduledTask { [CmdletBinding()] param([string]$TaskName) Write-Error -Message 'The command could not be loaded.' -Category ObjectNotFound -ErrorId 'SomethingElse' }",
		`try { $note = Get-EraseTaskNote; Write-Output "SECOND=none" } catch { Write-Output "SECOND=threw $($_.CategoryInfo.Category): $($_.Exception.Message)" }`,
		"function Get-ScheduledTask { [CmdletBinding()] param([string]$TaskName) [pscustomobject]@{ TaskName = $TaskName; Description = 'Fleet erase abc' } }",
		`Write-Output "THIRD=$(Get-EraseTaskNote)"`,
		"function Get-ScheduledTask { [CmdletBinding()] param([string]$TaskName) [pscustomobject]@{ TaskName = $TaskName; Description = $null } }",
		`$note = Get-EraseTaskNote; Write-Output "FOURTH=$($null -ne $note)/$note/"`,
	}
	require.NoError(t, os.WriteFile(script, []byte(strings.ReplaceAll(strings.Join(lines, "\n"), "\n", "\r\n")+"\r\n"), 0o600))
	out, err := exec.Command(powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", customPSPath(t, script)).CombinedOutput() //nolint:gosec // test only
	output := strings.ReplaceAll(string(out), "\r\n", "\n")
	require.NoError(t, err, output)
	assert.Contains(t, output, "FIRST=True\n", "Windows itself says there is no such task: none")
	assert.Contains(t, output, "SECOND=threw ObjectNotFound: The command could not be loaded.\n", "an error of the same category for another reason is not an answer")
	assert.Contains(t, output, "THIRD=Fleet erase abc\n", "a task's note")
	assert.Contains(t, output, "FOURTH=True//\n", "a task without a note is still a task")
}

// The script's own look at how much is free on the system drive, on the Windows the tests
// run on (it only reads): a number of bytes for a drive that is there, and nothing, not
// zero, for one Windows cannot tell about (zero would be taken for "full" and refuse).
func TestCustomEraseScriptReadsFreeSpace(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found")
	}
	function := regexp.MustCompile(`(?s)\nfunction Get-SystemDriveFreeBytes \{.*?\n\}\n`).FindString(customEraseDevicePS1)
	require.Contains(t, function, "[IO.DriveInfo]::new($env:SystemDrive)", "the function as the script has it")

	dir := customPSWindowsTempDir(t, powershell)
	script := filepath.Join(dir, "free.ps1")
	lines := []string{
		"$ErrorActionPreference = 'Stop'",
		"$FreeSpaceProvider = $null",
		strings.TrimSpace(function),
		"$free = Get-SystemDriveFreeBytes",
		`Write-Output "FIRST=$($null -ne $free)/$($free -gt 0)/$($free -lt 1PB)/$($free.GetType().Name)"`,
		`Write-Output "SAME=$([math]::Abs($free - (Get-PSDrive -Name $env:SystemDrive.TrimEnd(':')).Free) -lt 1GB)"`,
		// A drive letter with nothing behind it.
		"$letter = [char[]](90..68) | Where-Object { -not (Test-Path \"${_}:\\\") } | Select-Object -First 1",
		`$env:SystemDrive = "${letter}:"`,
		"$free = Get-SystemDriveFreeBytes",
		`Write-Output "SECOND=$($null -eq $free)"`,
		"$env:SystemDrive = ''",
		`Write-Output "THIRD=$($null -eq (Get-SystemDriveFreeBytes))"`,
	}
	require.NoError(t, os.WriteFile(script, []byte(strings.ReplaceAll(strings.Join(lines, "\n"), "\n", "\r\n")+"\r\n"), 0o600))
	out, err := exec.Command(powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", customPSPath(t, script)).CombinedOutput() //nolint:gosec // test only
	output := strings.ReplaceAll(string(out), "\r\n", "\n")
	require.NoError(t, err, output)
	assert.Contains(t, output, "FIRST=True/True/True/Int64\n", "a number of bytes for the system drive")
	assert.Contains(t, output, "SAME=True\n", "the same as Windows says elsewhere")
	assert.Contains(t, output, "SECOND=True\n", "a drive that is not there: not known, and not zero")
	assert.Contains(t, output, "THIRD=True\n", "no system drive named: not known")
}
