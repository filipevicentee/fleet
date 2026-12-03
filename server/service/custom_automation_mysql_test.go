package service

// CUSTOM: automation, notifications. The engine against a real MySQL with Fleet's schema:
// policy results are recorded through Fleet's own datastore method, scripts are queued in
// Fleet's own queue, and the test plays the devices and lets time pass by moving
// timestamps. Needs MYSQL_TEST=1 and `docker compose up -d mysql_test`; not Redis.

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/datastore/mysql/mysqltest"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// customAutomationTest adds what the engine tests need to the shared helpers.
type customAutomationTest struct {
	*customCoreTest
}

func (c *customAutomationTest) policy(name, platform string) *fleet.Policy {
	c.t.Helper()
	p, err := c.ds.NewGlobalPolicy(c.ctx, &c.admin.ID, fleet.PolicyPayload{Name: name, Query: "SELECT 1 -- " + name, Platform: platform})
	require.NoError(c.t, err)
	return p
}

// answer records the device's result for a policy the way a check-in does.
func (c *customAutomationTest) answer(h *fleet.Host, p *fleet.Policy, passes bool) {
	c.t.Helper()
	_, err := c.ds.RecordPolicyQueryExecutions(c.ctx, h, map[uint]*bool{p.ID: &passes}, time.Now(), false, nil)
	require.NoError(c.t, err)
}

func (c *customAutomationTest) set(who context.Context, p *fleet.Policy, a customSetPolicyAutomationRequest) error {
	c.t.Helper()
	a.ID = p.ID
	resp, err := customSetPolicyAutomationEndpoint(who, &a, nil)
	require.NoError(c.t, err)
	return resp.Error()
}

func (c *customAutomationTest) engine() {
	c.t.Helper()
	require.NoError(c.t, customAutomationRun(c.ctx))
}

// later lets the waiting time pass since the device's last script finished, and has the
// device report its policies again (unchanged) just now.
func (c *customAutomationTest) later(h *fleet.Host, d time.Duration) {
	c.t.Helper()
	c.exec(`UPDATE custom_script_runs SET finished_at = finished_at - INTERVAL ? SECOND WHERE host_id = ? AND finished_at IS NOT NULL`, int(d.Seconds()), h.ID)
	c.exec(`UPDATE hosts SET policy_updated_at = NOW() + INTERVAL 1 SECOND WHERE id = ?`, h.ID)
}

func (c *customAutomationTest) attempts(h *fleet.Host, p *fleet.Policy) int {
	c.t.Helper()
	var n sql.NullInt64
	err := c.db.GetContext(c.ctx, &n, `SELECT attempts_used FROM custom_policy_automation_state WHERE host_id = ? AND policy_id = ?`, h.ID, p.ID)
	if err == sql.ErrNoRows { //nolint:errorlint // sqlx returns it unwrapped
		return -1
	}
	require.NoError(c.t, err)
	return int(n.Int64)
}

func TestCustomAutomationMySQL(t *testing.T) {
	c := &customAutomationTest{newCustomCoreTest(t)}
	ctx, admin := c.ctx, c.as(c.admin)
	maintainer, observer := c.as(test.UserMaintainer), c.as(test.UserObserver)
	var forbidden *authz.Forbidden
	var invalid *fleet.InvalidArgumentError

	fixPS1, err := c.ds.NewScript(ctx, &fleet.Script{Name: "fix.ps1", ScriptContents: "Write-Output 'fixed'"})
	require.NoError(t, err)
	fixSH, err := c.ds.NewScript(ctx, &fleet.Script{Name: "fix.sh", ScriptContents: "echo fixed"})
	require.NoError(t, err)
	_, err = c.ds.NewScript(ctx, &fleet.Script{Name: "tool.py", ScriptContents: "print('x')"})
	require.NoError(t, err)
	winFix, macFix := customSavedScriptRef(fixPS1.ID), customSavedScriptRef(fixSH.ID)

	overview := func(who context.Context) customAutomationResponse {
		resp, err := customGetAutomationEndpoint(who, nil, nil)
		require.NoError(t, err)
		return resp.(customAutomationResponse)
	}

	// What can be chosen: the built-in BitLocker script and the saved scripts for Windows and macOS.
	ov := overview(observer)
	require.NoError(t, ov.Err, "whoever sees the policies sees what they do")
	assert.True(t, ov.Enabled)
	assert.Empty(t, ov.Policies)
	assert.Equal(t, []customScriptChoice{
		{Value: customScriptBitLocker, Name: customBuiltinScripts[customScriptBitLocker].Name, Platform: "windows", Builtin: true},
		{Value: winFix, Name: "fix.ps1", Platform: "windows"},
		{Value: macFix, Name: "fix.sh", Platform: "darwin"},
	}, ov.Scripts, "the confirm script is not something a policy runs, and Python scripts are left out")

	notifyPolicy, fixPolicy := c.policy("Key protectors are ours", "windows"), c.policy("BitLocker is on", "windows")
	script := customSetPolicyAutomationRequest{Action: customActionScript, ScriptWindows: winFix, Attempts: 2, WaitMinutes: 60, WhenExhausted: customExhaustedNotify}

	// Only those who manage policies change this, and only to something that makes sense.
	require.ErrorAs(t, c.set(observer, notifyPolicy, customSetPolicyAutomationRequest{Action: customActionNotify}), &forbidden)
	for name, bad := range map[string]customSetPolicyAutomationRequest{
		"unknown action":          {Action: "explode"},
		"script without a script": {Action: customActionScript, Attempts: 1, WaitMinutes: 60, WhenExhausted: customExhaustedNotify},
		"mac script for windows":  {Action: customActionScript, ScriptWindows: macFix, Attempts: 1, WaitMinutes: 60, WhenExhausted: customExhaustedNotify},
		"script that is not offered": {Action: customActionScript, ScriptWindows: customScriptBitLockerConfirm, Attempts: 1, WaitMinutes: 60,
			WhenExhausted: customExhaustedNotify},
		"deleted script":    {Action: customActionScript, ScriptWindows: "saved:99999", Attempts: 1, WaitMinutes: 60, WhenExhausted: customExhaustedNotify},
		"too many attempts": {Action: customActionScript, ScriptWindows: winFix, Attempts: 6, WaitMinutes: 60, WhenExhausted: customExhaustedNotify},
		"no attempts":       {Action: customActionScript, ScriptWindows: winFix, Attempts: 0, WaitMinutes: 60, WhenExhausted: customExhaustedNotify},
		"wait too short":    {Action: customActionScript, ScriptWindows: winFix, Attempts: 1, WaitMinutes: 1, WhenExhausted: customExhaustedNotify},
		"wait too long":     {Action: customActionScript, ScriptWindows: winFix, Attempts: 1, WaitMinutes: 8 * 24 * 60, WhenExhausted: customExhaustedNotify},
		"unknown ending":    {Action: customActionScript, ScriptWindows: winFix, Attempts: 1, WaitMinutes: 60, WhenExhausted: "shrug"},
	} {
		require.ErrorAs(t, c.set(admin, notifyPolicy, bad), &invalid, name)
	}
	require.ErrorAs(t, c.set(admin, &fleet.Policy{PolicyData: fleet.PolicyData{ID: 99999}}, customSetPolicyAutomationRequest{Action: customActionNotify}), &invalid)
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_policy_automations`))

	require.NoError(t, c.set(maintainer, notifyPolicy, customSetPolicyAutomationRequest{Action: customActionNotify}))
	require.NoError(t, c.set(admin, fixPolicy, script))
	ov = overview(admin)
	assert.Equal(t, customPolicyAutomation{
		PolicyID: notifyPolicy.ID, Action: customActionNotify, Attempts: 1, WaitMinutes: 60, WhenExhausted: customExhaustedNotify,
		PolicyName: "Key protectors are ours",
	}, ov.Policies[notifyPolicy.ID], "what 'notify' does not use is filled in")
	assert.Equal(t, uint(2), ov.Policies[fixPolicy.ID].Attempts)

	pc := c.newHost("pc", "windows", true)

	// --- Check and notify ---
	// No answer yet: nothing happens. A passing answer: nothing happens.
	c.engine()
	c.answer(pc, notifyPolicy, true)
	c.engine()
	assert.Zero(t, c.openCount())
	// The device fails: one entry, however often the engine looks.
	c.answer(pc, notifyPolicy, false)
	c.engine()
	c.engine()
	assert.Equal(t, []string{"pc|Key protectors are ours|"}, c.notifications(customNotifyPolicyFailed, true))
	assert.Empty(t, c.pending(pc), "a policy set to notify never runs anything")

	// Marked as done by hand: it is not opened again for the same failure...
	list := func(who context.Context, show string) customListNotificationsResponse {
		resp, err := customListNotificationsEndpoint(who, &customListNotificationsRequest{Show: show}, nil)
		require.NoError(t, err)
		return resp.(customListNotificationsResponse)
	}
	done := func(who context.Context, id uint64) error {
		resp, err := customDoneNotificationEndpoint(who, &customDoneNotificationRequest{ID: id}, nil)
		require.NoError(t, err)
		return resp.Error()
	}
	open := list(observer, "")
	require.NoError(t, open.Err)
	require.Len(t, open.Notifications, 1)
	assert.Equal(t, uint(1), open.OpenCount)
	entry := open.Notifications[0]
	assert.True(t, entry.Open)
	assert.True(t, entry.NeedsAttention)
	assert.True(t, entry.HostExists)
	assert.Equal(t, "pc", entry.HostName)
	require.ErrorAs(t, done(observer, entry.ID), &forbidden)
	assert.True(t, fleet.IsNotFound(done(admin, 99999)))
	require.NoError(t, done(maintainer, entry.ID))
	c.engine()
	assert.Zero(t, c.openCount())
	closed := list(admin, "closed")
	require.Len(t, closed.Notifications, 1)
	assert.Equal(t, test.UserMaintainer.Email, closed.Notifications[0].ClosedBy)
	require.ErrorAs(t, list(admin, "everything").Err, &invalid)
	// ...but a new failure, after the device passed, is news again, and closes by itself when it passes.
	c.answer(pc, notifyPolicy, true)
	c.engine()
	c.answer(pc, notifyPolicy, false)
	c.engine()
	assert.Equal(t, 1, c.openCount())
	c.answer(pc, notifyPolicy, true)
	c.engine()
	assert.Zero(t, c.openCount())
	assert.Equal(t, customNotifyClosedByResolved, list(admin, "closed").Notifications[0].ClosedBy)
	assert.Equal(t, -1, c.attempts(pc, notifyPolicy), "nothing is remembered about a failure that is over")

	// --- Run a script, then notify ---
	// The script only runs for a device that is online and reported recently.
	c.answer(pc, fixPolicy, false)
	c.online(pc, false)
	c.engine()
	assert.Empty(t, c.pending(pc), "an offline device is not sent anything")
	c.online(pc, true)
	c.exec(`UPDATE hosts SET policy_updated_at = NOW() - INTERVAL 2 DAY WHERE id = ?`, pc.ID)
	c.engine()
	assert.Empty(t, c.pending(pc), "an old answer is not acted on: the device reports first")
	c.exec(`UPDATE hosts SET policy_updated_at = NOW() WHERE id = ?`, pc.ID)
	c.engine()
	first := c.onePending(pc)
	require.NotNil(t, first.ScriptID)
	assert.Equal(t, fixPS1.ID, *first.ScriptID)
	assert.Nil(t, first.PolicyID, "queued as an ordinary script run, not through Fleet's own policy automation")
	assert.Nil(t, first.UserID)
	assert.Equal(t, 1, c.attempts(pc, fixPolicy))
	// While the script is under way nothing else is queued.
	c.engine()
	assert.Len(t, c.pending(pc), 1)

	// The script finishes: the device is asked to report again; nothing is judged yet.
	c.exec(`UPDATE hosts SET refetch_requested = 0 WHERE id = ?`, pc.ID)
	c.report(pc, first.ExecutionID, "fixed", 0)
	assert.Equal(t, 1, c.count(`SELECT refetch_requested FROM hosts WHERE id = ?`, pc.ID))
	c.engine()
	assert.Empty(t, c.pending(pc), "the waiting time is not over")
	// The device reports right after the script (still failing: the script needs time).
	// That report is not what it is judged on, however long ago the script ran.
	c.exec(`UPDATE hosts SET policy_updated_at = NOW(), refetch_requested = 0 WHERE id = ?`, pc.ID)
	c.exec(`UPDATE custom_script_runs SET finished_at = finished_at - INTERVAL 2 HOUR WHERE host_id = ?`, pc.ID)
	c.exec(`UPDATE hosts SET policy_updated_at = policy_updated_at - INTERVAL 119 MINUTE WHERE id = ?`, pc.ID)
	c.engine()
	assert.Empty(t, c.pending(pc), "an answer from before the end of the waiting time does not count")
	assert.Equal(t, 1, c.count(`SELECT refetch_requested FROM hosts WHERE id = ?`, pc.ID), "the device is asked to report now")
	c.exec(`UPDATE hosts SET refetch_requested = 0 WHERE id = ?`, pc.ID)
	c.engine()
	assert.Zero(t, c.count(`SELECT refetch_requested FROM hosts WHERE id = ?`, pc.ID), "asked once, not every minute")
	// It answers, still failing: the second and last attempt.
	c.later(pc, 0)
	c.engine()
	second := c.onePending(pc)
	assert.NotEqual(t, first.ExecutionID, second.ExecutionID)
	assert.Equal(t, 2, c.attempts(pc, fixPolicy))
	c.report(pc, second.ExecutionID, "fixed", 0)
	c.later(pc, 2*time.Hour)
	c.engine()
	c.engine()
	assert.Empty(t, c.pending(pc), "no third attempt")
	assert.Equal(t, []string{"pc|BitLocker is on|The script ran 2 times and the device still fails."},
		c.notifications(customNotifyFixDidNotHelp, true))
	assert.Empty(t, c.notifications(customNotifyPolicyFailed, true))
	// Raising the number of attempts lets it try again without starting over.
	more := script
	more.Attempts = 3
	require.NoError(t, c.set(admin, fixPolicy, more))
	c.engine()
	third := c.onePending(pc)
	assert.Equal(t, 3, c.attempts(pc, fixPolicy))
	assert.Len(t, c.notifications(customNotifyFixDidNotHelp, true), 1, "what is open stays open")
	// The device passes: the entry closes, and a later failure starts with all attempts.
	c.report(pc, third.ExecutionID, "fixed", 0)
	c.answer(pc, fixPolicy, true)
	c.engine()
	assert.Zero(t, c.openCount())
	assert.Equal(t, -1, c.attempts(pc, fixPolicy))

	// --- A script that fails ---
	c.answer(pc, fixPolicy, false)
	c.engine()
	failing := c.onePending(pc)
	c.report(pc, failing.ExecutionID, "something\r\nERROR: The TPM is not ready.\r\n", 1)
	assert.Equal(t, []string{"pc|BitLocker is on|The TPM is not ready."}, c.notifications(customNotifyScriptFailed, true),
		"IT hears at once, without the waiting time")
	c.later(pc, 2*time.Hour)
	c.engine()
	retry := c.onePending(pc)
	c.report(pc, retry.ExecutionID, "fixed", 0)
	assert.Empty(t, c.notifications(customNotifyScriptFailed, true), "a later run that works closes it")
	c.answer(pc, fixPolicy, true)
	c.engine()
	assert.Zero(t, c.openCount())

	// --- The run list and the activity feed ---
	resp, err := customListScriptRunsEndpoint(observer, &customListScriptRunsRequest{}, nil)
	require.NoError(t, err)
	runs := resp.(customListScriptRunsResponse).Runs
	require.Len(t, runs, 5)
	// The policy's own page lists only the runs that policy started.
	resp, err = customListScriptRunsEndpoint(observer, &customListScriptRunsRequest{PolicyID: fixPolicy.ID}, nil)
	require.NoError(t, err)
	ofPolicy := resp.(customListScriptRunsResponse).Runs
	require.Len(t, ofPolicy, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE policy_id = ?`, fixPolicy.ID))
	require.NotEmpty(t, ofPolicy)
	for _, r := range ofPolicy {
		require.NotNil(t, r.PolicyID)
		assert.Equal(t, fixPolicy.ID, *r.PolicyID)
	}
	resp, err = customListScriptRunsEndpoint(observer, &customListScriptRunsRequest{PolicyID: fixPolicy.ID + 1000}, nil)
	require.NoError(t, err)
	assert.Empty(t, resp.(customListScriptRunsResponse).Runs)
	assert.Equal(t, retry.ExecutionID, runs[0].ExecutionID, "newest first")
	assert.Equal(t, customRunByPolicy, runs[0].Source)
	assert.Equal(t, "fix.ps1", runs[0].ScriptName)
	assert.Equal(t, "BitLocker is on", runs[0].PolicyName)
	assert.True(t, runs[0].HostExists)
	require.NotNil(t, runs[1].ExitCode)
	assert.Equal(t, int64(1), *runs[1].ExitCode)
	assert.Equal(t, "The TPM is not ready.", runs[1].Summary)
	details := func(executionID, name string) *json.RawMessage {
		raw := json.RawMessage(`{"host_id":1,"script_execution_id":"` + executionID + `","script_name":"` + name + `"}`)
		return &raw
	}
	acts := []*activity_api.Activity{
		{Type: "ran_script", Details: details(retry.ExecutionID, "fix.ps1")},
		{Type: "ran_script", Details: details("someone-elses-run", "")},
		{Type: "edited_script", Details: details(retry.ExecutionID, "")},
		nil,
	}
	customOverlayScriptRuns(ctx, acts)
	assert.True(t, acts[0].FleetInitiated, "a run nobody clicked is shown as run by Fleet")
	assert.False(t, acts[1].FleetInitiated)
	assert.False(t, acts[2].FleetInitiated)

	// --- Several policies, one script ---
	also := c.policy("Recovery key is stored in Fleet", "windows")
	require.NoError(t, c.set(admin, also, script))
	c.answer(pc, fixPolicy, false)
	c.answer(pc, also, false)
	c.engine()
	shared := c.onePending(pc)
	assert.Equal(t, 1, c.attempts(pc, fixPolicy))
	assert.Equal(t, 1, c.attempts(pc, also))
	c.report(pc, shared.ExecutionID, "fixed", 0)
	c.answer(pc, fixPolicy, true)
	c.answer(pc, also, true)
	c.engine()

	// --- The built-in BitLocker script as a policy's fix ---
	require.NoError(t, c.set(admin, also, customSetPolicyAutomationRequest{
		Action: customActionScript, ScriptWindows: customScriptBitLocker, Attempts: 1, WaitMinutes: 24 * 60, WhenExhausted: customExhaustedNotify,
	}))
	c.answer(pc, also, false)
	c.engine()
	builtin := c.onePending(pc)
	want, err := customRenderBitLockerEscrow(false, customTestNonce(t, builtin.ScriptContents))
	require.NoError(t, err)
	assert.Equal(t, want, builtin.ScriptContents)
	acts = []*activity_api.Activity{{Type: "ran_script", Details: details(builtin.ExecutionID, "")}}
	customOverlayScriptRuns(ctx, acts)
	assert.Contains(t, string(*acts[0].Details), customBuiltinScripts[customScriptBitLocker].Name, "a built-in script gets its name in the activity feed")
	// The device sends its key, Fleet confirms, the policy passes: no notification at all.
	c.sendKey(pc, customTestKey1, customTestPwd1)
	confirm := c.onePending(pc)
	assert.Contains(t, confirm.ScriptContents, "$KeyId = '"+customTestKey1+"'")
	c.report(pc, confirm.ExecutionID, customTestConfirmOutput(customTestKey1), 0)
	c.answer(pc, also, true)
	c.engine()
	assert.Zero(t, c.openCount())
	// A key replaced with the button: until the device confirms it there are two recovery
	// passwords, so the policy fails. That must not send the script again; the
	// confirmation that is on its way is the fix.
	replaced, err := customRunRecoveryKeyScriptEndpoint(admin, &customRunRecoveryKeyScriptRequest{ID: pc.ID, Replace: true}, nil)
	require.NoError(t, err)
	require.NoError(t, replaced.Error())
	c.sendKey(pc, customTestKey2, customTestPwd2)
	onItsWay := c.onePending(pc)
	assert.Contains(t, onItsWay.ScriptContents, "$KeyId = '"+customTestKey2+"'")
	c.answer(pc, also, false)
	c.engine()
	c.engine()
	assert.Equal(t, onItsWay.ExecutionID, c.onePending(pc).ExecutionID)
	assert.Equal(t, 1, c.attempts(pc, also))
	c.report(pc, onItsWay.ExecutionID, customTestConfirmOutput(customTestKey2), 0)
	c.answer(pc, also, true)
	c.engine()
	assert.Zero(t, c.openCount())

	// Without the escrow key the server cannot build the script: IT is told why.
	customRecoveryKeys.key = nil
	c.answer(pc, also, false)
	c.engine()
	assert.Empty(t, c.pending(pc))
	require.Len(t, c.notifications(customNotifyPolicyFailed, true), 1)
	assert.Contains(t, c.notifications(customNotifyPolicyFailed, true)[0], "The fix could not be started: This Fleet server has no escrow key")
	customRecoveryKeys.key = c.key
	c.answer(pc, also, true)
	c.engine()

	// --- Devices the script cannot run on ---
	noScripts := c.newHost("no-scripts", "windows", true)
	require.NoError(t, c.ds.SetOrUpdateHostOrbitInfo(ctx, noScripts.ID, "1.61.0", sql.NullString{}, sql.NullBool{Bool: false, Valid: true}))
	c.answer(noScripts, fixPolicy, false)
	c.engine()
	c.engine()
	assert.Empty(t, c.pending(noScripts))
	require.Len(t, c.notifications(customNotifyPolicyFailed, true), 1)
	assert.Contains(t, c.notifications(customNotifyPolicyFailed, true)[0], "no-scripts|BitLocker is on|The fix could not be started: Scripts are turned off")
	// Once the script can run there, it does, and "could not be started" is closed: if the
	// fix then does not help, that must be reported, not hidden behind the old entry.
	require.NoError(t, c.ds.SetOrUpdateHostOrbitInfo(ctx, noScripts.ID, "1.61.0", sql.NullString{}, sql.NullBool{Bool: true, Valid: true}))
	c.engine()
	started := c.onePending(noScripts)
	assert.Empty(t, c.notifications(customNotifyPolicyFailed, true))
	c.report(noScripts, started.ExecutionID, "fixed", 0)
	c.later(noScripts, 2*time.Hour)
	c.engine()
	second2 := c.onePending(noScripts)
	// Canceled in Fleet by someone: taken as "not on this device". No further attempt
	// (one would be left), and nothing to report.
	_, err = c.ds.CancelHostUpcomingActivity(ctx, noScripts.ID, second2.ExecutionID)
	require.NoError(t, err)
	c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 10 MINUTE WHERE host_id = ?`, noScripts.ID)
	require.NoError(t, customScriptRunsCatchUp(ctx))
	c.later(noScripts, 2*time.Hour)
	c.engine()
	c.engine()
	assert.Empty(t, c.pending(noScripts))
	assert.Equal(t, 2, c.attempts(noScripts, fixPolicy))
	assert.Zero(t, c.openCount())
	// To have something open for the device again further down:
	require.NoError(t, c.ds.SetOrUpdateHostOrbitInfo(ctx, noScripts.ID, "1.61.0", sql.NullString{}, sql.NullBool{Bool: false, Valid: true}))
	c.answer(noScripts, also, false)
	c.engine()
	require.Len(t, c.notifications(customNotifyPolicyFailed, true), 1)

	// A policy for Macs and PCs with a script for Windows only: Macs are reported, not fixed.
	both := c.policy("Screen lock", "darwin,windows")
	require.NoError(t, c.set(admin, both, script))
	mac := c.newHost("mac", "darwin", true)
	c.answer(mac, both, false)
	c.engine()
	assert.Empty(t, c.pending(mac))
	assert.Contains(t, c.notifications(customNotifyPolicyFailed, true), "mac|Screen lock|")
	// With a script for macOS chosen as well, the Mac gets that one.
	withMac := script
	withMac.ScriptMacOS = macFix
	require.NoError(t, c.set(admin, both, withMac))
	assert.NotContains(t, c.notifications(customNotifyPolicyFailed, true), "mac|Screen lock|", "a changed plan starts afresh")
	c.engine()
	macRun := c.onePending(mac)
	require.NotNil(t, macRun.ScriptID)
	assert.Equal(t, fixSH.ID, *macRun.ScriptID)

	// --- Switches ---
	switchAll := func(who context.Context, on bool) error {
		resp, err := customSetAutomationEnabledEndpoint(who, &customSetAutomationEnabledRequest{Enabled: on}, nil)
		require.NoError(t, err)
		return resp.Error()
	}
	require.ErrorAs(t, switchAll(observer, false), &forbidden)
	require.NoError(t, switchAll(admin, false))
	assert.False(t, overview(observer).Enabled)
	quiet := c.newHost("quiet", "windows", true)
	c.answer(quiet, fixPolicy, false)
	c.answer(quiet, notifyPolicy, false)
	c.engine()
	assert.Empty(t, c.pending(quiet), "no script runs while automation is off")
	assert.Contains(t, c.notifications(customNotifyPolicyFailed, true), "quiet|Key protectors are ours|", "notifications still come")
	require.NoError(t, switchAll(admin, true))
	paused := script
	paused.Paused = true
	require.NoError(t, c.set(admin, fixPolicy, paused))
	c.engine()
	assert.Empty(t, c.pending(quiet), "a paused policy does nothing")
	require.NoError(t, c.set(admin, fixPolicy, script))
	c.engine()
	assert.Len(t, c.pending(quiet), 1)

	// --- Back to "check only": everything about the policy is closed and forgotten ---
	require.NoError(t, c.set(admin, notifyPolicy, customSetPolicyAutomationRequest{Action: customActionCheck}))
	assert.NotContains(t, c.notifications(customNotifyPolicyFailed, true), "quiet|Key protectors are ours|")
	c.engine()
	assert.NotContains(t, c.notifications(customNotifyPolicyFailed, true), "quiet|Key protectors are ours|")

	// --- A deleted device or policy leaves nothing open ---
	require.Positive(t, c.openCount())
	require.NoError(t, c.ds.DeleteHost(ctx, noScripts.ID))
	_, err = c.ds.DeleteGlobalPolicies(ctx, []uint{both.ID, fixPolicy.ID, also.ID})
	require.NoError(t, err)
	c.engine()
	assert.Zero(t, c.openCount())
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_policy_automation_state`))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_policy_automations`), "only the policy that still exists")
	gone := list(admin, "all")
	require.NoError(t, gone.Err)
	for _, n := range gone.Notifications {
		if n.HostID == noScripts.ID {
			assert.False(t, n.HostExists)
			assert.Equal(t, "no-scripts", n.HostName, "a deleted device keeps the name it had")
		}
	}
}

func TestCustomAutomationSideJobsMySQL(t *testing.T) {
	c := &customAutomationTest{newCustomCoreTest(t)}
	ctx, admin := c.ctx, c.as(c.admin)

	// --- New devices ---
	existing := c.newHost("existing", "windows", true)
	require.NoError(t, customNotifyNewDevices(ctx))
	assert.Empty(t, c.notifications(customNotifyNewDevice, false), "the devices that were there when the feature started are not news")
	ready, young := c.newHost("pc-12", "windows", true), c.newHost("too-young", "darwin", true)
	c.exec(`UPDATE hosts SET created_at = NOW() - INTERVAL 5 MINUTE WHERE id = ?`, ready.ID)
	require.NoError(t, customNotifyNewDevices(ctx))
	require.NoError(t, customNotifyNewDevices(ctx))
	assert.Equal(t, []string{"pc-12||No group"}, c.notifications(customNotifyNewDevice, false),
		"announced once, and a device that enrolled seconds ago waits until it has reported its name")
	c.exec(`UPDATE hosts SET created_at = NOW() - INTERVAL 5 MINUTE WHERE id = ?`, young.ID)
	require.NoError(t, customNotifyNewDevices(ctx))
	assert.Len(t, c.notifications(customNotifyNewDevice, false), 2)
	assert.Zero(t, c.openCount(), "a record to read: nothing to close")
	resp, err := customListNotificationsEndpoint(admin, &customListNotificationsRequest{Show: "info"}, nil)
	require.NoError(t, err)
	info := resp.(customListNotificationsResponse).Notifications
	require.Len(t, info, 2)
	assert.False(t, info[0].NeedsAttention)
	doneResp, err := customDoneNotificationEndpoint(admin, &customDoneNotificationRequest{ID: info[0].ID}, nil)
	require.NoError(t, err)
	require.Error(t, doneResp.Error(), "there is nothing to mark as done on a record")

	// --- Checks that are not answering ---
	watched, unwatched := c.policy("BitLocker is on", "windows"), c.policy("Check only", "")
	require.NoError(t, c.set(admin, watched, customSetPolicyAutomationRequest{Action: customActionNotify}))
	c.answer(existing, watched, true)
	c.answer(existing, unwatched, true)
	// `ready` is online and has no answer for the watched policy; `young` is a Mac, the policy is for Windows.
	require.NoError(t, customAutomationNoAnswer(ctx))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_policy_no_answer`))
	assert.Empty(t, c.notifications(customNotifyNoAnswer, true), "not before a day has passed")
	c.exec(`UPDATE custom_policy_no_answer SET since = NOW(6) - INTERVAL 25 HOUR`)
	c.online(ready, false)
	require.NoError(t, customAutomationNoAnswer(ctx))
	assert.Empty(t, c.notifications(customNotifyNoAnswer, true), "an offline device is not blamed for not answering")
	c.online(ready, true)
	require.NoError(t, customAutomationNoAnswer(ctx))
	require.NoError(t, customAutomationNoAnswer(ctx))
	assert.Equal(t, []string{"pc-12|BitLocker is on|"}, c.notifications(customNotifyNoAnswer, true))
	// It answers (failing is an answer too): closed and forgotten.
	c.answer(ready, watched, false)
	require.NoError(t, customAutomationNoAnswer(ctx))
	assert.Empty(t, c.notifications(customNotifyNoAnswer, true))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_policy_no_answer`))

	// --- Results we were not told about, and canceled runs ---
	fix, err := c.ds.NewScript(ctx, &fleet.Script{Name: "fix.ps1", ScriptContents: "Write-Output 'fixed'"})
	require.NoError(t, err)
	host, err := c.ds.Host(ctx, existing.ID)
	require.NoError(t, err)
	missed, err := customQueueScript(ctx, customScriptJob{Host: host, Script: customSavedScriptRef(fix.ID), Source: customRunByPolicy})
	require.NoError(t, err)
	c.save(existing, missed.ExecutionID, "ERROR: went wrong", 3)
	require.NoError(t, customScriptRunsCatchUp(ctx))
	assert.Empty(t, c.notifications(customNotifyScriptFailed, true), "a run gets a little time before anyone goes looking")
	c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 10 MINUTE`)
	require.NoError(t, customScriptRunsCatchUp(ctx))
	require.NoError(t, customScriptRunsCatchUp(ctx))
	assert.Equal(t, []string{"existing||went wrong"}, c.notifications(customNotifyScriptFailed, true), "found and handled once")

	// The server stopped between noting a result and following it up (here: storing the
	// key that came with it). The next pass finishes the job.
	job, err := customBitLockerEscrowJob(host, false)
	require.NoError(t, err)
	job.Source = customRunBySystem
	interrupted, err := customQueueScript(ctx, job)
	require.NoError(t, err)
	c.save(existing, interrupted.ExecutionID, customTestEscrowOutputFor(t, c.key, customTestKey1, customTestKey1, customTestPwd1, interrupted.Nonce), 0)
	c.exec(`UPDATE custom_script_runs SET finished_at = NOW(6), exit_code = 0 WHERE id = ?`, interrupted.ID)
	require.NoError(t, customScriptRunsCatchUp(ctx))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_recovery_key_store`), "left alone for a moment: the hook may still be at it")
	c.exec(`UPDATE custom_script_runs SET finished_at = finished_at - INTERVAL 5 MINUTE WHERE id = ?`, interrupted.ID)
	require.NoError(t, customScriptRunsCatchUp(ctx))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_recovery_key_store WHERE host_id = ?`, existing.ID))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE id = ? AND handled_at IS NOT NULL`, interrupted.ID))
	confirmRuns := c.pending(existing)
	require.Len(t, confirmRuns, 1)
	c.report(existing, confirmRuns[0].ExecutionID, customTestConfirmOutput(customTestKey1), 0)
	require.NoError(t, customScriptRunsCatchUp(ctx))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE handled_at IS NULL`), "nothing is left to look after")

	canceled, err := customQueueScript(ctx, customScriptJob{Host: host, Script: customSavedScriptRef(fix.ID), Source: customRunByPolicy})
	require.NoError(t, err)
	_, err = customQueueScript(ctx, customScriptJob{Host: host, Script: customSavedScriptRef(fix.ID), Source: customRunByPolicy})
	var cannot customScriptCannotRun
	require.ErrorAs(t, err, &cannot, "Fleet does not queue a saved script twice on a device")
	_, err = c.ds.CancelHostUpcomingActivity(ctx, existing.ID, canceled.ExecutionID)
	require.NoError(t, err)
	c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 10 MINUTE`)
	require.NoError(t, customScriptRunsCatchUp(ctx))
	run, err := customScriptRunByID(ctx, canceled.ID)
	require.NoError(t, err)
	require.NotNil(t, run.FinishedAt)
	assert.Nil(t, run.ExitCode)
	assert.Equal(t, "Canceled before it ran.", run.Summary)
}

// InitCustomCore itself: tables, the switch that lets the endpoints work, the overlay.
func TestCustomCoreInitMySQL(t *testing.T) {
	ds, dbConns := mysqltest.CreateNamedMySQLDSWithConns(t, t.Name())
	oldCore, oldReady, oldOverlay, oldKeys := customCore, customCoreReady.Load(), activity_api.CustomActivityOverlay, customRecoveryKeys
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel() // stops the background loop before the state it uses is put back
		time.Sleep(50 * time.Millisecond)
		customCore, activity_api.CustomActivityOverlay, customRecoveryKeys = oldCore, oldOverlay, oldKeys
		customCoreReady.Store(oldReady)
	})
	customCoreReady.Store(false)
	activity_api.CustomActivityOverlay = nil
	customRecoveryKeys.key = newCustomTestEscrowKey(t)

	InitCustomCore(ctx, ds, dbConns, customTestLogger())
	require.True(t, customCoreReady.Load(), "the tables are there before the server takes requests")
	require.NotNil(t, activity_api.CustomActivityOverlay)
	var tables []string
	require.NoError(t, dbConns.Primary.SelectContext(t.Context(), &tables, `SHOW TABLES LIKE 'custom\_%'`))
	for _, table := range []string{
		"custom_settings", "custom_notifications", "custom_script_runs", "custom_recovery_key_store",
		"custom_recovery_key_views", "custom_policy_automations", "custom_policy_automation_state", "custom_policy_no_answer",
	} {
		assert.Contains(t, tables, table)
	}
	// The one-time import runs in the background, so that it cannot hold up the start.
	require.Eventually(t, func() bool {
		imported, err := customSetting(t.Context(), customRecoveryKeysImported)
		return err == nil && imported != ""
	}, 10*time.Second, 50*time.Millisecond, "the one-time import ran after startup")

	// The hook hands a result over and returns at once; the follow-up happens behind it.
	c := &customCoreTest{t: t, ctx: t.Context(), ds: ds, db: dbConns.Primary, key: customRecoveryKeys.key}
	pc := c.newHost("pc", "windows", true)
	host, err := ds.Host(t.Context(), pc.ID)
	require.NoError(t, err)
	job, err := customBitLockerEscrowJob(host, false)
	require.NoError(t, err)
	job.Source = customRunBySystem
	run, err := customQueueScript(t.Context(), job)
	require.NoError(t, err)
	require.False(t, customScriptResultsInline)
	c.report(pc, run.ExecutionID, customTestEscrowOutputFor(t, c.key, customTestKey1, customTestKey1, customTestPwd1, run.Nonce), 0)
	require.Eventually(t, func() bool {
		return c.count(`SELECT COUNT(*) FROM custom_recovery_key_store WHERE host_id = ?`, pc.ID) == 1 &&
			c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE host_id = ? AND handled_at IS NOT NULL`, pc.ID) == 1
	}, 10*time.Second, 50*time.Millisecond, "the key is stored and the run is marked as followed up")
	// One pass of the loop's steps on an empty server must simply work.
	customCoreTick(t.Context(), customNoAnswerEveryTicks)
}
