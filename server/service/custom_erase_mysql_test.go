package service

// CUSTOM: erase. The way of an erase against a real database: asked for by an admin,
// withdrawn or picked up by the device, and what Fleet can tell afterwards. The device's
// part is played by the test (the script itself is run in custom_erase_test.go).

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const customTestEraseAccepted = customEraseMarker + "\r\nrecovery_environment: on\r\nstarts_at: 2026-12-03T12:00:00Z\r\n" +
	"erase: accepted. This device erases itself in about a minute and will not report again.\r\n"

// customTestEraseRefused is what the script answers when it has made sure that it left no
// erase set to start.
func customTestEraseRefused(reason string) string {
	return "ERROR: " + reason + "\r\n" + customEraseNotStartedMarker + "\r\n"
}

func TestCustomEraseMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	admin, maintainer, observer := c.as(c.admin), c.as(test.UserMaintainer), c.as(test.UserObserver)
	var denied *fleet.PermissionError
	var conflict *fleet.ConflictError

	status := func(who context.Context, h *fleet.Host) customEraseStatusResponse {
		resp, err := customGetEraseStatusEndpoint(who, &customEraseRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		return resp.(customEraseStatusResponse)
	}
	erase := func(who context.Context, h *fleet.Host, confirm string) customEraseStatusResponse {
		resp, err := customEraseHostEndpoint(who, &customEraseHostRequest{ID: h.ID, Confirm: confirm}, nil)
		require.NoError(t, err)
		return resp.(customEraseStatusResponse)
	}
	cancel := func(who context.Context, h *fleet.Host) customEraseStatusResponse {
		resp, err := customCancelEraseEndpoint(who, &customEraseRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		return resp.(customEraseStatusResponse)
	}
	// fetch plays the device asking Fleet for a script, the way GetHostScript does: Fleet
	// looks it up, and our hook gets what Fleet found.
	fetch := func(h *fleet.Host, executionID string) (*fleet.HostScriptResult, error) {
		script, err := c.ds.GetHostScriptExecutionResult(c.ctx, executionID)
		return customOnScriptFetch(c.ctx, h.ID, script, err)
	}
	fetched := func(h *fleet.Host) int {
		return c.count(`SELECT COUNT(*) FROM custom_erases WHERE host_id = ? AND fetched_at IS NOT NULL`, h.ID)
	}

	pc := c.newHost("pc-1", "windows", true)
	// IT gave the device a name of its own: that is the name to type. (The table belongs to
	// the display names feature, which these tests do not start.)
	c.exec(`CREATE TABLE IF NOT EXISTS custom_host_names (
  host_id    INT UNSIGNED NOT NULL,
  name       VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`)
	c.exec(`INSERT INTO custom_host_names (host_id, name) VALUES (?, 'PC-1 Reception')`, pc.ID)
	wasReady := fleet.CustomHostNamesReady.Load()
	fleet.CustomHostNamesReady.Store(true)
	t.Cleanup(func() { fleet.CustomHostNamesReady.Store(wasReady) })

	// --- Who may do what ---

	st := status(observer, pc)
	require.NoError(t, st.Err, "whoever sees the device sees whether an erase is on its way")
	assert.True(t, st.Supported)
	assert.False(t, st.CanErase)
	assert.Equal(t, "PC-1 Reception", st.Name)
	assert.Equal(t, "SN-PC-1", st.Serial, "two devices of one name are told apart by this")
	assert.Nil(t, st.Latest)
	assert.False(t, status(maintainer, pc).CanErase)
	assert.True(t, status(admin, pc).CanErase)

	require.ErrorAs(t, erase(observer, pc, "PC-1 Reception").Err, &denied)
	require.ErrorAs(t, erase(maintainer, pc, "PC-1 Reception").Err, &denied, "maintainers run scripts, but only admins erase")
	require.ErrorAs(t, cancel(maintainer, pc).Err, &denied)
	assert.Empty(t, c.pending(pc))

	// --- The name has to be typed ---

	for _, typed := range []string{"", "pc-1", "PC-1", "pc-1 reception", "PC-1 Reception!"} {
		require.ErrorContains(t, erase(admin, pc, typed).Err, "Type the device's name exactly", "%q", typed)
	}
	mac := c.newHost("mac-1", "darwin", true)
	assert.False(t, status(admin, mac).Supported)
	require.ErrorContains(t, erase(admin, mac, "mac-1").Err, "only available for Windows")
	noAgent := c.newHost("pc-no-agent", "windows", false)
	require.ErrorContains(t, erase(admin, noAgent, "pc-no-agent").Err, fleet.RunScriptDisabledErrMsg)
	assert.Empty(t, c.pending(pc))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_erases`), "a request that could not be made leaves no record")
	assert.Empty(t, c.notifications(customNotifyEraseRequested, false))

	// --- Asked for, and withdrawn before the device picked it up ---

	st = erase(admin, pc, " PC-1 Reception ")
	require.NoError(t, st.Err)
	require.NotNil(t, st.Latest)
	assert.Equal(t, customErasePending, st.Latest.Status)
	assert.True(t, st.Latest.CanWithdraw)
	assert.Nil(t, st.Latest.PickedUpAt)
	assert.Equal(t, c.admin.Email, st.Latest.RequestedBy)
	queued := c.onePending(pc)
	// Its own copy of the script: this request's reference and time are in it, and the
	// fingerprint of the agent enrolment it is for.
	var request struct {
		Nonce       string    `db:"nonce"`
		RequestedAt time.Time `db:"requested_at"`
		AgentKey    string    `db:"agent_key_sha256"`
	}
	require.NoError(t, c.db.GetContext(c.ctx, &request, `SELECT nonce, requested_at, agent_key_sha256 FROM custom_erases WHERE host_id = ?`, pc.ID))
	assert.Equal(t, customRenderErase(request.Nonce, request.RequestedAt, request.AgentKey), queued.ScriptContents)
	assert.Contains(t, queued.ScriptContents, "$RequestId = '"+request.Nonce+"'")
	enrolled, err := c.ds.Host(c.ctx, pc.ID)
	require.NoError(t, err)
	require.NotEmpty(t, customEnrollmentFingerprint(enrolled))
	assert.Equal(t, customEnrollmentFingerprint(enrolled), request.AgentKey)
	assert.Contains(t, queued.ScriptContents, "$AgentKeyHash = '"+request.AgentKey+"'")
	for _, placeholder := range []string{customEraseRequestIDPlaceholder, customEraseRequestedAtPlaceholder, customEraseAgentKeyPlaceholder} {
		assert.NotContains(t, queued.ScriptContents, placeholder)
	}
	assert.WithinDuration(t, time.Now(), request.RequestedAt, time.Minute)
	require.NotNil(t, queued.UserID)
	assert.Equal(t, c.admin.ID, *queued.UserID)
	assert.Equal(t, []string{"PC-1 Reception||"}, c.notifications(customNotifyEraseRequested, false))
	assert.Equal(t, customErasePending, status(observer, pc).Latest.Status)
	require.ErrorAs(t, erase(admin, pc, "PC-1 Reception").Err, &conflict, "one at a time")

	st = cancel(admin, pc)
	require.NoError(t, st.Err)
	assert.Equal(t, customEraseCanceled, st.Latest.Status)
	assert.Contains(t, st.Latest.Detail, "Nothing was erased")
	assert.Equal(t, c.admin.Email, st.Latest.CanceledBy)
	assert.Empty(t, c.pending(pc), "taken out of the device's queue")
	require.ErrorAs(t, cancel(admin, pc).Err, &conflict, "nothing left to withdraw")
	// "Nothing was erased" has to hold. A device that asks for the script now is told there
	// is none (that is Fleet's doing); and even a hand-over that was already under way when
	// the erase was withdrawn (Fleet had looked the script up a moment before) stops at us.
	_, err = fetch(pc, queued.ExecutionID)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	_, err = customOnScriptFetch(c.ctx, pc.ID, queued, nil)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	assert.Zero(t, fetched(pc))

	// --- Picked up by the device: from that moment it cannot be withdrawn ---

	require.NoError(t, erase(admin, pc, "PC-1 Reception").Err)
	second := c.onePending(pc)
	handed, err := fetch(pc, second.ExecutionID)
	require.NoError(t, err)
	assert.Equal(t, second.ScriptContents, handed.ScriptContents)
	st = status(admin, pc)
	assert.Equal(t, customErasePending, st.Latest.Status)
	require.NotNil(t, st.Latest.PickedUpAt)
	assert.False(t, st.Latest.CanWithdraw)
	assert.Contains(t, st.Latest.Detail, "has picked the erase up")
	firstPickUp := *st.Latest.PickedUpAt
	st = cancel(admin, pc)
	require.ErrorAs(t, st.Err, &conflict)
	require.ErrorContains(t, st.Err, "Too late: the device has already picked the erase up")
	require.Len(t, c.pending(pc), 1, "and nothing was taken from the device's queue behind its back")
	// The device asking again is the same pick-up, not a new one.
	_, err = fetch(pc, second.ExecutionID)
	require.NoError(t, err)
	assert.Equal(t, firstPickUp, *status(admin, pc).Latest.PickedUpAt)

	// The device refuses: IT is told, also if nobody is watching.
	c.report(pc, second.ExecutionID, customTestEraseRefused(
		"The Windows Recovery Environment is off on this device and could not be switched on, so Windows cannot erase it. Nothing was changed."), 1)
	st = status(admin, pc)
	assert.Equal(t, customEraseFailed, st.Latest.Status)
	assert.Contains(t, st.Latest.Detail, "Recovery Environment is off")
	assert.NotContains(t, st.Latest.Detail, customEraseNotStartedMarker)
	require.Len(t, c.notifications(customNotifyEraseFailed, true), 1)
	assert.Contains(t, c.notifications(customNotifyEraseFailed, true)[0], "PC-1 Reception||The Windows Recovery Environment is off")
	assert.Equal(t, 1, c.openCount(), "it needs attention")

	// --- Other scripts are none of the hook's business ---

	other, err := c.ds.NewHostScriptExecutionRequest(c.ctx, &fleet.HostScriptRequestPayload{HostID: pc.ID, ScriptContents: "Write-Output 'hello'"})
	require.NoError(t, err)
	handed, err = fetch(pc, other.ExecutionID)
	require.NoError(t, err)
	assert.Equal(t, "Write-Output 'hello'", handed.ScriptContents)
	c.report(pc, other.ExecutionID, "hello", 0)
	// A copy of the erase script that someone put into Fleet by hand is no request of ours
	// (and refuses to run on the device): it passes, and nothing is recorded.
	byHand, err := c.ds.NewHostScriptExecutionRequest(c.ctx, &fleet.HostScriptRequestPayload{HostID: pc.ID, ScriptContents: customEraseDevicePS1})
	require.NoError(t, err)
	_, err = fetch(pc, byHand.ExecutionID)
	require.NoError(t, err)
	c.report(pc, byHand.ExecutionID, "ERROR: This script is run by Fleet, not by hand. Nothing was changed.", 1)
	assert.Equal(t, 1, fetched(pc))
	// What Fleet did not find stays not found, and another device's script stays Fleet's to refuse.
	_, err = customOnScriptFetch(c.ctx, pc.ID, nil, sql.ErrNoRows)
	require.ErrorIs(t, err, sql.ErrNoRows)
	handed, err = customOnScriptFetch(c.ctx, mac.ID, second, nil)
	require.NoError(t, err)
	assert.Same(t, second, handed)

	// --- The device accepts ---

	require.NoError(t, erase(admin, pc, "PC-1 Reception").Err)
	assert.Zero(t, c.openCount(), "asking again settles the earlier refusal: what happens now is told afresh")
	accepted := c.onePending(pc)
	_, err = fetch(pc, accepted.ExecutionID)
	require.NoError(t, err)
	c.report(pc, accepted.ExecutionID, customTestEraseAccepted, 0)
	st = status(admin, pc)
	assert.Equal(t, customEraseAccepted, st.Latest.Status)
	require.NotNil(t, st.Latest.AcceptedAt)
	assert.Empty(t, st.Latest.Detail)
	assert.Empty(t, st.Latest.Outcome)
	// The moment Fleet got the answer, not the moment we came to look at it.
	assert.Equal(t, 1, c.count(`
SELECT COUNT(*) FROM custom_erases e JOIN host_script_results hsr ON hsr.execution_id = ?
WHERE e.host_id = ? AND e.accepted_at = hsr.updated_at`, accepted.ExecutionID, pc.ID))
	assert.Empty(t, c.notifications(customNotifyEraseFailed, true))
	assert.Len(t, c.notifications(customNotifyEraseStarted, false), 1)
	assert.Zero(t, c.openCount())
	require.ErrorAs(t, cancel(admin, pc).Err, &conflict, "too late to withdraw")
	// The same result looked at again: nothing doubles.
	var runID uint64
	require.NoError(t, c.db.GetContext(c.ctx, &runID, `SELECT id FROM custom_script_runs WHERE execution_id = ?`, accepted.ExecutionID))
	again, err := customScriptRunByID(c.ctx, runID)
	require.NoError(t, err)
	require.NoError(t, customScriptRunHandle(c.ctx, again, customTestEraseAccepted))
	assert.Len(t, c.notifications(customNotifyEraseStarted, false), 1)

	// --- Afterwards: silence is the normal case ---

	require.NoError(t, customErasesSweep(c.ctx))
	assert.Empty(t, status(admin, pc).Latest.Outcome)
	c.online(pc, false)
	// (The devices of this test were all enrolled a moment ago; in what follows, time is
	// moved by moving the erase back, so their enrolment has to lie further back still.)
	c.exec(`UPDATE hosts SET last_enrolled_at = NOW() - INTERVAL 30 DAY`)
	c.exec(`UPDATE custom_erases SET accepted_at = accepted_at - INTERVAL 1 HOUR`)
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Empty(t, status(admin, pc).Latest.Outcome, "a device that is gone is a device that is being erased")
	assert.Zero(t, c.openCount())

	// Seen once, long after it accepted: it may have slept through the minute and be
	// erasing itself only now. Not a verdict yet.
	c.online(pc, true)
	require.NoError(t, customErasesSweep(c.ctx))
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Empty(t, status(admin, pc).Latest.Outcome)
	assert.Zero(t, c.openCount())
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_erases WHERE host_id = ? AND seen_again_at IS NOT NULL`, pc.ID))
	// It goes on reporting twenty minutes after that: it was not erased, and IT must know.
	c.exec(`UPDATE custom_erases SET seen_again_at = seen_again_at - INTERVAL 30 MINUTE WHERE host_id = ?`, pc.ID)
	require.NoError(t, customErasesSweep(c.ctx))
	st = status(admin, pc)
	assert.Equal(t, customEraseAccepted, st.Latest.Status)
	assert.Equal(t, customEraseStillThere, st.Latest.Outcome)
	require.Len(t, c.notifications(customNotifyEraseFailed, true), 1)
	assert.Contains(t, c.notifications(customNotifyEraseFailed, true)[0], "is reporting to Fleet again with the same agent as before")
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Len(t, c.notifications(customNotifyEraseFailed, false), 2, "told once")
	// Should it then turn up freshly enrolled after all, that puts the verdict right.
	c.enrollAfresh(pc)
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Equal(t, customEraseReturned, status(admin, pc).Latest.Outcome)
	assert.Zero(t, c.openCount())

	// --- A device that was erased and set up again is the same record, and counted as back ---

	back := c.newHost("pc-2", "windows", true)
	c.exec(`UPDATE hosts SET last_enrolled_at = NOW() - INTERVAL 30 DAY WHERE id = ?`, back.ID)
	require.NoError(t, erase(admin, back, "pc-2").Err)
	c.report(back, c.onePending(back).ExecutionID, customTestEraseAccepted, 0)
	assert.Equal(t, 1, fetched(back), "a device that answers has picked it up, whether we saw that or not")
	c.exec(`UPDATE custom_erases SET accepted_at = accepted_at - INTERVAL 1 DAY WHERE host_id = ?`, back.ID)
	c.enrollAfresh(back) // the agent is installed again: the device enrolls afresh
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM hosts WHERE hostname = 'pc-2'`), "still one record")
	require.NoError(t, customErasesSweep(c.ctx))
	st = status(admin, back)
	assert.Equal(t, customEraseAccepted, st.Latest.Status, "the fresh enrolment does not touch an erase that was accepted")
	assert.Equal(t, customEraseReturned, st.Latest.Outcome)
	assert.Zero(t, c.openCount(), "and that is no reason for a notification")
	require.NoError(t, erase(admin, back, "pc-2").Err, "it can be erased again")
}

// What must never happen: an erase that Fleet shows as off, or that nobody remembers,
// reaching a device.
func TestCustomEraseNeverBehindOnesBackMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	admin := c.as(c.admin)
	var conflict *fleet.ConflictError
	status := func(h *fleet.Host) *customErase {
		resp, err := customGetEraseStatusEndpoint(admin, &customEraseRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
		return resp.(customEraseStatusResponse).Latest
	}
	erase := func(h *fleet.Host) *fleet.HostScriptResult {
		resp, err := customEraseHostEndpoint(admin, &customEraseHostRequest{ID: h.ID, Confirm: h.Hostname}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
		return c.onePending(h)
	}
	fetch := func(h *fleet.Host, executionID string) error {
		script, err := c.ds.GetHostScriptExecutionResult(c.ctx, executionID)
		_, err = customOnScriptFetch(c.ctx, h.ID, script, err)
		return err
	}
	newPC := func(name string) *fleet.Host {
		h := c.newHost(name, "windows", true)
		c.exec(`UPDATE hosts SET last_enrolled_at = NOW() - INTERVAL 30 DAY WHERE id = ?`, h.ID)
		return h
	}
	closeCanceledRuns := func() {
		c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 1 HOUR WHERE finished_at IS NULL`)
		require.NoError(t, customScriptRunsCatchUp(c.ctx))
	}

	// --- Canceled in Fleet's own activity list after the device had it ---
	// Fleet lets a maintainer do that, and cannot know that it comes too late.

	pc := newPC("pc-1")
	script := erase(pc)
	require.NoError(t, fetch(pc, script.ExecutionID))
	_, err := c.ds.CancelHostUpcomingActivity(c.ctx, pc.ID, script.ExecutionID)
	require.NoError(t, err)
	closeCanceledRuns()
	st := status(pc)
	assert.Equal(t, customEraseUnclear, st.Status, "not withdrawn: the device has it, and may have run it")
	assert.Contains(t, st.Detail, "had picked the erase up when it was canceled in Fleet's activity list")
	assert.Contains(t, st.Detail, "It may be erasing itself")
	assert.NotContains(t, st.Detail, "Nothing was erased")
	assert.False(t, st.CanWithdraw)
	require.ErrorAs(t, func() error {
		resp, err := customCancelEraseEndpoint(admin, &customEraseRequest{ID: pc.ID}, nil)
		require.NoError(t, err)
		return resp.Error()
	}(), &conflict, "there is nothing left to withdraw")
	// The device answers: it accepted. That answer counts, canceled or not.
	saved := c.save(pc, script.ExecutionID, customTestEraseAccepted, 0)
	require.True(t, saved.Canceled, "Fleet keeps the answer, and says the run was canceled")
	customOnScriptResult(c.ctx, saved)
	st = status(pc)
	assert.Equal(t, customEraseAccepted, st.Status)
	assert.Contains(t, st.Detail, "the device already had it")
	require.Len(t, c.notifications(customNotifyEraseNotStopped, true), 1)
	assert.Contains(t, c.notifications(customNotifyEraseNotStopped, true)[0], "is erasing itself")
	assert.Empty(t, c.notifications(customNotifyEraseStarted, false))
	customOnScriptResult(c.ctx, saved)
	assert.Len(t, c.notifications(customNotifyEraseNotStopped, false), 1, "told once")

	// The same, with the server down at the moment the answer came: found by the sweep.
	pc2 := newPC("pc-2")
	script = erase(pc2)
	require.NoError(t, fetch(pc2, script.ExecutionID))
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, pc2.ID, script.ExecutionID)
	require.NoError(t, err)
	closeCanceledRuns()
	c.save(pc2, script.ExecutionID, customTestEraseAccepted, 0)
	assert.Equal(t, customEraseUnclear, status(pc2).Status)
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Equal(t, customEraseAccepted, status(pc2).Status)
	assert.Len(t, c.notifications(customNotifyEraseNotStopped, true), 2)

	// And when the device, canceled like that, answers that it did not start: no alarm.
	pc3 := newPC("pc-3")
	script = erase(pc3)
	require.NoError(t, fetch(pc3, script.ExecutionID))
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, pc3.ID, script.ExecutionID)
	require.NoError(t, err)
	customOnScriptResult(c.ctx, c.save(pc3, script.ExecutionID, customTestEraseRefused("Drive D: is locked by BitLocker. Unlock it or take it out first. Nothing was changed."), 1))
	st = status(pc3)
	assert.Equal(t, customEraseFailed, st.Status)
	assert.Contains(t, st.Detail, "Drive D: is locked")
	assert.Len(t, c.notifications(customNotifyEraseNotStopped, false), 2)
	// An answer to any other canceled script of ours is still not looked at.
	full, err := c.ds.Host(c.ctx, pc3.ID)
	require.NoError(t, err)
	key, err := customQueueScript(c.ctx, customScriptJob{Host: full, Script: customScriptBitLocker, Contents: "x", Nonce: "n", Source: customRunByUser, User: c.admin})
	require.NoError(t, err)
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, pc3.ID, key.ExecutionID)
	require.NoError(t, err)
	customOnScriptResult(c.ctx, c.save(pc3, key.ExecutionID, "whatever", 0))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE execution_id = ? AND exit_code IS NULL`, key.ExecutionID))

	// --- Still waiting when its device enrolls afresh: the device was set up again ---

	pc4 := newPC("pc-4")
	erase(pc4)
	c.online(pc4, false) // it was off, for weeks; then someone reinstalled it
	test.SetOrbitEnrollment(t, pc4, c.ds)
	customGroupsOnEnroll(c.ctx, pc4.ID, "") // what both of Fleet's enrolment paths call
	assert.Empty(t, c.pending(pc4), "the fresh Windows never gets the old erase")
	st = status(pc4)
	assert.Equal(t, customEraseCanceled, st.Status)
	assert.Equal(t, customEraseClosedByEnrollment, st.CanceledBy)
	assert.Contains(t, st.Detail, "enrolled afresh")
	found := false
	for _, n := range c.notifications(customNotifyEraseFailed, true) {
		found = found || strings.HasPrefix(n, "pc-4||An erase was still waiting for this device when it enrolled afresh")
	}
	assert.True(t, found, "IT is told, and can ask again")
	script = erase(pc4)
	assert.NotNil(t, script, "and asking again works")

	// It had picked the erase up and never answered (the erase began before the agent
	// could report); then it comes back freshly enrolled. Closed, without claiming either way.
	pc5 := newPC("pc-5")
	script = erase(pc5)
	require.NoError(t, fetch(pc5, script.ExecutionID))
	test.SetOrbitEnrollment(t, pc5, c.ds)
	customGroupsOnEnroll(c.ctx, pc5.ID, "")
	st = status(pc5)
	assert.Equal(t, customEraseCanceled, st.Status)
	assert.Contains(t, st.Detail, "Most likely it was erased")
	assert.NotContains(t, st.Detail, "Nothing was erased")
	assert.Empty(t, c.pending(pc5))
	require.Len(t, c.notifications(customNotifyEraseUnconfirmed, false), 1)
	assert.Contains(t, c.notifications(customNotifyEraseUnconfirmed, false)[0], "pc-5||This device had picked an erase up and never answered")
	assert.Empty(t, c.notifications(customNotifyEraseUnconfirmed, true), "a record, not something to do")

	// --- Two admins at once: one request ---

	pc6 := newPC("pc-6")
	unlock, err := customEraseLock(c.ctx, pc6.ID)
	require.NoError(t, err)
	wait := customEraseLockWait
	customEraseLockWait = 0
	resp, err := customEraseHostEndpoint(admin, &customEraseHostRequest{ID: pc6.ID, Confirm: "pc-6"}, nil)
	customEraseLockWait = wait
	require.NoError(t, err)
	require.ErrorAs(t, resp.Error(), &conflict)
	require.ErrorContains(t, resp.Error(), "Someone else is asking")
	assert.Empty(t, c.pending(pc6))
	unlock()
	erase(pc6)

	// --- A withdrawn erase that stayed in the device's queue is taken out later ---

	c.exec(`UPDATE custom_erases SET canceled_at = NOW(6), canceled_by = 'it@example.com' WHERE host_id = ? AND canceled_at IS NULL`, pc6.ID)
	left := c.onePending(pc6)
	_, err = customOnScriptFetch(c.ctx, pc6.ID, left, nil)
	require.True(t, fleet.IsNotFound(err), "in the meantime it is not handed over")
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Empty(t, c.pending(pc6))
	assert.Contains(t, status(pc6).Detail, "Nothing was erased")
}

// What must hold when something was cut off or missed: the server stopped between queueing
// an erase and writing its script run down, our code was not running when the device
// asked, nobody told us that the device enrolled afresh.
func TestCustomEraseCutOffMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	admin := c.as(c.admin)
	var conflict *fleet.ConflictError
	status := func(h *fleet.Host) *customErase {
		resp, err := customGetEraseStatusEndpoint(admin, &customEraseRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
		return resp.(customEraseStatusResponse).Latest
	}
	ask := func(h *fleet.Host) error {
		resp, err := customEraseHostEndpoint(admin, &customEraseHostRequest{ID: h.ID, Confirm: h.Hostname}, nil)
		require.NoError(t, err)
		return resp.Error()
	}
	erase := func(h *fleet.Host) *fleet.HostScriptResult {
		require.NoError(t, ask(h))
		return c.onePending(h)
	}
	withdraw := func(h *fleet.Host) error {
		resp, err := customCancelEraseEndpoint(admin, &customEraseRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		return resp.Error()
	}
	fetch := func(h *fleet.Host, executionID string) error {
		script, err := c.ds.GetHostScriptExecutionResult(c.ctx, executionID)
		_, err = customOnScriptFetch(c.ctx, h.ID, script, err)
		return err
	}
	newPC := func(name string) *fleet.Host {
		h := c.newHost(name, "windows", true)
		c.exec(`UPDATE hosts SET last_enrolled_at = NOW() - INTERVAL 30 DAY WHERE id = ?`, h.ID)
		return h
	}
	// cutOff asks for an erase and then loses the record of its script run, as if the
	// server had stopped right after putting the script in the device's queue.
	cutOff := func(h *fleet.Host) *fleet.HostScriptResult {
		script := erase(h)
		c.exec(`DELETE FROM custom_script_runs WHERE execution_id = ?`, script.ExecutionID)
		return script
	}
	runs := func(script *fleet.HostScriptResult) int {
		return c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE execution_id = ? AND script = ?`, script.ExecutionID, customScriptEraseDevice)
	}
	pickedUp := func(h *fleet.Host) int {
		return c.count(`SELECT COUNT(*) FROM custom_erases WHERE host_id = ? AND fetched_at IS NOT NULL`, h.ID)
	}
	closeCanceledRuns := func() {
		c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 1 HOUR WHERE finished_at IS NULL`)
		require.NoError(t, customScriptRunsCatchUp(c.ctx))
	}

	// --- No record of the script run: the erase is still on its way, and is shown as that ---

	pc := newPC("pc-1")
	script := cutOff(pc)
	c.exec(`UPDATE custom_erases SET requested_at = requested_at - INTERVAL 1 HOUR WHERE host_id = ?`, pc.ID)
	st := status(pc)
	assert.Equal(t, customErasePending, st.Status, "the script is in the device's queue: nothing may say it came to nothing")
	assert.Empty(t, st.Detail)
	assert.True(t, st.CanWithdraw)
	require.ErrorAs(t, ask(pc), &conflict, "and no second erase is queued beside it")
	require.Len(t, c.pending(pc), 1)

	// While the request is still being made (it holds the device's lock until the run is on
	// record), the device is told to ask again, and nothing is made up.
	unlock, err := customEraseLock(c.ctx, pc.ID)
	require.NoError(t, err)
	err = fetch(pc, script.ExecutionID)
	require.Error(t, err)
	assert.False(t, fleet.IsNotFound(err), "not 'there is no such script': the device asks again")
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Zero(t, runs(script))
	assert.Zero(t, pickedUp(pc))
	assert.Equal(t, customErasePending, status(pc).Status)
	unlock()

	// The request was cut off: the device asks, the record is made up, and from then on it
	// is an erase like any other.
	require.NoError(t, fetch(pc, script.ExecutionID))
	assert.Equal(t, 1, runs(script))
	st = status(pc)
	assert.Equal(t, customErasePending, st.Status)
	require.NotNil(t, st.PickedUpAt)
	assert.False(t, st.CanWithdraw)
	require.ErrorContains(t, withdraw(pc), "Too late")
	c.report(pc, script.ExecutionID, customTestEraseAccepted, 0)
	assert.Equal(t, customEraseAccepted, status(pc).Status, "its answer is not nobody's")
	assert.Len(t, c.notifications(customNotifyEraseStarted, false), 1)

	// The same, noticed by the sweep before the device asks.
	pc2 := newPC("pc-2")
	script = cutOff(pc2)
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Equal(t, 1, runs(script))
	st = status(pc2)
	assert.Equal(t, customErasePending, st.Status)
	assert.True(t, st.CanWithdraw)
	require.NoError(t, withdraw(pc2))
	assert.Contains(t, status(pc2).Detail, "Nothing was erased")
	assert.Empty(t, c.pending(pc2))
	require.True(t, fleet.IsNotFound(fetch(pc2, script.ExecutionID)))

	// Withdrawn while the record is missing: the script is found in the device's queue by
	// its text, and taken out.
	pc3 := newPC("pc-3")
	script = cutOff(pc3)
	require.NoError(t, withdraw(pc3))
	st = status(pc3)
	assert.Equal(t, customEraseCanceled, st.Status)
	assert.Contains(t, st.Detail, "Nothing was erased")
	assert.Empty(t, c.pending(pc3))
	_, err = customOnScriptFetch(c.ctx, pc3.ID, script, nil)
	require.True(t, fleet.IsNotFound(err), "and a hand-over that was under way stops at us")
	// ... or by the sweep, where that did not work at the time.
	pc4 := newPC("pc-4")
	script = cutOff(pc4)
	c.exec(`UPDATE custom_erases SET canceled_at = NOW(6), canceled_by = 'it@example.com' WHERE host_id = ?`, pc4.ID)
	require.Len(t, c.pending(pc4), 1)
	_, err = customOnScriptFetch(c.ctx, pc4.ID, script, nil)
	require.True(t, fleet.IsNotFound(err))
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Empty(t, c.pending(pc4))
	assert.Zero(t, runs(script))

	// --- The script never reached the device's queue at all ---

	pc5 := newPC("pc-5")
	c.exec(`INSERT INTO custom_erases (host_id, host_name, nonce, agent_key_sha256, user_id, user_email) VALUES (?, 'pc-5', ?, ?, ?, ?)`,
		pc5.ID, strings.Repeat("5", 32), strings.Repeat("0", 64), c.admin.ID, c.admin.Email)
	require.NoError(t, customErasesSweep(c.ctx))
	st = status(pc5)
	assert.Equal(t, customErasePending, st.Status, "for a while it may still turn up")
	assert.True(t, st.CanWithdraw)
	c.exec(`UPDATE custom_erases SET requested_at = requested_at - INTERVAL 1 HOUR WHERE host_id = ?`, pc5.ID)
	require.NoError(t, customErasesSweep(c.ctx))
	st = status(pc5)
	assert.Equal(t, customEraseFailed, st.Status)
	assert.Equal(t, customEraseNotQueued, st.CanceledBy, "said only once the withdrawal is on record")
	assert.Contains(t, st.Detail, "could not be put in the device's queue. Nothing was erased")
	found := false
	for _, n := range c.notifications(customNotifyEraseFailed, true) {
		found = found || strings.HasPrefix(n, "pc-5||The request to erase this device never reached the device's queue")
	}
	assert.True(t, found, "whoever asked may never have been told")
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Len(t, c.notifications(customNotifyEraseFailed, false), 1, "told once")
	erase(pc5)

	// --- Canceled in Fleet's own activity list before the device picked it up ---

	pc6 := newPC("pc-6")
	script = erase(pc6)
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, pc6.ID, script.ExecutionID)
	require.NoError(t, err)
	require.True(t, fleet.IsNotFound(fetch(pc6, script.ExecutionID)), "Fleet does not hand out what was canceled")
	closeCanceledRuns()
	require.NoError(t, customErasesSweep(c.ctx))
	st = status(pc6)
	assert.Equal(t, customEraseCanceled, st.Status)
	assert.Equal(t, customEraseCanceledInFleet, st.CanceledBy, "a withdrawal on record, like every other")
	assert.Contains(t, st.Detail, "Canceled in Fleet before the device picked it up. Nothing was erased")
	_, err = customOnScriptFetch(c.ctx, pc6.ID, script, nil)
	require.True(t, fleet.IsNotFound(err))
	// Should an answer to it arrive all the same (the device got the script while a Fleet
	// without our hook was running), it counts, and is shown for what it is.
	c.save(pc6, script.ExecutionID, customTestEraseAccepted, 0)
	require.NoError(t, customErasesSweep(c.ctx))
	st = status(pc6)
	assert.Equal(t, customEraseAccepted, st.Status)
	assert.Contains(t, st.Detail, "the device already had it")
	assert.Len(t, c.notifications(customNotifyEraseNotStopped, true), 1)

	// --- Our code is not running: no erase is handed out, everything else is ---

	pc7 := newPC("pc-7")
	script = erase(pc7)
	customCoreReady.Store(false)
	err = fetch(pc7, script.ExecutionID)
	hello := &fleet.HostScriptResult{HostID: pc7.ID, ExecutionID: "another-script", ScriptContents: "Write-Output 'hello'"}
	handed, helloErr := customOnScriptFetch(c.ctx, pc7.ID, hello, nil)
	customCoreReady.Store(true)
	require.ErrorContains(t, err, "erases are not handed out")
	assert.False(t, fleet.IsNotFound(err), "the device asks again later")
	require.NoError(t, helloErr)
	assert.Same(t, hello, handed)
	assert.Zero(t, pickedUp(pc7))
	require.NoError(t, fetch(pc7, script.ExecutionID))
	assert.Equal(t, 1, pickedUp(pc7))

	// --- The agent enrolled afresh and nobody told us: the erase still does not go out ---

	pc8 := newPC("pc-8")
	script = erase(pc8)
	test.SetOrbitEnrollment(t, pc8, c.ds) // a new agent key; the enrolment hook is not called
	_, err = customOnScriptFetch(c.ctx, pc8.ID, script, nil)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	st = status(pc8)
	assert.Equal(t, customEraseCanceled, st.Status)
	assert.Equal(t, customEraseClosedByEnrollment, st.CanceledBy)
	assert.Contains(t, st.Detail, "enrolled afresh")
	assert.Zero(t, pickedUp(pc8))
	assert.Empty(t, c.pending(pc8))
	found = false
	for _, n := range c.notifications(customNotifyEraseFailed, true) {
		found = found || strings.HasPrefix(n, "pc-8||An erase was still waiting for this device when it enrolled afresh")
	}
	assert.True(t, found)

	// --- An enrolment that leaves the agent's key as it was is not a device set up again ---
	// (osquery asking for a new key of its own goes through the same hook.)

	pc9 := newPC("pc-9")
	script = erase(pc9)
	customGroupsOnEnroll(c.ctx, pc9.ID, "")
	st = status(pc9)
	assert.Equal(t, customErasePending, st.Status)
	assert.True(t, st.CanWithdraw)
	require.Len(t, c.pending(pc9), 1)

	// --- A copy of a request's script, queued by hand ---
	// On the device of the request it is not handed out (one erase, one script); on any
	// other device it is Fleet's to hand out, and refuses to run there (another agent key).

	copied := &fleet.HostScriptResult{HostID: pc9.ID, ExecutionID: "copied-by-hand", ScriptContents: script.ScriptContents}
	_, err = customOnScriptFetch(c.ctx, pc9.ID, copied, nil)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	assert.Zero(t, pickedUp(pc9))
	elsewhere := &fleet.HostScriptResult{HostID: pc7.ID, ExecutionID: "copied-by-hand-2", ScriptContents: script.ScriptContents}
	handed, err = customOnScriptFetch(c.ctx, pc7.ID, elsewhere, nil)
	require.NoError(t, err)
	assert.Same(t, elsewhere, handed)
	assert.Zero(t, pickedUp(pc9))
	require.NoError(t, fetch(pc9, script.ExecutionID), "the request's own script still goes out")
	assert.Equal(t, 1, pickedUp(pc9))
	// The copy was also taken out of the device's queue: the agent does not go on to the
	// scripts behind one it cannot fetch.
	pc10 := newPC("pc-10")
	script = erase(pc10)
	inQueue, err := c.ds.NewHostScriptExecutionRequest(c.ctx, &fleet.HostScriptRequestPayload{HostID: pc10.ID, ScriptContents: script.ScriptContents})
	require.NoError(t, err)
	require.Len(t, c.pending(pc10), 2)
	_, err = customOnScriptFetch(c.ctx, pc10.ID, &fleet.HostScriptResult{HostID: pc10.ID, ExecutionID: inQueue.ExecutionID, ScriptContents: script.ScriptContents}, nil)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	require.Len(t, c.pending(pc10), 1)
	assert.Equal(t, script.ExecutionID, c.onePending(pc10).ExecutionID, "the request's own script is the one that stays")
}

// The device's answer is only what the device said. An answer that says neither "the erase
// is set to start" nor "it is certain that none is" is not taken for either.
func TestCustomEraseAnswersMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	admin := c.as(c.admin)
	status := func(h *fleet.Host) *customErase {
		resp, err := customGetEraseStatusEndpoint(admin, &customEraseRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
		return resp.(customEraseStatusResponse).Latest
	}
	ask := func(h *fleet.Host) error {
		resp, err := customEraseHostEndpoint(admin, &customEraseHostRequest{ID: h.ID, Confirm: h.Hostname}, nil)
		require.NoError(t, err)
		return resp.Error()
	}
	erase := func(h *fleet.Host) *fleet.HostScriptResult {
		require.NoError(t, ask(h))
		return c.onePending(h)
	}
	fetch := func(h *fleet.Host, executionID string) error {
		script, err := c.ds.GetHostScriptExecutionResult(c.ctx, executionID)
		_, err = customOnScriptFetch(c.ctx, h.ID, script, err)
		return err
	}
	newPC := func(name string) *fleet.Host {
		h := c.newHost(name, "windows", true)
		c.exec(`UPDATE hosts SET last_enrolled_at = NOW() - INTERVAL 30 DAY WHERE id = ?`, h.ID)
		return h
	}
	told := func(kind, hostName string, openOnly bool) int {
		n := 0
		for _, entry := range c.notifications(kind, openOnly) {
			if strings.HasPrefix(entry, hostName+"||") {
				n++
			}
		}
		return n
	}

	// --- Stopped half-way: the agent ended the script at its time limit ---

	pc := newPC("pc-1")
	script := erase(pc)
	require.NoError(t, fetch(pc, script.ExecutionID))
	c.report(pc, script.ExecutionID, "", -1)
	require.True(t, fleet.IsNotFound(fetch(pc, script.ExecutionID)), "an answered erase is not handed out again (Fleet itself would)")
	st := status(pc)
	assert.Equal(t, customEraseUnclear, st.Status, "not 'did not go through': the task may have been set up")
	assert.Contains(t, st.Detail, "did not say whether the erase was started")
	assert.Contains(t, st.Detail, "It may be erasing itself")
	assert.NotContains(t, st.Detail, "Nothing was")
	assert.False(t, st.CanWithdraw)
	assert.Zero(t, told(customNotifyEraseFailed, "pc-1", false))
	require.Equal(t, 1, told(customNotifyEraseUnclear, "pc-1", true), "it needs to be looked at")
	assert.Equal(t, 1, c.openCount())
	// Asking again is allowed. It does not settle that entry: the device may still erase
	// itself by the first request before the second reaches it.
	script = erase(pc)
	assert.Equal(t, 1, told(customNotifyEraseUnclear, "pc-1", true), "still in front of IT")
	require.NoError(t, fetch(pc, script.ExecutionID))

	// The script ended well and said nothing we know: the same. The entry is now about
	// this answer.
	c.report(pc, script.ExecutionID, "Hello from some other script\r\n", 0)
	st = status(pc)
	assert.Equal(t, customEraseUnclear, st.Status)
	assert.Contains(t, st.Detail, "What it answered: Hello from some other script")
	unclear := c.notifications(customNotifyEraseUnclear, true)
	require.Len(t, unclear, 1)
	assert.Contains(t, unclear[0], "What it answered: Hello from some other script")
	assert.Equal(t, 2, told(customNotifyEraseUnclear, "pc-1", false), "the older one gave way to it")

	// An error without the script's own "not started": the same. (That is what the script
	// answers when it could not make sure that no task was left behind.)
	script = erase(pc)
	require.NoError(t, fetch(pc, script.ExecutionID))
	c.report(pc, script.ExecutionID, "ERROR: The erase could not be set up, and it could not be made sure that no task that starts an erase is left on this device. "+
		"The device may still erase itself: look at it. (Access is denied.)\r\n", 1)
	st = status(pc)
	assert.Equal(t, customEraseUnclear, st.Status)
	assert.Contains(t, st.Detail, "The device may still erase itself: look at it.")

	// --- "Not started" in the script's own words, or a script that never ran: did not go through ---

	script = erase(pc)
	require.NoError(t, fetch(pc, script.ExecutionID))
	assert.Equal(t, 1, told(customNotifyEraseUnclear, "pc-1", true))
	// The script found the task an earlier request had left, and took it away before refusing.
	c.report(pc, script.ExecutionID, customEraseOlderCalledOffLine+"\r\n"+
		customTestEraseRefused("Drive D: is locked by BitLocker. Unlock it or take it out first. Nothing was changed."), 1)
	st = status(pc)
	assert.Equal(t, customEraseFailed, st.Status)
	assert.Contains(t, st.Detail, "Drive D: is locked")
	failed := c.notifications(customNotifyEraseFailed, true)
	require.Len(t, failed, 1)
	assert.Contains(t, failed[0], "Drive D: is locked")
	assert.Contains(t, failed[0], "An erase that an earlier request had set to start on this device was called off.")
	assert.Zero(t, told(customNotifyEraseUnclear, "pc-1", true), "settled by the device's own 'nothing is set to start'")

	pc2 := newPC("pc-2")
	script = erase(pc2)
	c.report(pc2, script.ExecutionID, "Scripts are disabled", fleet.ExitCodeScriptsDisabled)
	st = status(pc2)
	assert.Equal(t, customEraseFailed, st.Status, "the agent did not run it at all")
	assert.Equal(t, 1, told(customNotifyEraseFailed, "pc-2", true))

	// A script that never ran has not looked at the device: it settles nothing about an
	// earlier request. The device saying that it is erasing itself does.
	pc6 := newPC("pc-6")
	script = erase(pc6)
	require.NoError(t, fetch(pc6, script.ExecutionID))
	c.report(pc6, script.ExecutionID, "", -1)
	require.Equal(t, 1, told(customNotifyEraseUnclear, "pc-6", true))
	script = erase(pc6)
	c.report(pc6, script.ExecutionID, "Scripts are disabled", fleet.ExitCodeScriptsDisabled)
	assert.Equal(t, customEraseFailed, status(pc6).Status)
	assert.Equal(t, 1, told(customNotifyEraseUnclear, "pc-6", true), "the first request's task may still be there")
	assert.Equal(t, 1, told(customNotifyEraseFailed, "pc-6", true))
	script = erase(pc6)
	assert.Zero(t, told(customNotifyEraseFailed, "pc-6", true), "asking again settles what certainly did not go through")
	assert.Equal(t, 1, told(customNotifyEraseUnclear, "pc-6", true))
	require.NoError(t, fetch(pc6, script.ExecutionID))
	c.report(pc6, script.ExecutionID, customTestEraseAccepted, 0)
	assert.Equal(t, customEraseAccepted, status(pc6).Status)
	assert.Zero(t, told(customNotifyEraseUnclear, "pc-6", true), "it is erasing itself: nothing is unclear any more")

	// Both lines in one answer cannot come from the script; "started" is not thrown away.
	pc3 := newPC("pc-3")
	script = erase(pc3)
	c.report(pc3, script.ExecutionID, customTestEraseAccepted+customEraseNotStartedMarker+"\r\n", 1)
	assert.Equal(t, customEraseUnclear, status(pc3).Status)

	// --- Telling IT survives a database failure half-way ---
	// The acceptance was written down, the rest was not; then the answer is looked at again.

	pc4 := newPC("pc-4")
	script = erase(pc4)
	require.NoError(t, fetch(pc4, script.ExecutionID))
	_, err := c.ds.CancelHostUpcomingActivity(c.ctx, pc4.ID, script.ExecutionID)
	require.NoError(t, err)
	saved := c.save(pc4, script.ExecutionID, customTestEraseAccepted, 0)
	require.True(t, saved.Canceled)
	c.exec(`UPDATE custom_erases SET accepted_at = NOW(6) WHERE host_id = ?`, pc4.ID)
	customOnScriptResult(c.ctx, saved)
	st = status(pc4)
	assert.Equal(t, customEraseAccepted, st.Status)
	assert.Contains(t, st.Detail, "the device already had it")
	assert.Equal(t, 1, told(customNotifyEraseNotStopped, "pc-4", true), "the alert is not lost")
	customOnScriptResult(c.ctx, saved)
	require.NoError(t, customScriptRunsCatchUp(c.ctx))
	assert.Equal(t, 1, told(customNotifyEraseNotStopped, "pc-4", false), "and told once")

	// An answer that could not be followed up is not given up on, however long it takes
	// (for any other script the server stops trying after an hour).
	pc7 := newPC("pc-7")
	script = erase(pc7)
	require.NoError(t, fetch(pc7, script.ExecutionID))
	c.save(pc7, script.ExecutionID, customTestEraseAccepted, 0)
	c.exec(`UPDATE custom_script_runs SET finished_at = NOW(6) - INTERVAL 3 HOUR, exit_code = 0 WHERE execution_id = ?`, script.ExecutionID)
	require.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE execution_id = ? AND handled_at IS NULL`, script.ExecutionID))
	require.NoError(t, customScriptRunsCatchUp(c.ctx))
	assert.Equal(t, customEraseAccepted, status(pc7).Status)
	assert.Equal(t, 1, told(customNotifyEraseStarted, "pc-7", false))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE execution_id = ? AND handled_at IS NOT NULL`, script.ExecutionID))

	// --- Picked up, then canceled in Fleet's activity list, and the device silent ---
	// Fleet hands that script out no more, so IT is not locked out of asking again.

	pc5 := newPC("pc-5")
	first := erase(pc5)
	require.NoError(t, fetch(pc5, first.ExecutionID))
	var conflict *fleet.ConflictError
	require.ErrorAs(t, ask(pc5), &conflict, "one at a time, while the first can still be handed out")
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, pc5.ID, first.ExecutionID)
	require.NoError(t, err)
	c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 1 HOUR WHERE finished_at IS NULL`)
	require.NoError(t, customScriptRunsCatchUp(c.ctx))
	assert.Equal(t, customEraseUnclear, status(pc5).Status)
	require.True(t, fleet.IsNotFound(fetch(pc5, first.ExecutionID)), "it is not handed out again")
	_, err = customOnScriptFetch(c.ctx, pc5.ID, first, nil)
	require.True(t, fleet.IsNotFound(err), "also not from a copy of the database that lags behind")
	second := erase(pc5)
	assert.Equal(t, customErasePending, status(pc5).Status)
	// The first one's answer, should it come after all, is still counted and told.
	c.save(pc5, first.ExecutionID, customTestEraseAccepted, 0)
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Equal(t, 1, told(customNotifyEraseNotStopped, "pc-5", true))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_erases WHERE host_id = ? AND accepted_at IS NOT NULL`, pc5.ID))
	require.NoError(t, fetch(pc5, second.ExecutionID))
}

// After an erase the device comes back as the same record, with a clean Windows: the note
// that says "Fleet holds this device's key" is gone from it. The "Recovery key is stored in
// Fleet" policy then fails, the built-in BitLocker script runs by itself, and the new key
// takes the place of the one from before the erase.
func TestCustomEraseThenBitLockerMySQL(t *testing.T) {
	c := &customAutomationTest{newCustomCoreTest(t)}
	admin := c.as(c.admin)
	keys := func(h *fleet.Host) []string {
		resp, err := customGetRecoveryKeyStatusEndpoint(admin, &customRecoveryKeyRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		ids := []string{}
		for _, k := range resp.(customRecoveryKeyStatusResponse).Keys {
			ids = append(ids, k.RecoveryKeyID)
		}
		return ids
	}

	pc := c.newHost("pc-1", "windows", true)
	stored := c.policy("Recovery key is stored in Fleet (C:)", "windows")
	require.NoError(t, c.set(admin, stored, customSetPolicyAutomationRequest{
		Action: customActionScript, ScriptWindows: customScriptBitLocker, Attempts: 1, WaitMinutes: 60, WhenExhausted: customExhaustedNotify,
	}))

	// Before the erase: Fleet holds the device's key, the device knows it, the policy passes.
	c.answer(pc, stored, false)
	c.engine()
	c.sendKey(pc, customTestKey1, customTestPwd1)
	c.report(pc, c.onePending(pc).ExecutionID, customTestConfirmOutput(customTestKey1), 0)
	c.answer(pc, stored, true)
	c.engine()
	require.Equal(t, []string{customTestKey1}, keys(pc))
	require.Empty(t, c.pending(pc))
	require.Zero(t, c.openCount())

	// The erase.
	resp, err := customEraseHostEndpoint(admin, &customEraseHostRequest{ID: pc.ID, Confirm: "pc-1"}, nil)
	require.NoError(t, err)
	require.NoError(t, resp.Error())
	c.report(pc, c.onePending(pc).ExecutionID, customTestEraseAccepted, 0)
	// The key from before is still on the card: if the erase had failed, it would still fit.
	assert.Equal(t, []string{customTestKey1}, keys(pc))

	// Set up again: the agent enrolls afresh, into the SAME host record.
	before := c.count(`SELECT COUNT(*) FROM hosts`)
	test.SetOrbitEnrollment(t, pc, c.ds)
	c.exec(`UPDATE hosts SET last_enrolled_at = NOW() + INTERVAL 1 SECOND WHERE id = ?`, pc.ID)
	require.Equal(t, before, c.count(`SELECT COUNT(*) FROM hosts`))
	c.online(pc, true)

	// Its clean Windows has no note, so the policy fails, and that alone starts the script.
	c.answer(pc, stored, false)
	c.engine()
	script := c.onePending(pc)
	assert.Contains(t, script.ScriptContents, "$Nonce = '", "the built-in BitLocker script, by itself")
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE execution_id = ? AND script = ? AND source = ?`,
		script.ExecutionID, customScriptBitLocker, customRunByPolicy))

	// The device makes a new key; Fleet stores it and confirms it; the old one is retired.
	c.sendKey(pc, customTestKey2, customTestPwd2)
	assert.ElementsMatch(t, []string{customTestKey1, customTestKey2}, keys(pc), "both, until the device has confirmed the new one")
	c.report(pc, c.onePending(pc).ExecutionID, customTestConfirmOutput(customTestKey2), 0)
	assert.Equal(t, []string{customTestKey2}, keys(pc), "the key from before the erase is gone from the card")
	c.answer(pc, stored, true)
	c.engine()
	assert.Empty(t, c.pending(pc))
	assert.Zero(t, c.openCount())

	require.NoError(t, customErasesSweep(c.ctx))
	latest, err := customLatestErase(c.ctx, pc.ID)
	require.NoError(t, err)
	assert.Equal(t, customEraseReturned, latest.Outcome)
}

// What Fleet says of a device after it accepted an erase, with Fleet's own enrolment doing
// the enrolling. Set up again and added back: no marker from that moment on, and never
// "did not go through". Put back as it was, so that the same agent reports on: "did not
// go through", which an admin can dismiss.
func TestCustomEraseAfterwardsMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	admin, maintainer, observer := c.as(c.admin), c.as(test.UserMaintainer), c.as(test.UserObserver)
	var denied *fleet.PermissionError
	var conflict *fleet.ConflictError

	status := func(who context.Context, h *fleet.Host) customEraseStatusResponse {
		resp, err := customGetEraseStatusEndpoint(who, &customEraseRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		return resp.(customEraseStatusResponse)
	}
	erase := func(h *fleet.Host) {
		resp, err := customEraseHostEndpoint(admin, &customEraseHostRequest{ID: h.ID, Confirm: h.Hostname}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.(customEraseStatusResponse).Err)
	}
	dismiss := func(who context.Context, h *fleet.Host) customEraseStatusResponse {
		resp, err := customDismissEraseEndpoint(who, &customEraseRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		return resp.(customEraseStatusResponse)
	}
	// device adds a device that enrolled a month ago.
	device := func(name string) *fleet.Host {
		h := c.newHost(name, "windows", true)
		c.exec(`UPDATE hosts SET last_enrolled_at = NOW() - INTERVAL 30 DAY WHERE id = ?`, h.ID)
		return h
	}
	// accepted plays the device answering its erase, that long ago.
	accepted := func(h *fleet.Host, ago time.Duration) {
		erase(h)
		c.report(h, c.onePending(h).ExecutionID, customTestEraseAccepted, 0)
		c.exec(`UPDATE custom_erases SET accepted_at = accepted_at - INTERVAL ? SECOND WHERE host_id = ? AND outcome = ''`, int(ago.Seconds()), h.ID)
	}
	outcomeOnRecord := func(h *fleet.Host) string {
		var outcome string
		require.NoError(t, c.db.GetContext(c.ctx, &outcome, `SELECT outcome FROM custom_erases WHERE host_id = ? ORDER BY id DESC LIMIT 1`, h.ID))
		return outcome
	}

	// --- Erased, Windows set up again, the agent installed again ---

	pc := device("pc-1")
	accepted(pc, 3*time.Hour)
	c.online(pc, false) // gone, as a device that erases itself is
	require.NoError(t, customErasesSweep(c.ctx))
	st := status(admin, pc)
	assert.Equal(t, customEraseAccepted, st.Latest.Status)
	assert.Empty(t, st.Latest.Outcome)

	// (The fingerprint of an agent enrolment is the same worked out here and in the database.)
	keyBefore := customEnrollmentFingerprint(c.host(pc))
	require.Len(t, keyBefore, 64)
	require.Equal(t, 1, c.count(`SELECT COUNT(*) FROM hosts h JOIN custom_erases e ON e.host_id = h.id
WHERE h.id = ? AND SHA2(h.orbit_node_key, 256) = ? AND e.agent_key_sha256 = ?`, pc.ID, keyBefore, keyBefore))
	// The agent alone has enrolled (osquery follows a moment later): not counted yet.
	test.SetOrbitEnrollment(t, pc, c.ds)
	customGroupsOnEnroll(c.ctx, pc.ID, "some-secret")
	require.NotEqual(t, keyBefore, customEnrollmentFingerprint(c.host(pc)), "a new agent enrolment")
	assert.Empty(t, status(admin, pc).Latest.Outcome)
	// osquery enrolls: Fleet takes it for the record of the same hardware. No sweep has
	// run since, and the marker is gone all the same.
	c.enrollOsquery(pc)
	c.online(pc, true)
	st = status(observer, pc)
	assert.Equal(t, customEraseAccepted, st.Latest.Status)
	assert.Equal(t, customEraseReturned, st.Latest.Outcome, "known from the moment it enrolls")
	assert.Empty(t, outcomeOnRecord(pc), "before it is written down")
	require.ErrorAs(t, dismiss(admin, pc).Err, &conflict, "nothing to dismiss")
	// It goes on reporting for days: it is never said not to have been erased.
	for range 3 {
		require.NoError(t, customErasesSweep(c.ctx))
		c.exec(`UPDATE custom_erases SET accepted_at = accepted_at - INTERVAL 1 DAY WHERE host_id = ?`, pc.ID)
		c.exec(`UPDATE hosts SET last_enrolled_at = last_enrolled_at - INTERVAL 1 DAY WHERE id = ?`, pc.ID)
		c.online(pc, true)
	}
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Equal(t, customEraseReturned, outcomeOnRecord(pc))
	assert.Equal(t, customEraseReturned, status(admin, pc).Latest.Outcome)
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_erases WHERE host_id = ? AND seen_again_at IS NOT NULL`, pc.ID))
	assert.Empty(t, c.notifications(customNotifyEraseFailed, false))
	assert.Zero(t, c.openCount())

	// --- Seen once more before it is set up again (it slept through the minute), then erased and added back ---

	slow := device("pc-2")
	accepted(slow, time.Hour)
	c.online(slow, true)
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_erases WHERE host_id = ? AND seen_again_at IS NOT NULL`, slow.ID))
	c.exec(`UPDATE custom_erases SET seen_again_at = seen_again_at - INTERVAL 30 MINUTE WHERE host_id = ?`, slow.ID)
	// Added back before the next look: the device reporting now is the new Windows.
	c.enrollAfresh(slow)
	c.online(slow, true)
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Equal(t, customEraseReturned, outcomeOnRecord(slow))
	assert.Empty(t, c.notifications(customNotifyEraseFailed, false), "a device that was added back is never told as not erased")

	// --- Put back as it was (a virtual machine's checkpoint, a disk image): the same agent reports on ---

	vm := device("vm-1")
	accepted(vm, time.Hour)
	// osquery alone asks Fleet for a new key of its own (its database was reset, say). The
	// agent is still the enrolment the erase was for: this is not a device that came back.
	c.enrollOsquery(vm)
	assert.Empty(t, status(admin, vm).Latest.Outcome)
	c.online(vm, true)
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Empty(t, status(admin, vm).Latest.Outcome, "one sighting is not a verdict")
	assert.Empty(t, outcomeOnRecord(vm))
	require.ErrorAs(t, dismiss(admin, vm).Err, &conflict, "an erase that may still be under way cannot be waved away")
	c.exec(`UPDATE custom_erases SET seen_again_at = seen_again_at - INTERVAL 30 MINUTE WHERE host_id = ?`, vm.ID)
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Equal(t, customEraseStillThere, status(admin, vm).Latest.Outcome)
	told := c.notifications(customNotifyEraseFailed, true)
	require.Len(t, told, 1)
	assert.Contains(t, told[0], "with the same agent as before")
	assert.Contains(t, told[0], "or it was put back as it was (from a backup or a virtual machine checkpoint)")
	assert.Contains(t, told[0], "an admin can erase it again, or dismiss this")
	// And osquery enrolling by itself afterwards does not make that go away.
	c.enrollOsquery(vm)
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Equal(t, customEraseStillThere, status(admin, vm).Latest.Outcome)
	assert.Equal(t, customEraseStillThere, outcomeOnRecord(vm))
	assert.Equal(t, 1, c.openCount())

	// Only admins dismiss, as only admins erase.
	require.ErrorAs(t, dismiss(maintainer, vm).Err, &denied)
	require.ErrorAs(t, dismiss(observer, vm).Err, &denied)
	assert.Equal(t, customEraseStillThere, outcomeOnRecord(vm))
	assert.Equal(t, 1, c.openCount())

	st = dismiss(admin, vm)
	require.NoError(t, st.Err)
	assert.Equal(t, customEraseAccepted, st.Latest.Status)
	assert.Equal(t, customEraseDismissed, st.Latest.Outcome)
	assert.Zero(t, c.openCount(), "the open entry is closed")
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_notifications WHERE type = ? AND host_id = ? AND closed_by = ?`,
		customNotifyEraseFailed, vm.ID, c.admin.Email), "in the name of who dismissed it")
	record := c.notifications(customNotifyEraseDismissed, false)
	require.Len(t, record, 1)
	assert.Contains(t, record[0], `vm-1||"Erase did not go through" was dismissed for this device. It had accepted an erase on `)
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_notifications WHERE type = ? AND actor = ? AND open_key IS NULL AND closed_at IS NULL`,
		customNotifyEraseDismissed, c.admin.Email), "a record of who did it, with nothing to do")
	assert.False(t, customNotificationNeedsAttention(customNotifyEraseDismissed))
	// Once.
	require.ErrorAs(t, dismiss(admin, vm).Err, &conflict)
	assert.Len(t, c.notifications(customNotifyEraseDismissed, false), 1)
	// It goes on reporting: nothing comes back.
	for range 2 {
		c.exec(`UPDATE custom_erases SET accepted_at = accepted_at - INTERVAL 1 DAY, seen_again_at = seen_again_at - INTERVAL 1 DAY WHERE host_id = ?`, vm.ID)
		c.online(vm, true)
		require.NoError(t, customErasesSweep(c.ctx))
	}
	assert.Equal(t, customEraseDismissed, status(admin, vm).Latest.Outcome)
	assert.Len(t, c.notifications(customNotifyEraseFailed, false), 1)
	assert.Zero(t, c.openCount())
	// Should it enrol afresh after all, it is counted as back, like any other.
	c.enrollAfresh(vm)
	assert.Equal(t, customEraseReturned, status(admin, vm).Latest.Outcome)
	require.NoError(t, customErasesSweep(c.ctx))
	assert.Equal(t, customEraseReturned, outcomeOnRecord(vm))
	assert.Zero(t, c.openCount())

	// --- A notification that was marked as done on the Notifications page: dismissing still settles the device ---

	done := device("vm-2")
	accepted(done, time.Hour)
	c.online(done, true)
	require.NoError(t, customErasesSweep(c.ctx))
	c.exec(`UPDATE custom_erases SET seen_again_at = seen_again_at - INTERVAL 30 MINUTE WHERE host_id = ?`, done.ID)
	require.NoError(t, customErasesSweep(c.ctx))
	require.Equal(t, 1, c.openCount())
	c.exec(`UPDATE custom_notifications SET closed_at = NOW(6), closed_by = 'maintainer@example.com', open_key = NULL WHERE open_key = ?`, customEraseOpenKey(done.ID))
	assert.Equal(t, customEraseStillThere, status(admin, done).Latest.Outcome, "the marker on the device's page is not the notification")
	require.NoError(t, dismiss(admin, done).Err)
	assert.Equal(t, customEraseDismissed, outcomeOnRecord(done))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_notifications WHERE type = ? AND host_id = ? AND closed_by = 'maintainer@example.com'`,
		customNotifyEraseFailed, done.ID), "who marked it as done stays on record")
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_notifications WHERE type = ? AND host_id = ? AND actor = ?`,
		customNotifyEraseDismissed, done.ID, c.admin.Email))
	// And it can be erased again afterwards.
	erase(done)
	assert.Equal(t, customErasePending, status(admin, done).Latest.Status)

	// --- Erased again instead: the old entry is settled, and what the new request leads to is told afresh ---

	again := device("vm-3")
	accepted(again, time.Hour)
	c.online(again, true)
	require.NoError(t, customErasesSweep(c.ctx))
	c.exec(`UPDATE custom_erases SET seen_again_at = seen_again_at - INTERVAL 30 MINUTE WHERE host_id = ?`, again.ID)
	require.NoError(t, customErasesSweep(c.ctx))
	require.Equal(t, 1, c.openCount())
	erase(again)
	assert.Zero(t, c.openCount(), "asking again settles the entry of the erase that did not go through")
	c.report(again, c.onePending(again).ExecutionID, customTestEraseRefused(
		"Drive C: has only 3.2 GB free, and Windows needs room there to set itself up again, so it was not erased. Free up at least 10 GB and ask again. Nothing was changed."), 1)
	st = status(admin, again)
	assert.Equal(t, customEraseFailed, st.Latest.Status)
	assert.Contains(t, st.Latest.Detail, "has only 3.2 GB free")
	open := c.notifications(customNotifyEraseFailed, true)
	require.Len(t, open, 1)
	assert.Contains(t, open[0], "has only 3.2 GB free", "the refusal has an entry of its own, with its reason")
	require.ErrorAs(t, dismiss(admin, again).Err, &conflict, "the newest request is the refused one: nothing to dismiss")
	c.exec(`UPDATE custom_notifications SET closed_at = NOW(6), closed_by = 'test', open_key = NULL WHERE open_key IS NOT NULL`)

	// --- Nothing to dismiss where there is no erase, or one that is on its way ---

	other := device("pc-3")
	require.ErrorAs(t, dismiss(admin, other).Err, &conflict)
	erase(other)
	require.ErrorAs(t, dismiss(admin, other).Err, &conflict)
	assert.Equal(t, customErasePending, status(admin, other).Latest.Status)
}
