package service

// CUSTOM: lock. The way of a lock against a real database: asked for by an admin,
// withdrawn or picked up by the device, locked, unlocked with the recovery key, and the
// key replaced. The device's part is played by the test (the scripts themselves are run
// in custom_lock_test.go).

import (
	"context"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func customTestLockDone(keyID, restart string) string {
	return customLockDoneMarker + "\r\nrecovery_key_id: " + keyID + "\r\ntpm_protectors_removed: 1\r\nrestart: " + restart +
		"\r\nlock: done. This device asks for its BitLocker recovery key at every start, until Fleet puts the TPM key back.\r\n"
}

// customTestLockRefused is what the script answers when it has made sure that a TPM
// protector is still on the drive.
func customTestLockRefused(reason string) string {
	return "ERROR: " + reason + "\r\n" + customLockNotDoneMarker + "\r\n"
}

const (
	customTestLockLifted  = customLockLiftedMarker + "\r\ntpm: put back\r\nnote: this lock\r\n"
	customTestLockNothing = customLockLiftedMarker + "\r\ntpm: was there\r\n"
	customTestLockWaiting = customLockWaitingMarker + "\r\nrestart: task\r\n" +
		"lock: this device was locked from Fleet and has not restarted since. Nothing was put back.\r\n"
)

// customLockTest adds what the lock tests do over and over.
type customLockTest struct {
	*customCoreTest
	adminCtx context.Context
}

func newCustomLockTest(t *testing.T) *customLockTest {
	c := newCustomCoreTest(t)
	return &customLockTest{customCoreTest: c, adminCtx: c.as(c.admin)}
}

func (c *customLockTest) status(who context.Context, h *fleet.Host) customLockStatusResponse {
	c.t.Helper()
	resp, err := customGetLockStatusEndpoint(who, &customLockRequest{ID: h.ID}, nil)
	require.NoError(c.t, err)
	return resp.(customLockStatusResponse)
}

func (c *customLockTest) latest(h *fleet.Host) *customLock {
	c.t.Helper()
	st := c.status(c.adminCtx, h)
	require.NoError(c.t, st.Err)
	require.NotNil(c.t, st.Latest)
	return st.Latest
}

func (c *customLockTest) lock(who context.Context, h *fleet.Host, confirm string) customLockStatusResponse {
	c.t.Helper()
	resp, err := customLockHostEndpoint(who, &customLockHostRequest{ID: h.ID, Confirm: confirm}, nil)
	require.NoError(c.t, err)
	return resp.(customLockStatusResponse)
}

func (c *customLockTest) cancel(who context.Context, h *fleet.Host) customLockStatusResponse {
	c.t.Helper()
	resp, err := customCancelLockEndpoint(who, &customLockRequest{ID: h.ID}, nil)
	require.NoError(c.t, err)
	return resp.(customLockStatusResponse)
}

// fetch plays the device asking Fleet for a script, the way GetHostScript does: Fleet
// looks it up, and our hook gets what Fleet found.
func (c *customLockTest) fetch(h *fleet.Host, executionID string) (*fleet.HostScriptResult, error) {
	c.t.Helper()
	script, err := c.ds.GetHostScriptExecutionResult(c.ctx, executionID)
	return customOnScriptFetch(c.ctx, h.ID, script, err)
}

// storeKey has Fleet hold the device's recovery key, confirmed by the device.
func (c *customLockTest) storeKey(h *fleet.Host, keyID, password string) {
	c.t.Helper()
	resp, err := customRunRecoveryKeyScriptEndpoint(c.adminCtx, &customRunRecoveryKeyScriptRequest{ID: h.ID}, nil)
	require.NoError(c.t, err)
	require.NoError(c.t, resp.Error())
	c.sendKey(h, keyID, password)
	c.report(h, c.onePending(h).ExecutionID, customTestConfirmOutput(keyID), 0)
	require.Empty(c.t, c.pending(h))
}

// newPC adds a Windows device whose recovery key Fleet holds.
func (c *customLockTest) newPC(name string) *fleet.Host {
	c.t.Helper()
	h := c.newHost(name, "windows", true)
	c.storeKey(h, customTestKey1, customTestPwd1)
	return h
}

// asked requests a lock for the device and returns its script, waiting in the device's queue.
func (c *customLockTest) asked(h *fleet.Host) *fleet.HostScriptResult {
	c.t.Helper()
	require.NoError(c.t, c.lock(c.adminCtx, h, h.Hostname).Err)
	return c.onePending(h)
}

// locked has the device pick the lock up and answer that it is done.
func (c *customLockTest) locked(h *fleet.Host) {
	c.t.Helper()
	script := c.asked(h)
	_, err := c.fetch(h, script.ExecutionID)
	require.NoError(c.t, err)
	c.report(h, script.ExecutionID, customTestLockDone(customTestKey1, "task"), 0)
	require.Equal(c.t, customLockLocked, c.latest(h).Status)
}

// followUp lets the time pass after which the follow-up script is due, runs the sweep and
// returns that script, waiting in the device's queue.
func (c *customLockTest) followUp(h *fleet.Host) *fleet.HostScriptResult {
	c.t.Helper()
	c.exec(`UPDATE custom_locks SET locked_at = locked_at - INTERVAL 1 HOUR, unclear_at = unclear_at - INTERVAL 1 HOUR,
  restore_next_at = restore_next_at - INTERVAL 2 HOUR WHERE host_id = ? AND lifted_at IS NULL`, h.ID)
	require.NoError(c.t, customLocksSweep(c.ctx))
	return c.onePending(h)
}

func (c *customLockTest) live(h *fleet.Host) bool {
	c.t.Helper()
	live, err := customLockLive(c.ctx, h.ID)
	require.NoError(c.t, err)
	return live
}

func (c *customLockTest) keys(h *fleet.Host) []string {
	c.t.Helper()
	resp, err := customGetRecoveryKeyStatusEndpoint(c.adminCtx, &customRecoveryKeyRequest{ID: h.ID}, nil)
	require.NoError(c.t, err)
	ids := []string{}
	for _, k := range resp.(customRecoveryKeyStatusResponse).Keys {
		ids = append(ids, k.RecoveryKeyID)
	}
	return ids
}

func TestCustomLockMySQL(t *testing.T) {
	c := newCustomLockTest(t)
	admin, maintainer, observer := c.adminCtx, c.as(test.UserMaintainer), c.as(test.UserObserver)
	var denied *fleet.PermissionError
	var conflict *fleet.ConflictError
	cardButton := func(h *fleet.Host, replace bool) error {
		resp, err := customRunRecoveryKeyScriptEndpoint(admin, &customRunRecoveryKeyScriptRequest{ID: h.ID, Replace: replace}, nil)
		require.NoError(t, err)
		return resp.Error()
	}

	pc := c.newHost("pc-1", "windows", true)

	// --- Who may do what ---

	st := c.status(observer, pc)
	require.NoError(t, st.Err, "whoever sees the device sees whether it is locked")
	assert.True(t, st.Supported)
	assert.False(t, st.CanLock)
	assert.Equal(t, "pc-1", st.Name)
	assert.Equal(t, "SN-PC-1", st.Serial, "two devices of one name are told apart by this")
	assert.Nil(t, st.Latest)
	assert.Empty(t, st.KeyProblem, "why it cannot be locked is for who may lock")
	assert.False(t, c.status(maintainer, pc).CanLock)
	assert.Empty(t, c.status(maintainer, pc).KeyProblem)
	assert.True(t, c.status(admin, pc).CanLock)

	require.ErrorAs(t, c.lock(observer, pc, "pc-1").Err, &denied)
	require.ErrorAs(t, c.lock(maintainer, pc, "pc-1").Err, &denied, "maintainers run scripts, but only admins lock")
	require.ErrorContains(t, c.lock(maintainer, pc, "pc-1").Err, "Only admins can lock a device.")
	require.ErrorAs(t, c.cancel(maintainer, pc).Err, &denied)

	// --- No key that Fleet can show, no lock ---

	st = c.status(admin, pc)
	assert.Contains(t, st.KeyProblem, "Fleet holds no recovery key for this device, so nobody could unlock it again.")
	require.ErrorContains(t, c.lock(admin, pc, "pc-1").Err, "Fleet holds no recovery key for this device")
	// The key is on its way: not yet.
	require.NoError(t, cardButton(pc, false))
	assert.Contains(t, c.status(admin, pc).KeyProblem, "is being stored or replaced on this device right now")
	require.ErrorContains(t, c.lock(admin, pc, "pc-1").Err, "is being stored or replaced")
	c.sendKey(pc, customTestKey1, customTestPwd1)
	require.ErrorContains(t, c.lock(admin, pc, "pc-1").Err, "is being stored or replaced", "stored, but the device has not confirmed it")
	c.report(pc, c.onePending(pc).ExecutionID, customTestConfirmOutput(customTestKey1), 0)
	assert.Empty(t, c.status(admin, pc).KeyProblem)
	// A key this server cannot open is as good as none.
	customRecoveryKeys.key = newCustomTestEscrowKey(t)
	assert.Contains(t, c.status(admin, pc).KeyProblem, "cannot be opened with this server's escrow key")
	require.ErrorContains(t, c.lock(admin, pc, "pc-1").Err, "cannot be opened with this server's escrow key")
	customRecoveryKeys.key = nil
	require.ErrorContains(t, c.lock(admin, pc, "pc-1").Err, "This Fleet server has no escrow key")
	customRecoveryKeys.key = c.key
	assert.Empty(t, c.pending(pc))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_locks`), "a request that could not be made leaves no record")
	assert.Empty(t, c.notifications(customNotifyLockRequested, false))

	// --- The name has to be typed ---

	for _, typed := range []string{"", "pc", "PC-1", "pc-1!"} {
		require.ErrorContains(t, c.lock(admin, pc, typed).Err, "Type the device's name exactly", "%q", typed)
	}
	mac := c.newHost("mac-1", "darwin", true)
	assert.False(t, c.status(admin, mac).Supported)
	assert.Empty(t, c.status(admin, mac).KeyProblem)
	require.ErrorContains(t, c.lock(admin, mac, "mac-1").Err, "only available for Windows")
	noAgent := c.newHost("pc-no-agent", "windows", false)
	require.ErrorContains(t, c.lock(admin, noAgent, "pc-no-agent").Err, fleet.RunScriptDisabledErrMsg)
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_locks`))

	// --- Not while an erase is on its way ---

	resp, err := customEraseHostEndpoint(admin, &customEraseHostRequest{ID: pc.ID, Confirm: "pc-1"}, nil)
	require.NoError(t, err)
	require.NoError(t, resp.Error())
	require.ErrorAs(t, c.lock(admin, pc, "pc-1").Err, &conflict)
	require.ErrorContains(t, c.lock(admin, pc, "pc-1").Err, "An erase is on its way to this device")
	resp, err = customCancelEraseEndpoint(admin, &customEraseRequest{ID: pc.ID}, nil)
	require.NoError(t, err)
	require.NoError(t, resp.Error())
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_locks`))

	// --- Asked for, and withdrawn before the device picked it up ---

	st = c.lock(admin, pc, " pc-1 ")
	require.NoError(t, st.Err)
	require.NotNil(t, st.Latest)
	assert.Equal(t, customLockPending, st.Latest.Status)
	assert.True(t, st.Latest.CanWithdraw)
	assert.Nil(t, st.Latest.PickedUpAt)
	assert.Equal(t, c.admin.Email, st.Latest.RequestedBy)
	assert.Equal(t, customTestKey1, st.Latest.KeyID)
	queued := c.onePending(pc)
	// Its own copy of the script: this request's reference, the agent enrolment it is for,
	// the key that opens the device, and the proof that Fleet can read that key.
	var request struct {
		Nonce    string `db:"nonce"`
		AgentKey string `db:"agent_key_sha256"`
		KeyID    string `db:"recovery_key_id"`
	}
	require.NoError(t, c.db.GetContext(c.ctx, &request, `SELECT nonce, agent_key_sha256, recovery_key_id FROM custom_locks WHERE host_id = ?`, pc.ID))
	want, err := customRenderLock(request.Nonce, customEnrollmentFingerprint(c.host(pc)), customTestKey1, customLockKeyProof(customTestPwd1, request.Nonce))
	require.NoError(t, err)
	assert.Equal(t, want, queued.ScriptContents)
	assert.NotContains(t, queued.ScriptContents, customTestPwd1, "the recovery password is not in the script Fleet stores")
	assert.Equal(t, customTestKey1, request.KeyID)
	require.NotNil(t, queued.UserID)
	assert.Equal(t, c.admin.ID, *queued.UserID)
	assert.Equal(t, []string{"pc-1||"}, c.notifications(customNotifyLockRequested, false))
	assert.Equal(t, customLockPending, c.status(observer, pc).Latest.Status)
	assert.Empty(t, c.status(admin, pc).KeyProblem)
	require.ErrorAs(t, c.lock(admin, pc, "pc-1").Err, &conflict, "one at a time")
	// While a lock is on its way the key is left as it is.
	require.ErrorAs(t, cardButton(pc, true), &conflict)
	require.ErrorContains(t, cardButton(pc, false), "This device is being locked from Fleet, or is locked.")
	assert.True(t, c.live(pc))

	st = c.cancel(admin, pc)
	require.NoError(t, st.Err)
	assert.Equal(t, customLockCanceled, st.Latest.Status)
	assert.Equal(t, "Withdrawn before the device picked it up. Nothing was locked.", st.Latest.Detail)
	assert.Equal(t, c.admin.Email, st.Latest.CanceledBy)
	assert.Empty(t, c.pending(pc), "taken out of the device's queue")
	assert.False(t, c.live(pc))
	require.ErrorAs(t, c.cancel(admin, pc).Err, &conflict, "nothing left to withdraw")
	// "Nothing was locked" has to hold: a device that asks for the script now is told
	// there is none, and a hand-over that was already under way stops at us.
	_, err = c.fetch(pc, queued.ExecutionID)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	_, err = customOnScriptFetch(c.ctx, pc.ID, queued, nil)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_locks WHERE fetched_at IS NOT NULL`))

	// --- Picked up by the device: from that moment it cannot be withdrawn ---

	second := c.asked(pc)
	handed, err := c.fetch(pc, second.ExecutionID)
	require.NoError(t, err)
	assert.Equal(t, second.ScriptContents, handed.ScriptContents)
	latest := c.latest(pc)
	assert.Equal(t, customLockPending, latest.Status)
	require.NotNil(t, latest.PickedUpAt)
	assert.False(t, latest.CanWithdraw)
	assert.Contains(t, latest.Detail, "has picked the lock up")
	firstPickUp := *latest.PickedUpAt
	st = c.cancel(admin, pc)
	require.ErrorAs(t, st.Err, &conflict)
	require.ErrorContains(t, st.Err, "Too late: the device has already picked the lock up")
	require.Len(t, c.pending(pc), 1, "and nothing was taken from the device's queue behind its back")
	_, err = c.fetch(pc, second.ExecutionID)
	require.NoError(t, err, "the device asking again is the same pick-up")
	assert.Equal(t, firstPickUp, *c.latest(pc).PickedUpAt)
	// A copy of that script, queued by hand for the same device, is not the request's.
	byHand, err := c.ds.NewHostScriptExecutionRequest(c.ctx, &fleet.HostScriptRequestPayload{HostID: pc.ID, ScriptContents: second.ScriptContents})
	require.NoError(t, err)
	_, err = c.fetch(pc, byHand.ExecutionID)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	// On another device it is Fleet's to hand out (and refuses to run there); so is the
	// text as it lies in the repository, and any other script.
	for _, contents := range []string{second.ScriptContents, customLockDevicePS1, "Write-Output 'hello'"} {
		other, err := c.ds.NewHostScriptExecutionRequest(c.ctx, &fleet.HostScriptRequestPayload{HostID: mac.ID, ScriptContents: contents})
		require.NoError(t, err)
		handed, err = c.fetch(mac, other.ExecutionID)
		require.NoError(t, err)
		assert.Equal(t, contents, handed.ScriptContents)
		c.report(mac, other.ExecutionID, "whatever", 1)
	}
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_locks WHERE fetched_at IS NOT NULL`))

	// The device refuses: IT is told, also if nobody is watching.
	c.report(pc, second.ExecutionID, customTestLockRefused(
		"BitLocker protection is off on drive C:, so the device would start without asking for a key. It was not locked. Nothing was changed."), 1)
	latest = c.latest(pc)
	assert.Equal(t, customLockFailed, latest.Status)
	assert.Contains(t, latest.Detail, "BitLocker protection is off on drive C:")
	assert.NotContains(t, latest.Detail, customLockNotDoneMarker)
	require.Len(t, c.notifications(customNotifyLockFailed, true), 1)
	assert.Contains(t, c.notifications(customNotifyLockFailed, true)[0], "pc-1||BitLocker protection is off")
	assert.Equal(t, 1, c.openCount(), "it needs attention")
	assert.False(t, c.live(pc))
	require.NoError(t, customLocksSweep(c.ctx))
	assert.Empty(t, c.pending(pc), "nothing follows a lock that did not happen")
	// Its script is not handed out a second time (stock Fleet would).
	_, err = c.fetch(pc, second.ExecutionID)
	require.True(t, fleet.IsNotFound(err), "%v", err)

	// --- The device locks itself ---

	third := c.asked(pc)
	assert.Zero(t, c.openCount(), "asking again settles the earlier refusal: what happens now is told afresh")
	_, err = c.fetch(pc, third.ExecutionID)
	require.NoError(t, err)
	c.report(pc, third.ExecutionID, customTestLockDone(customTestKey1, "task"), 0)
	latest = c.latest(pc)
	assert.Equal(t, customLockLocked, latest.Status)
	require.NotNil(t, latest.LockedAt)
	assert.Nil(t, latest.UnlockedAt)
	assert.False(t, latest.NotRestarted)
	assert.False(t, latest.CanWithdraw)
	assert.Empty(t, latest.Detail)
	assert.Equal(t, customTestKey1, latest.KeyID)
	done := c.notifications(customNotifyLockDone, false)
	require.Len(t, done, 1)
	assert.Contains(t, done[0], "pc-1||The device took the TPM key off its drive and restarts into the BitLocker recovery screen. Its recovery key (ID "+customTestKey1+") opens it.")
	assert.Zero(t, c.openCount(), "a lock that worked is a record, not something to do")
	// Told once, however often the answer is looked at.
	customOnScriptResult(c.ctx, &fleet.HostScriptResult{HostID: pc.ID, ExecutionID: third.ExecutionID, ExitCode: new(int64(0)), Output: customTestLockDone(customTestKey1, "task")})
	assert.Len(t, c.notifications(customNotifyLockDone, false), 1)
	// Locked: no second lock, the key stays as it is, and it can be read.
	assert.True(t, c.live(pc))
	require.ErrorContains(t, c.lock(admin, pc, "pc-1").Err, "A lock is already on its way to this device, or the device is locked.")
	require.ErrorAs(t, cardButton(pc, true), &conflict)
	require.ErrorAs(t, c.cancel(admin, pc).Err, &conflict)
	shown, err := customRevealRecoveryKeyEndpoint(admin, &customRecoveryKeyRequest{ID: pc.ID}, nil)
	require.NoError(t, err)
	require.NoError(t, shown.Error())
	require.Len(t, shown.(customRevealRecoveryKeyResponse).Keys, 1)
	assert.Equal(t, customTestPwd1, shown.(customRevealRecoveryKeyResponse).Keys[0].RecoveryPassword)
	assert.Equal(t, customLockLocked, c.status(observer, pc).Latest.Status)

	// --- The follow-up: queued a little later, and waiting in the device's queue ---

	require.NoError(t, customLocksSweep(c.ctx))
	assert.Empty(t, c.pending(pc), "not before the device has restarted")
	restore := c.followUp(pc)
	var thirdNonce string
	require.NoError(t, c.db.GetContext(c.ctx, &thirdNonce, `SELECT nonce FROM custom_locks WHERE host_id = ? ORDER BY id DESC LIMIT 1`, pc.ID))
	wantRestore, err := customRenderLockRestore(thirdNonce)
	require.NoError(t, err)
	assert.Equal(t, wantRestore, restore.ScriptContents)
	assert.Nil(t, restore.UserID, "Fleet's own doing")
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE execution_id = ? AND script = ? AND source = ?`,
		restore.ExecutionID, customScriptLockRestore, customRunBySystem))
	require.NoError(t, customLocksSweep(c.ctx))
	require.Len(t, c.pending(pc), 1, "one at a time")
	handed, err = c.fetch(pc, restore.ExecutionID)
	require.NoError(t, err, "the follow-up is none of the hook's business")
	assert.Equal(t, restore.ScriptContents, handed.ScriptContents)

	// The device answers that it has not restarted since it was locked.
	c.report(pc, restore.ExecutionID, customTestLockWaiting, 0)
	latest = c.latest(pc)
	assert.Equal(t, customLockLocked, latest.Status)
	assert.True(t, latest.NotRestarted)
	assert.Contains(t, latest.Detail, "has not restarted since it was locked")
	waiting := c.notifications(customNotifyLockNotRestarted, true)
	require.Len(t, waiting, 1)
	assert.Contains(t, waiting[0], "Fleet has asked it to restart again")
	assert.True(t, c.live(pc))
	require.NoError(t, customLocksSweep(c.ctx))
	assert.Empty(t, c.pending(pc), "tried again later, not every minute")
	// Then the follow-up does not work at all: said like every failed run of Fleet's own.
	restore = c.followUp(pc)
	c.report(pc, restore.ExecutionID, "ERROR: The TPM of this device is not ready, so its automatic start could not be put back.", 1)
	failed := c.notifications(customNotifyScriptFailed, true)
	require.Len(t, failed, 1)
	assert.Contains(t, failed[0], "The TPM of this device is not ready")
	assert.True(t, c.live(pc))
	assert.Nil(t, c.latest(pc).UnlockedAt)
	require.NoError(t, customLocksSweep(c.ctx))
	assert.Empty(t, c.pending(pc))
	assert.Equal(t, 2, c.count(`SELECT restore_attempts FROM custom_locks WHERE host_id = ? ORDER BY id DESC LIMIT 1`, pc.ID))

	// --- Unlocked with the recovery key: it starts by itself again, and gets a new key ---

	restore = c.followUp(pc)
	c.report(pc, restore.ExecutionID, customTestLockLifted, 0)
	latest = c.latest(pc)
	assert.Equal(t, customLockLocked, latest.Status)
	require.NotNil(t, latest.UnlockedAt)
	assert.False(t, latest.NotRestarted)
	assert.Empty(t, latest.Detail)
	assert.False(t, c.live(pc))
	assert.Zero(t, c.openCount(), "what needed attention is settled")
	lifted := c.notifications(customNotifyLockLifted, false)
	require.Len(t, lifted, 1)
	assert.Contains(t, lifted[0], "pc-1||The device was unlocked with its recovery key and reported to Fleet again. It starts by itself again, and its recovery key is being replaced.")
	// Someone read the key and typed it: Fleet asks the device for a new one, by itself.
	replace := c.onePending(pc)
	wantReplace, err := customRenderBitLockerEscrow(true, customTestNonce(t, replace.ScriptContents))
	require.NoError(t, err)
	assert.Equal(t, wantReplace, replace.ScriptContents)
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE execution_id = ? AND script = ? AND source = ?`,
		replace.ExecutionID, customScriptBitLocker, customRunBySystem))
	require.ErrorContains(t, c.lock(admin, pc, "pc-1").Err, "is being stored or replaced", "not locked again before the new key is confirmed")
	require.NoError(t, customLocksSweep(c.ctx))
	require.Len(t, c.pending(pc), 1)
	c.sendKey(pc, customTestKey2, customTestPwd2)
	c.report(pc, c.onePending(pc).ExecutionID, customTestConfirmOutput(customTestKey2), 0)
	assert.Equal(t, []string{customTestKey2}, c.keys(pc), "the key that was typed at the device no longer opens it")
	c.exec(`UPDATE custom_locks SET replace_tried_at = replace_tried_at - INTERVAL 1 HOUR WHERE host_id = ?`, pc.ID)
	require.NoError(t, customLocksSweep(c.ctx))
	assert.Empty(t, c.pending(pc), "replaced once")
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_locks WHERE host_id = ? AND key_replaced_at IS NOT NULL AND replace_attempts = 1`, pc.ID))
	// The answer to the follow-up, looked at again: nothing is done twice.
	customOnScriptResult(c.ctx, &fleet.HostScriptResult{HostID: pc.ID, ExecutionID: restore.ExecutionID, ExitCode: new(int64(0)), Output: customTestLockLifted})
	assert.Len(t, c.notifications(customNotifyLockLifted, false), 1)
	assert.Empty(t, c.pending(pc))

	// And it can be locked again, now with the new key.
	fourth := c.asked(pc)
	require.NoError(t, c.db.GetContext(c.ctx, &request, `SELECT nonce, agent_key_sha256, recovery_key_id FROM custom_locks WHERE host_id = ? ORDER BY id DESC LIMIT 1`, pc.ID))
	want, err = customRenderLock(request.Nonce, request.AgentKey, customTestKey2, customLockKeyProof(customTestPwd2, request.Nonce))
	require.NoError(t, err)
	assert.Equal(t, want, fourth.ScriptContents)
	require.NoError(t, c.cancel(admin, pc).Err)
}

// What Fleet says when it does not know: the device had the script, and did not say (or
// could not say) what it did. And what it does about it.
func TestCustomLockAnswersMySQL(t *testing.T) {
	c := newCustomLockTest(t)
	admin := c.adminCtx
	var conflict *fleet.ConflictError
	closeCanceledRuns := func() {
		c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 1 HOUR WHERE finished_at IS NULL`)
		require.NoError(t, customScriptRunsCatchUp(c.ctx))
	}

	// --- An answer that says neither "done" nor "not done" ---

	pc := c.newPC("pc-1")
	script := c.asked(pc)
	_, err := c.fetch(pc, script.ExecutionID)
	require.NoError(t, err)
	c.report(pc, script.ExecutionID, "ERROR: The BitLocker service is not available.", 1)
	latest := c.latest(pc)
	assert.Equal(t, customLockUnclear, latest.Status)
	assert.Contains(t, latest.Detail, "did not say whether it locked itself")
	assert.Contains(t, latest.Detail, "It may ask for its recovery key at its next start: the key on this page opens it.")
	assert.Contains(t, latest.Detail, "What it answered: The BitLocker service is not available.")
	assert.NotContains(t, latest.Detail, "Nothing was locked")
	unclear := c.notifications(customNotifyLockUnclear, true)
	require.Len(t, unclear, 1)
	assert.Contains(t, unclear[0], "did not say whether it locked itself")
	assert.Empty(t, c.notifications(customNotifyLockFailed, false))
	assert.True(t, c.live(pc), "it may be locked")
	require.ErrorAs(t, c.lock(admin, pc, "pc-1").Err, &conflict)
	// Fleet makes sure: the follow-up finds the TPM protector where it was.
	restore := c.followUp(pc)
	c.report(pc, restore.ExecutionID, customTestLockNothing, 0)
	latest = c.latest(pc)
	assert.Equal(t, customLockUnclear, latest.Status)
	require.NotNil(t, latest.UnlockedAt)
	assert.Contains(t, latest.Detail, "Fleet made sure that it starts by itself")
	assert.False(t, c.live(pc))
	assert.Zero(t, c.openCount())
	lifted := c.notifications(customNotifyLockLifted, false)
	require.Len(t, lifted, 1)
	assert.Contains(t, lifted[0], "pc-1||The device reported to Fleet again. Fleet made sure that it starts by itself.")
	// Nobody had to read the key: it is not replaced.
	c.exec(`UPDATE custom_locks SET replace_tried_at = NOW(6) - INTERVAL 1 HOUR WHERE host_id = ?`, pc.ID)
	require.NoError(t, customLocksSweep(c.ctx))
	assert.Empty(t, c.pending(pc))
	assert.Equal(t, []string{customTestKey1}, c.keys(pc))
	require.NoError(t, c.lock(admin, pc, "pc-1").Err, "and it can be asked again")
	require.NoError(t, c.cancel(admin, pc).Err)

	// --- The device never ran it (the agent said so): that is certain too ---

	pc2 := c.newPC("pc-2")
	script = c.asked(pc2)
	_, err = c.fetch(pc2, script.ExecutionID)
	require.NoError(t, err)
	c.report(pc2, script.ExecutionID, "", -2)
	assert.Equal(t, customLockFailed, c.latest(pc2).Status)
	assert.False(t, c.live(pc2))

	// --- The restart could not be set ---

	pc3 := c.newPC("pc-3")
	script = c.asked(pc3)
	_, err = c.fetch(pc3, script.ExecutionID)
	require.NoError(t, err)
	c.report(pc3, script.ExecutionID, customTestLockDone(customTestKey1, "failed"), 0)
	latest = c.latest(pc3)
	assert.Equal(t, customLockLocked, latest.Status)
	assert.True(t, latest.NotRestarted)
	assert.Contains(t, latest.Detail, "could not set its own restart")
	done := c.notifications(customNotifyLockDone, false)
	require.NotEmpty(t, done)
	assert.Contains(t, done[0], "pc-3||The device took the TPM key off its drive, but could not set its own restart")
	// The follow-up asks it to restart; when that does not work either, IT has to.
	restore = c.followUp(pc3)
	c.report(pc3, restore.ExecutionID, customLockWaitingMarker+"\r\nrestart: given up\r\n", 0)
	waiting := c.notifications(customNotifyLockNotRestarted, true)
	require.Len(t, waiting, 1)
	assert.Contains(t, waiting[0], "pc-3||The device took the TPM key off its drive but has not restarted since, and it could not restart itself. Restart it (Actions, Restart).")

	// --- The answer came while the server was not listening: found by the catch-up ---

	pc4 := c.newPC("pc-4")
	script = c.asked(pc4)
	_, err = c.fetch(pc4, script.ExecutionID)
	require.NoError(t, err)
	c.save(pc4, script.ExecutionID, customTestLockDone(customTestKey1, "task"), 0)
	assert.Equal(t, customLockPending, c.latest(pc4).Status)
	c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 1 HOUR WHERE finished_at IS NULL`)
	require.NoError(t, customScriptRunsCatchUp(c.ctx))
	assert.Equal(t, customLockLocked, c.latest(pc4).Status)

	// --- Picked up, and silent: nothing is claimed ---

	pc5 := c.newPC("pc-5")
	script = c.asked(pc5)
	_, err = c.fetch(pc5, script.ExecutionID)
	require.NoError(t, err)
	require.NoError(t, customLocksSweep(c.ctx))
	assert.Equal(t, customLockPending, c.latest(pc5).Status, "it has only just picked it up")
	assert.Empty(t, c.notifications(customNotifyLockUnclear, true))
	c.exec(`UPDATE custom_locks SET fetched_at = fetched_at - INTERVAL 1 HOUR WHERE host_id = ?`, pc5.ID)
	latest = c.latest(pc5)
	assert.Equal(t, customLockUnclear, latest.Status, "it most likely restarted before it could answer")
	assert.Contains(t, latest.Detail, "has not answered since. It may have locked itself without being able to say so")
	assert.Contains(t, latest.Detail, "the recovery key on this page opens it")
	assert.NotContains(t, latest.Detail, "Nothing was locked")
	assert.False(t, latest.CanWithdraw)
	assert.True(t, c.live(pc5))
	require.ErrorAs(t, c.cancel(admin, pc5).Err, &conflict)
	// IT is told, once, also if nobody is looking at the device's page.
	require.NoError(t, customLocksSweep(c.ctx))
	require.NoError(t, customLocksSweep(c.ctx))
	silent := c.notifications(customNotifyLockUnclear, true)
	require.Len(t, silent, 1)
	assert.Contains(t, silent[0], "pc-5||The device picked the lock up and has not answered since. It may have locked itself without being able to say so")
	assert.Len(t, c.notifications(customNotifyLockUnclear, false), 2, "told once (the other one is pc-1's)")
	// Nothing else changes: the lock stays in the device's queue, and nothing follows it yet.
	c.exec(`UPDATE custom_locks SET silent_at = silent_at - INTERVAL 1 DAY WHERE host_id = ?`, pc5.ID)
	require.NoError(t, customLocksSweep(c.ctx))
	assert.Equal(t, script.ExecutionID, c.onePending(pc5).ExecutionID)
	// When it comes back (someone typed the key), the agent runs the script again, and
	// the device says what it did the first time.
	_, err = c.fetch(pc5, script.ExecutionID)
	require.NoError(t, err, "handed out again: only the device can say what became of it")
	c.report(pc5, script.ExecutionID, customTestLockDone(customTestKey1, "done before"), 0)
	assert.Equal(t, customLockLocked, c.latest(pc5).Status)
	assert.False(t, c.latest(pc5).NotRestarted)
	assert.Empty(t, c.notifications(customNotifyLockUnclear, true), "known now")
	done = c.notifications(customNotifyLockDone, false)
	assert.Contains(t, done[0], "pc-5||The device had taken the TPM key off its drive when it first got the lock, and could only say so now. Its recovery key (ID "+customTestKey1+") opens it.")
	// From here on as after every lock: the follow-up, and a new key.
	restore = c.followUp(pc5)
	c.report(pc5, restore.ExecutionID, customTestLockLifted, 0)
	assert.False(t, c.live(pc5))
	assert.Contains(t, c.onePending(pc5).ScriptContents, "$ReplaceKey = $true")

	// --- Canceled in Fleet's own activity list before the device had it ---

	pc6 := c.newPC("pc-6")
	script = c.asked(pc6)
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, pc6.ID, script.ExecutionID)
	require.NoError(t, err)
	closeCanceledRuns()
	require.NoError(t, customLocksSweep(c.ctx))
	latest = c.latest(pc6)
	assert.Equal(t, customLockCanceled, latest.Status)
	assert.Equal(t, "Canceled in Fleet before the device picked it up. Nothing was locked.", latest.Detail)
	assert.Equal(t, customLockCanceledInFleet, latest.CanceledBy)
	assert.False(t, c.live(pc6))
	_, err = customOnScriptFetch(c.ctx, pc6.ID, script, nil)
	require.True(t, fleet.IsNotFound(err), "%v", err)

	// --- Canceled there after the device had it: not known, until the device says ---

	pc7 := c.newPC("pc-7")
	script = c.asked(pc7)
	_, err = c.fetch(pc7, script.ExecutionID)
	require.NoError(t, err)
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, pc7.ID, script.ExecutionID)
	require.NoError(t, err)
	closeCanceledRuns()
	latest = c.latest(pc7)
	assert.Equal(t, customLockUnclear, latest.Status, "not withdrawn: the device has it, and may have run it")
	assert.Contains(t, latest.Detail, "had picked the lock up when it was canceled in Fleet's activity list")
	assert.NotContains(t, latest.Detail, "Nothing was locked")
	require.ErrorAs(t, c.cancel(admin, pc7).Err, &conflict, "there is nothing left to withdraw")
	require.NoError(t, customLocksSweep(c.ctx))
	require.NoError(t, customLocksSweep(c.ctx))
	assert.Equal(t, customLockUnclear, c.latest(pc7).Status)
	assert.True(t, c.live(pc7))
	// IT is told, once: whoever canceled it may think that was the end of it.
	unclear = c.notifications(customNotifyLockUnclear, true)
	require.Len(t, unclear, 1)
	assert.Contains(t, unclear[0], "pc-7||The lock was canceled in Fleet's activity list after the device had picked it up, and the device has not answered. It may have locked itself")
	// It is not handed out a second time.
	_, err = customOnScriptFetch(c.ctx, pc7.ID, script, nil)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	// The device answers: it locked itself. That answer counts, canceled or not.
	saved := c.save(pc7, script.ExecutionID, customTestLockDone(customTestKey1, "task"), 0)
	require.True(t, saved.Canceled, "Fleet keeps the answer, and says the run was canceled")
	customOnScriptResult(c.ctx, saved)
	latest = c.latest(pc7)
	assert.Equal(t, customLockLocked, latest.Status)
	assert.Contains(t, latest.Detail, "the device already had it")
	assert.Empty(t, c.notifications(customNotifyLockUnclear, true), "known now")
	done = c.notifications(customNotifyLockDone, false)
	assert.Contains(t, done[0], "pc-7||The lock had been withdrawn or canceled in Fleet, but the device already had it.")
	// The same, with the server down at the moment the answer came: found by the sweep.
	pc8 := c.newPC("pc-8")
	script = c.asked(pc8)
	_, err = c.fetch(pc8, script.ExecutionID)
	require.NoError(t, err)
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, pc8.ID, script.ExecutionID)
	require.NoError(t, err)
	closeCanceledRuns()
	c.save(pc8, script.ExecutionID, customTestLockDone(customTestKey1, "task"), 0)
	assert.Equal(t, customLockUnclear, c.latest(pc8).Status)
	toldBefore := len(c.notifications(customNotifyLockUnclear, false))
	require.NoError(t, customLocksSweep(c.ctx))
	assert.Equal(t, customLockLocked, c.latest(pc8).Status)
	assert.Len(t, c.notifications(customNotifyLockUnclear, false), toldBefore, "the answer is read first: nothing was unclear")
	// And when the device, canceled like that, answers that it did not lock itself: no alarm.
	pc9 := c.newPC("pc-9")
	script = c.asked(pc9)
	_, err = c.fetch(pc9, script.ExecutionID)
	require.NoError(t, err)
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, pc9.ID, script.ExecutionID)
	require.NoError(t, err)
	failedBefore := len(c.notifications(customNotifyLockFailed, false))
	customOnScriptResult(c.ctx, c.save(pc9, script.ExecutionID, customTestLockRefused("Drive C: is not fully encrypted (EncryptionInProgress), so it was not locked. Nothing was changed."), 1))
	assert.Equal(t, customLockFailed, c.latest(pc9).Status)
	assert.False(t, c.live(pc9))
	assert.Len(t, c.notifications(customNotifyLockFailed, false), failedBefore)

	// --- It never said "done", and the follow-up finds that it was locked all the same ---

	// (The script was stopped after it had taken the TPM key off.) Someone read the key
	// and typed it, so it is replaced like after every other lock.
	pc10 := c.newPC("pc-10")
	script = c.asked(pc10)
	_, err = c.fetch(pc10, script.ExecutionID)
	require.NoError(t, err)
	c.report(pc10, script.ExecutionID, "ERROR: The BitLocker service is not available.", 1)
	require.Equal(t, customLockUnclear, c.latest(pc10).Status)
	restore = c.followUp(pc10)
	c.report(pc10, restore.ExecutionID, customTestLockLifted, 0)
	latest = c.latest(pc10)
	assert.Equal(t, customLockLocked, latest.Status, "it was locked, though it never said so")
	require.NotNil(t, latest.UnlockedAt)
	require.NotNil(t, latest.LockedAt)
	assert.False(t, latest.LockedAt.After(*latest.UnlockedAt))
	assert.False(t, c.live(pc10))
	lifted = c.notifications(customNotifyLockLifted, false)
	assert.Contains(t, lifted[0], "pc-10||The device was unlocked with its recovery key and reported to Fleet again.")
	assert.Contains(t, c.onePending(pc10).ScriptContents, "$ReplaceKey = $true")
	assert.Empty(t, c.notifications(customNotifyLockUnclear, true))
	// Not so when the TPM key was put back for another reason than this lock.
	pc11 := c.newPC("pc-11")
	script = c.asked(pc11)
	_, err = c.fetch(pc11, script.ExecutionID)
	require.NoError(t, err)
	c.report(pc11, script.ExecutionID, "ERROR: The BitLocker service is not available.", 1)
	restore = c.followUp(pc11)
	c.report(pc11, restore.ExecutionID, customLockLiftedMarker+"\r\ntpm: put back\r\nnote: none\r\n", 0)
	assert.Equal(t, customLockUnclear, c.latest(pc11).Status)
	assert.False(t, c.live(pc11))
	assert.Empty(t, c.pending(pc11), "nobody had to read the key")

	// --- The follow-up found nothing to do, and then the device says that it locked itself ---

	// (Canceled in Fleet after the pick-up; the device ran the lock later than the follow-up.)
	// The lock counts again, and the follow-up is done again.
	pc12 := c.newPC("pc-12")
	script = c.asked(pc12)
	_, err = c.fetch(pc12, script.ExecutionID)
	require.NoError(t, err)
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, pc12.ID, script.ExecutionID)
	require.NoError(t, err)
	closeCanceledRuns()
	require.NoError(t, customLocksSweep(c.ctx))
	restore = c.followUp(pc12)
	c.report(pc12, restore.ExecutionID, customTestLockNothing, 0)
	require.False(t, c.live(pc12))
	c.exec(`UPDATE custom_locks SET lifted_at = lifted_at - INTERVAL 1 MINUTE WHERE host_id = ?`, pc12.ID)
	customOnScriptResult(c.ctx, c.save(pc12, script.ExecutionID, customTestLockDone(customTestKey1, "task"), 0))
	latest = c.latest(pc12)
	assert.Equal(t, customLockLocked, latest.Status)
	assert.Nil(t, latest.UnlockedAt, "what the follow-up found before the device locked itself does not count")
	assert.True(t, c.live(pc12))
	restore = c.followUp(pc12)
	c.report(pc12, restore.ExecutionID, customTestLockLifted, 0)
	assert.False(t, c.live(pc12))
	assert.Contains(t, c.onePending(pc12).ScriptContents, "$ReplaceKey = $true")
}

// The key someone read to unlock a device is replaced: not while the device is being
// locked again, and when it cannot be done, IT is told.
func TestCustomLockKeyReplacementMySQL(t *testing.T) {
	c := newCustomLockTest(t)
	admin := c.adminCtx
	var conflict *fleet.ConflictError
	attempts := func(h *fleet.Host) int {
		return c.count(`SELECT replace_attempts FROM custom_locks WHERE host_id = ? ORDER BY id LIMIT 1`, h.ID)
	}
	later := func(h *fleet.Host) {
		c.exec(`UPDATE custom_locks SET replace_tried_at = replace_tried_at - INTERVAL 1 HOUR WHERE host_id = ?`, h.ID)
		require.NoError(t, customLocksSweep(c.ctx))
	}

	// --- Unlocked, and the BitLocker script fails every time ---

	pc := c.newPC("pc-1")
	c.locked(pc)
	restore := c.followUp(pc)
	c.report(pc, restore.ExecutionID, customTestLockLifted, 0)
	for attempt := 1; attempt <= customLockReplaceAttempts; attempt++ {
		require.Equal(t, attempt, attempts(pc))
		replace := c.onePending(pc)
		require.Contains(t, replace.ScriptContents, "$ReplaceKey = $true")
		require.NoError(t, customLocksSweep(c.ctx))
		require.Len(t, c.pending(pc), 1, "not a second one while one is on its way, nor before its time")
		c.report(pc, replace.ExecutionID, "ERROR: The BitLocker service is not available.", 1)
		require.NoError(t, customLocksSweep(c.ctx))
		assert.Empty(t, c.pending(pc), "tried again later, not every minute")
		assert.Empty(t, c.notifications(customNotifyLockKeyKept, false), "not given up yet")
		later(pc)
	}
	// Given up: the key that was read and typed is still the device's key, and IT is told.
	assert.Empty(t, c.pending(pc), "not tried a fourth time")
	assert.Equal(t, customLockReplaceAttempts, attempts(pc))
	kept := c.notifications(customNotifyLockKeyKept, true)
	require.Len(t, kept, 1)
	assert.Contains(t, kept[0], "pc-1||This device was unlocked with its recovery key (ID "+customTestKey1+"), and that key is still its key")
	assert.Contains(t, kept[0], "Use \"Replace key\" in the BitLocker recovery key card")
	assert.Equal(t, []string{customTestKey1}, c.keys(pc))
	later(pc)
	later(pc)
	assert.Len(t, c.notifications(customNotifyLockKeyKept, false), 1, "told once")
	// Replaced by hand after all: the entry is settled by itself.
	resp, err := customRunRecoveryKeyScriptEndpoint(admin, &customRunRecoveryKeyScriptRequest{ID: pc.ID, Replace: true}, nil)
	require.NoError(t, err)
	require.NoError(t, resp.Error())
	c.sendKey(pc, customTestKey2, customTestPwd2)
	later(pc)
	assert.Len(t, c.notifications(customNotifyLockKeyKept, true), 1, "the new key is not confirmed yet: the old one still opens the disk")
	c.report(pc, c.onePending(pc).ExecutionID, customTestConfirmOutput(customTestKey2), 0)
	later(pc)
	assert.Empty(t, c.notifications(customNotifyLockKeyKept, true))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_locks WHERE host_id = ? AND key_replaced_at IS NOT NULL`, pc.ID))
	assert.Empty(t, c.pending(pc))

	// --- Locked again before the key was replaced: the key is left alone until that lock is over ---

	pc2 := c.newPC("pc-2")
	c.locked(pc2)
	restore = c.followUp(pc2)
	c.report(pc2, restore.ExecutionID, customTestLockLifted, 0)
	replace := c.onePending(pc2)
	c.report(pc2, replace.ExecutionID, "ERROR: The BitLocker service is not available.", 1)
	require.Equal(t, 1, attempts(pc2))
	// Fleet still holds the one key, confirmed: the device can be locked with it.
	second := c.asked(pc2)
	later(pc2)
	later(pc2)
	require.Len(t, c.pending(pc2), 1, "no BitLocker script behind a lock that is on its way")
	assert.Equal(t, second.ExecutionID, c.onePending(pc2).ExecutionID)
	assert.Equal(t, 1, attempts(pc2), "and that is not counted as a try")
	_, err = c.fetch(pc2, second.ExecutionID)
	require.NoError(t, err)
	c.report(pc2, second.ExecutionID, customTestLockDone(customTestKey1, "task"), 0)
	later(pc2)
	assert.Equal(t, 1, attempts(pc2), "nor while the device is locked")
	// Nothing of ours queues the BitLocker script for a device with a live lock.
	job, err := customBitLockerEscrowJob(c.host(pc2), true)
	require.NoError(t, err)
	job.Source = customRunBySystem
	run, locked, err := customQueueBitLockerUnlessLocked(c.ctx, job)
	require.NoError(t, err)
	assert.True(t, locked)
	assert.Nil(t, run)
	resp, err = customRunRecoveryKeyScriptEndpoint(admin, &customRunRecoveryKeyScriptRequest{ID: pc2.ID, Replace: true}, nil)
	require.NoError(t, err)
	require.ErrorAs(t, resp.Error(), &conflict)
	// Unlocked again: now it is replaced, once, for both locks.
	restore = c.followUp(pc2)
	c.report(pc2, restore.ExecutionID, customTestLockLifted, 0)
	assert.False(t, c.live(pc2))
	replace = c.onePending(pc2)
	require.Contains(t, replace.ScriptContents, "$ReplaceKey = $true")
	c.sendKey(pc2, customTestKey2, customTestPwd2)
	c.report(pc2, c.onePending(pc2).ExecutionID, customTestConfirmOutput(customTestKey2), 0)
	later(pc2)
	assert.Empty(t, c.pending(pc2))
	assert.Equal(t, 2, c.count(`SELECT COUNT(*) FROM custom_locks WHERE host_id = ? AND key_replaced_at IS NOT NULL`, pc2.ID))
	assert.Len(t, c.notifications(customNotifyLockKeyKept, false), 1, "nothing was given up on for this device (the one entry is pc-1's)")
	assert.Equal(t, []string{customTestKey2}, c.keys(pc2))
}

// A lock is tied to one agent enrolment, a request is never lost half-way, and nothing is
// handed out that nobody could record.
func TestCustomLockNeverBehindOnesBackMySQL(t *testing.T) {
	c := newCustomLockTest(t)
	admin := c.adminCtx

	// --- Still waiting when its device's agent is enrolled anew ---

	pc := c.newPC("pc-1")
	script := c.asked(pc)
	c.online(pc, false) // it was off, for weeks; then someone reinstalled it
	test.SetOrbitEnrollment(t, pc, c.ds)
	_, err := c.fetch(pc, script.ExecutionID)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	latest := c.latest(pc)
	assert.Equal(t, customLockCanceled, latest.Status)
	assert.Contains(t, latest.Detail, "the device enrolled afresh (it was set up again) before it picked the lock up. Nothing was locked.")
	assert.Nil(t, latest.PickedUpAt)
	told := c.notifications(customNotifyLockFailed, true)
	require.Len(t, told, 1)
	assert.Contains(t, told[0], "pc-1||A lock was still waiting for this device when it enrolled afresh")
	_, err = c.fetch(pc, script.ExecutionID)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	assert.Len(t, c.notifications(customNotifyLockFailed, false), 1, "told once")
	assert.False(t, c.live(pc))

	// --- The request was cut off before its script was queued ---

	pc2 := c.newPC("pc-2")
	insert := func(h *fleet.Host, nonce string, age time.Duration) {
		c.exec(`INSERT INTO custom_locks (host_id, host_name, nonce, agent_key_sha256, recovery_key_id, user_id, user_email, requested_at)
VALUES (?, ?, ?, ?, ?, ?, ?, NOW(6) - INTERVAL ? SECOND)`,
			h.ID, h.Hostname, nonce, customEnrollmentFingerprint(c.host(h)), customTestKey1, c.admin.ID, c.admin.Email, int(age.Seconds()))
	}
	insert(pc2, "00000000000000000000000000000001", time.Second)
	assert.True(t, c.live(pc2), "on record before anything is queued")
	require.NoError(t, customLocksSweep(c.ctx))
	assert.Equal(t, customLockPending, c.latest(pc2).Status, "it may still be on its way into the queue")
	c.exec(`UPDATE custom_locks SET requested_at = requested_at - INTERVAL 1 HOUR WHERE host_id = ?`, pc2.ID)
	require.NoError(t, customLocksSweep(c.ctx))
	latest = c.latest(pc2)
	assert.Equal(t, customLockFailed, latest.Status)
	assert.Equal(t, "The request could not be put in the device's queue. Nothing was locked.", latest.Detail)
	told = c.notifications(customNotifyLockFailed, true)
	require.Len(t, told, 2)
	assert.Contains(t, told[0], "pc-2||The request to lock this device never reached the device's queue")
	assert.False(t, c.live(pc2))
	require.NoError(t, customLocksSweep(c.ctx))
	assert.Len(t, c.notifications(customNotifyLockFailed, false), 2, "told once")
	// Should its script have reached the queue all the same, it is not handed over.
	want, err := customRenderLock("00000000000000000000000000000001", customEnrollmentFingerprint(c.host(pc2)), customTestKey1,
		customLockKeyProof(customTestPwd1, "00000000000000000000000000000001"))
	require.NoError(t, err)
	stray, err := c.ds.NewHostScriptExecutionRequest(c.ctx, &fleet.HostScriptRequestPayload{HostID: pc2.ID, ScriptContents: want})
	require.NoError(t, err)
	_, err = c.fetch(pc2, stray.ExecutionID)
	require.True(t, fleet.IsNotFound(err), "%v", err)

	// A request whose run is not on record yet is not handed over either (the device asks again).
	pc3 := c.newPC("pc-3")
	insert(pc3, "00000000000000000000000000000002", time.Second)
	want, err = customRenderLock("00000000000000000000000000000002", customEnrollmentFingerprint(c.host(pc3)), customTestKey1,
		customLockKeyProof(customTestPwd1, "00000000000000000000000000000002"))
	require.NoError(t, err)
	early, err := c.ds.NewHostScriptExecutionRequest(c.ctx, &fleet.HostScriptRequestPayload{HostID: pc3.ID, ScriptContents: want})
	require.NoError(t, err)
	_, err = c.fetch(pc3, early.ExecutionID)
	require.ErrorContains(t, err, "still being written")
	assert.False(t, fleet.IsNotFound(err), "the device asks again")
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_locks WHERE host_id = ? AND fetched_at IS NOT NULL`, pc3.ID))

	// --- Our code is not running: no lock is handed out, everything else is ---

	pc4 := c.newPC("pc-4")
	script = c.asked(pc4)
	customCoreReady.Store(false)
	_, err = c.fetch(pc4, script.ExecutionID)
	hello := &fleet.HostScriptResult{HostID: pc4.ID, ExecutionID: "another-script", ScriptContents: "Write-Output 'hello'"}
	handed, helloErr := customOnScriptFetch(c.ctx, pc4.ID, hello, nil)
	customCoreReady.Store(true)
	require.ErrorContains(t, err, "locks are not handed out")
	assert.False(t, fleet.IsNotFound(err), "the device asks again later")
	require.NoError(t, helloErr)
	assert.Same(t, hello, handed)
	assert.Nil(t, c.latest(pc4).PickedUpAt)
	_, err = c.fetch(pc4, script.ExecutionID)
	require.NoError(t, err)
	assert.NotNil(t, c.latest(pc4).PickedUpAt)

	// --- A device that is deleted while locked: nothing is queued for what is not there ---

	pc5 := c.newPC("pc-5")
	c.locked(pc5)
	require.NoError(t, c.ds.DeleteHost(c.ctx, pc5.ID))
	c.exec(`UPDATE custom_locks SET locked_at = locked_at - INTERVAL 1 HOUR WHERE host_id = ?`, pc5.ID)
	require.NoError(t, customLocksSweep(c.ctx))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE host_id = ? AND script = ?`, pc5.ID, customScriptLockRestore))

	// --- Two admins at once: one lock ---

	pc6 := c.newPC("pc-6")
	results := make(chan error, 2)
	for range 2 {
		go func() {
			resp, err := customLockHostEndpoint(admin, &customLockHostRequest{ID: pc6.ID, Confirm: "pc-6"}, nil)
			if err == nil {
				err = resp.Error()
			}
			results <- err
		}()
	}
	first, second := <-results, <-results
	if first == nil {
		first, second = second, first
	}
	require.NoError(t, second, "one of the two goes through")
	var conflict *fleet.ConflictError
	require.ErrorAs(t, first, &conflict, "the other is told")
	assert.Len(t, c.pending(pc6), 1)
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_locks WHERE host_id = ?`, pc6.ID))

	// --- Still waiting when Fleet can no longer show the key it was asked with ---

	// (The device was offline; meanwhile the server was started without its escrow key.)
	pc7 := c.newPC("pc-7")
	script = c.asked(pc7)
	customRecoveryKeys.key = nil
	_, err = c.fetch(pc7, script.ExecutionID)
	customRecoveryKeys.key = c.key
	require.True(t, fleet.IsNotFound(err), "%v", err)
	latest = c.latest(pc7)
	assert.Equal(t, customLockCanceled, latest.Status)
	assert.Contains(t, latest.Detail, "Fleet could no longer show the recovery key the lock was asked with. Nothing was locked.")
	assert.Nil(t, latest.PickedUpAt)
	assert.False(t, c.live(pc7))
	toldBefore := len(told)
	told = c.notifications(customNotifyLockFailed, true)
	require.Len(t, told, toldBefore+1)
	assert.Contains(t, told[0], "pc-7||A lock was waiting for this device, and Fleet can no longer show the recovery key it was asked with")
	_, err = c.fetch(pc7, script.ExecutionID)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	// The same when the key Fleet holds is another one by then.
	pc8 := c.newPC("pc-8")
	script = c.asked(pc8)
	c.exec(`UPDATE custom_locks SET recovery_key_id = ? WHERE host_id = ?`, customTestKey2, pc8.ID)
	_, err = c.fetch(pc8, script.ExecutionID)
	require.True(t, fleet.IsNotFound(err), "%v", err)
	assert.Equal(t, customLockCanceled, c.latest(pc8).Status)
	// A device that has the lock already is not asked a second time: it may be locked.
	pc9 := c.newPC("pc-9")
	script = c.asked(pc9)
	_, err = c.fetch(pc9, script.ExecutionID)
	require.NoError(t, err)
	customRecoveryKeys.key = nil
	_, err = c.fetch(pc9, script.ExecutionID)
	customRecoveryKeys.key = c.key
	require.NoError(t, err)
	assert.Equal(t, customLockPending, c.latest(pc9).Status)
}

// Policy automation leaves a device alone while it is locked: its drive has no TPM
// protector on purpose. Once it is unlocked, the key is replaced and all is as before.
func TestCustomLockAndAutomationMySQL(t *testing.T) {
	lockTest := newCustomLockTest(t)
	c := &customAutomationTest{lockTest.customCoreTest}
	admin := lockTest.adminCtx

	pc := c.newHost("pc-1", "windows", true)
	stored := c.policy("Recovery key is stored in Fleet (C:)", "windows")
	require.NoError(t, c.set(admin, stored, customSetPolicyAutomationRequest{
		Action: customActionScript, ScriptWindows: customScriptBitLocker, Attempts: 1, WaitMinutes: 60, WhenExhausted: customExhaustedNotify,
	}))
	c.answer(pc, stored, false)
	c.engine()
	c.sendKey(pc, customTestKey1, customTestPwd1)
	c.report(pc, c.onePending(pc).ExecutionID, customTestConfirmOutput(customTestKey1), 0)
	c.answer(pc, stored, true)
	c.engine()
	require.Empty(t, c.pending(pc))
	require.Zero(t, c.openCount())
	require.Equal(t, -1, c.attempts(pc, stored), "the count starts again when the device passes")

	lockTest.locked(pc)
	// Before it restarts the device reports once more: without a TPM protector the policy fails.
	c.answer(pc, stored, false)
	c.engine()
	assert.Empty(t, c.pending(pc), "no BitLocker script for a device that is locked")
	assert.Equal(t, -1, c.attempts(pc, stored))
	assert.Zero(t, c.openCount())

	// Unlocked: the follow-up puts the TPM protector back, and the key is replaced.
	restore := lockTest.followUp(pc)
	c.report(pc, restore.ExecutionID, customTestLockLifted, 0)
	replace := c.onePending(pc)
	assert.Contains(t, replace.ScriptContents, "$ReplaceKey = $true")
	// The policy's own fix joins the run that is already on its way: no second script.
	c.answer(pc, stored, false)
	c.engine()
	require.Len(t, c.pending(pc), 1)
	assert.Equal(t, 1, c.attempts(pc, stored))
	c.sendKey(pc, customTestKey2, customTestPwd2)
	c.report(pc, c.onePending(pc).ExecutionID, customTestConfirmOutput(customTestKey2), 0)
	c.answer(pc, stored, true)
	c.engine()
	assert.Empty(t, c.pending(pc))
	assert.Zero(t, c.openCount())
	assert.Equal(t, []string{customTestKey2}, lockTest.keys(pc))
}
