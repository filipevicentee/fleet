package service

// CUSTOM: passwords. The whole way of a password change against a real database: asked
// for in the UI, queued for the device, reported by the device, read by IT, dropped
// after a day. The device's part is played by the test (the script itself is run in
// custom_passwords_test.go).

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomPasswordsMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	admin, maintainer, observer := c.as(c.admin), c.as(test.UserMaintainer), c.as(test.UserObserver)
	var forbidden *authz.Forbidden
	var conflict *fleet.ConflictError

	status := func(who context.Context, h *fleet.Host) customPasswordStatusResponse {
		resp, err := customGetPasswordStatusEndpoint(who, &customPasswordRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		return resp.(customPasswordStatusResponse)
	}
	change := func(who context.Context, h *fleet.Host, username string, force *bool) customPasswordStatusResponse {
		resp, err := customChangePasswordEndpoint(who, &customChangePasswordRequest{ID: h.ID, Username: username, ForceChange: force}, nil)
		require.NoError(t, err)
		return resp.(customPasswordStatusResponse)
	}
	reveal := func(who context.Context, h *fleet.Host, changeID uint64) customRevealPasswordResponse {
		resp, err := customRevealPasswordEndpoint(who, &customRevealPasswordRequest{ID: h.ID, ChangeID: changeID}, nil)
		require.NoError(t, err)
		return resp.(customRevealPasswordResponse)
	}
	addAccount := func(h *fleet.Host, uid int, name, kind string) {
		c.exec(`INSERT INTO host_users (host_id, uid, username, groupname, user_type, shell) VALUES (?, ?, ?, '', ?, '')`, h.ID, uid, name, kind)
	}
	// answer plays the device reporting the waiting "change password" run.
	answer := func(h *fleet.Host, password string, notes ...string) {
		t.Helper()
		run := c.onePending(h)
		c.report(h, run.ExecutionID, customTestTempPasswordOutput(t, c.key, password, customTestNonce(t, run.ScriptContents), notes...), 0)
	}
	no := false

	pc := c.newHost("pc-1", "windows", true)
	addAccount(pc, 500, "Administrator", "local")
	addAccount(pc, 501, "Guest", "local")
	addAccount(pc, 1001, "maria", "local")
	addAccount(pc, 1002, "joao", "local")
	addAccount(pc, 18, "SYSTEM", "special")

	// --- Who may do what ---

	st := status(admin, pc)
	require.NoError(t, st.Err)
	assert.True(t, st.Supported)
	assert.True(t, st.Configured)
	assert.Equal(t, []string{"Administrator", "joao", "maria"}, st.Accounts, "the device's own local accounts, nothing of Windows' own")
	assert.Nil(t, st.Latest)
	assert.Equal(t, 24, st.KeepHours)
	require.NoError(t, status(maintainer, pc).Err)

	require.ErrorAs(t, status(observer, pc).Err, &forbidden)
	require.ErrorAs(t, change(observer, pc, "maria", nil).Err, &forbidden)
	require.ErrorAs(t, reveal(observer, pc, 1).Err, &forbidden)
	assert.Empty(t, c.pending(pc), "nothing was queued for someone who may not")

	// --- What can be asked for ---

	require.ErrorContains(t, change(admin, pc, "nobody", nil).Err, "Choose one of the device's local accounts")
	require.ErrorContains(t, change(admin, pc, "Guest", nil).Err, "Choose one of the device's local accounts")
	require.ErrorContains(t, change(admin, pc, "", nil).Err, "Choose one of the device's local accounts")
	mac := c.newHost("mac-1", "darwin", true)
	assert.False(t, status(admin, mac).Supported)
	assert.Empty(t, status(admin, mac).Accounts)
	require.ErrorContains(t, change(admin, mac, "maria", nil).Err, "only available for Windows")
	noAgent := c.newHost("pc-no-agent", "windows", false)
	addAccount(noAgent, 1001, "maria", "local")
	require.ErrorContains(t, change(admin, noAgent, "maria", nil).Err, fleet.RunScriptDisabledErrMsg)
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_password_changes`), "a request that could not be queued leaves no record")

	// --- A change, from the request to the password ---

	st = change(admin, pc, "MARIA", nil) // typed in another case: the device's spelling is used
	require.NoError(t, st.Err)
	require.NotNil(t, st.Latest)
	first := st.Latest
	assert.Equal(t, "maria", first.Username)
	assert.True(t, first.ForceChange, "asking for a new password at the next sign-in is the default")
	assert.Equal(t, customPasswordPending, first.Status)
	assert.Equal(t, c.admin.Email, first.RequestedBy)

	run := c.onePending(pc)
	assert.Contains(t, run.ScriptContents, "$UserB64 = 'bWFyaWE='\n")
	assert.Contains(t, run.ScriptContents, "$ForceChange = $true\n")
	assert.NotContains(t, run.ScriptContents, customEscrowCertificatePlaceholder)
	require.NotNil(t, run.UserID, "Fleet shows who ran the script")
	assert.Equal(t, c.admin.ID, *run.UserID)
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE host_id = ? AND script = ? AND source = ? AND user_email = ?`,
		pc.ID, customScriptChangePassword, customRunByUser, c.admin.Email))

	// One at a time per device, and nothing to read yet.
	require.ErrorAs(t, change(admin, pc, "joao", nil).Err, &conflict)
	require.ErrorContains(t, reveal(admin, pc, first.ID).Err, "has not reported")
	require.Error(t, reveal(admin, pc, first.ID+100).Err)
	require.Error(t, reveal(admin, mac, first.ID).Err, "a change is only read through its own device")

	answer(pc, "Abcd-2345-wxyz", "never_expires_off", "written by the device, for everyone to read")
	st = status(admin, pc)
	require.NotNil(t, st.Latest)
	assert.Equal(t, customPasswordReady, st.Latest.Status)
	assert.Equal(t, customPasswordRemarks["never_expires_off"], st.Latest.Note, "the server's words, never the device's")
	require.NotNil(t, st.Latest.ExpiresAt)
	assert.WithinDuration(t, time.Now().Add(customPasswordKeepFor), *st.Latest.ExpiresAt, time.Minute)
	assert.Equal(t, uint(0), st.Latest.Views)
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_password_changes WHERE cms LIKE '%Abcd-2345-wxyz%'`), "only ciphertext is kept")
	assert.Equal(t, []string{"pc-1||Account maria · a new password must be chosen at the next sign-in · " + customPasswordRemarks["never_expires_off"]},
		c.notifications(customNotifyPasswordChanged, false))
	assert.Equal(t, 0, c.openCount(), "a record, not something that needs attention")

	shown := reveal(maintainer, pc, first.ID)
	require.NoError(t, shown.Err)
	assert.Equal(t, "maria", shown.Username)
	assert.Equal(t, "Abcd-2345-wxyz", shown.Password)
	st = status(admin, pc)
	assert.Equal(t, uint(1), st.Latest.Views)
	assert.Equal(t, test.UserMaintainer.Email, st.Latest.LastViewedBy)
	// Every reading is on record by itself, and listed for everyone to see.
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_password_views WHERE change_id = ? AND host_id = ? AND username = 'maria' AND user_email = ?`,
		first.ID, pc.ID, test.UserMaintainer.Email))
	assert.Equal(t, []string{"pc-1||Account maria"}, c.notifications(customNotifyPasswordShown, false))

	// The same result looked at again (the catch-up after a restart): nothing doubles.
	ours, err := customScriptRunPending(c.ctx, pc.ID, customScriptChangePassword)
	require.NoError(t, err)
	assert.Nil(t, ours, "the run is finished")
	var runID uint64
	require.NoError(t, c.db.GetContext(c.ctx, &runID, `SELECT id FROM custom_script_runs WHERE execution_id = ?`, run.ExecutionID))
	again, err := customScriptRunByID(c.ctx, runID)
	require.NoError(t, err)
	require.NoError(t, customScriptRunHandle(c.ctx, again,
		customTestTempPasswordOutput(t, c.key, "Abcd-2345-wxyz", customTestNonce(t, run.ScriptContents))))
	assert.Len(t, c.notifications(customNotifyPasswordChanged, false), 1)
	assert.Equal(t, "Abcd-2345-wxyz", reveal(admin, pc, first.ID).Password)
	assert.Equal(t, 2, c.count(`SELECT COUNT(*) FROM custom_password_views WHERE change_id = ?`, first.ID))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_password_views WHERE change_id = ? AND user_email = ?`, first.ID, c.admin.Email),
		"the first reader is not overwritten by the second")
	// A notification that could not be written the first time is written when the result
	// is looked at again, and only then.
	c.exec(`UPDATE custom_password_changes SET notified_at = NULL WHERE id = ?`, first.ID)
	c.exec(`DELETE FROM custom_notifications WHERE type = ?`, customNotifyPasswordChanged)
	require.NoError(t, customScriptRunHandle(c.ctx, again,
		customTestTempPasswordOutput(t, c.key, "Abcd-2345-wxyz", customTestNonce(t, run.ScriptContents), "never_expires_off")))
	require.NoError(t, customScriptRunHandle(c.ctx, again,
		customTestTempPasswordOutput(t, c.key, "Abcd-2345-wxyz", customTestNonce(t, run.ScriptContents), "never_expires_off")))
	assert.Len(t, c.notifications(customNotifyPasswordChanged, false), 1)

	// --- A second change of the same account, without "must change" ---

	st = change(admin, pc, "maria", &no)
	require.NoError(t, st.Err)
	second := st.Latest
	assert.NotEqual(t, first.ID, second.ID)
	assert.False(t, second.ForceChange)
	assert.Contains(t, c.onePending(pc).ScriptContents, "$ForceChange = $false\n")
	assert.Equal(t, "Abcd-2345-wxyz", reveal(admin, pc, first.ID).Password, "the old one stays readable until the new one is set")
	answer(pc, "Wxyz-6789-abcd")
	assert.Equal(t, customPasswordReady, status(admin, pc).Latest.Status)
	assert.Equal(t, "Wxyz-6789-abcd", reveal(admin, pc, second.ID).Password)
	require.ErrorContains(t, reveal(admin, pc, first.ID).Err, "no longer kept", "the password before it opens nothing any more")
	assert.Contains(t, c.notifications(customNotifyPasswordChanged, false)[0], "pc-1||Account maria")
	assert.NotContains(t, c.notifications(customNotifyPasswordChanged, false)[0], "must be chosen")

	// --- What a device may not do ---

	// A ciphertext that was not made in this run (copied from another run's output).
	st = change(admin, pc, "joao", nil)
	require.NoError(t, st.Err)
	replayed := c.onePending(pc)
	c.report(pc, replayed.ExecutionID, customTestTempPasswordOutput(t, c.key, "Wxyz-6789-abcd", customTestNonce(t, run.ScriptContents)), 0)
	st = status(admin, pc)
	assert.Equal(t, customPasswordFailed, st.Latest.Status)
	assert.Contains(t, st.Latest.Detail, "no password that this server could read")
	require.ErrorContains(t, reveal(admin, pc, st.Latest.ID).Err, "has not reported")

	// A ciphertext for another server's key.
	st = change(admin, pc, "joao", nil)
	require.NoError(t, st.Err)
	foreign := c.onePending(pc)
	c.report(pc, foreign.ExecutionID,
		customTestTempPasswordOutput(t, newCustomTestEscrowKey(t), "Qrst-2345-abcd", customTestNonce(t, foreign.ScriptContents)), 0)
	assert.Equal(t, customPasswordFailed, status(admin, pc).Latest.Status)

	// The script's own failure: its words reach the dialog.
	st = change(admin, pc, "joao", nil)
	require.NoError(t, st.Err)
	failing := c.onePending(pc)
	c.report(pc, failing.ExecutionID, "ERROR: There is no local account named 'joao' on this device.\r\n", 1)
	st = status(admin, pc)
	assert.Equal(t, customPasswordFailed, st.Latest.Status)
	assert.Equal(t, "There is no local account named 'joao' on this device.", st.Latest.Detail)
	assert.Empty(t, c.notifications(customNotifyScriptFailed, false), "whoever asked sees it in the dialog; no notification")
	assert.Len(t, c.notifications(customNotifyPasswordChanged, false), 2, "only the two changes that happened are on record")

	// --- Canceled in Fleet before the device got it ---

	st = change(admin, pc, "joao", nil)
	require.NoError(t, st.Err)
	canceled := c.onePending(pc)
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, pc.ID, canceled.ExecutionID)
	require.NoError(t, err)
	c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 10 MINUTE WHERE execution_id = ?`, canceled.ExecutionID)
	require.NoError(t, customScriptRunsCatchUp(c.ctx))
	st = status(admin, pc)
	assert.Equal(t, customPasswordCanceled, st.Latest.Status)
	assert.Contains(t, st.Latest.Detail, "was not changed")
	require.NoError(t, change(admin, pc, "joao", nil).Err, "and another one can be asked for")
	answer(pc, "Mnpq-2345-rstu")

	// --- Kept for a day, then dropped ---

	st = status(admin, pc)
	last := st.Latest
	assert.Equal(t, customPasswordReady, last.Status)
	require.NoError(t, customPasswordsExpire(c.ctx))
	assert.Equal(t, "Mnpq-2345-rstu", reveal(admin, pc, last.ID).Password, "not due yet")
	c.exec(`UPDATE custom_password_changes SET expires_at = NOW(6) - INTERVAL 1 MINUTE WHERE id = ?`, last.ID)
	assert.Equal(t, customPasswordExpired, status(admin, pc).Latest.Status)
	require.ErrorContains(t, reveal(admin, pc, last.ID).Err, "no longer kept", "due, even before the clean-up has run")
	require.NoError(t, customPasswordsExpire(c.ctx))
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_password_changes WHERE cms IS NOT NULL AND expires_at < NOW(6)`))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_password_changes WHERE id = ? AND cms IS NULL AND removed_at IS NOT NULL`, last.ID))
	assert.Equal(t, customPasswordExpired, status(admin, pc).Latest.Status)
	// maria's second password is not due and stays.
	assert.Equal(t, "Wxyz-6789-abcd", reveal(admin, pc, second.ID).Password)

	// --- Rare orders of events ---

	// A result has arrived but is not dealt with yet (the server stopped at that moment):
	// that change still counts as under way, so no second one is queued on top of it.
	st = change(admin, pc, "joao", nil)
	require.NoError(t, st.Err)
	held := c.onePending(pc)
	heldOutput := customTestTempPasswordOutput(t, c.key, "Held-2345-back", customTestNonce(t, held.ScriptContents))
	c.save(pc, held.ExecutionID, heldOutput, 0)
	c.exec(`UPDATE custom_script_runs SET finished_at = NOW(6), exit_code = 0 WHERE execution_id = ?`, held.ExecutionID)
	require.ErrorAs(t, change(admin, pc, "joao", nil).Err, &conflict)
	assert.Equal(t, customPasswordPending, status(admin, pc).Latest.Status)

	// Should a newer change of the same account be reported first all the same, the older
	// result that turns up afterwards must not take its place: only the password the
	// account really has can be read.
	c.exec(`UPDATE custom_script_runs SET handled_at = NOW(6) WHERE execution_id = ?`, held.ExecutionID)
	st = change(admin, pc, "joao", nil)
	require.NoError(t, st.Err)
	newer := st.Latest
	answer(pc, "Newr-2345-pass")
	var heldRunID uint64
	require.NoError(t, c.db.GetContext(c.ctx, &heldRunID, `SELECT id FROM custom_script_runs WHERE execution_id = ?`, held.ExecutionID))
	heldRun, err := customScriptRunByID(c.ctx, heldRunID)
	require.NoError(t, err)
	require.NoError(t, customScriptRunHandle(c.ctx, heldRun, heldOutput))
	assert.Equal(t, "Newr-2345-pass", reveal(admin, pc, newer.ID).Password)
	assert.Equal(t, customPasswordReady, status(admin, pc).Latest.Status)
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_password_changes WHERE host_id = ? AND username = 'joao' AND id < ? AND cms IS NOT NULL`, pc.ID, newer.ID),
		"the late one is noted, not kept")
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_password_changes c JOIN custom_script_runs r ON r.nonce = c.nonce
WHERE r.execution_id = ? AND c.stored_at IS NOT NULL AND c.cms IS NULL`, held.ExecutionID))

	// Two people at the same moment: the second waits for the first, and is then told.
	oldWait := customPasswordLockWait
	customPasswordLockWait = 0
	unlock, err := customPasswordLock(c.ctx, pc.ID)
	require.NoError(t, err)
	require.ErrorContains(t, change(admin, pc, "maria", nil).Err, "Someone else is changing a password")
	unlock()
	customPasswordLockWait = oldWait
	otherPC := c.newHost("pc-2", "windows", true)
	addAccount(otherPC, 1001, "maria", "local")
	unlock, err = customPasswordLock(c.ctx, pc.ID)
	require.NoError(t, err)
	require.NoError(t, change(admin, otherPC, "maria", nil).Err, "another device is not held up")
	unlock()
	answer(otherPC, "Othr-2345-pass")

	// A script that Fleet queued but that we could not put on record is taken back out of
	// the device's queue: it must not change a password that nobody could then read.
	full, err := c.ds.Host(c.ctx, otherPC.ID)
	require.NoError(t, err)
	c.exec(`RENAME TABLE custom_script_runs TO custom_script_runs_away`)
	_, err = customQueueScript(c.ctx, customScriptJob{
		Host: full, Script: customScriptChangePassword, Contents: "Write-Output 'never runs'", Nonce: "x",
		Source: customRunByUser, User: c.admin,
	})
	c.exec(`RENAME TABLE custom_script_runs_away TO custom_script_runs`)
	require.ErrorContains(t, err, "record script run")
	assert.Empty(t, c.pending(otherPC), "nothing is left waiting for the device")
	// And through the endpoint a request that cannot be queued leaves no request behind.
	c.exec(`RENAME TABLE custom_script_runs TO custom_script_runs_away`)
	lost := change(admin, otherPC, "maria", nil)
	c.exec(`RENAME TABLE custom_script_runs_away TO custom_script_runs`)
	require.Error(t, lost.Err)
	assert.Empty(t, c.pending(otherPC))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_password_changes WHERE host_id = ?`, otherPC.ID))

	// --- Without an escrow key nothing is set that could not be kept safe ---

	customRecoveryKeys.key = nil
	assert.False(t, status(admin, pc).Configured)
	require.ErrorContains(t, change(admin, pc, "maria", nil).Err, "no escrow key")
	assert.Empty(t, c.pending(pc))
}

// A password IT typed goes the other way, from Fleet to the device: it must be nowhere
// readable on the way, and gone from Fleet when the run has ended, however it ended.
func TestCustomTypedPasswordsMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	admin := c.as(c.admin)
	var conflict *fleet.ConflictError

	status := func(h *fleet.Host) customPasswordStatusResponse {
		resp, err := customGetPasswordStatusEndpoint(admin, &customPasswordRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		return resp.(customPasswordStatusResponse)
	}
	change := func(h *fleet.Host, username, password string, force bool) customPasswordStatusResponse {
		resp, err := customChangePasswordEndpoint(admin,
			&customChangePasswordRequest{ID: h.ID, Username: username, ForceChange: &force, Password: password}, nil)
		require.NoError(t, err)
		return resp.(customPasswordStatusResponse)
	}
	reveal := func(h *fleet.Host, changeID uint64) customRevealPasswordResponse {
		resp, err := customRevealPasswordEndpoint(admin, &customRevealPasswordRequest{ID: h.ID, ChangeID: changeID}, nil)
		require.NoError(t, err)
		return resp.(customRevealPasswordResponse)
	}
	// secrets counts the secret variables of ours that exist in Fleet at this moment.
	secrets := func() int {
		return c.count(`SELECT COUNT(*) FROM secret_variables WHERE name LIKE 'CUSTOM\_PW\_%'`)
	}
	set := func(account string, mustChange bool) string {
		out := customTypedPasswordMarker + "\r\n"
		if mustChange {
			return out + "note: never_expires_off\r\npassword_changed: " + account + ", a new one must be chosen at the next sign-in\r\n"
		}
		return out + "password_changed: " + account + "\r\n"
	}

	pc := c.newHost("pc-1", "windows", true)
	for uid, name := range map[int]string{1001: "maria", 1002: "joao"} {
		c.exec(`INSERT INTO host_users (host_id, uid, username, groupname, user_type, shell) VALUES (?, ?, ?, '', 'local', '')`, pc.ID, uid, name)
	}
	full, err := c.ds.Host(c.ctx, pc.ID)
	require.NoError(t, err)
	require.NotNil(t, full.OrbitNodeKey)
	agentKey := *full.OrbitNodeKey

	// --- What can be typed ---

	for password, problem := range map[string]string{
		" Summer-2026": "Remove the space", "Summer-2026 ": "Remove the space",
		"two\nlines": "without line breaks", strings.Repeat("x", 128): "at most 127 characters",
		"Sum\u200bmer-2026": "without invisible characters",
	} {
		require.ErrorContains(t, change(pc, "maria", password, true).Err, problem)
	}
	require.ErrorContains(t, change(pc, "nobody", "Summer-2026", true).Err, "Choose one of the device's local accounts")
	noAgent := c.newHost("pc-no-agent", "windows", false)
	c.exec(`INSERT INTO host_users (host_id, uid, username, groupname, user_type, shell) VALUES (?, 1001, 'maria', '', 'local', '')`, noAgent.ID)
	require.ErrorContains(t, change(noAgent, "maria", "Summer-2026", true).Err, fleet.RunScriptDisabledErrMsg)
	assert.Empty(t, c.pending(pc))
	assert.Zero(t, secrets())
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_password_changes`))

	// --- A typed password, from the request to the device ---

	const typed = `Summer-2026 ção's "x" $(whoami)`
	st := change(pc, "maria", typed, true)
	require.NoError(t, st.Err)
	require.NotNil(t, st.Latest)
	first := st.Latest
	assert.True(t, first.Typed)
	assert.True(t, first.ForceChange)
	assert.Equal(t, customPasswordPending, first.Status)

	run := c.onePending(pc)
	nonce := customTestNonce(t, run.ScriptContents)
	// What Fleet keeps and shows of the script: a name, no password in any form.
	assert.Contains(t, run.ScriptContents, "$TypedSealed = '$FLEET_SECRET_"+customTypedSecretPrefix+strings.ToUpper(nonce)+"'\n")
	assert.NotContains(t, run.ScriptContents, "Summer")
	assert.Equal(t, 1, secrets())
	// What Fleet hands to the device: the same script with the sealed password in place.
	delivered, err := c.ds.ExpandEmbeddedSecrets(c.ctx, run.ScriptContents)
	require.NoError(t, err)
	assert.NotContains(t, delivered, "Summer")
	m := regexp.MustCompile(`(?m)^\$TypedSealed = '([A-Za-z0-9+/=]+)'$`).FindStringSubmatch(delivered)
	require.NotNil(t, m, "the sealed password is in the delivered script")
	opened, ok := customTestUnseal(t, agentKey, nonce, m[1])
	require.True(t, ok, "it opens with this device's agent key and this run's one-time value")
	assert.Equal(t, typed, opened)
	_, ok = customTestUnseal(t, "another-device", nonce, m[1])
	assert.False(t, ok)
	// And nowhere in the database is it readable: not the password, not even what is sealed
	// for the device (Fleet keeps that encrypted with the server's private key).
	for _, probe := range []string{"Summer", m[1]} {
		assert.Zero(t, c.count(`SELECT COUNT(*) FROM script_contents WHERE contents LIKE CONCAT('%', ?, '%')`, probe), probe)
		assert.Zero(t, c.count(`SELECT COUNT(*) FROM secret_variables WHERE value LIKE CONCAT('%', ?, '%')`, probe), probe)
		assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_password_changes WHERE cms LIKE CONCAT('%', ?, '%') OR note LIKE CONCAT('%', ?, '%')`, probe, probe), probe)
	}

	require.ErrorAs(t, change(pc, "joao", "Winter-2026", true).Err, &conflict, "one at a time per device")
	assert.Equal(t, 1, secrets(), "and the refused one left nothing behind")

	c.report(pc, run.ExecutionID, set("maria", true), 0)
	st = status(pc)
	require.NotNil(t, st.Latest)
	assert.Equal(t, customPasswordDone, st.Latest.Status)
	assert.True(t, st.Latest.Typed)
	assert.Equal(t, customPasswordRemarks["never_expires_off"], st.Latest.Note)
	assert.Zero(t, secrets(), "the secret variable is gone as soon as the run has ended")
	_, err = c.ds.ExpandEmbeddedSecrets(c.ctx, run.ScriptContents)
	require.Error(t, err, "the stored script can no longer be filled in")
	assert.Equal(t, []string{"pc-1||Account maria · typed in Fleet · a new password must be chosen at the next sign-in · " + customPasswordRemarks["never_expires_off"]},
		c.notifications(customNotifyPasswordChanged, false))
	require.ErrorContains(t, reveal(pc, first.ID).Err, "a typed password is not kept")
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_password_changes WHERE cms IS NOT NULL`))

	// --- A typed password takes the place of one the device made before ---

	st = change(pc, "joao", "", false)
	require.NoError(t, st.Err)
	made := st.Latest
	assert.False(t, made.Typed)
	random := c.onePending(pc)
	assert.NotContains(t, random.ScriptContents, "$TypedSealed = '$")
	assert.Zero(t, secrets(), "a password the device makes needs no secret variable")
	c.report(pc, random.ExecutionID, customTestTempPasswordOutput(t, c.key, "Abcd-2345-wxyz", customTestNonce(t, random.ScriptContents)), 0)
	assert.Equal(t, "Abcd-2345-wxyz", reveal(pc, made.ID).Password)
	st = change(pc, "joao", "Winter-2026", false)
	require.NoError(t, st.Err)
	c.report(pc, c.onePending(pc).ExecutionID, set("joao", false), 0)
	assert.Equal(t, customPasswordDone, status(pc).Latest.Status)
	require.ErrorContains(t, reveal(pc, made.ID).Err, "no longer kept", "the earlier password opens nothing any more")
	assert.Contains(t, c.notifications(customNotifyPasswordChanged, false)[0], "pc-1||Account joao · typed in Fleet")
	assert.NotContains(t, c.notifications(customNotifyPasswordChanged, false)[0], "must be chosen")

	// --- When it does not work, the secret is gone all the same ---

	// Windows refuses the password.
	require.NoError(t, change(pc, "maria", "x", true).Err)
	c.report(pc, c.onePending(pc).ExecutionID,
		"ERROR: Windows did not accept the password typed in Fleet for 'maria': The password does not meet the password policy requirements.\r\n", 1)
	st = status(pc)
	assert.Equal(t, customPasswordFailed, st.Latest.Status)
	assert.Contains(t, st.Latest.Detail, "does not meet the password policy requirements")
	assert.Zero(t, secrets())

	// The device answers, but not that it set the password.
	require.NoError(t, change(pc, "maria", "Summer-2026", true).Err)
	c.report(pc, c.onePending(pc).ExecutionID, "password_changed: maria\r\n", 0)
	st = status(pc)
	assert.Equal(t, customPasswordFailed, st.Latest.Status)
	assert.Contains(t, st.Latest.Detail, "not that it set the password")
	assert.Zero(t, secrets())
	assert.Len(t, c.notifications(customNotifyPasswordChanged, false), 3, "only changes that happened are on record")

	// Canceled in Fleet before the device got it.
	require.NoError(t, change(pc, "maria", "Summer-2026", true).Err)
	canceled := c.onePending(pc)
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, pc.ID, canceled.ExecutionID)
	require.NoError(t, err)
	assert.Equal(t, 1, secrets())
	c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 10 MINUTE WHERE execution_id = ?`, canceled.ExecutionID)
	require.NoError(t, customScriptRunsCatchUp(c.ctx))
	require.NoError(t, customPasswordsSweep(c.ctx))
	assert.Equal(t, customPasswordCanceled, status(pc).Latest.Status)
	assert.Zero(t, secrets())

	// The device does not come for it within a day: withdrawn.
	require.NoError(t, change(pc, "maria", "Summer-2026", true).Err)
	waiting := c.onePending(pc)
	require.NoError(t, customPasswordsSweep(c.ctx))
	assert.Len(t, c.pending(pc), 1, "not before the day is over")
	assert.Equal(t, 1, secrets())
	c.exec(`UPDATE custom_password_changes SET requested_at = requested_at - INTERVAL 25 HOUR WHERE nonce = ?`, customTestNonce(t, waiting.ScriptContents))
	c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 25 HOUR WHERE execution_id = ?`, waiting.ExecutionID)
	require.NoError(t, customPasswordsSweep(c.ctx))
	assert.Len(t, c.pending(pc), 1, "not while the device is talking to Fleet: it may be running the script this very moment")
	c.online(pc, false)
	require.NoError(t, customPasswordsSweep(c.ctx))
	assert.Empty(t, c.pending(pc), "taken back out of the device's queue")
	c.online(pc, true)
	require.NoError(t, customScriptRunsCatchUp(c.ctx))
	require.NoError(t, customPasswordsSweep(c.ctx))
	assert.Equal(t, customPasswordCanceled, status(pc).Latest.Status)
	assert.Zero(t, secrets())
	// A password the device is to make is not withdrawn: it can wait for the device.
	require.NoError(t, change(pc, "maria", "", true).Err)
	patient := c.onePending(pc)
	c.exec(`UPDATE custom_password_changes SET requested_at = requested_at - INTERVAL 25 HOUR WHERE nonce = ?`, customTestNonce(t, patient.ScriptContents))
	require.NoError(t, customPasswordsSweep(c.ctx))
	assert.Len(t, c.pending(pc), 1)

	// --- Leftovers, however they came about ---

	answerPatient := func() {
		t.Helper()
		c.report(pc, patient.ExecutionID, customTestTempPasswordOutput(t, c.key, "Abcd-2345-wxyz", customTestNonce(t, patient.ScriptContents)), 0)
	}
	answerPatient()
	assert.Zero(t, secrets())

	// A secret variable of ours that no request remembers (the server stopped between
	// making it and noting it): deleted. Someone else's variable with a similar name: not.
	_, err = c.ds.CreateSecretVariable(c.ctx, customTypedSecretPrefix+strings.Repeat("AB", 16), "sealed")
	require.NoError(t, err)
	_, err = c.ds.CreateSecretVariable(c.ctx, customTypedSecretPrefix+"NOTES", "not ours")
	require.NoError(t, err)
	require.NoError(t, customPasswordsSweep(c.ctx))
	assert.Equal(t, 1, secrets())
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM secret_variables WHERE name = ?`, customTypedSecretPrefix+"NOTES"))
	c.exec(`DELETE FROM secret_variables WHERE name = ?`, customTypedSecretPrefix+"NOTES")

	// A request that got its row and its variable, but not the note of which variable: kept
	// while the request may still be in the making, deleted after.
	halfNonce := strings.Repeat("cd", 16)
	c.exec(`INSERT INTO custom_password_changes (host_id, username, force_change, nonce, user_id, user_email, typed) VALUES (?, 'maria', 1, ?, ?, ?, 1)`,
		pc.ID, halfNonce, c.admin.ID, c.admin.Email)
	_, err = c.ds.CreateSecretVariable(c.ctx, customTypedSecretPrefix+strings.ToUpper(halfNonce), "sealed")
	require.NoError(t, err)
	require.NoError(t, customPasswordsSweep(c.ctx))
	assert.Equal(t, 1, secrets(), "a request that is being made right now is left alone")
	c.exec(`UPDATE custom_password_changes SET requested_at = requested_at - INTERVAL 10 MINUTE WHERE nonce = ?`, halfNonce)
	require.NoError(t, customPasswordsSweep(c.ctx))
	assert.Zero(t, secrets())
	c.exec(`DELETE FROM custom_password_changes WHERE nonce = ?`, halfNonce)

	// Fleet has the script queued but our record of the run is gone: the script is taken
	// out of the queue BEFORE the variable goes. A script that names a variable Fleet no
	// longer has could never be fetched, and would hold up every later script of the device.
	require.NoError(t, change(pc, "maria", "Summer-2026", true).Err)
	lostRun := c.onePending(pc)
	c.exec(`DELETE FROM custom_script_runs WHERE execution_id = ?`, lostRun.ExecutionID)
	require.NoError(t, customPasswordsSweep(c.ctx))
	assert.Len(t, c.pending(pc), 1, "not within the first minutes")
	assert.Equal(t, 1, secrets())
	c.exec(`UPDATE custom_password_changes SET requested_at = requested_at - INTERVAL 10 MINUTE WHERE nonce = ?`, customTestNonce(t, lostRun.ScriptContents))
	require.NoError(t, customPasswordsSweep(c.ctx))
	assert.Empty(t, c.pending(pc), "nothing is left in the device's queue that Fleet could not hand out")
	assert.Zero(t, secrets())
	assert.Equal(t, customPasswordFailed, status(pc).Latest.Status)

	// Someone saved a script that names the variable: Fleet then refuses to delete it. Its
	// value is replaced instead, so what is left is a name with nothing behind it.
	require.NoError(t, change(pc, "maria", "Summer-2026", true).Err)
	named := c.onePending(pc)
	variable := customTypedSecretPrefix + strings.ToUpper(customTestNonce(t, named.ScriptContents))
	_, err = c.ds.NewScript(c.ctx, &fleet.Script{Name: "peek.ps1", ScriptContents: "Write-Output '$FLEET_SECRET_" + variable + "'"})
	require.NoError(t, err)
	c.report(pc, named.ExecutionID, set("maria", true), 0)
	assert.Equal(t, customPasswordDone, status(pc).Latest.Status)
	assert.Equal(t, 1, secrets(), "Fleet keeps the variable for the saved script")
	peeked, err := c.ds.ExpandEmbeddedSecrets(c.ctx, "$FLEET_SECRET_"+variable)
	require.NoError(t, err)
	assert.Equal(t, "-", peeked, "but there is nothing in it any more")
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_password_changes WHERE secret_id IS NOT NULL`), "and we are done with it")
	require.NoError(t, customPasswordsSweep(c.ctx))
	assert.Equal(t, 1, secrets(), "the sweep leaves a variable that has a (finished) request alone")

	// A new request, to have one waiting for the next part.
	require.NoError(t, change(pc, "maria", "", true).Err)

	// --- A server that got these tables before typed passwords existed ---

	c.exec(`ALTER TABLE custom_password_changes DROP COLUMN typed, DROP COLUMN secret_id, DROP COLUMN sign_out, DROP COLUMN sign_out_result`)
	columns := func() int {
		return c.count(`SELECT COUNT(*) FROM information_schema.columns
WHERE table_schema = DATABASE() AND table_name = 'custom_password_changes' AND column_name IN ('typed', 'secret_id', 'sign_out', 'sign_out_result')`)
	}
	require.Zero(t, columns())
	require.NoError(t, customCoreEnsureTables(c.ctx))
	assert.Equal(t, 4, columns())
	require.NoError(t, customCoreEnsureTables(c.ctx), "and again is a no-op")
	assert.Equal(t, customPasswordPending, status(pc).Latest.Status, "the requests that were there are read as before")
}

// Signing the account out right after the change: IT asks for it, the device does it, and
// what IT is told about it is what the device said, in the server's words.
func TestCustomPasswordSignOutMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	admin := c.as(c.admin)

	status := func(h *fleet.Host) *customPasswordChange {
		resp, err := customGetPasswordStatusEndpoint(admin, &customPasswordRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.(customPasswordStatusResponse).Err)
		require.NotNil(t, resp.(customPasswordStatusResponse).Latest)
		return resp.(customPasswordStatusResponse).Latest
	}
	change := func(h *fleet.Host, username, password string, signOut bool) *customPasswordChange {
		resp, err := customChangePasswordEndpoint(admin,
			&customChangePasswordRequest{ID: h.ID, Username: username, Password: password, SignOut: signOut}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.(customPasswordStatusResponse).Err)
		require.NotNil(t, resp.(customPasswordStatusResponse).Latest)
		return resp.(customPasswordStatusResponse).Latest
	}
	// answer plays the device: the password it made, and what it says about the sign-out.
	var lastOutput string
	answer := func(h *fleet.Host, password string, exitCode int, said ...string) {
		t.Helper()
		run := c.onePending(h)
		lastOutput = customTestTempPasswordOutput(t, c.key, password, customTestNonce(t, run.ScriptContents))
		for _, line := range said {
			lastOutput += line + "\r\n"
		}
		c.report(h, run.ExecutionID, lastOutput, exitCode)
	}
	newest := func() string { return c.notifications(customNotifyPasswordChanged, false)[0] }
	const mustChange = "pc-1||Account maria · a new password must be chosen at the next sign-in"

	pc := c.newHost("pc-1", "windows", true)
	c.exec(`INSERT INTO host_users (host_id, uid, username, groupname, user_type, shell) VALUES (?, 1001, 'maria', '', 'local', '')`, pc.ID)

	// --- Not asked for: the script is told not to, and nothing is said about it ---

	st := change(pc, "maria", "", false)
	assert.False(t, st.SignOut)
	assert.Contains(t, c.onePending(pc).ScriptContents, "$ForceChange = $true\n$SignOut = $false\n")
	// Whatever a device says about a sign-out nobody asked for is not taken up.
	answer(pc, "Abcd-2345-wxyz", 0, "signout: done")
	st = status(pc)
	assert.Equal(t, customPasswordReady, st.Status)
	assert.False(t, st.SignOut)
	assert.Empty(t, st.SignOutResult)
	assert.Empty(t, st.Note)
	assert.Equal(t, mustChange, newest())

	// --- Asked for: every answer a device can give ---

	for i, tc := range []struct {
		said   []string
		exit   int
		result string
		note   string
		detail string
	}{
		{[]string{"signout: done"}, 0, customPasswordSignOutDone, "", mustChange + " · signed out of the device"},
		{[]string{"signout: not_signed_in"}, 0, customPasswordSignOutNotSignedIn, "", mustChange + " · was not signed in"},
		{
			[]string{"signout: started"}, 0, customPasswordSignOutStarted, customPasswordSignOutRemarks[customPasswordSignOutStarted],
			mustChange + " · " + customPasswordSignOutRemarks[customPasswordSignOutStarted],
		},
		{
			[]string{"warning: could not sign 'maria' out: <b>Access is denied.</b>", "signout: failed"}, 0, customPasswordSignOutFailed,
			customPasswordSignOutRemarks[customPasswordSignOutFailed], mustChange + " · " + customPasswordSignOutRemarks[customPasswordSignOutFailed],
		},
		{
			// An agent that has an older copy of the script, or anything else: nothing said.
			nil, 0, customPasswordSignOutUnknown, customPasswordSignOutRemarks[customPasswordSignOutUnknown],
			mustChange + " · " + customPasswordSignOutRemarks[customPasswordSignOutUnknown],
		},
		{
			[]string{"signout: whatever a device makes up"}, 0, customPasswordSignOutUnknown, customPasswordSignOutRemarks[customPasswordSignOutUnknown],
			mustChange + " · " + customPasswordSignOutRemarks[customPasswordSignOutUnknown],
		},
		{
			// The script broke off after the password was set and before it got to the sign-out.
			[]string{"ERROR: something broke"}, 1, customPasswordSignOutUnknown,
			customPasswordRemarkScriptError + " " + customPasswordSignOutRemarks[customPasswordSignOutUnknown],
			mustChange + " · " + customPasswordRemarkScriptError + " " + customPasswordSignOutRemarks[customPasswordSignOutUnknown],
		},
	} {
		st = change(pc, "maria", "", true)
		assert.True(t, st.SignOut, "%d", i)
		assert.Empty(t, st.SignOutResult, "nothing is known before the device answers")
		assert.Equal(t, customPasswordPending, st.Status)
		assert.Contains(t, c.onePending(pc).ScriptContents, "$ForceChange = $true\n$SignOut = $true\n")
		password := fmt.Sprintf("Sign-out%d-pass", i)
		answer(pc, password, tc.exit, tc.said...)
		st = status(pc)
		assert.Equal(t, customPasswordReady, st.Status, "%d: the password is there whatever became of the sign-out", i)
		assert.True(t, st.SignOut, "%d", i)
		assert.Equal(t, tc.result, st.SignOutResult, "%d", i)
		assert.Equal(t, tc.note, st.Note, "%d: the server's words, never the device's", i)
		assert.Equal(t, tc.detail, newest(), "%d", i)
		resp, err := customRevealPasswordEndpoint(admin, &customRevealPasswordRequest{ID: pc.ID, ChangeID: st.ID}, nil)
		require.NoError(t, err)
		assert.Equal(t, password, resp.(customRevealPasswordResponse).Password, "%d", i)
	}
	assert.Zero(t, c.openCount(), "records, nothing that needs attention")

	// The same result looked at again (the catch-up after a restart): nothing changes, and
	// a notification that could not be written the first time says the same as it would have.
	st = change(pc, "maria", "", true)
	answer(pc, "Once-more-pass1", 0, "signout: done")
	var runID uint64
	require.NoError(t, c.db.GetContext(c.ctx, &runID, `SELECT MAX(id) FROM custom_script_runs WHERE host_id = ?`, pc.ID))
	again, err := customScriptRunByID(c.ctx, runID)
	require.NoError(t, err)
	before := len(c.notifications(customNotifyPasswordChanged, false))
	require.NoError(t, customScriptRunHandle(c.ctx, again, lastOutput))
	assert.Equal(t, customPasswordSignOutDone, status(pc).SignOutResult)
	assert.Len(t, c.notifications(customNotifyPasswordChanged, false), before)
	c.exec(`UPDATE custom_password_changes SET notified_at = NULL WHERE id = ?`, st.ID)
	c.exec(`DELETE FROM custom_notifications WHERE type = ?`, customNotifyPasswordChanged)
	require.NoError(t, customScriptRunHandle(c.ctx, again, lastOutput))
	assert.Equal(t, []string{mustChange + " · signed out of the device"}, c.notifications(customNotifyPasswordChanged, false))

	// --- A typed password, and signed out ---

	st = change(pc, "maria", "Summer-2026", true)
	assert.True(t, st.Typed)
	assert.True(t, st.SignOut)
	typedRun := c.onePending(pc)
	assert.Regexp(t, `\$SignOut = \$true\n\$TypedSealed = '\$FLEET_SECRET_`, typedRun.ScriptContents)
	c.report(pc, typedRun.ExecutionID, customTypedPasswordMarker+"\r\nsignout: done\r\npassword_changed: maria, a new one must be chosen at the next sign-in, signed out\r\n", 0)
	st = status(pc)
	assert.Equal(t, customPasswordDone, st.Status)
	assert.Equal(t, customPasswordSignOutDone, st.SignOutResult)
	assert.Empty(t, st.Note)
	assert.Equal(t, "pc-1||Account maria · typed in Fleet · a new password must be chosen at the next sign-in · signed out of the device", newest())

	// A typed password the device refused: nothing was changed, so nothing about a sign-out.
	st = change(pc, "maria", "Summer-2026", true)
	refused := c.onePending(pc)
	c.report(pc, refused.ExecutionID, "ERROR: Windows did not accept the password typed in Fleet for 'maria': too short\r\n", 1)
	st = status(pc)
	assert.Equal(t, customPasswordFailed, st.Status)
	assert.True(t, st.SignOut)
	assert.Empty(t, st.SignOutResult)
}
