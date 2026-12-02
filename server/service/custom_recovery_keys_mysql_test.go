package service

// CUSTOM: recoverykeys. The recovery key store against a real MySQL with Fleet's schema,
// with the test playing the device: a key is stored when its script result arrives, the
// device is told, the key is confirmed, replaced, shown, and ends up in the archive when
// its device is deleted. Needs MYSQL_TEST=1 and `docker compose up -d mysql_test`; it
// does not need Redis.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/datastore/mysql/mysqltest"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	customTestKey1 = "{11111111-AAAA-BBBB-CCCC-000000000001}"
	customTestKey2 = "{22222222-AAAA-BBBB-CCCC-000000000002}"
	customTestKey3 = "{33333333-AAAA-BBBB-CCCC-000000000003}"
	customTestPwd1 = "100000-100000-100000-100000-100000-100000-100000-100000"
	customTestPwd2 = "200000-200000-200000-200000-200000-200000-200000-200000"
	customTestPwd3 = "300000-300000-300000-300000-300000-300000-300000-300000"
)

func customTestConfirmOutput(keyID string) string {
	return customEscrowConfirmedMarker + "\r\nrecovery_key_id: " + keyID + "\r\nremoved_other_recovery_passwords: 1\r\n"
}

func TestCustomRecoveryKeyStoreMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	ctx, admin := c.ctx, c.as(c.admin)
	maintainer, observer := c.as(test.UserMaintainer), c.as(test.UserObserver)
	var forbidden *authz.Forbidden

	status := func(who context.Context, h *fleet.Host) customRecoveryKeyStatusResponse {
		resp, err := customGetRecoveryKeyStatusEndpoint(who, &customRecoveryKeyRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		return resp.(customRecoveryKeyStatusResponse)
	}
	reveal := func(who context.Context, h *fleet.Host) customRevealRecoveryKeyResponse {
		resp, err := customRevealRecoveryKeyEndpoint(who, &customRecoveryKeyRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		return resp.(customRevealRecoveryKeyResponse)
	}
	runScript := func(who context.Context, h *fleet.Host, replace bool) customRunRecoveryKeyScriptResponse {
		resp, err := customRunRecoveryKeyScriptEndpoint(who, &customRunRecoveryKeyScriptRequest{ID: h.ID, Replace: replace}, nil)
		require.NoError(t, err)
		return resp.(customRunRecoveryKeyScriptResponse)
	}
	keyIDs := func(st customRecoveryKeyStatusResponse) []string {
		ids := []string{}
		for _, k := range st.Keys {
			ids = append(ids, k.RecoveryKeyID)
		}
		return ids
	}
	views := func(h *fleet.Host) int {
		return c.count(`SELECT COUNT(*) FROM custom_recovery_key_views WHERE host_id = ?`, h.ID)
	}
	refetch := func(h *fleet.Host) bool {
		return c.count(`SELECT refetch_requested FROM hosts WHERE id = ?`, h.ID) == 1
	}

	pc, other := c.newHost("pc", "windows", true), c.newHost("other", "windows", true)
	full, err := c.ds.Host(ctx, pc.ID)
	require.NoError(t, err)
	enrollment := customEnrollmentFingerprint(full)
	require.Regexp(t, customSHA256HexRE, enrollment)

	// Nothing stored yet.
	st := status(observer, pc)
	require.NoError(t, st.Err)
	assert.True(t, st.Configured)
	assert.Empty(t, st.Keys)
	assert.False(t, st.Busy)
	assert.True(t, fleet.IsNotFound(reveal(admin, pc).Err))

	// "Turn on BitLocker and store the key": whoever may run scripts on the device.
	require.ErrorAs(t, runScript(observer, pc, false).Err, &forbidden)
	assert.Empty(t, c.pending(pc))
	started := runScript(admin, pc, false)
	require.NoError(t, started.Err)
	escrowRun := c.onePending(pc)
	assert.Equal(t, started.ExecutionID, escrowRun.ExecutionID)
	want, err := customRenderBitLockerEscrow(false, customTestNonce(t, escrowRun.ScriptContents))
	require.NoError(t, err)
	assert.Equal(t, want, escrowRun.ScriptContents, "the device gets the built-in script with this server's certificate")
	assert.Nil(t, escrowRun.PolicyID, "our runs never use Fleet's own policy automation")
	assert.True(t, status(observer, pc).Busy)
	var conflict *fleet.ConflictError
	require.ErrorAs(t, runScript(admin, pc, true).Err, &conflict, "one key change at a time")
	assert.Len(t, c.pending(pc), 1)

	// The device sends its key: stored (ciphertext only), and Fleet queues the confirmation.
	c.sendKey(pc, customTestKey1, customTestPwd1)
	st = status(observer, pc)
	require.Len(t, st.Keys, 1)
	assert.Equal(t, customTestKey1, st.Keys[0].RecoveryKeyID)
	assert.False(t, st.Keys[0].Confirmed)
	assert.True(t, st.Busy, "the confirmation is on its way")
	assert.Empty(t, status(admin, other).Keys, "another device's key must not leak")
	var dump []byte
	require.NoError(t, c.db.GetContext(ctx, &dump, `SELECT cms FROM custom_recovery_key_store WHERE host_id = ?`, pc.ID))
	assert.NotContains(t, string(dump), "100000", "the database only ever holds ciphertext")
	statusJSON, err := json.Marshal(st)
	require.NoError(t, err)
	assert.NotContains(t, string(statusJSON), "100000", "the status never contains the password")

	confirmRun := c.onePending(pc)
	wantConfirm, err := customRenderBitLockerConfirm(customTestKey1, enrollment)
	require.NoError(t, err)
	assert.Equal(t, wantConfirm, confirmRun.ScriptContents, "Fleet names the key it holds and the enrolment it holds it for")

	// The key can be shown before the device confirmed: it is on the device.
	require.ErrorAs(t, reveal(observer, pc).Err, &forbidden)
	assert.Zero(t, views(pc))
	shown := reveal(admin, pc)
	require.NoError(t, shown.Err)
	require.Len(t, shown.Keys, 1)
	assert.Equal(t, customTestPwd1, shown.Keys[0].RecoveryPassword)
	assert.Equal(t, 1, views(pc))
	assert.Equal(t, []string{"pc||Key ID " + customTestKey1}, c.notifications(customNotifyKeyShown, false))
	st = status(observer, pc)
	require.NotNil(t, st.LastViewedAt)
	assert.Equal(t, c.admin.Email, st.LastViewedBy)

	// The device confirms: the key counts as confirmed, and the device is asked to report
	// again so that its policy turns green without waiting for the hourly check.
	c.exec(`UPDATE hosts SET refetch_requested = 0 WHERE id = ?`, pc.ID)
	c.report(pc, confirmRun.ExecutionID, customTestConfirmOutput(customTestKey1), 0)
	st = status(observer, pc)
	require.Len(t, st.Keys, 1)
	assert.True(t, st.Keys[0].Confirmed)
	assert.False(t, st.Busy)
	assert.True(t, refetch(pc))
	assert.Empty(t, c.pending(pc))

	// "Replace key": until the device confirms the new key, both open the disk and both are shown.
	require.NoError(t, runScript(admin, pc, true).Err)
	replaceRun := c.onePending(pc)
	assert.Contains(t, replaceRun.ScriptContents, "'\n$ReplaceKey = $true\n")
	assert.NotEqual(t, customTestNonce(t, escrowRun.ScriptContents), customTestNonce(t, replaceRun.ScriptContents), "every run has its own one-time value")
	c.sendKey(pc, customTestKey2, customTestPwd2)
	assert.Equal(t, []string{customTestKey1, customTestKey2}, keyIDs(status(observer, pc)), "the confirmed key first")
	shown = reveal(maintainer, pc)
	require.NoError(t, shown.Err)
	require.Len(t, shown.Keys, 2)
	assert.Equal(t, []string{customTestPwd1, customTestPwd2}, []string{shown.Keys[0].RecoveryPassword, shown.Keys[1].RecoveryPassword})
	assert.Equal(t, 3, views(pc), "each key that was shown is recorded")
	confirmRun = c.onePending(pc)
	assert.Contains(t, confirmRun.ScriptContents, "$KeyId = '"+customTestKey2+"'")
	c.report(pc, confirmRun.ExecutionID, customTestConfirmOutput(customTestKey2), 0)
	st = status(observer, pc)
	assert.Equal(t, []string{customTestKey2}, keyIDs(st), "the replaced key no longer opens the disk and is no longer offered")
	assert.True(t, st.Keys[0].Confirmed)

	// A confirmation that fails on the device: the key stays unconfirmed and IT is told.
	require.NoError(t, runScript(admin, pc, true).Err)
	c.sendKey(pc, customTestKey3, customTestPwd3)
	c.report(pc, c.onePending(pc).ExecutionID, "ERROR: Recovery key "+customTestKey3+" is not on this device. Nothing was changed.", 1)
	assert.Equal(t, []string{customTestKey2, customTestKey3}, keyIDs(status(observer, pc)))
	require.Len(t, c.notifications(customNotifyScriptFailed, true), 1)
	assert.Contains(t, c.notifications(customNotifyScriptFailed, true)[0], "is not on this device")
	// The device sends the key again (its script runs again, the policy still fails there):
	// a new confirmation goes out, and when it succeeds the earlier failure is closed.
	require.NoError(t, runScript(admin, pc, false).Err)
	c.sendKey(pc, customTestKey3, customTestPwd3)
	c.report(pc, c.onePending(pc).ExecutionID, customTestConfirmOutput(customTestKey3), 0)
	assert.Equal(t, []string{customTestKey3}, keyIDs(status(observer, pc)))
	assert.Empty(t, c.notifications(customNotifyScriptFailed, true))

	// What is NOT accepted as a device's key. The escrow certificate is public, so being
	// able to open a ciphertext proves nothing about where it came from.
	refused := func(name string, send func(run *fleet.HostScriptResult) string) {
		require.NoError(t, runScript(admin, other, false).Err, name)
		run := c.onePending(other)
		c.report(other, run.ExecutionID, send(run), 0)
		assert.Empty(t, status(admin, other).Keys, name)
		assert.Empty(t, c.pending(other), "%s: nothing is confirmed to the device", name)
	}
	refused("encrypted for another key pair", func(run *fleet.HostScriptResult) string {
		return customTestEscrowOutputFor(t, newCustomTestEscrowKey(t), customTestKey1, customTestKey1, customTestPwd1, customTestNonce(t, run.ScriptContents))
	})
	refused("header names another key", func(run *fleet.HostScriptResult) string {
		return customTestEscrowOutputFor(t, c.key, customTestKey1, customTestKey2, customTestPwd1, customTestNonce(t, run.ScriptContents))
	})
	refused("not a BitLocker key ID", func(run *fleet.HostScriptResult) string {
		return customTestEscrowOutputFor(t, c.key, "{X}'; evil", "{X}'; evil", customTestPwd1, customTestNonce(t, run.ScriptContents))
	})
	refused("made without this run's one-time value", func(*fleet.HostScriptResult) string {
		return customTestEscrowOutput(t, c.key, customTestKey1, customTestKey1, customTestPwd1)
	})
	refused("made in another run", func(*fleet.HostScriptResult) string {
		return customTestEscrowOutputFor(t, c.key, customTestKey1, customTestKey1, customTestPwd1, strings.Repeat("ab", 16))
	})
	// The replay: what another device once sent is in Fleet's script results, readable by
	// anyone who can see them. Printing it again on this device must not make it this
	// device's key (that would let a maintainer read a deleted device's key).
	var copied string
	require.NoError(t, c.db.GetContext(ctx, &copied, `
SELECT hsr.output FROM host_script_results hsr JOIN custom_recovery_key_store s ON s.execution_id = hsr.execution_id
WHERE s.host_id = ? AND s.recovery_key_id = ?`, pc.ID, customTestKey3))
	require.Contains(t, copied, customEscrowMarker)
	refused("copied from another device's script result", func(*fleet.HostScriptResult) string { return copied })
	// The same from a script that is not ours at all: its output is not even looked at.
	byHand, err := c.ds.NewHostScriptExecutionRequest(ctx, &fleet.HostScriptRequestPayload{HostID: other.ID, ScriptContents: "Write-Output (copied block)"})
	require.NoError(t, err)
	c.report(other, byHand.ExecutionID, copied, 0)
	assert.Empty(t, status(admin, other).Keys)
	assert.Empty(t, c.pending(other))
	assert.True(t, fleet.IsNotFound(reveal(admin, other).Err))

	// A key ID never gets another recovery password than the one Fleet holds for it:
	// whoever could do that would make IT read out a key that does not open the disk.
	require.NoError(t, runScript(admin, pc, false).Err)
	c.sendKey(pc, customTestKey3, customTestPwd1)
	assert.Empty(t, c.pending(pc))
	shown = reveal(admin, pc)
	require.NoError(t, shown.Err)
	require.Len(t, shown.Keys, 1)
	assert.Equal(t, customTestPwd3, shown.Keys[0].RecoveryPassword)

	// A server without the escrow key cannot check anything, so it stores nothing, shows
	// nothing and cannot even build the script.
	require.NoError(t, runScript(admin, other, false).Err)
	customRecoveryKeys.key = nil
	c.sendKey(other, customTestKey1, customTestPwd1)
	st = status(admin, other)
	assert.False(t, st.Configured)
	assert.Empty(t, st.Keys)
	assert.Empty(t, c.pending(other))
	var bad *fleet.BadRequestError
	require.ErrorAs(t, reveal(admin, pc).Err, &bad)
	require.ErrorContains(t, runScript(admin, other, false).Err, "no escrow key")
	customRecoveryKeys.key = c.key

	// The device confirms an older key while a newer one is still on its way: the newer
	// one stays valid (the device keeps it too) and becomes the key once it is confirmed.
	// Queued by hand here; the buttons and the engine never put two changes under way at once.
	racer := c.newHost("racer", "windows", true)
	racerHost, err := c.ds.Host(ctx, racer.ID)
	require.NoError(t, err)
	for range 2 {
		job, err := customBitLockerEscrowJob(racerHost, true)
		require.NoError(t, err)
		job.Source = customRunBySystem
		_, err = customQueueScript(ctx, job)
		require.NoError(t, err)
	}
	escrows := c.pending(racer)
	require.Len(t, escrows, 2)
	c.report(racer, escrows[0].ExecutionID, customTestEscrowOutputFor(t, c.key, customTestKey1, customTestKey1, customTestPwd1, customTestNonce(t, escrows[0].ScriptContents)), 0)
	c.report(racer, escrows[1].ExecutionID, customTestEscrowOutputFor(t, c.key, customTestKey2, customTestKey2, customTestPwd2, customTestNonce(t, escrows[1].ScriptContents)), 0)
	confirms := c.pending(racer)
	require.Len(t, confirms, 2)
	c.report(racer, confirms[0].ExecutionID, customTestConfirmOutput(customTestKey1), 0)
	assert.Equal(t, []string{customTestKey1, customTestKey2}, keyIDs(status(observer, racer)), "the newer key is not written off")
	c.report(racer, confirms[1].ExecutionID, customTestConfirmOutput(customTestKey2), 0)
	assert.Equal(t, []string{customTestKey2}, keyIDs(status(observer, racer)))

	// Devices that cannot run the script say why.
	require.ErrorContains(t, runScript(admin, c.newHost("mac", "darwin", true), false).Err, "only for Windows")
	require.ErrorContains(t, runScript(admin, c.newHost("no-agent", "windows", false), false).Err, fleet.RunScriptDisabledErrMsg)

	// The archive. Empty while every key's device exists; admins only.
	archive := func(who context.Context, query string) customListRecoveryKeyArchiveResponse {
		resp, err := customListRecoveryKeyArchiveEndpoint(who, &customListRecoveryKeyArchiveRequest{Query: query}, nil)
		require.NoError(t, err)
		return resp.(customListRecoveryKeyArchiveResponse)
	}
	revealArchived := func(who context.Context, id uint64) customRevealRecoveryKeyResponse {
		resp, err := customRevealArchivedRecoveryKeyEndpoint(who, &customArchivedRecoveryKeyRequest{ID: id}, nil)
		require.NoError(t, err)
		return resp.(customRevealRecoveryKeyResponse)
	}
	require.Error(t, archive(maintainer, "").Err, "maintainers cannot open the archive")
	require.Error(t, archive(observer, "").Err)
	listed := archive(admin, "")
	require.NoError(t, listed.Err)
	assert.Empty(t, listed.Keys)
	var storedID uint64
	require.NoError(t, c.db.GetContext(ctx, &storedID,
		`SELECT id FROM custom_recovery_key_store WHERE host_id = ? AND recovery_key_id = ?`, pc.ID, customTestKey3))
	assert.True(t, fleet.IsNotFound(revealArchived(admin, storedID).Err), "a device that exists is not in the archive")

	// The device is deleted from Fleet: its current key is now in the archive.
	require.NoError(t, customRecoveryKeysRefreshOwners(ctx))
	require.NoError(t, c.ds.DeleteHost(ctx, pc.ID))
	listed = archive(admin, "")
	require.NoError(t, listed.Err)
	require.Len(t, listed.Keys, 1, "only the key that still opens the disk, not the replaced ones")
	archived := listed.Keys[0]
	assert.Equal(t, customTestKey3, archived.RecoveryKeyID)
	assert.Equal(t, "pc", archived.HostName)
	assert.Equal(t, "SN-PC", archived.Serial)
	assert.Equal(t, "DESKTOP-TEST", archived.Computer)
	assert.True(t, archived.Confirmed)
	for query, found := range map[string]bool{"SN-PC": true, "sn-p": true, "33333333": true, "desktop-test": true, "nothing": false, "%": false, "_": false} {
		assert.Len(t, archive(admin, query).Keys, map[bool]int{true: 1, false: 0}[found], "search for %q", query)
	}
	require.Error(t, revealArchived(maintainer, archived.ID).Err)
	before := views(pc)
	opened := revealArchived(admin, archived.ID)
	require.NoError(t, opened.Err)
	require.Len(t, opened.Keys, 1)
	assert.Equal(t, customTestPwd3, opened.Keys[0].RecoveryPassword)
	assert.Equal(t, before+1, views(pc), "opening an archived key is recorded too")
	assert.Equal(t, "pc||Key ID "+customTestKey3+" · from the archive of deleted devices", c.notifications(customNotifyKeyShown, false)[0])
	require.NotNil(t, archive(admin, "").Keys[0].LastViewedAt)

	// The same hardware enrolls again and gets a new record. That record is NOT given the
	// archived key: the UUID and serial that would link the two are whatever the device
	// reports, so a fake device could ask for a stolen laptop's key.
	again, err := c.ds.NewHost(ctx, &fleet.Host{
		DetailUpdatedAt: time.Now(), LabelUpdatedAt: time.Now(), PolicyUpdatedAt: time.Now(), SeenTime: time.Now(),
		OsqueryHostID: new("pc-again"), NodeKey: new("pc-again"), UUID: pc.UUID, HardwareSerial: pc.HardwareSerial,
		Hostname: pc.Hostname, Platform: "windows",
	})
	require.NoError(t, err)
	require.NotEqual(t, pc.ID, again.ID)
	st = status(admin, again)
	require.NoError(t, st.Err)
	assert.Empty(t, st.Keys)
	assert.True(t, fleet.IsNotFound(reveal(admin, again).Err))
	assert.Len(t, archive(admin, "").Keys, 1, "the archived key stays where it is")
}

// Keys that the first version left only in Fleet's script results are copied into the
// store once, including those of devices that were deleted since.
func TestCustomRecoveryKeysImportMySQL(t *testing.T) {
	ds, dbConns := mysqltest.CreateNamedMySQLDSWithConns(t, t.Name())
	// As on the lab server before this version: results exist, our tables do not.
	c := &customCoreTest{t: t, ctx: t.Context(), ds: ds, db: dbConns.Primary}
	key := newCustomTestEscrowKey(t)
	live, gone, never := c.newHost("live", "windows", true), c.newHost("gone", "windows", true), c.newHost("never", "windows", true)
	finish := func(h *fleet.Host, output string) {
		run, err := ds.NewHostScriptExecutionRequest(c.ctx, &fleet.HostScriptRequestPayload{HostID: h.ID, ScriptContents: "bitlocker-escrow.ps1 version 1"})
		require.NoError(t, err)
		c.save(h, run.ExecutionID, output, 0)
	}
	finish(live, customTestEscrowOutput(t, key, customTestKey1, customTestKey1, customTestPwd1))
	finish(live, customTestEscrowOutput(t, key, customTestKey2, customTestKey2, customTestPwd2)) // the newer one counts
	finish(live, "FLEET-BITLOCKER-ESCROW v1\r\nERROR: something")                                // a later run without a key
	finish(gone, customTestEscrowOutput(t, key, customTestKey3, customTestKey3, customTestPwd3))
	finish(never, "hello")
	require.NoError(t, ds.DeleteHost(c.ctx, gone.ID))

	finish(never, customTestEscrowOutput(t, newCustomTestEscrowKey(t), customTestKey1, customTestKey1, customTestPwd1)) // not ours to open

	c = newCustomCoreTestOn(t, ds, dbConns)
	// Without the escrow key nothing can be checked: the import waits.
	customRecoveryKeys.key = nil
	require.NoError(t, customRecoveryKeysImport(c.ctx))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_recovery_key_store`))
	customRecoveryKeys.key = key
	require.NoError(t, customRecoveryKeysImport(c.ctx))
	require.NoError(t, customRecoveryKeysImport(c.ctx), "the import runs once")
	assert.Equal(t, 2, c.count(`SELECT COUNT(*) FROM custom_recovery_key_store`), "only keys this server can open")

	resp, err := customGetRecoveryKeyStatusEndpoint(c.as(c.admin), &customRecoveryKeyRequest{ID: live.ID}, nil)
	require.NoError(t, err)
	st := resp.(customRecoveryKeyStatusResponse)
	require.Len(t, st.Keys, 1)
	assert.Equal(t, customTestKey2, st.Keys[0].RecoveryKeyID)
	assert.True(t, st.Keys[0].Confirmed, "that version's script removed the device's older keys by itself")
	shown, err := customRevealRecoveryKeyEndpoint(c.as(c.admin), &customRecoveryKeyRequest{ID: live.ID}, nil)
	require.NoError(t, err)
	require.NoError(t, shown.Error())
	assert.Equal(t, customTestPwd2, shown.(customRevealRecoveryKeyResponse).Keys[0].RecoveryPassword)

	listed, err := customListRecoveryKeyArchiveEndpoint(c.as(c.admin), &customListRecoveryKeyArchiveRequest{}, nil)
	require.NoError(t, err)
	keys := listed.(customListRecoveryKeyArchiveResponse).Keys
	require.Len(t, keys, 1)
	assert.Equal(t, customTestKey3, keys[0].RecoveryKeyID)
	assert.Equal(t, "DESKTOP-TEST", keys[0].Computer, "found by the computer name the script printed")

	// A key that arrives later for a record that was imported is simply the device's next key.
	require.NoError(t, customRecoveryKeysRefreshOwners(c.ctx))
	assert.Equal(t, "SN-LIVE", func() (s string) {
		require.NoError(t, c.db.GetContext(c.ctx, &s, `SELECT host_serial FROM custom_recovery_key_store WHERE host_id = ?`, live.ID))
		return s
	}())
}
