package service

// CUSTOM: onboarding. Asking for a new password when a device is handed over. Needs
// MYSQL_TEST=1 and `docker compose up -d mysql_test`.

import (
	"context"
	"testing"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomHandOverNewPasswordMySQL(t *testing.T) {
	c := newCustomOnboardingTest(t)
	admin := c.as(c.admin)
	account := func(h *fleet.Host, uid uint, name, group string) {
		c.exec(`INSERT INTO host_users (host_id, uid, username, groupname, user_type, shell) VALUES (?, ?, ?, ?, 'local', '')`, h.ID, uid, name, group)
	}
	handOver := func(ctx context.Context, asked map[*fleet.Host]string, hosts ...*fleet.Host) (customHandOverResponse, error) {
		t.Helper()
		req := &customHandOverRequest{}
		for _, h := range hosts {
			req.HostIDs = append(req.HostIDs, h.ID)
			if name, ok := asked[h]; ok {
				req.NewPassword = append(req.NewPassword, customNewPasswordFor{h.ID, name})
			}
		}
		resp, err := customHandOverEndpoint(ctx, req, c.svc)
		require.NoError(t, err)
		return resp.(customHandOverResponse), resp.Error()
	}
	undo := func(h *fleet.Host) customHandOverResponse {
		t.Helper()
		resp, err := customUndoHandOverEndpoint(admin, &customHandOverRequest{HostIDs: []uint{h.ID}}, c.svc)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
		return resp.(customHandOverResponse)
	}
	details := func(h *fleet.Host) customLogDetails {
		t.Helper()
		for i := len(c.svc.entries) - 1; i >= 0; i-- {
			if e := c.svc.entries[i]; e.kind == customLogHandedOver && e.details["host_id"] == float64(h.ID) {
				return e.details
			}
		}
		t.Fatalf("%s: no log entry", h.Hostname)
		return nil
	}

	one, two, mac := c.newHost("one", "windows", true), c.newHost("two", "windows", true), c.newHost("mac", "darwin", true)
	silent, plain := c.newHost("silent", "windows", true), c.newHost("plain", "windows", true)
	account(one, 500, "Administrator", "Administrators")
	account(one, 1001, "it", "Administrators")
	account(one, 1002, "user", "Users")
	account(two, 1001, "it", "Administrators")
	account(two, 1002, "João O'Neil", "Administrators")
	account(mac, 501, "ana", "staff")
	account(plain, 1001, "user", "Users")

	// What the window is filled in with.
	list := c.devices(admin)
	assert.Equal(t, []string{"it", "user"}, list[one.ID].Accounts, "not Windows' own Administrator")
	assert.Equal(t, "user", list[one.ID].Account)
	assert.Equal(t, []string{"it", "João O'Neil"}, list[two.ID].Accounts)
	assert.Empty(t, list[two.ID].Account, "two administrators: nobody can tell")
	assert.Empty(t, list[mac.ID].Accounts)
	assert.Empty(t, list[silent.ID].Accounts)
	_, err := c.ds.SetOrUpdateCustomHostDeviceMapping(c.ctx, two.ID, "IT@example.com", fleet.DeviceMappingCustomInstaller)
	require.NoError(t, err)
	assert.Equal(t, "it", c.devices(admin)[two.ID].Account)
	_, err = c.ds.SetOrUpdateCustomHostDeviceMapping(c.ctx, two.ID, "someone@example.com", fleet.DeviceMappingCustomOverride)
	require.NoError(t, err)
	assert.Empty(t, c.devices(admin)[two.ID].Account, "the email IT set counts, not the installer's")

	_, err = handOver(c.as(test.UserObserver), map[*fleet.Host]string{one: "user"}, one)
	require.Error(t, err)
	assert.Empty(t, c.pending(one))

	// Several at once. What cannot be done on one of them stops nothing.
	resp, err := handOver(admin, map[*fleet.Host]string{one: "USER", two: "João O'Neil", mac: "ana", silent: "user"}, one, two, mac, silent, plain)
	require.NoError(t, err)
	assert.Len(t, resp.HostIDs, 5)
	assert.Empty(t, c.devices(admin))
	require.Len(t, resp.NotAsked, 2)
	assert.Equal(t, mac.ID, resp.NotAsked[0].HostID)
	assert.Contains(t, resp.NotAsked[0].Reason, "only available for Windows")
	assert.Equal(t, silent.ID, resp.NotAsked[1].HostID)
	assert.Contains(t, resp.NotAsked[1].Reason, "not on this device")
	assert.Equal(t, customRenderAskNewPassword(fleet.HostUser{Uid: 1002, Username: "user"}), c.onePending(one).ScriptContents)
	run := c.onePending(two)
	assert.Contains(t, run.ScriptContents, "$Rid = 1002\n")
	assert.NotContains(t, run.ScriptContents, "O'Neil", "a name never stands in the script as it is")
	assert.Empty(t, c.pending(plain), "not asked for there")
	assert.Equal(t, "user", details(one)["new_password"], "in the device's own spelling")
	assert.NotContains(t, details(plain), "new_password")
	assert.NotContains(t, details(silent), "new_password", "the log does not claim what was not done")

	// Handed over before: nothing more happens to it.
	resp, err = handOver(admin, map[*fleet.Host]string{plain: "user"}, plain)
	require.NoError(t, err)
	assert.Empty(t, resp.HostIDs)
	assert.Empty(t, c.pending(plain))

	// Taken back before the device got to it: not asked. Handed over again: once.
	back := undo(one)
	assert.Equal(t, []uint{one.ID}, back.HostIDs)
	assert.Empty(t, back.StillAsking)
	assert.Empty(t, c.pending(one))
	_, err = handOver(admin, map[*fleet.Host]string{one: "user"}, one)
	require.NoError(t, err)
	first := c.onePending(one)
	c.exec(`DELETE FROM custom_onboarding_hosts WHERE host_id = ?`, one.ID)
	_, err = handOver(admin, map[*fleet.Host]string{one: "it"}, one)
	require.NoError(t, err)
	again := c.onePending(one)
	assert.NotEqual(t, first.ExecutionID, again.ExecutionID, "the newer request takes the place of the older one")

	// The device has fetched it already: nothing can stop it, and nobody is told otherwise.
	got, err := customOnScriptFetch(c.ctx, one.ID, again, nil)
	require.NoError(t, err)
	assert.Equal(t, again, got)
	assert.Equal(t, []uint{one.ID}, undo(one).StillAsking)
	assert.Equal(t, again.ExecutionID, c.onePending(one).ExecutionID, "not canceled: its answer still counts")
	_, err = handOver(admin, nil, one)
	require.NoError(t, err)

	// The device was faster than the person who takes it back.
	c.report(one, again.ExecutionID, "new_password_asked: it", 0)
	assert.Equal(t, []uint{one.ID}, undo(one).StillAsking)

	// It could not do it. Nobody is watching, so there is an alert, and at once: the person is
	// about to sign in.
	c.report(two, run.ExecutionID, "ERROR: 'João O'Neil' is not allowed to change its password on this device.", 1)
	assert.Equal(t, []string{customNotifyScriptFailed}, c.shown("attention"))
	assert.Contains(t, c.notifications(customNotifyScriptFailed, true)[0], "is not allowed to change its password")

	// Taken back in that minute, a failure is nobody's concern any more.
	resp, err = handOver(admin, map[*fleet.Host]string{one: "user"}, one)
	require.NoError(t, err)
	assert.Empty(t, resp.NotAsked)
	c.report(one, c.onePending(one).ExecutionID, "ERROR: no", 1)
	assert.Empty(t, undo(one).StillAsking)
	c.sweep()
	assert.Len(t, c.notifications(customNotifyScriptFailed, true), 1, "still only the other device's")

	// Its scripts are turned off: handed over, and the answer says why nothing is asked.
	c.exec(`UPDATE host_orbit_info SET scripts_enabled = 0 WHERE host_id = ?`, one.ID)
	resp, err = handOver(admin, map[*fleet.Host]string{one: "user"}, one)
	require.NoError(t, err)
	assert.Equal(t, []uint{one.ID}, resp.HostIDs)
	require.Len(t, resp.NotAsked, 1)
	assert.Contains(t, resp.NotAsked[0].Reason, "Scripts are turned off")
}
