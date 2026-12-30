package service

// CUSTOM: onboarding. Which devices are being set up, their checklists, handing them over,
// and the alerts that wait until then. Needs MYSQL_TEST=1 and `docker compose up -d mysql_test`.

import (
	"context"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// customOnboardingTest is a Fleet in which every device that is added is in onboarding.
type customOnboardingTest struct {
	*customAppTest
	svc *customLogRecorder
}

func newCustomOnboardingTest(t *testing.T) *customOnboardingTest {
	t.Helper()
	c := &customOnboardingTest{newCustomAppTest(t), &customLogRecorder{}}
	old, ready := customGroups, fleet.CustomGroupsReady.Load()
	t.Cleanup(func() {
		customGroups = old
		fleet.CustomGroupsReady.Store(ready)
	})
	customGroups.db, customGroups.ds, customGroups.authz, customGroups.logger = c.db, c.ds, customCore.authz, customCore.logger
	fleet.CustomGroupsReady.Store(true)
	c.exec(`UPDATE custom_settings SET value = (SELECT COALESCE(MAX(id), 0) FROM hosts) WHERE name = ?`, customOnboardingAfter)
	return c
}

// devices lists who is in onboarding, as the console asks for it.
func (c *customOnboardingTest) devices(ctx context.Context) map[uint]*customOnboardingDevice {
	c.t.Helper()
	resp, err := customListOnboardingEndpoint(ctx, nil, nil)
	require.NoError(c.t, err)
	require.NoError(c.t, resp.Error())
	out := map[uint]*customOnboardingDevice{}
	for _, d := range resp.(customOnboardingResponse).Devices {
		out[d.HostID] = d
	}
	return out
}

// item returns one line of a device's checklist.
func (c *customOnboardingTest) item(h *fleet.Host, key string) customOnboardingItem {
	c.t.Helper()
	d := c.devices(c.as(c.admin))[h.ID]
	require.NotNil(c.t, d, "%s is in onboarding", h.Hostname)
	for _, i := range d.Checklist {
		if i.Key == key {
			return i
		}
	}
	return customOnboardingItem{}
}

func (c *customOnboardingTest) handOver(ctx context.Context, hosts ...*fleet.Host) ([]uint, error) {
	c.t.Helper()
	req := &customHandOverRequest{}
	for _, h := range hosts {
		req.HostIDs = append(req.HostIDs, h.ID)
	}
	resp, err := customHandOverEndpoint(ctx, req, c.svc)
	require.NoError(c.t, err)
	return resp.(customHandOverResponse).HostIDs, resp.Error()
}

func (c *customOnboardingTest) undo(ctx context.Context, hosts ...*fleet.Host) ([]uint, error) {
	c.t.Helper()
	req := &customHandOverRequest{}
	for _, h := range hosts {
		req.HostIDs = append(req.HostIDs, h.ID)
	}
	resp, err := customUndoHandOverEndpoint(ctx, req, c.svc)
	require.NoError(c.t, err)
	return resp.(customHandOverResponse).HostIDs, resp.Error()
}

func (c *customOnboardingTest) due(ctx context.Context, h *fleet.Host, day string) error {
	c.t.Helper()
	resp, err := customSetHandOverDateEndpoint(ctx, &customSetHandOverDateRequest{ID: h.ID, DueOn: day}, c.svc)
	require.NoError(c.t, err)
	return resp.Error()
}

// shown returns the alerts people see, as "type".
func (c *customOnboardingTest) shown(show string) []string {
	c.t.Helper()
	resp, err := customListNotificationsEndpoint(c.as(c.admin), &customListNotificationsRequest{Show: show}, nil)
	require.NoError(c.t, err)
	require.NoError(c.t, resp.Error())
	kinds := []string{}
	for _, n := range resp.(customListNotificationsResponse).Notifications {
		kinds = append(kinds, n.Type)
	}
	return kinds
}

func (c *customOnboardingTest) sweep() {
	c.t.Helper()
	require.NoError(c.t, customOnboardingSweep(c.ctx))
}

func (c *customOnboardingTest) setMDM(windows, mac bool) {
	c.t.Helper()
	cfg, err := c.ds.AppConfig(c.ctx)
	require.NoError(c.t, err)
	cfg.MDM.WindowsEnabledAndConfigured, cfg.MDM.EnabledAndConfigured = windows, mac
	require.NoError(c.t, c.ds.SaveAppConfig(c.ctx, cfg))
}

func TestCustomOnboardingMembersMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	require.NoError(t, customGroupsEnsureTables(c.ctx, c.db))
	// What the first start draws the line at, on a server that has devices already.
	c.exec(`DELETE FROM custom_settings`)
	old := c.newHost("old-pc", "windows", true)
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM hosts h WHERE `+customOnboardingSQL("h.id")), "no line drawn: nobody is in onboarding")
	require.NoError(t, customOnboardingSetUp(c.ctx))
	fresh := c.newHost("new-pc", "windows", true)
	require.NoError(t, customOnboardingSetUp(c.ctx), "a restart does not move the line")

	in := func(h *fleet.Host) bool {
		devices, err := customOnboardingDevices(c.ctx, []uint{h.ID})
		require.NoError(t, err)
		return len(devices) == 1
	}
	assert.False(t, in(old))
	assert.True(t, in(fresh))
	// A device that keeps its record keeps its place: set up again, it is still in use.
	c.enrollAfresh(old)
	assert.False(t, in(old))
}

func TestCustomOnboardingChecklistMySQL(t *testing.T) {
	c := newCustomOnboardingTest(t)
	admin, observer := c.as(c.admin), c.as(test.UserObserver)
	c.setMDM(true, false)

	pc, other, mac := c.newHost("pc", "windows", true), c.newHost("other", "windows", true), c.newHost("mac", "darwin", true)
	linux := c.newHost("linux", "ubuntu", true)
	office := c.group("Office", pc, mac)

	keys := func(h *fleet.Host) []string {
		list := []string{}
		for _, i := range c.devices(observer)[h.ID].Checklist {
			list = append(list, i.Key)
		}
		return list
	}
	assert.Equal(t, []string{"mdm", "used_by"}, keys(pc), "no policies and no required apps: nothing to check there")
	assert.Equal(t, []string{"used_by"}, keys(mac), "MDM is not set up for Macs on this server")
	assert.Equal(t, []string{"used_by"}, keys(linux))
	assert.WithinDuration(t, time.Now(), c.devices(admin)[pc.ID].AddedAt, 24*time.Hour)

	t.Run("MDM", func(t *testing.T) {
		assert.Equal(t, customOnboardingUnknown, c.item(pc, "mdm").State)
		mdm := func(enrolled bool, name, url string) {
			require.NoError(t, c.ds.SetOrUpdateMDMData(c.ctx, pc.ID, false, enrolled, url, false, name, "", ""))
		}
		mdm(false, "", "")
		assert.Equal(t, customOnboardingOpen, c.item(pc, "mdm").State)
		mdm(true, "Intune", "https://example.com")
		assert.Equal(t, customOnboardingOpen, c.item(pc, "mdm").State)
		assert.Equal(t, "Managed by Intune", c.item(pc, "mdm").Detail)
		mdm(true, fleet.WellKnownMDMFleet, "https://fleet.example.com")
		assert.Equal(t, customOnboardingDone, c.item(pc, "mdm").State)
	})

	t.Run("used by", func(t *testing.T) {
		// What a browser on the device says is not who IT gave it to.
		require.NoError(t, c.ds.ReplaceHostDeviceMapping(c.ctx, pc.ID, []*fleet.HostDeviceMapping{
			{HostID: pc.ID, Email: "someone@example.com", Source: fleet.DeviceMappingGoogleChromeProfiles},
		}, fleet.DeviceMappingGoogleChromeProfiles))
		assert.Equal(t, customOnboardingOpen, c.item(pc, "used_by").State)
		_, err := c.ds.SetOrUpdateCustomHostDeviceMapping(c.ctx, pc.ID, "ana@example.com", fleet.DeviceMappingCustomOverride)
		require.NoError(t, err)
		assert.Equal(t, customOnboardingDone, c.item(pc, "used_by").State)
	})

	t.Run("policies", func(t *testing.T) {
		policy := func(name, platform string) uint {
			p, err := c.ds.NewGlobalPolicy(c.ctx, &c.admin.ID, fleet.PolicyPayload{Name: name, Query: "SELECT 1", Platform: platform})
			require.NoError(t, err)
			return p.ID
		}
		disk, pass, macOnly := policy("Disk", "windows"), policy("Password", "windows,darwin"), policy("Mac only", "darwin")
		for i, name := range []string{"A1", "A2", "A3", "A4", "A5", "A6"} {
			id := policy(name, "windows")
			c.exec(`INSERT INTO custom_group_policies (group_id, policy_id) VALUES (?, ?)`, 9000+i, id) // for other devices
		}
		answer := func(h *fleet.Host, id uint, passes bool) {
			require.NoError(t, func() error {
				_, err := c.db.ExecContext(c.ctx, `INSERT INTO policy_membership (policy_id, host_id, passes) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE passes = VALUES(passes)`, id, h.ID, passes)
				return err
			}())
		}
		assert.Equal(t, customOnboardingItem{Key: "policies", Name: "All policies pass", State: customOnboardingUnknown, Detail: "Not checked yet"}, c.item(pc, "policies"))
		assert.Empty(t, c.item(linux, "policies").Key)
		answer(pc, disk, true)
		assert.Equal(t, "1 of 2 not checked yet", c.item(pc, "policies").Detail)
		assert.Equal(t, customOnboardingUnknown, c.item(pc, "policies").State)
		answer(pc, pass, false)
		assert.Equal(t, "Failing: Password", c.item(pc, "policies").Detail)
		assert.Equal(t, customOnboardingOpen, c.item(pc, "policies").State)
		answer(pc, pass, true)
		assert.Equal(t, customOnboardingDone, c.item(pc, "policies").State)
		assert.Empty(t, c.item(pc, "policies").Detail)
		answer(mac, pass, true)
		assert.Equal(t, "1 of 2 not checked yet", c.item(mac, "policies").Detail)
		answer(mac, macOnly, true)
		assert.Equal(t, customOnboardingDone, c.item(mac, "policies").State)
		assert.Equal(t, customOnboardingUnknown, c.item(other, "policies").State)
	})

	t.Run("required apps", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "chat.msix")
		customTestMSIX(t, file, "com.example.chat", "4.41.105.0", "Example Chat", "Example Software Ltd")
		app, err := c.upload(admin, 0, file, map[string]any{"all_groups": false, "group_ids": []uint{office}})
		require.NoError(t, err)
		assert.Empty(t, c.item(pc, "apps").Key, "not required")
		_, err = c.edit(admin, app.ID, customAppSettings{Required: new(true)})
		require.NoError(t, err)
		assert.Equal(t, customOnboardingItem{Key: "apps", Name: "Required apps are installed", State: customOnboardingUnknown, Detail: "Not checked yet"}, c.item(pc, "apps"))
		assert.Empty(t, c.item(other, "apps").Key, "not offered to it")
		assert.Empty(t, c.item(mac, "apps").Key)
		c.exec(`INSERT INTO host_updates (host_id, software_updated_at) VALUES (?, NOW())`, pc.ID)
		assert.Equal(t, "Missing: Example Chat", c.item(pc, "apps").Detail)
		assert.Equal(t, customOnboardingOpen, c.item(pc, "apps").State)
		require.NoError(t, customAppsRequiredSweep(c.ctx))
		assert.Equal(t, "Missing: Example Chat (installing)", c.item(pc, "apps").Detail)
		// Our own install counts before the device's next list of software.
		c.report(pc, c.onePending(pc).ExecutionID, customTestInstallAnswer("installed", ""), 0)
		assert.Equal(t, customOnboardingDone, c.item(pc, "apps").State)
		c.exec(`DELETE FROM custom_app_installs`)
		c.hasSoftware(pc, "Example Chat", "programs", "4.1")
		assert.Equal(t, customOnboardingDone, c.item(pc, "apps").State)
	})
}

func TestCustomHandOverMySQL(t *testing.T) {
	c := newCustomOnboardingTest(t)
	admin, maintainer, observer := c.as(c.admin), c.as(test.UserMaintainer), c.as(test.UserObserver)
	one, two, three := c.newHost("one", "windows", true), c.newHost("two", "windows", true), c.newHost("three", "darwin", true)

	_, err := c.handOver(observer, one)
	require.Error(t, err)
	_, err = c.handOver(admin)
	require.Error(t, err)
	assert.Len(t, c.devices(observer), 3)

	// Several devices at once, nothing done: handed over, and the log says what was open.
	done, err := c.handOver(maintainer, two, one, one)
	require.NoError(t, err)
	assert.Equal(t, []uint{one.ID, two.ID}, done)
	assert.Len(t, c.devices(admin), 1)
	require.Len(t, c.svc.entries, 2)
	entry := c.svc.entries[0]
	assert.Equal(t, customLogHandedOver, entry.kind)
	assert.Equal(t, test.UserMaintainer.Email, entry.by)
	assert.Equal(t, []any{`"Used by" is filled in`}, entry.details["open"])
	assert.NotContains(t, entry.details, "new_password", "not asked for")
	assert.EqualValues(t, 1, entry.details["items"])
	assert.EqualValues(t, one.ID, entry.details["host_id"])

	// A second click does nothing, and says nothing.
	done, err = c.handOver(admin, one)
	require.NoError(t, err)
	assert.Empty(t, done)
	assert.Len(t, c.svc.entries, 2)
	require.Error(t, c.due(admin, one, "2027-01-31"), "handed over: it has no hand-over date")

	// Taken back.
	_, err = c.undo(observer, one)
	require.Error(t, err)
	done, err = c.undo(maintainer, one, three)
	require.NoError(t, err)
	assert.Equal(t, []uint{one.ID}, done)
	assert.Contains(t, c.devices(admin), one.ID)
	assert.Equal(t, customLogHandOverUndone, c.svc.entries[2].kind)
	// Not after the first minute.
	c.exec(`UPDATE custom_onboarding_hosts SET handed_over_at = NOW(6) - INTERVAL 61 SECOND WHERE host_id = ?`, two.ID)
	_, err = c.undo(admin, two)
	require.Error(t, err)
	assert.NotContains(t, c.devices(admin), two.ID)

	// One of several was deleted meanwhile, and the checklists cannot be read: the rest is
	// handed over all the same, and the log does not claim to know what was open.
	four, gone := c.newHost("four", "windows", true), c.newHost("gone", "windows", true)
	require.NoError(t, c.ds.DeleteHost(c.ctx, gone.ID))
	c.exec(`RENAME TABLE custom_apps TO custom_apps_away`)
	done, err = c.handOver(admin, gone, four)
	c.exec(`RENAME TABLE custom_apps_away TO custom_apps`)
	require.NoError(t, err)
	assert.Equal(t, []uint{four.ID}, done)
	last := c.svc.entries[len(c.svc.entries)-1]
	assert.Equal(t, customLogHandedOver, last.kind)
	assert.NotContains(t, last.details, "open")
	_, err = c.handOver(admin, gone)
	require.Error(t, err)

	// A deleted device leaves nothing behind.
	require.NoError(t, c.due(admin, one, "2027-01-31"))
	require.NoError(t, c.ds.DeleteHost(c.ctx, one.ID))
	c.sweep()
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_onboarding_hosts WHERE host_id = ?`, one.ID))
}

func TestCustomHandOverDateMySQL(t *testing.T) {
	c := newCustomOnboardingTest(t)
	admin := c.as(c.admin)
	h := c.newHost("pc", "windows", true)
	day := func(add int) string {
		var d string
		require.NoError(t, c.db.GetContext(c.ctx, &d, `SELECT DATE_FORMAT(CURDATE() + INTERVAL ? DAY, '%Y-%m-%d')`, add))
		return d
	}
	setYesterday := func() { c.exec(`UPDATE custom_onboarding_hosts SET due_set_at = due_set_at - INTERVAL 1 DAY`) }
	open := func() int { return len(c.notifications(customNotifyHandOverDue, true)) }

	require.Error(t, c.due(c.as(test.UserObserver), h, day(3)))
	require.Error(t, c.due(admin, h, "31/01/2027"))
	require.Error(t, c.due(admin, h, "2027-02-30"))
	require.NoError(t, c.due(admin, h, day(3)))
	require.NoError(t, c.due(admin, h, day(3)))
	assert.Equal(t, day(3), c.devices(admin)[h.ID].DueOn)
	require.Len(t, c.svc.entries, 1, "the same date again is nothing new")
	assert.Equal(t, day(3), c.svc.entries[0].details["date"])
	setYesterday()
	c.sweep()
	assert.Zero(t, open(), "three days away")

	// Set today for tomorrow: whoever set it knows. A day later it is told, once.
	require.NoError(t, c.due(admin, h, day(1)))
	c.sweep()
	assert.Zero(t, open())
	setYesterday()
	c.sweep()
	c.sweep()
	list := c.notifications(customNotifyHandOverDue, false)
	require.Len(t, list, 1)
	assert.Contains(t, list[0], `Still open: "Used by" is filled in.`)
	assert.Equal(t, []string{customNotifyHandOverDue}, c.shown("attention"), "seen at once, though the device is in onboarding")

	// Marked done by IT: not told again for that date.
	c.exec(`UPDATE custom_notifications SET closed_at = NOW(6), closed_by = 'x', open_key = NULL`)
	c.sweep()
	assert.Zero(t, open())

	// Another date: told again, and closed as soon as nothing is open.
	require.NoError(t, c.due(admin, h, day(0)))
	setYesterday()
	c.sweep()
	assert.Equal(t, 1, open())
	_, err := c.ds.SetOrUpdateCustomHostDeviceMapping(c.ctx, h.ID, "ana@example.com", fleet.DeviceMappingCustomOverride)
	require.NoError(t, err)
	c.sweep()
	assert.Zero(t, open())

	// Late, and then handed over: closed at that moment, by that person. Taken back: told again.
	c.exec(`DELETE FROM host_emails WHERE host_id = ?`, h.ID)
	require.NoError(t, c.due(admin, h, day(-1)))
	setYesterday()
	c.sweep()
	assert.Equal(t, 1, open())
	_, err = c.handOver(admin, h)
	require.NoError(t, err)
	assert.Zero(t, open())
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_notifications WHERE closed_by = ?`, c.admin.Email))
	_, err = c.undo(admin, h)
	require.NoError(t, err)
	c.sweep()
	assert.Equal(t, 1, open())
	assert.Equal(t, day(-1), c.devices(admin)[h.ID].DueOn)

	// The date was changed in the very moment the alert was made: it is about nothing.
	c.exec(`UPDATE custom_onboarding_hosts SET due_on = CURDATE() + INTERVAL 9 DAY, due_told_at = NULL`)
	c.sweep()
	assert.Zero(t, open())
	c.exec(`UPDATE custom_onboarding_hosts SET due_on = CURDATE() - INTERVAL 1 DAY`)
	c.sweep()
	assert.Equal(t, 1, open())

	// No date any more: nothing to tell.
	require.NoError(t, c.due(admin, h, ""))
	assert.Zero(t, open())
	c.sweep()
	assert.Zero(t, open())
	assert.Empty(t, c.devices(admin)[h.ID].DueOn)
}

func TestCustomQuietAlertsMySQL(t *testing.T) {
	c := newCustomOnboardingTest(t)
	admin := c.as(c.admin)
	h, inUse := c.newHost("pc", "windows", true), c.newHost("in-use", "windows", true)
	_, err := c.handOver(admin, inUse)
	require.NoError(t, err)
	handedOverAgo := func(h *fleet.Host, seconds int) {
		c.exec(`UPDATE custom_onboarding_hosts SET handed_over_at = NOW(6) - INTERVAL ? SECOND WHERE host_id = ?`, seconds, h.ID)
	}
	handedOverAgo(inUse, 90)
	notify := func(h *fleet.Host, kind, key, actor string) bool {
		t.Helper()
		stored, err := customNotify(c.ctx, customNotification{Type: kind, HostID: h.ID, PolicyName: "Disk", Actor: actor, Unasked: actor == ""}, key)
		require.NoError(t, err)
		return stored
	}
	openCount := func() uint {
		n, err := customNotificationsOpenCount(c.ctx)
		require.NoError(t, err)
		return n
	}

	assert.True(t, notify(h, customNotifyPolicyFailed, "policy:1", ""))
	assert.False(t, notify(h, customNotifyPolicyFailed, "policy:1", ""), "open already, though nobody sees it")
	assert.True(t, notify(h, customNotifyScriptFailed, "script:1", ""))
	assert.True(t, notify(h, customNotifyAppInstallFailed, "app:1", ""))
	assert.Empty(t, c.shown("attention"))
	assert.Empty(t, c.shown("all"))
	assert.Zero(t, openCount())
	// What someone asked for, or what must not wait.
	assert.True(t, notify(h, customNotifyAppInstallFailed, "app:2", "it@example.com"))
	assert.True(t, notify(h, customNotifyAgentRemoved, "agent:1", ""))
	assert.True(t, notify(inUse, customNotifyPolicyFailed, "policy:2", ""))
	assert.Equal(t, []string{customNotifyPolicyFailed, customNotifyAgentRemoved, customNotifyAppInstallFailed}, c.shown("attention"))
	assert.EqualValues(t, 3, openCount())
	// The person at the device asks for an app that Fleet failed to install by itself before:
	// theirs is told, also while Fleet does not know who they are.
	assert.True(t, notify(h, customNotifyAppInstallFailed, "app:3", ""))
	stored, err := customNotify(c.ctx, customNotification{Type: customNotifyAppInstallFailed, HostID: h.ID, Subject: "Slack"}, "app:3")
	require.NoError(t, err)
	assert.True(t, stored)
	assert.EqualValues(t, 4, openCount())
	assert.False(t, notify(h, customNotifyAppInstallFailed, "app:3", ""), "the one that is seen stays")
	require.NoError(t, customNotifyResolved(c.ctx, "app:3"))
	c.exec(`DELETE FROM custom_notifications WHERE subject = 'Slack'`)
	assert.EqualValues(t, 3, openCount())

	// Settled during onboarding: nobody ever hears of it.
	require.NoError(t, customNotifyResolved(c.ctx, "script:1"))
	c.sweep()
	assert.Empty(t, c.notifications(customNotifyScriptFailed, false))
	assert.EqualValues(t, 3, openCount())

	// Handed over: still quiet as long as that can be taken back, then what is left is told
	// as the newest there is.
	_, err = c.handOver(admin, h)
	require.NoError(t, err)
	c.sweep()
	assert.EqualValues(t, 3, openCount())
	assert.True(t, notify(h, customNotifyFixDidNotHelp, "fix:1", ""))
	assert.EqualValues(t, 3, openCount())
	c.exec(`UPDATE custom_notifications SET created_at = NOW(6) - INTERVAL 3 DAY`)
	handedOverAgo(h, 61)
	c.sweep()
	c.sweep()
	assert.EqualValues(t, 6, openCount())
	assert.Equal(t, []string{customNotifyFixDidNotHelp, customNotifyAppInstallFailed, customNotifyPolicyFailed}, c.shown("attention")[:3])
	assert.Equal(t, 3, c.count(`SELECT COUNT(*) FROM custom_notifications WHERE host_id = ? AND created_at > NOW(6) - INTERVAL 1 HOUR`, h.ID))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_notifications WHERE open_key = 'policy:1' AND host_name = 'pc' AND policy_name = 'Disk'`))
	// And from then on it is a device like any other.
	require.NoError(t, customNotifyResolved(c.ctx, "policy:1"))
	assert.True(t, notify(h, customNotifyPolicyFailed, "policy:1", ""))
	assert.EqualValues(t, 6, openCount())
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_notifications WHERE held = 1`))

}

// The whole way: a policy fails on a device that is being set up, and the alert waits until
// it was handed over, or goes with the device.
func TestCustomQuietPolicyMySQL(t *testing.T) {
	c := newCustomOnboardingTest(t)
	kept, gone := c.newHost("kept", "windows", true), c.newHost("gone", "windows", true)
	p, err := c.ds.NewGlobalPolicy(c.ctx, &c.admin.ID, fleet.PolicyPayload{Name: "Firewall", Query: "SELECT 1"})
	require.NoError(t, err)
	c.exec(`INSERT INTO custom_policy_automations (policy_id, action) VALUES (?, 'notify')`, p.ID)
	c.exec(`INSERT INTO policy_membership (policy_id, host_id, passes) VALUES (?, ?, 0), (?, ?, 0)`, p.ID, kept.ID, p.ID, gone.ID)
	minute := func() {
		t.Helper()
		require.NoError(t, customAutomationRun(c.ctx))
		c.sweep()
	}
	minute()
	assert.Len(t, c.notifications(customNotifyPolicyFailed, true), 2)
	assert.Empty(t, c.shown("attention"))

	require.NoError(t, c.ds.DeleteHost(c.ctx, gone.ID))
	minute()
	assert.Len(t, c.notifications(customNotifyPolicyFailed, false), 1)

	_, err = c.handOver(c.as(c.admin), kept)
	require.NoError(t, err)
	minute()
	assert.Empty(t, c.shown("attention"))
	c.exec(`UPDATE custom_onboarding_hosts SET handed_over_at = NOW(6) - INTERVAL 2 MINUTE`)
	minute()
	minute()
	assert.Equal(t, []string{customNotifyPolicyFailed}, c.shown("attention"))
	c.exec(`UPDATE policy_membership SET passes = 1`)
	minute()
	assert.Empty(t, c.shown("attention"), "and it closes by itself, like any other")
}

func TestCustomChangeNameMySQL(t *testing.T) {
	c := newCustomOnboardingTest(t)
	admin := c.as(c.admin)
	pc, mac := c.newHost("pc", "windows", true), c.newHost("mac", "darwin", true)
	c.exec(`INSERT INTO host_users (host_id, uid, username, groupname, user_type, shell) VALUES (?, 1001, 'user', 'Users', 'local', ''), (?, 501, 'user', 'staff', 'local', '')`, pc.ID, mac.ID)
	rename := func(ctx context.Context, h *fleet.Host, username, newUsername, name string) (string, error) {
		resp, err := customChangeNameEndpoint(ctx, &customChangeNameRequest{ID: h.ID, Username: username, NewUsername: newUsername, Name: name}, c.svc)
		require.NoError(t, err)
		return resp.(customChangeNameResponse).ExecutionID, resp.Error()
	}
	change := func(ctx context.Context, h *fleet.Host, username, name string) (string, error) {
		return rename(ctx, h, username, "", name)
	}
	for name, err := range map[string]error{
		"observer":   func() error { _, err := change(c.as(test.UserObserver), pc, "user", "Ana"); return err }(),
		"mac":        func() error { _, err := change(admin, mac, "user", "Ana"); return err }(),
		"no account": func() error { _, err := change(admin, pc, "nobody", "Ana"); return err }(),
		"no name":    func() error { _, err := change(admin, pc, "user", " "); return err }(),
		"new line":   func() error { _, err := change(admin, pc, "user", "Ana\nSilva"); return err }(),
		"username":   func() error { _, err := rename(admin, pc, "user", "ana.silva@example.com", "Ana"); return err }(),
	} {
		require.Error(t, err, name)
	}
	assert.Empty(t, c.pending(pc))
	assert.Empty(t, c.svc.entries)

	id, err := change(admin, pc, "USER", " Ana 'Silva' $(whoami) ")
	require.NoError(t, err)
	run := c.onePending(pc)
	assert.Equal(t, id, run.ExecutionID)
	assert.Equal(t, customRenderChangeName("user", "user", "Ana 'Silva' $(whoami)"), run.ScriptContents)
	assert.NotContains(t, run.ScriptContents, "whoami", "a name never stands in the script as it is")
	require.Len(t, c.svc.entries, 1)
	assert.Equal(t, customLogNameChange, c.svc.entries[0].kind)
	assert.Equal(t, "user", c.svc.entries[0].details["account"])
	assert.NotContains(t, c.svc.entries[0].details, "new_account")
	c.report(pc, id, "Name changed for 'user'.", 0)
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE execution_id = ? AND handled_at IS NOT NULL`, id))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_account_renames`))

	// The username too. The agent goes on reporting the old one for up to half an hour:
	// Fleet's page and the next change go by the new one from the moment the device did it.
	c.exec(`INSERT INTO host_users (host_id, uid, username, groupname, user_type, shell) VALUES (?, 1002, 'other', 'Users', 'local', '')`, pc.ID)
	usernames := func() []string {
		t.Helper()
		h, err := c.ds.Host(c.ctx, pc.ID)
		require.NoError(t, err)
		resp := customApplyHostDetailName(c.ctx, &fleet.HostDetailResponse{HostDetail: fleet.HostDetail{Host: *h}})
		var names []string
		for _, u := range resp.Users {
			names = append(names, u.Username)
		}
		sort.Strings(names)
		return names
	}
	step := func(from, to string, exitCode int64) {
		t.Helper()
		id, err := rename(admin, pc, from, " "+to+" ", "Maria João")
		require.NoError(t, err)
		assert.Equal(t, customRenderChangeName(from, to, "Maria João"), c.onePending(pc).ScriptContents)
		last := c.svc.entries[len(c.svc.entries)-1].details
		assert.Equal(t, []any{from, to}, []any{last["account"], last["new_account"]})
		assert.Contains(t, usernames(), from, "not before the device has done it")
		c.report(pc, id, "said", int(exitCode))
	}
	c.exec(`UPDATE hosts SET detail_updated_at = NOW() WHERE id = ?`, pc.ID)
	step("user", "maria.jaoo", 0)
	assert.Equal(t, []string{"maria.jaoo", "other"}, usernames())
	_, err = rename(admin, pc, "user", "maria", "Maria")
	require.Error(t, err, "there is no such account any more")
	step("maria.jaoo", "maria", 1)
	assert.Equal(t, []string{"maria.jaoo", "other"}, usernames(), "the device could not do it")
	step("maria.jaoo", "maria.joao", 0)
	assert.Equal(t, []string{"maria.joao", "other"}, usernames(), "still reported as 'user'")

	c.exec(`UPDATE host_users SET username = 'maria.joao' WHERE uid = 1001 AND host_id = ?`, pc.ID)
	assert.Equal(t, []string{"maria.joao", "other"}, usernames())
	c.exec(`UPDATE host_users SET username = 'user' WHERE uid = 1001 AND host_id = ?`, pc.ID)
	c.exec(`UPDATE hosts SET detail_updated_at = NOW() + INTERVAL 1 HOUR WHERE id = ?`, pc.ID)
	assert.Equal(t, []string{"other", "user"}, usernames(), "the device has the last word: someone changed it back there")

	require.NoError(t, c.ds.DeleteHost(c.ctx, pc.ID))
	c.sweep()
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_account_renames`))
}
