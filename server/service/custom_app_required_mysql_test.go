package service

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomAppRequiredMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	admin := c.as(c.admin)
	// A device that has told Fleet what is installed on it.
	pc := func(name, platform string) *fleet.Host {
		h := c.newHost(name, platform, true)
		c.exec(`INSERT INTO host_updates (host_id, software_updated_at) VALUES (?, NOW())`, h.ID)
		c.exec(`UPDATE hosts SET last_enrolled_at = NOW() - INTERVAL 30 DAY WHERE id = ?`, h.ID)
		return h
	}
	sweep := func() { t.Helper(); require.NoError(t, customAppsRequiredSweep(c.ctx)) }
	installs := func(h *fleet.Host) int {
		return c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE host_id = ?`, h.ID)
	}
	// As if everything about the device's installs had happened that much earlier.
	earlier := func(h *fleet.Host, hours int) {
		c.exec(`UPDATE custom_app_installs SET created_at = created_at - INTERVAL ? HOUR, finished_at = finished_at - INTERVAL ? HOUR WHERE host_id = ?`, hours, hours, h.ID)
		c.exec(`UPDATE custom_apps SET required_tries_from = required_tries_from - INTERVAL ? HOUR`, hours)
	}
	answer := func(h *fleet.Host, result, reason string) {
		t.Helper()
		exit := 0
		if result != "installed" {
			exit = 1
		}
		c.report(h, c.onePending(h).ExecutionID, customTestInstallAnswer(result, reason), exit)
	}

	missing, has, other, mac := pc("pc-1", "windows"), pc("pc-2", "windows"), pc("pc-3", "windows"), pc("mac-1", "darwin")
	silent := c.newHost("pc-4", "windows", true) // has not said yet what is installed on it
	away, noAgent, locked, erasing := pc("pc-5", "windows"), c.newHost("pc-6", "windows", false), pc("pc-7", "windows"), pc("pc-8", "windows")
	c.exec(`UPDATE host_seen_times SET seen_time = NOW() - INTERVAL 2 DAY WHERE host_id = ?`, away.ID)
	c.exec(`INSERT INTO host_updates (host_id, software_updated_at) VALUES (?, NOW())`, noAgent.ID)
	c.exec(`INSERT INTO custom_locks (host_id, nonce, user_id) VALUES (?, 'n1', 1)`, locked.ID)
	c.exec(`INSERT INTO custom_erases (host_id, nonce, user_id) VALUES (?, 'n2', 1)`, erasing.ID)
	office := c.group("Office", missing, has, mac, silent, away, noAgent, locked, erasing)
	c.hasSoftware(has, "Example Chat", "programs", "4.1") // an old version is not missing
	c.hasSoftware(missing, "Example Chat", "chrome_extensions", "9.9")

	file := filepath.Join(t.TempDir(), "chat.msix")
	customTestMSIX(t, file, "com.example.chat", "4.41.105.0", "Example Chat", "Example Software Ltd")
	app, err := c.upload(admin, 0, file, map[string]any{"all_groups": false, "group_ids": []uint{office}})
	require.NoError(t, err)
	assert.False(t, app.Required)
	sweep()
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_app_installs`))

	customAppVersionsLast.Store(time.Now().Unix())
	app, err = c.edit(admin, app.ID, customAppSettings{Required: new(true)})
	require.NoError(t, err)
	assert.True(t, app.Required)
	assert.True(t, c.app(app.ID).Required)
	assert.True(t, c.hostApps(missing)["Example Chat"].Required)
	assert.Zero(t, customAppVersionsLast.Load(), "acted on at the next minute's pass")

	// Only the one device that lacks it, and once.
	sweep()
	sweep()
	for _, h := range []*fleet.Host{other, has, mac, silent, away, noAgent, locked, erasing} {
		assert.Zero(t, installs(h), h.Hostname)
	}
	assert.Equal(t, 1, installs(missing))
	install := c.lastInstall(missing, app.ID)
	assert.Equal(t, customAppInstallByRequired, install.Source)
	assert.Equal(t, customAppInstallPending, install.Status)
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE host_id = ? AND source = ?`, missing.ID, customRunBySystem))
	assert.Zero(t, installs(other))

	// Installed, but Fleet's list never shows it: our own install is what counts.
	answer(missing, "installed", "")
	earlier(missing, 48)
	sweep()
	assert.Equal(t, 1, installs(missing))
	// The device reported it, and then it is gone: installed again.
	c.hasSoftware(missing, "Example Chat", "programs", "4.41.105")
	sweep()
	assert.Equal(t, 1, installs(missing))
	c.exec(`DELETE FROM host_software WHERE host_id = ?`, missing.ID)
	sweep()
	assert.Equal(t, 2, installs(missing))
	answer(missing, "installed", "")
	// The device was set up again: what was installed before does not count.
	earlier(missing, 48)
	sweep()
	assert.Equal(t, 2, installs(missing))
	c.exec(`UPDATE hosts SET last_enrolled_at = NOW() WHERE id = ?`, missing.ID)
	sweep()
	assert.Equal(t, 3, installs(missing))

	// Called off after the device had fetched it: that it then fails is no try.
	fetched := c.onePending(missing)
	customAppUnaskedStepAside(c.ctx, missing.ID)
	c.save(missing, fetched.ExecutionID, customTestInstallAnswer("failed", "download_refused"), 1)
	c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 1 HOUR`)
	require.NoError(t, customScriptRunsCatchUp(c.ctx))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_script_runs WHERE execution_id = ? AND handled_at IS NOT NULL`, fetched.ExecutionID))
	assert.Equal(t, customAppReasonWithdrawn, c.lastInstall(missing, app.ID).Reason)
	sweep()
	assert.Equal(t, 4, installs(missing))

	// The device leaves the group: a waiting install is called off.
	c.exec(`DELETE FROM custom_group_hosts WHERE host_id = ?`, missing.ID)
	sweep()
	assert.Equal(t, customAppReasonWithdrawn, c.lastInstall(missing, app.ID).Reason)
	c.exec(`INSERT INTO custom_group_hosts (group_id, host_id) VALUES (?, ?)`, office, missing.ID)
	sweep()
	assert.Equal(t, customAppInstallPending, c.lastInstall(missing, app.ID).Status, "back in the group: at once")
	// A lock or an erase does not wait behind it.
	customAppUnaskedStepAside(c.ctx, missing.ID)
	assert.Equal(t, customAppInstallCanceled, c.lastInstall(missing, app.ID).Status)
	// So does unticking it.
	sweep()
	assert.Equal(t, customAppInstallPending, c.lastInstall(missing, app.ID).Status)
	_, err = c.edit(admin, app.ID, customAppSettings{Required: new(false)})
	require.NoError(t, err)
	sweep()
	sweep()
	assert.Equal(t, customAppReasonWithdrawn, c.lastInstall(missing, app.ID).Reason)
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE status = 'pending'`))
}

// What counts as "the device has it" for apps Fleet's list knows badly or not at all.
func TestCustomAppRequiredNamesMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	admin := c.as(c.admin)
	file := filepath.Join(t.TempDir(), "zip.msix")
	customTestMSIX(t, file, "com.example.zip", "24.8.0.0", "7-Zip 24.08 (x64)", "Example Software Ltd")
	older, newer, other, removed := c.newHost("pc-1", "windows", true), c.newHost("pc-2", "windows", true), c.newHost("pc-3", "windows", true), c.newHost("pc-4", "windows", true)
	for _, h := range []*fleet.Host{older, newer, other, removed} {
		c.exec(`INSERT INTO host_updates (host_id, software_updated_at) VALUES (?, NOW())`, h.ID)
		c.exec(`UPDATE hosts SET last_enrolled_at = NOW() - INTERVAL 30 DAY WHERE id = ?`, h.ID)
	}
	c.hasSoftware(older, "7-Zip 23.01 (x64)", "programs", "23.01")
	c.hasSoftware(newer, "7-zip 25.01 (x64)", "programs", "25.01")
	c.hasSoftware(other, "7-Zip Helper 1.0", "programs", "1.0")
	app, err := c.upload(admin, 0, file, map[string]any{})
	require.NoError(t, err)
	assert.Equal(t, "^(7-Zip|7-Zip) v?[0-9]+[.][0-9]", app.versionedNames())
	assert.Equal(t, `^(Notepad\+\+) v?[0-9]+[.][0-9]`, (&customApp{Name: "Notepad++"}).versionedNames())
	assert.Nil(t, (&customApp{Name: "R"}).versionedNames())

	// The person at the device installed it months ago. Fleet never saw it: gone, or not known.
	require.NoError(t, c.deviceInstall(removed, app.ID))
	c.report(removed, c.onePending(removed).ExecutionID, customTestInstallAnswer("installed", ""), 0)
	_, err = c.edit(admin, app.ID, customAppSettings{Required: new(true)})
	require.NoError(t, err)
	installs := func(h *fleet.Host) int {
		return c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE host_id = ?`, h.ID)
	}
	require.NoError(t, customAppsRequiredSweep(c.ctx))
	assert.Zero(t, installs(older))
	assert.Zero(t, installs(newer))
	assert.Equal(t, 1, installs(other))
	assert.Equal(t, 1, installs(removed), "just installed: the device's report is still to come")
	for range 2 {
		c.exec(`UPDATE custom_app_installs SET finished_at = finished_at - INTERVAL 30 DAY WHERE host_id = ?`, removed.ID)
		require.NoError(t, customAppsRequiredSweep(c.ctx))
		assert.Equal(t, 2, installs(removed), "once, and then our word is enough")
		if len(c.pending(removed)) > 0 {
			c.report(removed, c.onePending(removed).ExecutionID, customTestInstallAnswer("installed", ""), 0)
		}
	}
}

func TestCustomAppRequiredTriesMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	admin := c.as(c.admin)
	h := c.newHost("pc-1", "windows", true)
	c.exec(`INSERT INTO host_updates (host_id, software_updated_at) VALUES (?, NOW())`, h.ID)
	c.exec(`UPDATE hosts SET last_enrolled_at = NOW() - INTERVAL 30 DAY WHERE id = ?`, h.ID)
	file := filepath.Join(t.TempDir(), "chat.msix")
	customTestMSIX(t, file, "com.example.chat", "4.41.105.0", "Example Chat", "Example Software Ltd")
	app, err := c.upload(admin, 0, file, map[string]any{"required": true})
	require.NoError(t, err)
	require.True(t, app.Required)
	installs := func() int { return c.count(`SELECT COUNT(*) FROM custom_app_installs`) }
	sweep := func() { t.Helper(); require.NoError(t, customAppsRequiredSweep(c.ctx)) }
	hoursPass := func(hours int) {
		c.exec(`UPDATE custom_app_installs SET created_at = created_at - INTERVAL ? HOUR, finished_at = finished_at - INTERVAL ? HOUR`, hours, hours)
		c.exec(`UPDATE custom_apps SET required_tries_from = required_tries_from - INTERVAL ? HOUR`, hours)
	}
	fail := func() {
		t.Helper()
		c.report(h, c.onePending(h).ExecutionID, customTestInstallAnswer("failed", "installer_failed"), 1)
	}

	// Three tries, an hour apart; IT hears of it after the last.
	for try := 1; try <= 3; try++ {
		sweep()
		require.Equal(t, try, installs())
		fail()
		sweep()
		require.Equal(t, try, installs(), "not at once")
		assert.Len(t, c.openNotifications(customNotifyAppInstallFailed), map[bool]int{true: 1}[try == 3])
		hoursPass(2)
	}
	open := c.openNotifications(customNotifyAppInstallFailed)
	require.Len(t, open, 1)
	assert.Contains(t, open[0].Detail, "Fleet tried 3 times")
	sweep()
	assert.Equal(t, 3, installs())

	// IT corrects the app: tried again. A try the device never answered does not count.
	_, err = c.edit(admin, app.ID, customAppSettings{})
	require.NoError(t, err)
	sweep()
	assert.Equal(t, 4, installs())
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, h.ID, c.onePending(h).ExecutionID)
	require.NoError(t, err)
	last := c.lastInstall(h, app.ID)
	require.NoError(t, customAppInstallFinish(c.ctx, &last, customAppInstallFailed, customAppReasonNoAnswer, nil))
	tries, err := customAppRequiredTries(c.ctx, app.ID, h.ID)
	require.NoError(t, err)
	assert.Zero(t, tries)

	// A week later it is tried again without IT.
	c.exec(`UPDATE custom_app_installs SET reason = 'installer_failed'`)
	c.exec(`UPDATE custom_apps SET required_tries_from = NULL`)
	hoursPass(2)
	sweep()
	assert.Equal(t, 4, installs())
	hoursPass(7 * 24)
	sweep()
	assert.Equal(t, 5, installs())
	c.report(h, c.onePending(h).ExecutionID, customTestInstallAnswer("installed", ""), 0)
	assert.Empty(t, c.openNotifications(customNotifyAppInstallFailed))

	// A link that does not work, and no file: nothing is tried.
	c.exec(`DELETE FROM custom_app_installs`)
	c.exec(`UPDATE custom_apps SET source_url = 'https://example.com/chat.msix', stored_name = '', link_check_problem = 'gone'`)
	sweep()
	assert.Zero(t, installs())
}

// A hidden app is not on the list people see on their device and cannot be installed from
// there; Fleet still installs it where it is required, and IT still sees it.
func TestCustomAppHiddenMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	admin := c.as(c.admin)
	h := c.newHost("pc-1", "windows", true)
	c.exec(`INSERT INTO host_updates (host_id, software_updated_at) VALUES (?, NOW())`, h.ID)

	file := filepath.Join(t.TempDir(), "services.msix")
	customTestMSIX(t, file, "com.example.services", "1.0.0.0", "Example Services", "Example Software Ltd")
	app, err := c.upload(admin, 0, file, map[string]any{"all_groups": true, "required": true, "hidden": true})
	require.NoError(t, err)
	assert.True(t, app.Hidden)
	assert.True(t, c.app(app.ID).Hidden)

	assert.Empty(t, c.deviceApps(h).Apps)
	require.ErrorAs(t, c.deviceInstall(h, app.ID), &customAppNotFound{})
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_app_installs`))
	assert.Contains(t, c.hostApps(h), "Example Services")

	require.NoError(t, customAppsRequiredSweep(c.ctx))
	assert.Equal(t, customAppInstallByRequired, c.lastInstall(h, app.ID).Source)
	assert.Empty(t, c.deviceApps(h).Apps)

	// Another change leaves it hidden; unticking shows it.
	_, err = c.edit(admin, app.ID, customAppSettings{Version: new("1.0.0")})
	require.NoError(t, err)
	assert.True(t, c.app(app.ID).Hidden)
	_, err = c.edit(admin, app.ID, customAppSettings{Hidden: new(false)})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"Example Services": "installing"}, c.deviceStatus(h))
}
