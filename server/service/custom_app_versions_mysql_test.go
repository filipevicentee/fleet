package service

import (
	"crypto/md5" //nolint:gosec // a made-up checksum for a test row
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomVersionCompare(t *testing.T) {
	for _, c := range []struct {
		have, current string
		behind        bool
	}{
		{"4.40", "4.41", true},
		{"4.41.105.0", "4.41.105", false}, // only the first three parts count
		{"4.41.105", "4.41.105.7", false},
		{"4.41.104.9", "4.41.105.0", true},
		{"4.41", "4.41.0", false},
		{"4.41", "4.41.1", true},
		{"4.42", "4.41.105", false}, // ahead is not behind
		{"10.0.0", "9.9.9", false},
		{"9.9.9", "10.0.0", true}, // numbers, not letters
		{"4.40.1 (64-bit)", "4.41", true},
		{"4.41-beta", "4.41.0", false},
		{"", "4.41", false}, // what cannot be compared is not behind
		{"latest", "4.41", false},
		{"4.40", "", false},
		{"4.40", "soon", false},
		{"1.2.20240101123", "1.2.20250101123", false}, // a build stamp is not compared
	} {
		assert.Equal(t, c.behind, customVersionBehind(c.have, c.current), "%q vs %q", c.have, c.current)
	}
	parts, ok := customVersionParts("24.08")
	assert.True(t, ok)
	assert.Equal(t, [3]int{24, 8, 0}, parts)
	_, ok = customVersionParts("v2")
	assert.False(t, ok)
}

// hasSoftware puts an entry into Fleet's software inventory of a device.
func (c *customAppTest) hasSoftware(h *fleet.Host, name, source, version string) uint {
	c.t.Helper()
	var titleID uint
	err := c.db.GetContext(c.ctx, &titleID, `SELECT id FROM software_titles WHERE name = ? AND source = ?`, name, source)
	if err != nil {
		res, err := c.db.ExecContext(c.ctx, `INSERT INTO software_titles (name, source) VALUES (?, ?)`, name, source)
		require.NoError(c.t, err)
		id, _ := res.LastInsertId()
		titleID = uint(id) //nolint:gosec // test
	}
	sum := md5.Sum([]byte(name + source + version)) //nolint:gosec // test
	_, err = c.db.ExecContext(c.ctx, `INSERT IGNORE INTO software (name, version, source, title_id, checksum) VALUES (?, ?, ?, ?, ?)`,
		name, version, source, titleID, sum[:])
	require.NoError(c.t, err)
	var softwareID uint
	require.NoError(c.t, c.db.GetContext(c.ctx, &softwareID, `SELECT id FROM software WHERE checksum = ?`, sum[:]))
	if h != nil {
		// A device has one version of it at a time.
		_, err = c.db.ExecContext(c.ctx, `DELETE hs FROM host_software hs JOIN software s ON s.id = hs.software_id WHERE hs.host_id = ? AND s.title_id = ?`, h.ID, titleID)
		require.NoError(c.t, err)
		_, err = c.db.ExecContext(c.ctx, `INSERT INTO host_software (host_id, software_id) VALUES (?, ?)`, h.ID, softwareID)
		require.NoError(c.t, err)
	}
	return titleID
}

func (c *customAppTest) app(id uint) *customApp {
	c.t.Helper()
	resp, err := customListAppsEndpoint(c.as(c.admin), nil, nil)
	require.NoError(c.t, err)
	require.NoError(c.t, resp.Error())
	for _, app := range resp.(customListAppsResponse).Apps {
		if app.ID == id {
			return app
		}
	}
	c.t.Fatalf("app %d is not in the list", id)
	return nil
}

func (c *customAppTest) hostApps(h *fleet.Host) map[string]customHostApp {
	c.t.Helper()
	resp, err := customHostAppsEndpoint(c.as(c.admin), &customAppRequest{ID: h.ID}, nil)
	require.NoError(c.t, err)
	require.NoError(c.t, resp.Error())
	byName := map[string]customHostApp{}
	for _, a := range resp.(customHostAppsResponse).Apps {
		byName[a.Name] = a
	}
	return byName
}

func (c *customAppTest) openNotifications(typ string) []customNotification {
	c.t.Helper()
	var list []customNotification
	require.NoError(c.t, c.db.SelectContext(c.ctx, &list,
		`SELECT id, type, subject, detail, open_key IS NOT NULL AS is_open FROM custom_notifications WHERE type = ? AND open_key IS NOT NULL`, typ))
	return list
}

func TestCustomAppVersionsMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	admin := c.as(c.admin)
	src := t.TempDir()
	pc1, pc2, pc3 := c.newHost("pc-1", "windows", true), c.newHost("pc-2", "windows", true), c.newHost("pc-3", "windows", true)
	mac := c.newHost("mac-1", "darwin", true)

	// The inventory knows the app before it is added: matched by name at once.
	chatTitle := c.hasSoftware(pc1, "Example Chat", "programs", "4.40.2")
	c.hasSoftware(pc2, "Example Chat", "programs", "4.41.105.0")
	c.hasSoftware(mac, "Example Chat", "apps", "4.1") // another platform's entry of the same name
	other := c.hasSoftware(pc3, "Example Chat Helper", "programs", "1.0")

	file := filepath.Join(src, "chat.msix")
	customTestMSIX(t, file, "com.example.chat", "4.41.105.0", "Example Chat", "Example Software Ltd")
	uploaded, err := c.upload(admin, 0, file, map[string]any{})
	require.NoError(t, err)
	assert.Equal(t, chatTitle, uploaded.SoftwareTitleID)
	assert.False(t, uploaded.SoftwareTitleManual)
	assert.Equal(t, "4.41.105.0", uploaded.CurrentVersion)
	assert.Equal(t, customAppVersionVerified, uploaded.VersionState)

	app := c.app(uploaded.ID)
	assert.Equal(t, "Example Chat", app.SoftwareTitleName)
	assert.Equal(t, 2, app.DevicesInstalled)
	assert.Equal(t, 1, app.DevicesBehind)
	assert.Equal(t, []customAppVersionCount{{Version: "4.41.105.0", Devices: 1}, {Version: "4.40.2", Devices: 1, Behind: true}}, app.Versions)

	// The app's devices, and one device's apps.
	resp, err := customAppDevicesEndpoint(admin, &customAppRequest{ID: app.ID}, nil)
	require.NoError(t, err)
	require.NoError(t, resp.Error())
	devices := resp.(customAppDevicesResponse).Devices
	require.Len(t, devices, 2)
	assert.Equal(t, pc1.ID, devices[0].HostID)
	assert.Equal(t, "4.40.2", devices[0].Version)
	assert.True(t, devices[0].Behind)
	assert.False(t, devices[1].Behind)
	onPC1 := c.hostApps(pc1)["Example Chat"]
	assert.Equal(t, customHostApp{ID: app.ID, Name: "Example Chat", CurrentVersion: "4.41.105.0", VersionState: customAppVersionVerified,
		InstalledVersion: "4.40.2", Installed: true, Behind: true, Offered: true}, onPC1)
	onPC3 := c.hostApps(pc3)["Example Chat"]
	assert.False(t, onPC3.Installed)
	assert.True(t, onPC3.Offered)
	assert.Empty(t, c.hostApps(mac))
	// The same on the devices' own lists.
	own := c.deviceApps(pc1).Apps[0]
	assert.Equal(t, "installed", own.Status)
	assert.Equal(t, "4.40.2", own.InstalledVersion)
	assert.Equal(t, "4.41.105.0", own.CurrentVersion)
	assert.True(t, own.UpdateAvailable)
	assert.False(t, c.deviceApps(pc2).Apps[0].UpdateAvailable)
	assert.Equal(t, "available", c.deviceApps(pc3).Apps[0].Status)
	assert.Empty(t, c.deviceApps(pc3).Apps[0].InstalledVersion)
	// Not for everyone: observers do not see the catalog, and nobody without a login.
	resp, err = customAppDevicesEndpoint(c.ctx, &customAppRequest{ID: app.ID}, nil)
	require.NoError(t, err)
	require.Error(t, resp.Error())

	// What IT types as the version to show does not change what devices are compared with.
	_, err = c.edit(admin, app.ID, customAppSettings{Version: new("9.9")})
	require.NoError(t, err)
	assert.Equal(t, "4.41.105.0", c.app(app.ID).CurrentVersion)

	// IT points the app at another entry; then gives the choice back to the name.
	edited, err := c.edit(admin, app.ID, customAppSettings{SoftwareTitleID: new(other)})
	require.NoError(t, err)
	assert.Equal(t, other, edited.SoftwareTitleID)
	assert.True(t, edited.SoftwareTitleManual)
	assert.Equal(t, "Example Chat Helper", edited.SoftwareTitleName)
	assert.Equal(t, 1, c.app(app.ID).DevicesInstalled)
	require.NoError(t, customAppsMatchTitles(c.ctx)) // a choice by hand is never changed back by the name
	assert.Equal(t, other, c.app(app.ID).SoftwareTitleID)
	_, err = c.edit(admin, app.ID, customAppSettings{SoftwareTitleID: new(uint(999999))})
	require.ErrorContains(t, err, "not in Fleet's software list")
	edited, err = c.edit(admin, app.ID, customAppSettings{SoftwareTitleID: new(uint(0))})
	require.NoError(t, err)
	assert.Equal(t, chatTitle, edited.SoftwareTitleID)
	assert.False(t, edited.SoftwareTitleManual)

	// An app the inventory does not know yet is matched once a device reports it; a name
	// that only starts like it counts when it is the only one.
	exe := filepath.Join(src, "Zipper.exe")
	customTestSignedEXE(t, exe, "Example Software Ltd", true)
	zipper, err := c.upload(admin, 0, exe, map[string]any{"install_args": "/S", "version": "24.8"})
	require.NoError(t, err)
	assert.Zero(t, zipper.SoftwareTitleID)
	assert.Equal(t, "24.8", zipper.CurrentVersion) // the file names no version: what IT typed
	zipTitle := c.hasSoftware(pc1, "Zipper 24.07 (x64)", "programs", "24.07")
	require.NoError(t, customAppsMatchTitles(c.ctx))
	assert.Equal(t, zipTitle, c.app(zipper.ID).SoftwareTitleID)
	assert.Equal(t, 1, c.app(zipper.ID).DevicesBehind)

	// Behind is a warning: a notification only after the grace period, one per app.
	now := time.Now()
	require.NoError(t, customAppBehindSweep(c.ctx, now))
	assert.Empty(t, c.openNotifications(customNotifyAppBehind))
	assert.Equal(t, 2, c.count(`SELECT COUNT(*) FROM custom_app_behind`))
	devices = func() []customAppDevice {
		r, _ := customAppDevicesEndpoint(admin, &customAppRequest{ID: app.ID}, nil)
		return r.(customAppDevicesResponse).Devices
	}()
	require.NotNil(t, devices[0].BehindSince)
	c.hasSoftware(pc3, "Example Chat", "programs", "4.39")
	require.NoError(t, customAppBehindSweep(c.ctx, now.Add(13*24*time.Hour)))
	assert.Empty(t, c.openNotifications(customNotifyAppBehind))
	require.NoError(t, customAppBehindSweep(c.ctx, now.Add(15*24*time.Hour)))
	open := c.openNotifications(customNotifyAppBehind)
	require.Len(t, open, 2) // one per app
	var chatEntry customNotification
	for _, n := range open {
		if n.Subject == "Example Chat" {
			chatEntry = n
		}
	}
	assert.Equal(t, "1 device has had a version older than 4.41.105.0 for more than 14 days: pc-1.", chatEntry.Detail)
	// IT marks it as done: it stays done while nothing new happens...
	require.NoError(t, customNotifyClosedBy(c.ctx, customAppBehindKey(app.ID), "it@example.com"))
	require.NoError(t, customAppBehindSweep(c.ctx, now.Add(16*24*time.Hour)))
	assert.Len(t, c.openNotifications(customNotifyAppBehind), 1)
	// ...and comes back when another device crosses the grace period.
	require.NoError(t, customAppBehindSweep(c.ctx, now.Add(30*24*time.Hour)))
	open = c.openNotifications(customNotifyAppBehind)
	require.Len(t, open, 2)
	for _, n := range open {
		if n.Subject == "Example Chat" {
			assert.Contains(t, n.Detail, "2 devices have had a version older than 4.41.105.0")
		}
	}
	// Everyone caught up: the entry closes by itself.
	c.hasSoftware(pc1, "Example Chat", "programs", "4.41.105")
	c.hasSoftware(pc3, "Example Chat", "programs", "4.42.0")
	require.NoError(t, customAppBehindSweep(c.ctx, now.Add(31*24*time.Hour)))
	open = c.openNotifications(customNotifyAppBehind)
	require.Len(t, open, 1)
	assert.Equal(t, "Zipper", open[0].Subject)
}

func TestCustomAppFleetUpdatesMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	admin := c.as(c.admin)
	src := t.TempDir()
	behind, current, elsewhere := c.newHost("pc-1", "windows", true), c.newHost("pc-2", "windows", true), c.newHost("pc-3", "windows", true)
	office := c.group("Office", behind, current)
	c.hasSoftware(behind, "Example Chat", "programs", "4.40")
	c.hasSoftware(current, "Example Chat", "programs", "4.41.105")
	c.hasSoftware(elsewhere, "Example Chat", "programs", "4.1") // behind, but not offered the app
	file := filepath.Join(src, "chat.msix")
	customTestMSIX(t, file, "com.example.chat", "4.41.105.0", "Example Chat", "Example Software Ltd")
	app, err := c.upload(admin, 0, file, map[string]any{"all_groups": false, "group_ids": []uint{office}})
	require.NoError(t, err)
	assert.False(t, app.FleetUpdates)

	// Off (the default): warnings only.
	require.NoError(t, customAppBehindSweep(c.ctx, time.Now()))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_app_installs`))

	app, err = c.edit(admin, app.ID, customAppSettings{FleetUpdates: new(true)})
	require.NoError(t, err)
	assert.True(t, app.FleetUpdates)
	require.NoError(t, customAppBehindSweep(c.ctx, time.Now()))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_app_installs`))
	install := c.lastInstall(behind, app.ID)
	assert.Equal(t, customAppInstallByUpdate, install.Source)
	assert.Equal(t, customAppInstallPending, install.Status)
	assert.True(t, c.hostApps(behind)["Example Chat"].Installing)
	script := c.onePending(behind)
	assert.Contains(t, script.ScriptContents, "$Kind = 'msix'\n")
	// Not twice while it waits, and not again once it was tried for this version: the
	// inventory takes up to an hour to show the new version.
	require.NoError(t, customAppBehindSweep(c.ctx, time.Now()))
	c.report(behind, script.ExecutionID, customTestInstallAnswer("installed", ""), 0)
	require.NoError(t, customAppBehindSweep(c.ctx, time.Now()))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_app_installs`))

	// Never in front of a lock or an erase; an update that got no answer is tried again.
	locked, erasing, off := c.newHost("pc-4", "windows", true), c.newHost("pc-5", "windows", true), c.newHost("pc-6", "windows", true)
	for _, h := range []*fleet.Host{locked, erasing, off} {
		c.hasSoftware(h, "Example Chat", "programs", "4.40")
		_, err = c.db.ExecContext(c.ctx, `INSERT INTO custom_group_hosts (group_id, host_id) VALUES (?, ?)`, office, h.ID)
		require.NoError(t, err)
	}
	_, err = c.db.ExecContext(c.ctx, `INSERT INTO custom_locks (host_id, nonce, user_id) VALUES (?, 'n1', 1)`, locked.ID)
	require.NoError(t, err)
	_, err = c.db.ExecContext(c.ctx, `INSERT INTO custom_erases (host_id, nonce, user_id) VALUES (?, 'n2', 1)`, erasing.ID)
	require.NoError(t, err)
	require.NoError(t, customAppBehindSweep(c.ctx, time.Now()))
	assert.Equal(t, 2, c.count(`SELECT COUNT(*) FROM custom_app_installs`))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE host_id = ?`, off.ID))
	_, err = c.db.ExecContext(c.ctx, `UPDATE custom_app_installs SET status = ?, reason = ?, pending_key = NULL WHERE host_id = ?`,
		customAppInstallFailed, customAppReasonNoAnswer, off.ID)
	require.NoError(t, err)
	require.NoError(t, customAppBehindSweep(c.ctx, time.Now()))
	assert.Equal(t, 2, c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE host_id = ?`, off.ID))
	_, err = c.db.ExecContext(c.ctx, `DELETE FROM custom_app_installs WHERE host_id = ?`, off.ID)
	require.NoError(t, err)
	_, err = c.db.ExecContext(c.ctx, `DELETE FROM host_software WHERE host_id IN (?, ?, ?)`, locked.ID, erasing.ID, off.ID)
	require.NoError(t, err)

	// A new file with a newer version: every device that has the older one is updated.
	customTestMSIX(t, file, "com.example.chat", "4.42.0.0", "Example Chat", "Example Software Ltd")
	_, err = c.upload(admin, app.ID, file, map[string]any{})
	require.NoError(t, err)
	assert.Equal(t, "4.42.0.0", c.app(app.ID).CurrentVersion)
	assert.Equal(t, 3, c.app(app.ID).DevicesBehind) // pc-3 is behind too, and is left alone
	require.NoError(t, customAppBehindSweep(c.ctx, time.Now()))
	assert.Equal(t, 3, c.count(`SELECT COUNT(*) FROM custom_app_installs`))
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE host_id = ?`, elsewhere.ID))
	// The Update button is the ordinary install by IT.
	_, err = customInstallAppEndpoint(admin, &customInstallAppRequest{ID: app.ID, HostID: elsewhere.ID}, nil)
	require.NoError(t, err)
	assert.Equal(t, customAppInstallByAdmin, c.lastInstall(elsewhere, app.ID).Source)
}

func TestCustomAppLinkRecheckMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	admin := c.as(c.admin)
	old := customAppLinkAllowHTTP
	customAppLinkAllowHTTP = true
	t.Cleanup(func() { customAppLinkAllowHTTP = old })
	dir := t.TempDir()
	file := filepath.Join(dir, "chat")
	stamp := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	publish := func(version, signer string) {
		customTestMSIX(t, file, "com.example.chat", version, "Example Chat", signer)
		stamp = stamp.Add(time.Hour)
		require.NoError(t, os.Chtimes(file, stamp, stamp))
	}
	publish("4.41.105.0", "Example Software Ltd")
	downloads, down := 0, false
	files := http.FileServer(http.Dir(dir))
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down {
			http.Error(w, "maintenance", http.StatusServiceUnavailable)
			return
		}
		rec := httptest.NewRecorder()
		files.ServeHTTP(rec, r)
		if rec.Code == http.StatusOK {
			downloads++
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	t.Cleanup(site.Close)

	app, err := c.addLink(admin, customAppSettings{URL: new(site.URL + "/chat")})
	require.NoError(t, err)
	assert.Equal(t, "4.41.105.0", app.CurrentVersion)
	assert.Equal(t, customAppVersionVerified, app.VersionState)
	assert.Equal(t, 1, downloads)
	pc := c.newHost("pc", "windows", true)
	c.hasSoftware(pc, "Example Chat", "programs", "4.41.105")
	require.NoError(t, customAppsMatchTitles(c.ctx))

	// Not due yet: nothing is asked.
	due := func() int {
		return c.count(`SELECT COUNT(*) FROM custom_apps WHERE source_url <> '' AND (link_recheck_at IS NULL OR link_recheck_at < ?)`,
			time.Now().Add(-customAppLinkRecheckEvery))
	}
	assert.Zero(t, due())
	_, err = c.db.ExecContext(c.ctx, `UPDATE custom_apps SET link_recheck_at = ?, link_checked_at = ? WHERE id = ?`, stamp, stamp, app.ID)
	require.NoError(t, err)
	assert.Equal(t, 1, due())

	// The file did not change: the vendor's server says so, and nothing is downloaded.
	require.NoError(t, customAppRecheckLink(c.ctx, app.ID))
	assert.Equal(t, 1, downloads)
	app = c.app(app.ID)
	assert.Equal(t, "4.41.105.0", app.CurrentVersion)
	assert.WithinDuration(t, time.Now(), *app.LinkCheckedAt, time.Minute)
	assert.Zero(t, due())
	assert.Zero(t, app.DevicesBehind)

	// The vendor publishes a new version: downloaded once, and the label follows.
	publish("4.42.1.0", "Example Software Ltd")
	resp, err := customAppCheckLinkNowEndpoint(admin, &customAppRequest{ID: app.ID}, nil)
	require.NoError(t, err)
	require.NoError(t, resp.Error())
	assert.Equal(t, 2, downloads)
	app = c.app(app.ID)
	assert.Equal(t, "4.42.1.0", app.CurrentVersion)
	assert.Equal(t, "4.42.1.0", app.Version)
	assert.Equal(t, "4.42.1.0", app.PackageVersion)
	assert.Equal(t, 1, app.DevicesBehind)

	// The site is down: "Not verified", nothing guessed, nobody counted as behind.
	down = true
	require.NoError(t, customAppRecheckLink(c.ctx, app.ID))
	app = c.app(app.ID)
	assert.Equal(t, customAppVersionNotVerified, app.VersionState)
	assert.Empty(t, app.CurrentVersion)
	assert.Contains(t, app.LinkCheckProblem, "503")
	assert.Zero(t, app.DevicesBehind)
	assert.Equal(t, "4.42.1.0", app.Version) // the label stays what was last read
	require.NoError(t, customAppBehindSweep(c.ctx, time.Now().Add(30*24*time.Hour)))
	assert.Empty(t, c.openNotifications(customNotifyAppBehind))
	assert.Empty(t, c.openNotifications(customNotifyAppLinkChanged))
	down = false
	require.NoError(t, customAppRecheckLink(c.ctx, app.ID))
	assert.Equal(t, customAppVersionVerified, c.app(app.ID).VersionState)

	// Someone else signs what the link gives now: caught at the check, IT is told once,
	// and the stored signer is not changed by itself.
	publish("4.43.0.0", "Somebody Else Inc")
	require.NoError(t, customAppRecheckLink(c.ctx, app.ID))
	require.NoError(t, customAppRecheckLink(c.ctx, app.ID))
	app = c.app(app.ID)
	assert.Equal(t, customAppVersionNotVerified, app.VersionState)
	assert.Contains(t, app.LinkCheckProblem, `now signed by "Somebody Else Inc"`)
	assert.Equal(t, "Example Software Ltd", app.URLSigner)
	open := c.openNotifications(customNotifyAppLinkChanged)
	require.Len(t, open, 1)
	assert.Equal(t, "Example Chat", open[0].Subject)
	// The vendor's own again: verified, and the entry closes.
	publish("4.43.0.0", "Example Software Ltd")
	require.NoError(t, customAppRecheckLink(c.ctx, app.ID))
	app = c.app(app.ID)
	assert.Equal(t, "4.43.0.0", app.CurrentVersion)
	assert.Empty(t, c.openNotifications(customNotifyAppLinkChanged))

	// A link changed in the meantime is not written over by an older check's answer; an
	// app without a link has nothing to check.
	exe := filepath.Join(dir, "tool.exe")
	customTestSignedEXE(t, exe, "Example Software Ltd", true)
	tool, err := c.upload(admin, 0, exe, map[string]any{"install_args": "/S"})
	require.NoError(t, err)
	require.NoError(t, customAppRecheckLink(c.ctx, tool.ID))
	resp, err = customAppCheckLinkNowEndpoint(admin, &customAppRequest{ID: tool.ID}, nil)
	require.NoError(t, err)
	require.Error(t, resp.Error())
}

func TestCustomDeviceVersion(t *testing.T) {
	reported := time.Now()
	before, after := reported.Add(-time.Hour), reported.Add(time.Minute)
	app := &customApp{customAppVersionFields: customAppVersionFields{CurrentVersion: "4.41"}}
	done := func(status, target string, at *time.Time) *customAppInstall {
		return &customAppInstall{Status: status, TargetVersion: target, FinishedAt: at}
	}
	for name, c := range map[string]struct {
		app     *customApp
		have    string
		last    *customAppInstall
		version string
		update  bool
	}{
		"behind":                          {app, "4.40", nil, "4.40", true},
		"current":                         {app, "4.41.0", nil, "4.41.0", false},
		"updated, not reported since":     {app, "4.40", done(customAppInstallInstalled, "4.41", &after), "4.41", false},
		"updated, reported the old since": {app, "4.40", done(customAppInstallInstalled, "4.41", &before), "4.40", true},
		"an older version was installed":  {app, "4.40", done(customAppInstallInstalled, "4.40", &after), "4.40", true},
		"the update failed":               {app, "4.40", done(customAppInstallFailed, "4.41", &after), "4.40", true},
		"current version not known":       {&customApp{}, "4.40", nil, "4.40", false},
	} {
		version, update := customDeviceVersion(c.app, c.have, c.last, reported)
		assert.Equal(t, c.version, version, name)
		assert.Equal(t, c.update, update, name)
	}
}
