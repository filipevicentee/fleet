// CUSTOM: appcatalog
package service

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	hostctx "github.com/fleetdm/fleet/v4/server/contexts/host"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type customAppTest struct {
	*customCoreTest
	dir string
}

func newCustomAppTest(t *testing.T) *customAppTest {
	c := newCustomCoreTest(t)
	old := customAppCatalog.dir
	t.Cleanup(func() { customAppCatalog.dir = old })
	dir := filepath.Join(t.TempDir(), "catalog")
	require.NoError(t, customAppCatalogUseDir(dir))
	require.NoError(t, customGroupsEnsureTables(c.ctx, c.db))
	cfg, err := c.ds.AppConfig(c.ctx)
	require.NoError(t, err)
	cfg.ServerSettings.ServerURL = "https://fleet.example.com"
	require.NoError(t, c.ds.SaveAppConfig(c.ctx, cfg))
	return &customAppTest{customCoreTest: c, dir: dir}
}

// files returns what is in the catalog's folder.
func (c *customAppTest) files() []string {
	c.t.Helper()
	entries, err := os.ReadDir(c.dir)
	require.NoError(c.t, err)
	names := []string{}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// upload sends a file the way the web interface does; id 0 adds an app.
func (c *customAppTest) upload(ctx context.Context, id uint, path string, settings map[string]any) (*customApp, error) {
	c.t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(c.t, err)
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	raw, err := json.Marshal(settings)
	require.NoError(c.t, err)
	require.NoError(c.t, form.WriteField("settings", string(raw)))
	part, err := form.CreateFormFile("file", `C:\Users\it\Downloads\`+filepath.Base(path))
	require.NoError(c.t, err)
	_, err = part.Write(content)
	require.NoError(c.t, err)
	require.NoError(c.t, form.Close())
	r := httptest.NewRequest(http.MethodPost, "/api/latest/fleet/custom/apps", &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	if id != 0 {
		r = mux.SetURLVars(r, map[string]string{"id": itoa(id)})
	}
	req, err := customUploadAppRequest{}.DecodeRequest(ctx, r)
	require.NoError(c.t, err)
	resp, err := customUploadAppEndpoint(ctx, req, nil)
	require.NoError(c.t, err)
	got := resp.(customAppResponse)
	return got.App, got.Err
}

func itoa(n uint) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func (c *customAppTest) group(name string, hosts ...*fleet.Host) uint {
	c.t.Helper()
	res, err := c.db.ExecContext(c.ctx, `INSERT INTO custom_groups (name) VALUES (?)`, name)
	require.NoError(c.t, err)
	id, _ := res.LastInsertId()
	for _, h := range hosts {
		c.exec(`INSERT INTO custom_group_hosts (host_id, group_id) VALUES (?, ?)`, h.ID, id)
	}
	return uint(id) //nolint:gosec // test
}

// device is the context of a request signed in with that device's token.
func (c *customAppTest) device(h *fleet.Host) context.Context {
	return hostctx.NewContext(c.ctx, h)
}

func (c *customAppTest) deviceApps(h *fleet.Host) customDeviceAppsResponse {
	c.t.Helper()
	resp, err := customDeviceAppsEndpoint(c.device(h), &customDeviceRequest{}, nil)
	require.NoError(c.t, err)
	got := resp.(customDeviceAppsResponse)
	require.NoError(c.t, got.Err)
	return got
}

func (c *customAppTest) deviceStatus(h *fleet.Host) map[string]string {
	out := map[string]string{}
	for _, a := range c.deviceApps(h).Apps {
		out[a.Name] = a.Status
	}
	return out
}

func (c *customAppTest) deviceInstall(h *fleet.Host, appID uint) error {
	c.t.Helper()
	resp, err := customDeviceInstallAppEndpoint(c.device(h), &customDeviceInstallRequest{ID: appID}, nil)
	require.NoError(c.t, err)
	return resp.(customDeviceActionResponse).Err
}

func (c *customAppTest) download(h *fleet.Host, installID uint64) ([]byte, error) {
	c.t.Helper()
	resp, err := customOrbitAppInstallerEndpoint(c.device(h), &customOrbitAppInstallerRequest{InstallID: installID}, nil)
	require.NoError(c.t, err)
	got := resp.(customOrbitAppInstallerResponse)
	if got.Err != nil {
		return nil, got.Err
	}
	rec := httptest.NewRecorder()
	got.HijackRender(c.ctx, rec)
	require.Equal(c.t, http.StatusOK, rec.Code)
	return rec.Body.Bytes(), nil
}

func (c *customAppTest) lastInstall(h *fleet.Host, appID uint) customAppInstall {
	c.t.Helper()
	var install customAppInstall
	require.NoError(c.t, c.db.GetContext(c.ctx, &install,
		`SELECT `+customAppInstallColumns+` FROM custom_app_installs WHERE host_id = ? AND app_id = ? ORDER BY id DESC LIMIT 1`, h.ID, appID))
	return install
}

func customTestInstallAnswer(result, reason string) string {
	out := "some chatter\r\n" + customAppInstallMarker + "\r\ninstall: 1\r\nresult: " + result + "\r\n"
	if reason != "" {
		out += "reason: " + reason + "\r\n"
	}
	return out
}

func TestCustomAppCatalogUploadMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	admin, maintainer, observer := c.as(c.admin), c.as(test.UserMaintainer), c.as(test.UserObserver)
	src := t.TempDir()
	signed, plain := filepath.Join(src, "Example Setup.exe"), filepath.Join(src, "plain.exe")
	thumb := customTestSignedEXE(t, signed, "Example Software Ltd", true)
	customTestSignedEXE(t, plain, "", false)

	// Who may: admins and maintainers. Whatever an observer sends is thrown away.
	_, err := c.upload(observer, 0, signed, map[string]any{"install_args": "/S"})
	require.Error(t, err)
	assert.Empty(t, c.files())
	resp, err := customListAppsEndpoint(observer, nil, nil)
	require.NoError(t, err)
	require.Error(t, resp.(customListAppsResponse).Err)

	// An .exe needs the options that make it silent.
	_, err = c.upload(maintainer, 0, signed, map[string]any{})
	require.ErrorContains(t, err, "install_args")
	assert.Empty(t, c.files())

	app, err := c.upload(maintainer, 0, signed, map[string]any{"install_args": " /S "})
	require.NoError(t, err)
	assert.Equal(t, "Example Setup", app.Name, "named after the file when the file itself says nothing")
	assert.Equal(t, "windows", app.Platform)
	assert.Equal(t, customAppKindEXE, app.Kind)
	assert.Equal(t, "/S", app.InstallArgs)
	assert.Equal(t, "Example Software Ltd", app.Signer)
	assert.Equal(t, thumb, app.Thumbprint)
	assert.Equal(t, "Example Setup.exe", app.FileName, "only the file's own name, not the folder it came from")
	assert.Equal(t, test.UserMaintainer.Email, app.UploadedBy)
	assert.True(t, app.AllGroups)
	content, err := os.ReadFile(signed)
	require.NoError(t, err)
	assert.EqualValues(t, len(content), app.Size)
	stored, err := os.ReadFile(customAppPath(app.StoredName))
	require.NoError(t, err)
	assert.Equal(t, content, stored)
	assert.Regexp(t, customAppSHA256RE, app.SHA256)
	assert.Equal(t, []string{app.StoredName}, c.files(), "the file, and nothing left from the upload")
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_apps WHERE stored_name LIKE '%Example%'`), "stored under a name of our own")

	// The same name again: refused, and its file is not kept.
	_, err = c.upload(admin, 0, signed, map[string]any{"install_args": "/S"})
	var conflict *fleet.ConflictError
	require.ErrorAs(t, err, &conflict)
	assert.Len(t, c.files(), 1)

	// Not signed: only when IT says so.
	_, err = c.upload(admin, 0, plain, map[string]any{"install_args": "/S"})
	require.ErrorContains(t, err, "not signed")
	unsigned, err := c.upload(admin, 0, plain, map[string]any{"install_args": "/S", "allow_unsigned": true, "name": "In-house tool", "version": "2.1"})
	require.NoError(t, err)
	assert.Empty(t, unsigned.Signer)
	assert.Empty(t, unsigned.Thumbprint)
	assert.Equal(t, "In-house tool", unsigned.Name)
	assert.Equal(t, "2.1", unsigned.Version)

	// Not an installer.
	_, err = c.upload(admin, 0, "testdata/software-installers/script.sh", map[string]any{})
	require.ErrorContains(t, err, "file")
	_, err = c.upload(admin, 0, "testdata/software-installers/emacs.deb", map[string]any{})
	require.ErrorContains(t, err, "file")
	assert.Len(t, c.files(), 2)

	// A real .msi and a real .pkg: name and version are read from the file.
	msi, err := c.upload(admin, 0, "testdata/software-installers/fleet-osquery.msi", map[string]any{"allow_unsigned": true})
	require.NoError(t, err)
	assert.Equal(t, customAppKindMSI, msi.Kind)
	assert.NotEmpty(t, msi.Name)
	assert.NotEmpty(t, msi.Version)
	assert.Equal(t, msi.Name, msi.Inventory)
	pkg, err := c.upload(admin, 0, "testdata/software-installers/dummy_installer.pkg", map[string]any{"allow_unsigned": true})
	require.NoError(t, err)
	assert.Equal(t, "darwin", pkg.Platform)
	assert.NotEmpty(t, pkg.Version)
	_, err = c.upload(admin, 0, "testdata/software-installers/EchoApp.pkg", map[string]any{"allow_unsigned": true, "install_args": "/S"})
	require.ErrorContains(t, err, "install_args")

	// Settings: groups must exist; "only these groups" needs one.
	office := c.group("Office")
	edit := func(ctx context.Context, id uint, s customAppSettings) (*customApp, error) {
		resp, err := customEditAppEndpoint(ctx, &customEditAppRequest{ID: id, customAppSettings: s}, nil)
		require.NoError(t, err)
		return resp.(customAppResponse).App, resp.(customAppResponse).Err
	}
	_, err = edit(observer, app.ID, customAppSettings{Name: new("X")})
	require.Error(t, err)
	_, err = edit(admin, app.ID, customAppSettings{AllGroups: new(false), GroupIDs: &[]uint{}})
	require.ErrorContains(t, err, "group_ids")
	_, err = edit(admin, app.ID, customAppSettings{AllGroups: new(false), GroupIDs: &[]uint{office, 9999}})
	require.ErrorContains(t, err, "group_ids")
	_, err = edit(admin, app.ID, customAppSettings{Name: new("two\nlines")})
	require.ErrorContains(t, err, "name")
	_, err = edit(admin, app.ID, customAppSettings{InstallArgs: new("")})
	require.ErrorContains(t, err, "install_args")
	_, err = edit(admin, app.ID, customAppSettings{Description: new(strings.Repeat("a", customAppDescMaxLen+1))})
	require.ErrorContains(t, err, "description")
	described, err := edit(admin, app.ID, customAppSettings{Description: new(" For chatting\nwith the team. ")})
	require.NoError(t, err)
	assert.Equal(t, "For chatting with the team.", described.Description)
	changed, err := edit(admin, app.ID, customAppSettings{Name: new("Example"), AllGroups: new(false), GroupIDs: &[]uint{office, office}})
	require.NoError(t, err)
	assert.Equal(t, "Example", changed.Name)
	assert.False(t, changed.AllGroups)
	assert.Equal(t, []uint{office}, changed.GroupIDs)
	assert.Equal(t, app.SHA256, changed.SHA256, "the file is untouched by a change of settings")

	resp, err = customListAppsEndpoint(maintainer, nil, nil)
	require.NoError(t, err)
	list := resp.(customListAppsResponse)
	require.NoError(t, list.Err)
	assert.True(t, list.Ready)
	assert.Len(t, list.Apps, 4)
	require.Len(t, list.Groups, 1)
	assert.Equal(t, "Office", list.Groups[0].Name)
	raw, err := json.Marshal(list)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), app.StoredName, "where a file is kept on the server is nobody's business")

	// Replace the file: same app, new file, the old one is gone. The settings stay.
	newer := filepath.Join(src, "newer.exe")
	customTestSignedEXE(t, newer, "Example Software Ltd", true)
	replaced, err := c.upload(maintainer, app.ID, newer, map[string]any{"version": "9.9"})
	require.NoError(t, err)
	assert.Equal(t, app.ID, replaced.ID)
	assert.Equal(t, "Example", replaced.Name)
	assert.Equal(t, "9.9", replaced.Version)
	assert.Equal(t, "/S", replaced.InstallArgs)
	assert.Equal(t, []uint{office}, replaced.GroupIDs)
	assert.NotEqual(t, app.SHA256, replaced.SHA256)
	assert.NotContains(t, c.files(), app.StoredName)
	assert.Contains(t, c.files(), replaced.StoredName)
	// Not by a file for the other platform.
	_, err = c.upload(admin, app.ID, "testdata/software-installers/dummy_installer.pkg", map[string]any{"allow_unsigned": true})
	require.ErrorContains(t, err, "file")
	assert.Len(t, c.files(), 4)

	// Delete: the row and the file.
	del := func(ctx context.Context, id uint) error {
		resp, err := customDeleteAppEndpoint(ctx, &customAppRequest{ID: id}, nil)
		require.NoError(t, err)
		return resp.(customAppResponse).Err
	}
	require.Error(t, del(observer, app.ID))
	require.NoError(t, del(admin, app.ID))
	assert.NotContains(t, c.files(), replaced.StoredName)
	assert.Len(t, c.files(), 3)
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_app_groups WHERE app_id = ?`, app.ID))
	require.Error(t, del(admin, app.ID), "gone")

	// Without a folder nothing is taken, and the page is told why.
	customAppCatalog.dir = ""
	_, err = c.upload(admin, 0, signed, map[string]any{"install_args": "/S"})
	require.ErrorContains(t, err, customAppCatalogDirEnv)
	resp, err = customListAppsEndpoint(admin, nil, nil)
	require.NoError(t, err)
	assert.False(t, resp.(customListAppsResponse).Ready)
}

func TestCustomAppCatalogInstallMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	admin := c.as(c.admin)
	src := t.TempDir()
	exe := filepath.Join(src, "Reader.exe")
	customTestSignedEXE(t, exe, "Example Software Ltd", true)
	exeContent, err := os.ReadFile(exe)
	require.NoError(t, err)

	pc, depotPC, loosePC := c.newHost("pc-office", "windows", true), c.newHost("pc-depot", "windows", true), c.newHost("pc-loose", "windows", true)
	mac := c.newHost("mac-office", "darwin", true)
	office := c.group("Office", pc, mac)
	c.group("Depot", depotPC)
	_, err = c.ds.SetOrUpdateCustomHostDeviceMapping(c.ctx, pc.ID, "ana@example.com", fleet.DeviceMappingCustomOverride)
	require.NoError(t, err)

	reader, err := c.upload(admin, 0, exe, map[string]any{"install_args": "/S", "name": "Reader", "version": "24.1"})
	require.NoError(t, err)
	officeOnly, err := c.upload(admin, 0, "testdata/software-installers/fleet-osquery.msi",
		map[string]any{"allow_unsigned": true, "name": "Office tool", "all_groups": false, "group_ids": []uint{office}})
	require.NoError(t, err)
	_, err = c.upload(admin, 0, "testdata/software-installers/dummy_installer.pkg", map[string]any{"allow_unsigned": true, "name": "Mac tool"})
	require.NoError(t, err)

	// Each device sees the apps for its platform and its group.
	assert.Equal(t, map[string]string{"Reader": "available", "Office tool": "available"}, c.deviceStatus(pc))
	assert.Equal(t, map[string]string{"Reader": "available"}, c.deviceStatus(depotPC))
	assert.Equal(t, map[string]string{"Reader": "available"}, c.deviceStatus(loosePC), "in no group: only what is for everyone")
	assert.Equal(t, map[string]string{"Mac tool": "available"}, c.deviceStatus(mac))
	assert.Empty(t, c.deviceApps(pc).CannotInstall)

	// A device cannot install what is not on its list: another group's app, another platform's.
	require.Error(t, c.deviceInstall(depotPC, officeOnly.ID))
	require.Error(t, c.deviceInstall(mac, reader.ID))
	require.Error(t, c.deviceInstall(pc, 9999))
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_app_installs`))
	assert.Empty(t, c.pending(depotPC))

	// Install: a script for that device, recorded as asked for by the person using it.
	require.NoError(t, c.deviceInstall(pc, reader.ID))
	assert.Equal(t, "installing", c.deviceStatus(pc)["Reader"])
	assert.Equal(t, "available", c.deviceStatus(depotPC)["Reader"])
	install := c.lastInstall(pc, reader.ID)
	script := c.onePending(pc)
	assert.Contains(t, script.ScriptContents, "$InstallId = '"+itoa(uint(install.ID))+"'\n$ServerUrl = 'https://fleet.example.com'\n$Sha256 = '"+reader.SHA256+"'\n") //nolint:gosec // test
	assert.Contains(t, script.ScriptContents, "$SignerThumbprint = '"+reader.Thumbprint+"'\n")
	var run customScriptRun
	require.NoError(t, c.db.GetContext(c.ctx, &run, `SELECT `+customScriptRunColumns+` FROM custom_script_runs WHERE id = ?`, *install.RunID))
	assert.Equal(t, customRunByDevice, run.Source)
	assert.Equal(t, "ana@example.com", run.UserEmail)
	assert.Equal(t, "Install app: Reader", run.ScriptName)
	assert.Equal(t, customScriptInstallApp, run.Script)
	// One at a time.
	var conflict *fleet.ConflictError
	require.ErrorAs(t, c.deviceInstall(pc, reader.ID), &conflict)
	assert.Len(t, c.pending(pc), 1)

	// The file goes to the agent of that device, for that install, and to nobody else.
	got, err := c.download(pc, install.ID)
	require.NoError(t, err)
	assert.Equal(t, exeContent, got)
	_, err = c.download(depotPC, install.ID)
	require.Error(t, err)
	_, err = c.download(pc, install.ID+100)
	require.Error(t, err)

	// It worked.
	c.report(pc, script.ExecutionID, customTestInstallAnswer("installed", ""), 0)
	assert.Equal(t, "installed", c.deviceStatus(pc)["Reader"])
	assert.Equal(t, customAppInstallInstalled, c.lastInstall(pc, reader.ID).Status)
	assert.Equal(t, 0, c.openCount())
	assert.True(t, c.host(pc).RefetchRequested, "the device is asked to report its software now")
	_, err = c.download(pc, install.ID)
	require.Error(t, err, "an install that is over hands out nothing")

	// It failed: IT is told once, in the server's words, and the person can try again.
	require.NoError(t, c.deviceInstall(pc, officeOnly.ID))
	script = c.onePending(pc)
	c.report(pc, script.ExecutionID, customTestInstallAnswer("failed", "hash_mismatch"), 1)
	apps := c.deviceApps(pc)
	for _, a := range apps.Apps {
		if a.Name == "Office tool" {
			assert.Equal(t, "failed", a.Status)
			assert.Equal(t, customAppInstallReasons["hash_mismatch"], a.Problem)
		}
	}
	failed := c.notifications(customNotifyAppInstallFailed, true)
	require.Len(t, failed, 1)
	assert.Equal(t, "pc-office||"+customAppInstallReasons["hash_mismatch"], failed[0])
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_notifications WHERE type = ? AND subject LIKE 'Office tool%' AND actor = 'ana@example.com'`, customNotifyAppInstallFailed))
	assert.Empty(t, c.notifications(customNotifyScriptFailed, false), "not also as a failed script")

	// What a device writes besides the keywords goes nowhere.
	require.NoError(t, c.deviceInstall(pc, officeOnly.ID))
	script = c.onePending(pc)
	c.report(pc, script.ExecutionID, customTestInstallAnswer("failed", "<img src=x onerror=alert(1)>"), 1)
	assert.Equal(t, customAppReasonUnclear, c.lastInstall(pc, officeOnly.ID).Reason)
	assert.Len(t, c.notifications(customNotifyAppInstallFailed, true), 1, "still the one open entry")
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_notifications WHERE detail LIKE '%onerror%' OR subject LIKE '%onerror%'`))
	// "Installed" with a failing exit code is not believed.
	require.NoError(t, c.deviceInstall(pc, officeOnly.ID))
	script = c.onePending(pc)
	c.report(pc, script.ExecutionID, customTestInstallAnswer("installed", ""), 1)
	assert.Equal(t, customAppInstallFailed, c.lastInstall(pc, officeOnly.ID).Status)

	// Try again, and it works: the entry closes by itself.
	require.NoError(t, c.deviceInstall(pc, officeOnly.ID))
	script = c.onePending(pc)
	c.report(pc, script.ExecutionID, customTestInstallAnswer("installed", ""), 0)
	assert.Equal(t, "installed", c.deviceStatus(pc)["Office tool"])
	assert.Empty(t, c.notifications(customNotifyAppInstallFailed, true))

	// Installed by other means: the device's own software list says so.
	assert.Equal(t, "available", c.deviceStatus(depotPC)["Reader"])
	c.exec(`UPDATE custom_apps SET inventory_name = 'Example Reader (x64)' WHERE id = ?`, reader.ID)
	_, err = c.ds.UpdateHostSoftware(c.ctx, depotPC.ID, []fleet.Software{{Name: "example reader (X64)", Version: "23.0", Source: "programs"}})
	require.NoError(t, err)
	assert.Equal(t, "installed", c.deviceStatus(depotPC)["Reader"])

	// IT installs on a device, also an app that is not offered to its group.
	adminInstall := func(ctx context.Context, appID uint, h *fleet.Host) error {
		resp, err := customInstallAppEndpoint(ctx, &customInstallAppRequest{ID: appID, HostID: h.ID}, nil)
		require.NoError(t, err)
		return resp.(customInstallAppResponse).Err
	}
	require.Error(t, adminInstall(c.as(test.UserObserver), officeOnly.ID, depotPC))
	require.Error(t, adminInstall(admin, officeOnly.ID, mac), "not on another platform")
	require.NoError(t, adminInstall(admin, officeOnly.ID, depotPC))
	byAdmin := c.lastInstall(depotPC, officeOnly.ID)
	assert.Equal(t, customAppInstallByAdmin, byAdmin.Source)
	assert.Equal(t, c.admin.Email, byAdmin.RequestedBy)
	require.NoError(t, c.db.GetContext(c.ctx, &run, `SELECT `+customScriptRunColumns+` FROM custom_script_runs WHERE id = ?`, *byAdmin.RunID))
	assert.Equal(t, customRunByUser, run.Source)
	assert.Equal(t, c.admin.Email, run.UserEmail)
	assert.Equal(t, map[string]string{"Reader": "installed"}, c.deviceStatus(depotPC), "still not on the device's own list")

	// The file is replaced while that install waits: it is called off, and the old
	// script, should the device have it already, gets nothing.
	newer := filepath.Join(src, "newer.msi")
	content, err := os.ReadFile("testdata/software-installers/fleet-osquery.msi")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(newer, append(content, 0), 0o600))
	_, err = c.upload(admin, officeOnly.ID, newer, map[string]any{"allow_unsigned": true})
	require.NoError(t, err)
	assert.Empty(t, c.pending(depotPC))
	called := c.lastInstall(depotPC, officeOnly.ID)
	assert.Equal(t, customAppInstallCanceled, called.Status)
	assert.Equal(t, customAppReasonWithdrawn, called.Reason)
	_, err = c.download(depotPC, called.ID)
	require.Error(t, err)
	assert.Empty(t, c.notifications(customNotifyAppInstallFailed, true), "called off is not a failure")

	// A device without an agent that runs scripts is told so, and nothing is queued.
	bare := c.newHost("pc-bare", "windows", false)
	assert.NotEmpty(t, c.deviceApps(bare).CannotInstall)
	require.Error(t, c.deviceInstall(bare, reader.ID))
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE host_id = ?`, bare.ID))

	// The installer file is gone from the disk: said plainly, nothing queued.
	fresh, err := customAppByID(c.ctx, reader.ID)
	require.NoError(t, err)
	require.NoError(t, os.Remove(customAppPath(fresh.StoredName)))
	require.ErrorAs(t, c.deviceInstall(loosePC, reader.ID), &conflict)
	assert.Empty(t, c.pending(loosePC))
}

func TestCustomAppCatalogSweepMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	admin := c.as(c.admin)
	app, err := c.upload(admin, 0, "testdata/software-installers/fleet-osquery.msi", map[string]any{"allow_unsigned": true, "name": "Tool"})
	require.NoError(t, err)
	quiet, late, canceled, byIT := c.newHost("pc-quiet", "windows", true), c.newHost("pc-late", "windows", true),
		c.newHost("pc-canceled", "windows", true), c.newHost("pc-it", "windows", true)
	for _, h := range []*fleet.Host{quiet, late, canceled} {
		require.NoError(t, c.deviceInstall(h, app.ID))
	}
	resp, err := customInstallAppEndpoint(admin, &customInstallAppRequest{ID: app.ID, HostID: byIT.ID}, nil)
	require.NoError(t, err)
	require.NoError(t, resp.(customInstallAppResponse).Err)
	lateScript := c.onePending(late)

	// Nothing is touched while the wait is not over.
	require.NoError(t, customAppInstallsSweep(c.ctx))
	assert.Equal(t, 4, c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE status = ?`, customAppInstallPending))

	// Canceled in Fleet's own activity list.
	_, err = c.ds.CancelHostUpcomingActivity(c.ctx, canceled.ID, c.onePending(canceled).ExecutionID)
	require.NoError(t, err)
	c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 1 HOUR`)
	require.NoError(t, customScriptRunsCatchUp(c.ctx))
	require.NoError(t, customAppInstallsSweep(c.ctx))
	assert.Equal(t, customAppInstallCanceled, c.lastInstall(canceled, app.ID).Status)
	assert.Equal(t, "available", c.deviceStatus(canceled)["Tool"])

	// An hour without an answer: the person's install counts as failed and leaves the
	// device's queue; IT's own waits on for a device that may be switched off.
	c.exec(`UPDATE custom_app_installs SET created_at = created_at - INTERVAL 2 HOUR`)
	require.NoError(t, customAppInstallsSweep(c.ctx))
	assert.Equal(t, customAppReasonNoAnswer, c.lastInstall(quiet, app.ID).Reason)
	assert.Equal(t, "failed", c.deviceStatus(quiet)["Tool"])
	assert.Empty(t, c.pending(quiet))
	assert.Equal(t, customAppInstallPending, c.lastInstall(byIT, app.ID).Status)
	assert.Len(t, c.pending(byIT), 1)
	assert.Len(t, c.notifications(customNotifyAppInstallFailed, true), 2)

	// The device had the script all along and answers after all: that settles it.
	c.save(late, lateScript.ExecutionID, customTestInstallAnswer("installed", ""), 0)
	require.NoError(t, customScriptRunsCatchUp(c.ctx))
	assert.Equal(t, customAppInstallInstalled, c.lastInstall(late, app.ID).Status)
	assert.Equal(t, []string{"pc-quiet||" + customAppInstallReasons[customAppReasonNoAnswer]}, c.notifications(customNotifyAppInstallFailed, true))

	c.exec(`UPDATE custom_app_installs SET created_at = created_at - INTERVAL 8 DAY`)
	require.NoError(t, customAppInstallsSweep(c.ctx))
	assert.Equal(t, customAppReasonNoAnswer, c.lastInstall(byIT, app.ID).Reason)

	// A request the server never got to queue is dropped; an upload that was cut off is removed.
	c.exec(`INSERT INTO custom_app_installs (app_id, sha256, host_id, status, source, pending_key, created_at)
VALUES (?, ?, ?, ?, ?, 'x', NOW(6) - INTERVAL 1 HOUR)`, app.ID, app.SHA256, quiet.ID, customAppInstallPending, customAppInstallByDevice)
	stray, fresh := filepath.Join(c.dir, customAppUploadPrefix+"old"), filepath.Join(c.dir, customAppUploadPrefix+"new")
	require.NoError(t, os.WriteFile(stray, []byte("x"), 0o600))
	require.NoError(t, os.WriteFile(fresh, []byte("x"), 0o600))
	old := time.Now().Add(-2 * customAppStrayUploadAge)
	require.NoError(t, os.Chtimes(stray, old, old))
	require.NoError(t, customAppInstallsSweep(c.ctx))
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE pending_key = 'x'`))
	assert.NoFileExists(t, stray)
	assert.FileExists(t, fresh)
	assert.FileExists(t, customAppPath(app.StoredName))

	// An installer no app points to (two changes at once, a server stopped half-way) goes
	// too once it is old; a file that is not ours is left alone.
	orphan, foreign := filepath.Join(c.dir, strings.Repeat("ab", 16)+".msi"), filepath.Join(c.dir, "notes.txt")
	for _, f := range []string{orphan, foreign} {
		require.NoError(t, os.WriteFile(f, []byte("x"), 0o600))
		require.NoError(t, os.Chtimes(f, old, old))
	}
	require.NoError(t, os.Chtimes(customAppPath(app.StoredName), old, old))
	require.NoError(t, customAppInstallsSweep(c.ctx))
	assert.NoFileExists(t, orphan)
	assert.FileExists(t, foreign)
	assert.FileExists(t, customAppPath(app.StoredName))
}

// A device that had fetched the script when the app's file was replaced still installs
// (or fails): its answer must not be lost behind "withdrawn".
func TestCustomAppCatalogAnswerAfterWithdrawnMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	admin := c.as(c.admin)
	app, err := c.upload(admin, 0, "testdata/software-installers/fleet-osquery.msi", map[string]any{"allow_unsigned": true, "name": "Tool"})
	require.NoError(t, err)
	h := c.newHost("pc-1", "windows", true)
	require.NoError(t, c.deviceInstall(h, app.ID))
	script := c.onePending(h)

	resp, err := customDeleteAppEndpoint(admin, &customAppRequest{ID: app.ID}, nil)
	require.NoError(t, err)
	require.NoError(t, resp.(customAppResponse).Err)
	assert.Equal(t, customAppReasonWithdrawn, c.lastInstall(h, app.ID).Reason)

	c.save(h, script.ExecutionID, customTestInstallAnswer("failed", "download_refused"), 1)
	c.exec(`UPDATE custom_script_runs SET queued_at = queued_at - INTERVAL 1 HOUR`)
	require.NoError(t, customScriptRunsCatchUp(c.ctx))
	last := c.lastInstall(h, app.ID)
	assert.Equal(t, customAppInstallFailed, last.Status)
	assert.Equal(t, "download_refused", last.Reason)
	assert.Len(t, c.notifications(customNotifyAppInstallFailed, true), 1)

	// And nothing can be queued for an app that is gone, or on a device that is locked.
	_, err = customAppQueueInstall(c.ctx, h, app, customAppInstallByDevice, "", nil)
	require.Error(t, err)
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE status = ?`, customAppInstallPending))
}

func TestCustomAppRequestsMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	pc, other := c.newHost("pc-1", "windows", true), c.newHost("pc-2", "windows", false)
	_, err := c.ds.SetOrUpdateCustomHostDeviceMapping(c.ctx, pc.ID, "ana@example.com", fleet.DeviceMappingCustomOverride)
	require.NoError(t, err)
	ask := func(h *fleet.Host, name, reason, link string) error {
		resp, err := customDeviceRequestAppEndpoint(c.device(h), &customDeviceAppRequestRequest{Name: name, Reason: reason, URL: link}, nil)
		require.NoError(t, err)
		return resp.(customDeviceActionResponse).Err
	}

	// All three are needed, each within its length, and the address must be one.
	for _, bad := range [][3]string{
		{"", "for work", "https://example.com"},
		{"App", "  ", "https://example.com"},
		{"App", "for work", ""},
		{strings.Repeat("a", customAppRequestNameMaxLen+1), "for work", "https://example.com"},
		{"App", strings.Repeat("a", customAppRequestReasonMaxLen+1), "https://example.com"},
		{"App", "for work", "https://example.com/" + strings.Repeat("a", customAppRequestURLMaxLen)},
		{"App", "for work", "example.com"},
		{"App", "for work", "javascript:alert(1)"},
		{"App", "for work", "https://user:secret@example.com"},
		{"App\u202e", "for work", "https://example.com"},
		{"App", "for work", "https://example.com/a b\n"},
	} {
		var invalid *fleet.InvalidArgumentError
		require.ErrorAs(t, ask(pc, bad[0], bad[1], bad[2]), &invalid, "%q", bad)
	}
	assert.Equal(t, 0, c.openCount())

	// Stored as typed: markup stays text, a reason of several lines becomes one.
	require.NoError(t, ask(pc, ` <b>Draw</b> "It" `, "I need it\nfor <i>plans</i>\r\n\tevery day", "https://example.com/draw?a=1&b=2"))
	var n customNotification
	require.NoError(t, c.db.GetContext(c.ctx, &n, `SELECT type, host_id, host_name, actor, detail, subject, link FROM custom_notifications`))
	assert.Equal(t, customNotifyAppRequested, n.Type)
	assert.Equal(t, pc.ID, n.HostID)
	assert.Equal(t, "ana@example.com", n.Actor)
	assert.Equal(t, `<b>Draw</b> "It"`, n.Subject)
	assert.Equal(t, "I need it for <i>plans</i> every day", n.Detail)
	assert.Equal(t, "https://example.com/draw?a=1&b=2", n.Link)
	assert.True(t, customNotificationNeedsAttention(n.Type))
	assert.Equal(t, 1, c.deviceApps(pc).OpenRequests)

	// IT sees it in the list, with the app and the address; it can be filtered for.
	resp, err := customListNotificationsEndpoint(c.as(test.UserObserver), &customListNotificationsRequest{Type: customNotifyAppRequested}, nil)
	require.NoError(t, err)
	list := resp.(customListNotificationsResponse)
	require.NoError(t, list.Err)
	require.Len(t, list.Notifications, 1)
	assert.Equal(t, n.Subject, list.Notifications[0].Subject)
	assert.Equal(t, n.Link, list.Notifications[0].Link)
	assert.True(t, list.Notifications[0].Open)

	// The same app again (however it is capitalised): told that it is waiting.
	var conflict *fleet.ConflictError
	require.ErrorAs(t, ask(pc, `<B>draw</B> "it"`, "again", "https://example.com"), &conflict)
	// Another device may ask for the same; its entry has no email.
	require.NoError(t, ask(other, `<b>Draw</b> "It"`, "me too", "https://example.com"))

	// No more than a handful waiting per device.
	for i := 1; i < customAppDeviceRequestsMax; i++ {
		require.NoError(t, ask(pc, "App "+itoa(uint(i)), "for work", "https://example.com")) //nolint:gosec // test
	}
	require.ErrorAs(t, ask(pc, "One more", "for work", "https://example.com"), &conflict)
	assert.Equal(t, customAppDeviceRequestsMax, c.deviceApps(pc).OpenRequests)

	// IT marks one as done: the device can ask again.
	var id uint64
	require.NoError(t, c.db.GetContext(c.ctx, &id, `SELECT MIN(id) FROM custom_notifications WHERE host_id = ?`, pc.ID))
	done, err := customDoneNotificationEndpoint(c.as(c.admin), &customDoneNotificationRequest{ID: id}, nil)
	require.NoError(t, err)
	require.NoError(t, done.(customDoneNotificationResponse).Err)
	require.NoError(t, ask(pc, "One more", "for work", "https://example.com"))
}
