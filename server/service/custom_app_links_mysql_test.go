package service

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomAppLinkProblem(t *testing.T) {
	assert.Empty(t, customAppLinkProblem("https://dl.example.com/latest/setup.exe?arch=x64&lang=en"))
	for _, bad := range []string{
		"", "dl.example.com/setup.exe", "http://dl.example.com/setup.exe", "ftp://dl.example.com/setup.exe",
		"file:///etc/passwd", "https://user:pw@dl.example.com/setup.exe", "https://dl.example.com/my setup.exe",
		"https://dl.example.com/a\nb", "https:///setup.exe", "https://dl.example.com/" + string(make([]byte, 1000)),
	} {
		assert.NotEmpty(t, customAppLinkProblem(bad), "%q", bad)
	}
}

// customTestVendorSite is a vendor's download site: installers signed by two vendors, an
// unsigned one, a web page, and a link that gives nothing.
func customTestVendorSite(t *testing.T) *httptest.Server {
	t.Helper()
	old := customAppLinkAllowHTTP
	customAppLinkAllowHTTP = true
	t.Cleanup(func() { customAppLinkAllowHTTP = old })
	dir := t.TempDir()
	customTestSignedEXE(t, filepath.Join(dir, "setup.exe"), "Example Software Ltd", true)
	customTestSignedEXE(t, filepath.Join(dir, "other.exe"), "Other Vendor Inc", true)
	customTestSignedEXE(t, filepath.Join(dir, "plain.exe"), "", false)
	msi, err := os.ReadFile("testdata/software-installers/fleet-osquery.msi")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "tool.msi"), msi, 0o600))
	customTestMSIX(t, filepath.Join(dir, "chat"), "com.example.chat", "4.41.105.0", "Example Chat", "Example Software Ltd")
	mux := http.NewServeMux()
	mux.Handle("/files/", http.StripPrefix("/files/", http.FileServer(http.Dir(dir))))
	mux.HandleFunc("/page", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>Your download starts soon</html>"))
	})
	// A "latest" link that sends on to the file, as vendors' links do.
	mux.HandleFunc("/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/files/setup.exe", http.StatusFound)
	})
	// A link that sends on to somewhere that is not https (refused when http is not let through).
	mux.HandleFunc("/elsewhere", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "ftp://files.example.com/setup.exe", http.StatusFound)
	})
	site := httptest.NewServer(mux)
	t.Cleanup(site.Close)
	return site
}

// customTestVendorMSIX is where the vendor's site has its .msix.
const customTestVendorMSIX = "/files/chat"

func (c *customAppTest) addLink(ctx context.Context, settings customAppSettings) (*customApp, error) {
	c.t.Helper()
	resp, err := customAddLinkAppEndpoint(ctx, &customAddLinkAppRequest{customAppSettings: settings}, nil)
	require.NoError(c.t, err)
	got := resp.(customAppResponse)
	return got.App, got.Err
}

func (c *customAppTest) edit(ctx context.Context, id uint, settings customAppSettings) (*customApp, error) {
	c.t.Helper()
	resp, err := customEditAppEndpoint(ctx, &customEditAppRequest{ID: id, customAppSettings: settings}, nil)
	require.NoError(c.t, err)
	got := resp.(customAppResponse)
	return got.App, got.Err
}

func (c *customAppTest) removeFile(ctx context.Context, id uint) (*customApp, error) {
	c.t.Helper()
	resp, err := customDeleteAppFileEndpoint(ctx, &customAppRequest{ID: id}, nil)
	require.NoError(c.t, err)
	got := resp.(customAppResponse)
	return got.App, got.Err
}

func TestCustomAppCatalogLinksMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	site := customTestVendorSite(t)
	admin, maintainer, observer := c.as(c.admin), c.as(test.UserMaintainer), c.as(test.UserObserver)
	link := func(path string) *string { return new(site.URL + path) }
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	src := t.TempDir()
	exe := filepath.Join(src, "Reader.exe")
	customTestSignedEXE(t, exe, "Example Software Ltd", true)

	// Who may, and what a link must give.
	_, err := c.addLink(observer, customAppSettings{URL: link("/files/setup.exe"), InstallArgs: new("/S")})
	require.Error(t, err)
	for path, want := range map[string]string{
		"/files/plain.exe": "not signed by its vendor",
		"/page":            "does not give a .msi, .exe, .msix or .pkg",
		"/files/gone.exe":  "answered 404",
		"/files/tool.msi":  "not signed by its vendor",
	} {
		_, err = c.addLink(admin, customAppSettings{URL: link(path), InstallArgs: new("/S")})
		require.ErrorContains(t, err, want, path)
	}
	_, err = c.addLink(admin, customAppSettings{URL: link("/elsewhere"), InstallArgs: new("/S")})
	require.ErrorContains(t, err, "could not download")
	_, err = c.addLink(admin, customAppSettings{URL: new("https://user:pw@127.0.0.1/x.exe")})
	require.ErrorContains(t, err, "user name")
	_, err = c.addLink(admin, customAppSettings{})
	require.ErrorContains(t, err, "download link")
	// An .exe still needs its silent options.
	_, err = c.addLink(admin, customAppSettings{URL: link("/latest")})
	require.ErrorContains(t, err, "without asking")
	assert.Equal(t, 0, c.count(`SELECT COUNT(*) FROM custom_apps`))
	assert.Empty(t, c.files(), "what a link gave is not kept")

	// A link and no file.
	linked, err := c.addLink(maintainer, customAppSettings{URL: link("/latest"), InstallArgs: new("/S"), Name: new("Reader"), Version: new("24.1")})
	require.NoError(t, err)
	assert.False(t, linked.HasFile)
	assert.Equal(t, site.URL+"/latest", linked.SourceURL)
	assert.Equal(t, "Example Software Ltd", linked.URLSigner)
	assert.Equal(t, customAppKindEXE, linked.Kind)
	assert.Equal(t, "windows", linked.Platform)
	assert.NotNil(t, linked.LinkCheckedAt)
	assert.Empty(t, linked.SHA256)
	assert.Empty(t, c.files())

	// Its only source cannot be taken away; a file can be added, of the same kind.
	_, err = c.edit(admin, linked.ID, customAppSettings{URL: new("")})
	require.ErrorContains(t, err, "no file")
	_, err = c.removeFile(admin, linked.ID)
	require.Error(t, err)
	_, err = c.upload(admin, linked.ID, "testdata/software-installers/fleet-osquery.msi", map[string]any{"allow_unsigned": true})
	require.ErrorContains(t, err, "same kind")
	assert.Empty(t, c.files())

	// Installed from the link, also on a server with no folder for files.
	pc := c.newHost("pc", "windows", true)
	dir := customAppCatalog.dir
	customAppCatalog.dir = ""
	assert.Empty(t, c.deviceApps(pc).CannotInstall)
	require.NoError(t, c.deviceInstall(pc, linked.ID))
	customAppCatalog.dir = dir
	script := c.onePending(pc)
	assert.Contains(t, script.ScriptContents, "$Sha256 = ''\n")
	assert.Contains(t, script.ScriptContents, "$HasFile = ''\n$SourceUrlB64 = '"+b64(site.URL+"/latest")+"'\n$UrlSignerId = '"+linked.URLSignerID+"'\n")
	assert.Regexp(t, "^[0-9a-f]{64}$", linked.URLSignerID)
	install := c.lastInstall(pc, linked.ID)
	_, err = c.download(pc, install.ID)
	require.Error(t, err, "there is no file to hand out")
	// The link fails on the device and there is nothing to fall back to.
	c.report(pc, script.ExecutionID, customTestInstallAnswer("failed", "url_signer_mismatch"), 1)
	assert.Equal(t, "url_signer_mismatch", c.lastInstall(pc, linked.ID).Reason)
	require.Len(t, c.notifications(customNotifyAppInstallFailed, true), 1)

	// A file is added: the fallback.
	both, err := c.upload(admin, linked.ID, exe, map[string]any{})
	require.NoError(t, err)
	assert.True(t, both.HasFile)
	assert.Equal(t, site.URL+"/latest", both.SourceURL)
	assert.Equal(t, "/S", both.InstallArgs)
	assert.Len(t, c.files(), 1)
	require.NoError(t, c.deviceInstall(pc, linked.ID))
	script = c.onePending(pc)
	assert.Contains(t, script.ScriptContents, "$Sha256 = '"+both.SHA256+"'\n")
	assert.Contains(t, script.ScriptContents, "$HasFile = '1'\n$SourceUrlB64 = '"+b64(site.URL+"/latest")+"'\n")
	_, err = c.download(pc, c.lastInstall(pc, linked.ID).ID)
	require.NoError(t, err)
	// The link fails, the file is installed: installed, and the catalog shows the link's trouble.
	c.report(pc, script.ExecutionID, customTestInstallAnswer("installed", "")+"source: file\r\nurl_problem: url_download_failed\r\n", 0)
	assert.Equal(t, customAppInstallInstalled, c.lastInstall(pc, linked.ID).Status)
	var summary string
	require.NoError(t, c.db.GetContext(c.ctx, &summary, `SELECT summary FROM custom_script_runs WHERE id = ?`, *c.lastInstall(pc, linked.ID).RunID))
	assert.Equal(t, "Installed, from the file kept in Fleet. The vendor's link did not work: "+customAppInstallReasons["url_download_failed"], summary)
	apps, err := customAppsList(c.ctx)
	require.NoError(t, err)
	require.Len(t, apps, 1)
	assert.Equal(t, customAppInstallReasons["url_download_failed"], apps[0].LinkProblemWords)
	assert.NotNil(t, apps[0].LinkProblemAt)
	// A later install from the link clears it. A device cannot put its own words there.
	other := c.newHost("pc-2", "windows", true)
	require.NoError(t, c.deviceInstall(other, linked.ID))
	c.report(other, c.onePending(other).ExecutionID, customTestInstallAnswer("installed", "")+"source: file\r\nurl_problem: <b>hello</b>\r\n", 0)
	apps, _ = customAppsList(c.ctx)
	assert.Equal(t, customAppInstallReasons["url_download_failed"], apps[0].LinkProblemWords)
	third := c.newHost("pc-3", "windows", true)
	require.NoError(t, c.deviceInstall(third, linked.ID))
	c.report(third, c.onePending(third).ExecutionID, customTestInstallAnswer("installed", "")+"source: url\r\n", 0)
	apps, _ = customAppsList(c.ctx)
	assert.Empty(t, apps[0].LinkProblemWords)
	assert.Nil(t, apps[0].LinkProblemAt)

	// The link is changed: checked again; another kind than the file's is refused. An
	// install that has not started names the old link, and is called off.
	waiting := c.newHost("pc-4", "windows", true)
	require.NoError(t, c.deviceInstall(waiting, linked.ID))
	_, err = c.edit(admin, linked.ID, customAppSettings{URL: link("/files/plain.exe")})
	require.ErrorContains(t, err, "not signed")
	changed, err := c.edit(admin, linked.ID, customAppSettings{URL: link("/files/other.exe")})
	require.NoError(t, err)
	assert.Equal(t, "Other Vendor Inc", changed.URLSigner)
	assert.Empty(t, c.pending(waiting))
	assert.Equal(t, customAppReasonWithdrawn, c.lastInstall(waiting, linked.ID).Reason)
	assert.NotEqual(t, linked.URLSignerID, changed.URLSignerID, "the same name is not enough: the whole subject counts")
	assert.True(t, changed.HasFile)
	// Other settings saved with the same link: no new check (the site may be down).
	site.Config.Handler = http.NotFoundHandler()
	same, err := c.edit(admin, linked.ID, customAppSettings{URL: link("/files/other.exe"), Name: new("Reader DC")})
	require.NoError(t, err)
	assert.Equal(t, "Reader DC", same.Name)
	assert.Equal(t, "Other Vendor Inc", same.URLSigner)

	// Either source can go while the other stays.
	fileOnly, err := c.edit(admin, linked.ID, customAppSettings{URL: new("")})
	require.NoError(t, err)
	assert.Empty(t, fileOnly.SourceURL)
	assert.Empty(t, fileOnly.URLSigner)
	assert.True(t, fileOnly.HasFile)
	_, err = c.removeFile(admin, linked.ID)
	require.ErrorContains(t, err, "no download link")
	assert.Len(t, c.files(), 1)
	require.NoError(t, c.deviceInstall(third, linked.ID))
	assert.Contains(t, c.onePending(third).ScriptContents, "$HasFile = '1'\n$SourceUrlB64 = ''\n$UrlSignerId = ''\n")
}

func TestCustomAppCatalogLinkWithFileMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	site := customTestVendorSite(t)
	admin := c.as(c.admin)
	src := t.TempDir()
	exe := filepath.Join(src, "Reader.exe")
	customTestSignedEXE(t, exe, "Example Software Ltd", true)

	// Both at once; the two must be the same kind, and a bad link leaves no file behind.
	_, err := c.upload(admin, 0, "testdata/software-installers/fleet-osquery.msi", map[string]any{"allow_unsigned": true, "url": site.URL + "/latest"})
	require.ErrorContains(t, err, "same kind")
	_, err = c.upload(admin, 0, exe, map[string]any{"install_args": "/S", "url": site.URL + "/page"})
	require.ErrorContains(t, err, "does not give")
	assert.Empty(t, c.files())
	app, err := c.upload(admin, 0, exe, map[string]any{"install_args": "/S", "url": " " + site.URL + "/latest "})
	require.NoError(t, err)
	assert.True(t, app.HasFile)
	assert.Equal(t, site.URL+"/latest", app.SourceURL)
	assert.Equal(t, "Example Software Ltd", app.URLSigner)
	assert.Len(t, c.files(), 1)

	// The file goes, the link stays; a waiting install is still good (it names the link).
	_, err = c.removeFile(c.as(test.UserObserver), app.ID)
	require.Error(t, err)
	linkOnly, err := c.removeFile(admin, app.ID)
	require.NoError(t, err)
	assert.False(t, linkOnly.HasFile)
	assert.Empty(t, linkOnly.SHA256)
	assert.Empty(t, c.files())
	var conflict *fleet.ConflictError
	_, err = c.removeFile(admin, app.ID)
	require.ErrorAs(t, err, &conflict)

	// The file is missing on the disk: an app with a link is installed from the link alone.
	again, err := c.upload(admin, app.ID, exe, map[string]any{})
	require.NoError(t, err)
	require.NoError(t, os.Remove(customAppPath(again.StoredName)))
	pc := c.newHost("pc", "windows", true)
	require.NoError(t, c.deviceInstall(pc, app.ID))
	assert.Contains(t, c.onePending(pc).ScriptContents, "$HasFile = ''\n")
}
