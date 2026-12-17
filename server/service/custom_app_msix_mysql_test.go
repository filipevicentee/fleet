package service

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomAppCatalogMSIXMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	admin := c.as(c.admin)
	src := t.TempDir()
	// Named as something else on purpose: what is inside decides.
	chat := filepath.Join(src, "chat-setup.exe")
	thumb := customTestMSIX(t, chat, "com.example.chat", "4.41.105.0", "Example Chat", "Example Software Ltd")

	// A ZIP that is not an .msix is no installer.
	plainZip := filepath.Join(src, "archive.msix")
	f, err := os.Create(plainZip)
	require.NoError(t, err)
	zw := zip.NewWriter(f)
	w, err := zw.Create("readme.txt")
	require.NoError(t, err)
	_, _ = w.Write([]byte("hello"))
	require.NoError(t, zw.Close())
	require.NoError(t, f.Close())
	_, err = c.upload(admin, 0, plainZip, map[string]any{})
	require.ErrorContains(t, err, ".msix")
	noSig := filepath.Join(src, "nosig.msix")
	customTestMSIX(t, noSig, "com.example.chat", "1.0.0.0", "x", "x", "signature")
	_, err = c.upload(admin, 0, noSig, map[string]any{"allow_unsigned": true})
	require.Error(t, err)
	junk := filepath.Join(src, "junk.msix")
	customTestMSIX(t, junk, "com.example.chat", "1.0.0.0", "x", "x", "junk-signature")
	_, err = c.upload(admin, 0, junk, map[string]any{})
	require.ErrorContains(t, err, "could not be read")
	assert.Empty(t, c.files())

	// No install options.
	_, err = c.upload(admin, 0, chat, map[string]any{"install_args": "/S"})
	require.ErrorContains(t, err, "takes no install options")
	app, err := c.upload(admin, 0, chat, map[string]any{"remove_old": true})
	require.NoError(t, err)
	assert.Equal(t, customAppKindMSIX, app.Kind)
	assert.Equal(t, "windows", app.Platform)
	assert.Equal(t, "Example Chat", app.Name)
	assert.Equal(t, "4.41.105.0", app.Version)
	assert.Equal(t, "com.example.chat", app.PackageName)
	assert.Equal(t, "Example Software Ltd", app.Signer)
	assert.Equal(t, thumb, app.Thumbprint)
	assert.True(t, app.RemoveOld)
	require.Len(t, c.files(), 1)
	assert.Regexp(t, `^[0-9a-f]{32}\.msix$`, c.files()[0])

	pc := c.newHost("pc", "windows", true)
	assert.Equal(t, "available", c.deviceStatus(pc)["Example Chat"])
	require.NoError(t, c.deviceInstall(pc, app.ID))
	script := c.onePending(pc)
	assert.Contains(t, script.ScriptContents, "$Kind = 'msix'\n$ArgumentsB64 = ''\n")
	assert.Contains(t, script.ScriptContents, "$PackageName = 'com.example.chat'\n$PackageVersion = '4.41.105.0'\n$RemoveOld = '1'\n")
	// The device had it already: installed, and the run says nothing was done.
	c.report(pc, script.ExecutionID, customTestInstallAnswer("installed", "")+"already: present\r\n", 0)
	install := c.lastInstall(pc, app.ID)
	assert.Equal(t, customAppInstallInstalled, install.Status)
	assert.Equal(t, "installed", c.deviceStatus(pc)["Example Chat"])
	var summary string
	require.NoError(t, c.db.GetContext(c.ctx, &summary, `SELECT summary FROM custom_script_runs WHERE id = ?`, *install.RunID))
	assert.Equal(t, customAppWordsAlready, summary)

	other := c.newHost("pc-2", "windows", true)
	require.NoError(t, c.deviceInstall(other, app.ID))
	script = c.onePending(other)
	c.report(other, script.ExecutionID, customTestInstallAnswer("installed", "")+"old_version: removed\r\n", 0)
	require.NoError(t, c.db.GetContext(c.ctx, &summary, `SELECT summary FROM custom_script_runs WHERE id = ?`, *c.lastInstall(other, app.ID).RunID))
	assert.Equal(t, "Installed. The older version was removed.", summary)

	// The tick box can be changed, and install options stay refused. The version IT types
	// is what the page shows; devices go on comparing with the package's own.
	edited, err := c.edit(admin, app.ID, customAppSettings{RemoveOld: new(false), Version: new("1.0")})
	require.NoError(t, err)
	assert.False(t, edited.RemoveOld)
	assert.Equal(t, "1.0", edited.Version)
	third := c.newHost("pc-3", "windows", true)
	require.NoError(t, c.deviceInstall(third, app.ID))
	assert.Contains(t, c.onePending(third).ScriptContents, "$PackageVersion = '4.41.105.0'\n$RemoveOld = ''\n")
	_, err = c.edit(admin, app.ID, customAppSettings{InstallArgs: new("/quiet")})
	require.ErrorContains(t, err, "takes no install options")

	// Only an .msix has the tick box: on another kind it is left off, whatever is sent.
	exe := filepath.Join(src, "Reader.exe")
	customTestSignedEXE(t, exe, "Example Software Ltd", true)
	reader, err := c.upload(admin, 0, exe, map[string]any{"install_args": "/S", "remove_old": true})
	require.NoError(t, err)
	assert.False(t, reader.RemoveOld)
	assert.Empty(t, reader.PackageName)
	// A file of another kind cannot take an .msix's place while... it can (same platform),
	// and then the app is no .msix any more: no package name, no tick box.
	replaced, err := c.upload(admin, app.ID, exe, map[string]any{"install_args": "/S", "remove_old": true})
	require.NoError(t, err)
	assert.Equal(t, customAppKindEXE, replaced.Kind)
	assert.False(t, replaced.RemoveOld)
	assert.Empty(t, replaced.PackageName)
	assert.Empty(t, replaced.PackageVersion)
}

func TestCustomAppCatalogMSIXLinkMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	site := customTestVendorSite(t)
	admin := c.as(c.admin)
	// The vendor's site also has an .msix, behind an address that says nothing of its kind.
	require.NotEmpty(t, customTestVendorMSIX)
	app, err := c.addLink(admin, customAppSettings{URL: new(site.URL + customTestVendorMSIX), RemoveOld: new(true)})
	require.NoError(t, err)
	assert.Equal(t, customAppKindMSIX, app.Kind)
	assert.Equal(t, "Example Chat", app.Name)
	assert.Equal(t, "4.41.105.0", app.Version)
	assert.Equal(t, "com.example.chat", app.PackageName)
	assert.Equal(t, "Example Software Ltd", app.URLSigner)
	assert.True(t, app.RemoveOld)
	assert.False(t, app.HasFile)

	pc := c.newHost("pc", "windows", true)
	require.NoError(t, c.deviceInstall(pc, app.ID))
	contents := c.onePending(pc).ScriptContents
	assert.Contains(t, contents, "$Kind = 'msix'\n")
	assert.Contains(t, contents, "$HasFile = ''\n")
	assert.Contains(t, contents, "$PackageName = 'com.example.chat'\n$PackageVersion = '4.41.105.0'\n$RemoveOld = '1'\n")
}
