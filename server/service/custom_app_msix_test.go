package service

import (
	"archive/zip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const customTestMSIXManifest = `<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="NAME" Publisher="CN=Example Software Ltd, O=Example, C=US" Version="VERSION" ProcessorArchitecture="x64" />
  <Properties>
    <DisplayName>DISPLAY</DisplayName>
    <PublisherDisplayName>Example</PublisherDisplayName>
  </Properties>
</Package>`

// customTestMSIX writes a ZIP that is an .msix as far as we read one: the list of
// contents and a signature file made with a certificate made here. parts leaves pieces
// out: "manifest", "signature", or "junk-signature" for a signature file that is not one.
// It returns the certificate's thumbprint.
func customTestMSIX(t *testing.T, path, name, version, display, signer string, without ...string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: signer, Organization: []string{"Test"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	sd, err := pkcs7.NewSignedData([]byte("what the package's signature signs"))
	require.NoError(t, err)
	require.NoError(t, sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{}))
	p7, err := sd.Finish()
	require.NoError(t, err)

	skip := strings.Join(without, ",")
	f, err := os.Create(path)
	require.NoError(t, err)
	zw := zip.NewWriter(f)
	add := func(entry string, content []byte) {
		w, err := zw.Create(entry)
		require.NoError(t, err)
		_, err = w.Write(content)
		require.NoError(t, err)
	}
	add("app/Example.exe", []byte("MZ not really a program"))
	if !strings.Contains(skip, "manifest") {
		manifest := strings.NewReplacer("NAME", name, "VERSION", version, "DISPLAY", display).Replace(customTestMSIXManifest)
		add(customMSIXManifestName, []byte(manifest))
	}
	switch {
	case strings.Contains(skip, "junk-signature"):
		add(customMSIXSignatureName, []byte("PKCXthis is not a signature"))
	case !strings.Contains(skip, "signature"):
		add(customMSIXSignatureName, append([]byte("PKCX"), p7...))
	}
	add("[Content_Types].xml", []byte("<Types/>"))
	require.NoError(t, zw.Close())
	require.NoError(t, f.Close())
	return customTestThumbprint(der)
}

func customTestHead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return b[:min(8, len(b))]
}

func TestCustomAppMSIX(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "whatever-it-is-called.bin")
	thumb := customTestMSIX(t, good, "com.example.chat", "4.41.105.0", "Example Chat", "Example Software Ltd")

	// Told by what is inside, whatever the name.
	assert.Equal(t, customAppKindMSIX, customAppKindOfFile(good, customTestHead(t, good)))
	assert.Equal(t, "windows", customAppPlatformOfKind(customAppKindMSIX))
	pkg, err := customReadMSIX(good)
	require.NoError(t, err)
	assert.Equal(t, "com.example.chat", pkg.Name)
	assert.Equal(t, "4.41.105.0", pkg.Version)
	assert.Equal(t, "Example Chat", pkg.DisplayName)
	signer, err := customReadAppSigner(good, customAppKindMSIX)
	require.NoError(t, err)
	assert.Equal(t, "Example Software Ltd", signer.Name)
	assert.Equal(t, thumb, signer.Thumbprint)
	assert.Regexp(t, customAppSHA256RE, signer.SubjectID)

	// A name kept in the package's resources is no name to show.
	res := filepath.Join(dir, "res.msix")
	customTestMSIX(t, res, "Example.Chat", "1.0.0.0", "ms-resource:AppName", "Example Software Ltd")
	pkg, err = customReadMSIX(res)
	require.NoError(t, err)
	assert.Equal(t, "Example.Chat", pkg.DisplayName)

	// A ZIP that lacks either file is not an .msix, whatever it is called; nor is a ZIP
	// whose manifest names no package, or one with a name that could be code.
	for i, c := range []struct{ name, version, without string }{
		{"com.example.chat", "1.0.0.0", "manifest"},
		{"com.example.chat", "1.0.0.0", "signature"},
		{"", "1.0.0.0", ""},
		{"com.example.chat", "one", ""},
		{"x'; calc; '", "1.0.0.0", ""},
		{"com.example.chat", "1.0.0.0'; calc; '", ""},
	} {
		path := filepath.Join(dir, "bad-"+string(rune('a'+i))+".msix")
		customTestMSIX(t, path, c.name, c.version, "Example", "Example Software Ltd", c.without)
		assert.Empty(t, customAppKindOfFile(path, customTestHead(t, path)), "%+v", c)
		_, err := customReadMSIX(path)
		require.ErrorIs(t, err, errCustomNotMSIX, "%+v", c)
	}
	for _, other := range []string{"testdata/software-installers/script.sh", "testdata/software-installers/fleet-osquery.msi"} {
		_, err := customReadMSIX(other)
		require.ErrorIs(t, err, errCustomNotMSIX)
	}
	// A ZIP that claims more files than any installer has is not opened at all.
	huge := filepath.Join(dir, "huge.msix")
	raw, err := os.ReadFile(good)
	require.NoError(t, err)
	end := strings.LastIndex(string(raw), "PK\x05\x06")
	require.Positive(t, end)
	raw[end+10], raw[end+11] = 0xFE, 0xFF                              // 65534 entries...
	raw[end+12], raw[end+13], raw[end+14], raw[end+15] = 0, 0, 0, 0x40 // ...in a list of 1 GB
	require.NoError(t, os.WriteFile(huge, raw, 0o600))
	assert.False(t, customZipDirectoryOK(huge))
	assert.True(t, customZipDirectoryOK(good))
	_, err = customReadMSIX(huge)
	require.ErrorIs(t, err, errCustomNotMSIX)
	notZip := filepath.Join(dir, "cut.msix")
	require.NoError(t, os.WriteFile(notZip, []byte("PK\x03\x04 and then nothing of a ZIP"), 0o600))
	assert.Empty(t, customAppKindOfFile(notZip, customTestHead(t, notZip)))

	// A signature file that is not a signature: an .msix, with a signature that cannot be read.
	junk := filepath.Join(dir, "junk.msix")
	customTestMSIX(t, junk, "com.example.chat", "1.0.0.0", "Example", "x", "junk-signature")
	assert.Equal(t, customAppKindMSIX, customAppKindOfFile(junk, customTestHead(t, junk)))
	_, err = customReadAppSigner(junk, customAppKindMSIX)
	require.Error(t, err)
	require.NotErrorIs(t, err, errCustomAppNotSigned)
}

func TestCustomRenderInstallMSIX(t *testing.T) {
	app := customTestApp(customAppKindMSIX)
	app.InstallArgs, app.PackageName, app.PackageVersion, app.RemoveOld = "", "com.example.chat", "4.41.105", true
	// What IT typed as the version to show is never what devices compare with.
	app.Version = "1.0"
	script, text, err := customRenderInstallApp(app, 7, "https://fleet.example.com", true)
	require.NoError(t, err)
	assert.Equal(t, customScriptInstallApp, script)
	assert.Contains(t, text, "$Kind = 'msix'\n")
	assert.Contains(t, text, "$PackageName = 'com.example.chat'\n$PackageVersion = '4.41.105'\n$RemoveOld = '1'\n")

	// A version IT typed that is no version, or a name that is no package name: left out,
	// and the device looks at the file itself.
	app.PackageVersion, app.RemoveOld = "latest'; calc; '", false
	_, text, err = customRenderInstallApp(app, 7, "https://fleet.example.com", true)
	require.NoError(t, err)
	assert.Contains(t, text, "$PackageName = 'com.example.chat'\n$PackageVersion = ''\n$RemoveOld = ''\n")
	app.PackageName, app.PackageVersion = "x'; calc; '", "1.0"
	_, text, err = customRenderInstallApp(app, 7, "https://fleet.example.com", true)
	require.NoError(t, err)
	assert.Contains(t, text, "$PackageName = ''\n$PackageVersion = ''\n")
	assert.NotContains(t, text, "calc")
	app.InstallArgs = "/S"
	_, _, err = customRenderInstallApp(app, 7, "https://fleet.example.com", true)
	require.Error(t, err)

	// Other kinds never carry the .msix values.
	exe := customTestApp(customAppKindEXE)
	exe.PackageName, exe.RemoveOld = "com.example.chat", true
	_, text, err = customRenderInstallApp(exe, 7, "https://fleet.example.com", true)
	require.NoError(t, err)
	assert.Contains(t, text, "$PackageName = ''\n$PackageVersion = ''\n$RemoveOld = ''\n")

	already, old := customParseAppInstallNotes("FLEET-APP-INSTALL v1\nresult: installed\nalready: present\nold_version: removed\n")
	assert.True(t, already)
	assert.Equal(t, "removed", old)
	already, old = customParseAppInstallNotes("FLEET-APP-INSTALL v1\nresult: installed\nalready: <b>\nold_version: everything\n")
	assert.False(t, already)
	assert.Empty(t, old)
}

func TestCustomInstallMSIXScriptInPowerShell(t *testing.T) {
	r := newCustomAppPSRun(t)
	const server = "https://fleet.example.com:1337"
	const pkgName = "com.example.chat"
	msix := func() (*customApp, customAppPSConfig) {
		app := r.app(customAppKindMSIX)
		app.InstallArgs, app.PackageName, app.PackageVersion = "", pkgName, "4.41.105"
		return app, customAppPSConfig{
			StandIns: true, SignatureStatus: "Valid", SignatureThumbprint: app.Thumbprint,
			IdentityName: pkgName, IdentityVersion: "4.41.105.0",
		}
	}
	calls := func(log []string, what string) []string { return customAppPSCalls(log, "package|"+what) }
	notes := func(out string) (string, bool, string) {
		status, _, _, _ := customParseAppInstall(out)
		already, old := customParseAppInstallNotes(out)
		return status, already, old
	}

	t.Run("installed for every user, with no options and never by msiexec", func(t *testing.T) {
		app, cfg := msix()
		out, code, log := r.run(app, 201, server, cfg)
		assert.Equal(t, 0, code, out)
		status, already, old := notes(out)
		assert.Equal(t, customAppInstallInstalled, status, out)
		assert.False(t, already)
		assert.Empty(t, old)
		installs := calls(log, "install")
		require.Len(t, installs, 1)
		assert.Regexp(t, `\\install-201\\installer\.msix\|$`, installs[0])
		assert.Empty(t, customAppPSCalls(log, "install"), "msiexec or the file itself was started")
		assert.Empty(t, calls(log, "remove"))
		require.Len(t, customAppPSCalls(log, "signature"), 1)
	})

	for i, have := range []string{"4.41.105.0", "4.41.105", "5.0.0.0", "4.41.106.0"} {
		t.Run("the same or a newer version is there for every user ("+have+"): nothing is downloaded or installed", func(t *testing.T) {
			app, cfg := msix()
			cfg.Provisioned = []string{"3.0.0.0", have}
			out, code, log := r.run(app, uint64(210+i), server, cfg) //nolint:gosec // test
			assert.Equal(t, 0, code, out)
			status, already, _ := notes(out)
			assert.Equal(t, customAppInstallInstalled, status, out)
			assert.True(t, already, out)
			assert.Empty(t, customAppPSCalls(log, "download"))
			assert.Empty(t, customAppPSCalls(log, "link"))
			assert.Empty(t, calls(log, "install"))
			assert.Empty(t, calls(log, "remove"))
		})
	}

	t.Run("an older version is there: installed over it, and nothing is removed unless IT ticked it", func(t *testing.T) {
		app, cfg := msix()
		cfg.Provisioned = []string{"4.40.0.0"}
		out, code, log := r.run(app, 220, server, cfg)
		assert.Equal(t, 0, code, out)
		status, already, old := notes(out)
		assert.Equal(t, customAppInstallInstalled, status)
		assert.False(t, already)
		assert.Empty(t, old)
		assert.Empty(t, calls(log, "remove"))
		require.Len(t, calls(log, "install"), 1)
	})

	t.Run("ticked: the new version is installed, and only then the older one removed", func(t *testing.T) {
		app, cfg := msix()
		app.RemoveOld = true
		cfg.Provisioned = []string{"4.40.0.0"}
		out, code, log := r.run(app, 221, server, cfg)
		assert.Equal(t, 0, code, out)
		status, _, old := notes(out)
		assert.Equal(t, customAppInstallInstalled, status)
		assert.Equal(t, "removed", old)
		var order []string
		for _, line := range log {
			if strings.HasPrefix(line, "package|remove|") || strings.HasPrefix(line, "package|install|") {
				order = append(order, strings.Split(line, "|")[1])
			}
		}
		assert.Equal(t, []string{"install", "remove"}, order)
		assert.Equal(t, "package|remove|"+pkgName+"|4.41.105.0", calls(log, "remove")[0])
	})

	t.Run("ticked and nothing older held for everyone: people's own older copies are still looked for, and nothing is claimed", func(t *testing.T) {
		app, cfg := msix()
		app.RemoveOld = true
		out, code, log := r.run(app, 222, server, cfg)
		assert.Equal(t, 0, code, out)
		_, _, old := notes(out)
		assert.Empty(t, old)
		assert.Len(t, calls(log, "remove"), 1)
		assert.Len(t, calls(log, "install"), 1)
	})

	t.Run("ticked and the removal fails: said so, and the new version is installed all the same", func(t *testing.T) {
		app, cfg := msix()
		app.RemoveOld = true
		cfg.Provisioned, cfg.RemoveThrows = []string{"4.40.0.0"}, true
		out, code, log := r.run(app, 223, server, cfg)
		assert.Equal(t, 0, code, out)
		status, _, old := notes(out)
		assert.Equal(t, customAppInstallInstalled, status)
		assert.Equal(t, "not_removed", old)
		assert.Len(t, calls(log, "install"), 1)
	})

	t.Run("Windows refuses the package: the older version stays, ticked or not", func(t *testing.T) {
		app, cfg := msix()
		app.RemoveOld = true
		cfg.Provisioned, cfg.InstallThrows = []string{"4.40.0.0"}, true
		out, code, log := r.run(app, 224, server, cfg)
		assert.Empty(t, calls(log, "remove"))
		assert.Equal(t, 1, code, out)
		status, reason, _, _ := customParseAppInstall(out)
		assert.Equal(t, customAppInstallFailed, status)
		assert.Equal(t, "installer_failed", reason)
	})

	for i, change := range []func(c *customAppPSConfig){
		func(c *customAppPSConfig) { c.IdentityThrows = true },
		func(c *customAppPSConfig) { c.IdentityName = "" },
		func(c *customAppPSConfig) { c.IdentityName = "x'; calc; '" },
		func(c *customAppPSConfig) { c.IdentityVersion = "soon" },
	} {
		t.Run("a package that does not say what it is: nothing is installed or removed", func(t *testing.T) {
			app, cfg := msix()
			app.RemoveOld = true
			change(&cfg)
			out, code, log := r.run(app, uint64(230+i), server, cfg) //nolint:gosec // test
			assert.Equal(t, 1, code, out)
			_, reason, _, _ := customParseAppInstall(out)
			assert.Equal(t, "msix_unreadable", reason, out)
			assert.Empty(t, calls(log, "install"))
			assert.Empty(t, calls(log, "remove"))
		})
	}

	t.Run("the signature is checked before anything is done with the package", func(t *testing.T) {
		app, cfg := msix()
		app.RemoveOld = true
		cfg.SignatureStatus = "NotTrusted"
		out, code, log := r.run(app, 240, server, cfg)
		assert.Equal(t, 1, code, out)
		_, reason, _, _ := customParseAppInstall(out)
		assert.Equal(t, "signature_invalid", reason)
		assert.Empty(t, calls(log, "identity"))
		assert.Empty(t, calls(log, "install"))
		assert.Empty(t, calls(log, "remove"))
	})

	t.Run("from a link the version is only known once it is downloaded: the same one there, nothing installed", func(t *testing.T) {
		app, cfg := msix()
		app.StoredName, app.PackageVersion = "", "" // a link, and no version in the catalog
		app.SourceURL, app.URLSigner, app.URLSignerID = "https://dl.example.com/chat/latest", "Example Software Ltd", strings.Repeat("5e", 32)
		cfg.LinkSource, cfg.LinkSignatureStatus, cfg.LinkSignatureName = "link.msix", "Valid", strings.Repeat("5e", 32)
		cfg.Provisioned = []string{"4.41.105.0"}
		out, code, log := r.run(app, 250, server, cfg)
		assert.Equal(t, 0, code, out)
		status, already, _ := notes(out)
		assert.Equal(t, customAppInstallInstalled, status)
		assert.True(t, already)
		assert.Len(t, customAppPSCalls(log, "link"), 1)
		assert.Empty(t, calls(log, "install"))

		// And a newer one behind the link is installed.
		cfg.IdentityVersion = "4.42.0.0"
		out, code, log = r.run(app, 251, server, cfg)
		assert.Equal(t, 0, code, out)
		_, already, _ = notes(out)
		assert.False(t, already)
		assert.Len(t, calls(log, "install"), 1)
		// A link that gives something that is not a ZIP is not an .msix.
		cfg.LinkSource = "link.exe"
		out, code, log = r.run(app, 252, server, cfg)
		assert.Equal(t, 1, code, out)
		_, reason, _, _ := customParseAppInstall(out)
		assert.Equal(t, "url_not_installer", reason)
		assert.Empty(t, calls(log, "install"))
	})
}

// The script's own reading of a package's name and version, for real, from a file made
// here. It only reads.
func TestCustomInstallAppScriptReadsMSIXIdentity(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found")
	}
	start := strings.Index(customInstallAppPS1, "function Get-MsixIdentity {")
	end := strings.Index(customInstallAppPS1, "function Get-ProvisionedVersions {")
	require.True(t, start > 0 && end > start)
	function := customInstallAppPS1[start:end]
	for _, banned := range []string{"Add-Appx", "Remove-Appx", "Start-Process", "msiexec"} {
		require.NotContains(t, function, banned)
	}
	dir := t.TempDir()
	pkg := filepath.Join(dir, "chat.msix")
	customTestMSIX(t, pkg, "com.example.chat", "4.41.105.0", "Example Chat", "Example Software Ltd")
	noManifest := filepath.Join(dir, "none.msix")
	customTestMSIX(t, noManifest, "com.example.chat", "1.0.0.0", "x", "x", "manifest")
	script := filepath.Join(dir, "read.ps1")
	require.NoError(t, os.WriteFile(script, []byte("param($Good, $Bad)\n$ErrorActionPreference = 'Stop'\n$PackageProvider = $null\n"+function+`
$i = Get-MsixIdentity $Good
"IDENTITY $($i.Name) $($i.Version)"
try { $null = Get-MsixIdentity $Bad; "BAD read" } catch { "BAD refused" }
`), 0o600))
	out, err := exec.Command(powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", customPSPath(t, script), //nolint:gosec // test
		"-Good", customPSPath(t, pkg), "-Bad", customPSPath(t, noManifest)).CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Contains(t, string(out), "IDENTITY com.example.chat 4.41.105.0")
	assert.Contains(t, string(out), "BAD refused")
}
