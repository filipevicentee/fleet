// CUSTOM: appcatalog
package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // a certificate's thumbprint
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The hooks in Fleet's own files: a merge that drops one would leave the catalog without
// its upload, its device page or its download.
func TestCustomAppCatalogHooks(t *testing.T) {
	for file, hooks := range map[string][]string{
		"handler.go": {
			"\tattachCustomUploadRoutes(ue.SkipRequestBodySizeLimit().WithHTTPPreAuth(customUploadPreAuth(svc, logger))) // CUSTOM: core\n",
			"\tde := newDeviceAuthenticatedEndpointer(svc, logger, opts, r, apiVersions...)\n\tattachCustomDeviceRoutes(de.WithCustomMiddleware(errorLimiter)) // CUSTOM: core\n",
			"\toe := newOrbitAuthenticatedEndpointer(svc, logger, opts, r, apiVersions...)\n\tattachCustomOrbitRoutes(oe) // CUSTOM: core\n",
		},
		"custom.go": {
			"attachCustomAppCatalogRoutes(ue)", "customAppCatalogTables...", "customAppInstallsSweep", "InitCustomAppCatalog(ctx)",
		},
		"custom_scripts.go": {
			"customAppInstallsOnScriptResult(ctx, run, output)",
		},
		"../../orbit/cmd/desktop/desktop.go": {
			"\t\t\t\t\topenURL := client.BrowserPoliciesURL(tokenReader.GetCached())\n\t\t\t\t\topenURL = menu.CustomAppCatalogURL(openURL) // CUSTOM: trayapp\n",
		},
		"../../frontend/router/index.tsx": {
			"{/* CUSTOM: appcatalog */}",
		},
	} {
		b, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, hook := range hooks {
			assert.Contains(t, string(b), hook, "hook missing in %s", file)
		}
	}
}

func TestCustomAppSniffKind(t *testing.T) {
	assert.Equal(t, customAppKindEXE, customAppSniffKind([]byte("MZ\x90\x00\x03\x00\x00\x00")))
	assert.Equal(t, customAppKindMSI, customAppSniffKind([]byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")))
	assert.Equal(t, customAppKindPKG, customAppSniffKind([]byte("xar!\x00\x1c\x00\x01")))
	for _, other := range []string{"", "M", "#!/bin/sh\n", "PK\x03\x04zipzip", "<html>"} {
		assert.Empty(t, customAppSniffKind([]byte(other)), "%q", other)
	}
	assert.Equal(t, "windows", customAppPlatformOfKind(customAppKindEXE))
	assert.Equal(t, "windows", customAppPlatformOfKind(customAppKindMSI))
	assert.Equal(t, "darwin", customAppPlatformOfKind(customAppKindPKG))
}

// customTestSignedEXE writes a file that is a Windows program as far as its headers go,
// signed (as far as the signature block goes) with a certificate made here. It returns
// the certificate's thumbprint.
func customTestSignedEXE(t *testing.T, path, signer string, signed bool) string {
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
	sd, err := pkcs7.NewSignedData([]byte("what Authenticode signs"))
	require.NoError(t, err)
	require.NoError(t, sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{}))
	p7, err := sd.Finish()
	require.NoError(t, err)

	const peAt, tableAt = 0x40, 0x200
	b := make([]byte, tableAt)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3C:], peAt)
	copy(b[peAt:], "PE\x00\x00")
	opt := peAt + 24
	binary.LittleEndian.PutUint16(b[opt:], 0x20b) // 64-bit
	dirs := opt + 112
	binary.LittleEndian.PutUint32(b[dirs-4:], 16)
	if signed {
		binary.LittleEndian.PutUint32(b[dirs+32:], tableAt)
		binary.LittleEndian.PutUint32(b[dirs+36:], uint32(len(p7)+8)) //nolint:gosec // test
		entry := make([]byte, 8)
		binary.LittleEndian.PutUint32(entry, uint32(len(p7)+8)) //nolint:gosec // test
		binary.LittleEndian.PutUint16(entry[4:], 0x0200)
		binary.LittleEndian.PutUint16(entry[6:], 0x0002)
		b = append(append(b, entry...), p7...)
	}
	require.NoError(t, os.WriteFile(path, b, 0o600))
	return customTestThumbprint(der)
}

func TestCustomAppSigner(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "signed.exe")
	thumb := customTestSignedEXE(t, exe, "Example Software Ltd", true)
	signer, err := customReadAppSigner(exe, customAppKindEXE)
	require.NoError(t, err)
	assert.Equal(t, "Example Software Ltd", signer.Name)
	assert.Equal(t, thumb, signer.Thumbprint)
	assert.Regexp(t, customAppThumbprintRE, signer.Thumbprint)

	plain := filepath.Join(dir, "plain.exe")
	customTestSignedEXE(t, plain, "Nobody", false)
	_, err = customReadAppSigner(plain, customAppKindEXE)
	require.ErrorIs(t, err, errCustomAppNotSigned)

	// Fleet's own test installers: neither is signed.
	_, err = customReadAppSigner("testdata/software-installers/hello-world-installer.exe", customAppKindEXE)
	require.ErrorIs(t, err, errCustomAppNotSigned)
	_, err = customReadAppSigner("testdata/software-installers/fleet-osquery.msi", customAppKindMSI)
	require.ErrorIs(t, err, errCustomAppNotSigned)

	// A Mac package signed with a Developer ID, and one that is not.
	signer, err = customReadAppSigner("../../pkg/file/testdata/signed.pkg", customAppKindPKG)
	require.NoError(t, err)
	assert.NotEmpty(t, signer.Name)
	assert.Regexp(t, customAppThumbprintRE, signer.Thumbprint)
	_, err = customReadAppSigner("../../pkg/file/testdata/unsigned.pkg", customAppKindPKG)
	require.ErrorIs(t, err, errCustomAppNotSigned)

	// Not what it is said to be: an error, never a made-up signer.
	_, err = customReadAppSigner("testdata/software-installers/script.sh", customAppKindEXE)
	require.Error(t, err)
	_, err = customReadAppSigner("testdata/software-installers/script.sh", customAppKindPKG)
	require.Error(t, err)
}

// Real files signed by their vendors, where the test runs on a PC that has them.
func TestCustomAppSignerRealFiles(t *testing.T) {
	edge := "/mnt/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
	if _, err := os.Stat(edge); err != nil {
		t.Skip("no Windows side with Microsoft Edge here")
	}
	signer, err := customReadAppSigner(edge, customAppKindEXE)
	require.NoError(t, err)
	assert.Equal(t, "Microsoft Corporation", signer.Name)

	// Any signed .msi Windows kept from an install.
	found, _ := filepath.Glob("/mnt/c/Windows/Installer/*.msi")
	signedOnes := 0
	for _, msi := range found {
		if info, err := os.Stat(msi); err != nil || info.Size() > 200<<20 {
			continue
		}
		signer, err := customReadAppSigner(msi, customAppKindMSI)
		if err != nil {
			continue
		}
		signedOnes++
		assert.NotEmpty(t, signer.Name, msi)
		assert.Regexp(t, customAppThumbprintRE, signer.Thumbprint, msi)
		t.Logf("%s is signed by %s", filepath.Base(msi), signer.Name)
		if signedOnes == 3 {
			break
		}
	}
	if len(found) > 0 && signedOnes == 0 {
		t.Log("none of the .msi files Windows kept could be read as signed")
	}
}

func customTestApp(kind string) *customApp {
	return &customApp{
		ID: 7, Name: "Example", Kind: kind, Platform: customAppPlatformOfKind(kind),
		StoredName:  strings.Repeat("0a", 16) + "." + kind,
		SHA256:      strings.Repeat("ab", 32),
		InstallArgs: `/S /D="C:\Program Files\It's here" $(Get-Date) ` + "`whoami`",
		Signer:      `Developer ID Installer: O'Neil "Apps" (ABCDE12345)`, Thumbprint: strings.Repeat("0F", 20),
	}
}

func TestCustomRenderInstallApp(t *testing.T) {
	app := customTestApp(customAppKindEXE)
	script, text, err := customRenderInstallApp(app, 42, "https://fleet.example.com:1337/", true)
	require.NoError(t, err)
	assert.Equal(t, customScriptInstallApp, script)
	assert.Contains(t, text, "$InstallId = '42'\n$ServerUrl = 'https://fleet.example.com:1337'\n$Sha256 = '"+app.SHA256+"'\n$Kind = 'exe'\n")
	assert.Contains(t, text, "$SignerThumbprint = '"+app.Thumbprint+"'\n")
	assert.NotContains(t, text, "# __REQUEST__")
	// What IT typed is in the script only in a form that cannot be code.
	assert.NotContains(t, text, "whoami")
	assert.NotContains(t, text, "It's here")
	assert.Contains(t, text, "$ArgumentsB64 = '"+base64.StdEncoding.EncodeToString([]byte(app.InstallArgs))+"'\n")

	mac := customTestApp(customAppKindPKG)
	script, text, err = customRenderInstallApp(mac, 43, "https://fleet.example.com", true)
	require.NoError(t, err)
	assert.Equal(t, customScriptInstallAppMac, script)
	assert.True(t, strings.HasPrefix(text, "#!/bin/sh\n"))
	assert.Contains(t, text, "INSTALL_ID='43'\nSERVER_URL='https://fleet.example.com'\nSHA256='"+mac.SHA256+"'\n")
	assert.NotContains(t, text, "O'Neil")
	assert.Contains(t, text, "SIGNER_B64='"+base64.StdEncoding.EncodeToString([]byte(mac.Signer))+"'\n")

	for _, bad := range []string{"", "fleet.example.com", "ftp://fleet.example.com", "https://fleet.example.com/'; calc; '", "https://fleet.example.com/$(x)", "https://fleet example.com", "https://fleet.example.com/\u2019;calc;\u2019"} {
		_, _, err := customRenderInstallApp(app, 1, bad, true)
		require.Error(t, err, "%q", bad)
	}
	bad := customTestApp(customAppKindMSI)
	bad.SHA256 = "'; calc; '"
	_, _, err = customRenderInstallApp(bad, 1, "https://fleet.example.com", true)
	require.Error(t, err)
	bad = customTestApp(customAppKindMSI)
	bad.Thumbprint = "'; calc; '"
	_, _, err = customRenderInstallApp(bad, 1, "https://fleet.example.com", true)
	require.Error(t, err)
	// A link: named in the script only as base64, with who must have signed what it gives.
	linked := customTestApp(customAppKindEXE)
	linked.SourceURL, linked.URLSigner, linked.URLSignerID = "https://vendor.example.com/get?p=1&x='$(calc)'", `O'Neil "Apps" Ltd`, strings.Repeat("cd", 32)
	_, text, err = customRenderInstallApp(linked, 44, "https://fleet.example.com", true)
	require.NoError(t, err)
	assert.Contains(t, text, "$HasFile = '1'\n$SourceUrlB64 = '"+base64.StdEncoding.EncodeToString([]byte(linked.SourceURL))+"'\n$UrlSignerId = '"+linked.URLSignerID+"'\n")
	assert.NotContains(t, text, "vendor.example.com")
	assert.NotContains(t, text, "O'Neil")
	// A link and no file: no SHA-256, no thumbprint, and the script knows there is no file.
	_, text, err = customRenderInstallApp(linked, 45, "https://fleet.example.com", false)
	require.NoError(t, err)
	assert.Contains(t, text, "$Sha256 = ''\n")
	assert.Contains(t, text, "$SignerThumbprint = ''\n$HasFile = ''\n")
	// Neither, a link nobody checked, or a link that is not https: no script.
	_, _, err = customRenderInstallApp(customTestApp(customAppKindEXE), 1, "https://fleet.example.com", false)
	require.Error(t, err)
	linked.URLSigner = ""
	_, _, err = customRenderInstallApp(linked, 1, "https://fleet.example.com", true)
	require.Error(t, err)
	linked.URLSigner, linked.URLSignerID = "Vendor", "'; calc; '"
	_, _, err = customRenderInstallApp(linked, 1, "https://fleet.example.com", true)
	require.Error(t, err)
	linked.URLSignerID = strings.Repeat("cd", 32)
	linked.SourceURL, linked.URLSigner = "http://vendor.example.com/a.exe", "Vendor"
	_, _, err = customRenderInstallApp(linked, 1, "https://fleet.example.com", true)
	require.Error(t, err)
	macLinked := customTestApp(customAppKindPKG)
	macLinked.SourceURL, macLinked.URLSigner, macLinked.URLSignerID = "https://vendor.example.com/a.pkg", "Developer ID Installer: Vendor (ABCDE12345)", strings.Repeat("cd", 32)
	_, text, err = customRenderInstallApp(macLinked, 46, "https://fleet.example.com", false)
	require.NoError(t, err)
	assert.Contains(t, text, "HAS_FILE=''\nSOURCE_URL_B64='"+base64.StdEncoding.EncodeToString([]byte(macLinked.SourceURL))+"'\n")
	bad = customTestApp("dmg")
	_, _, err = customRenderInstallApp(bad, 1, "https://fleet.example.com", true)
	require.Error(t, err)
}

func TestCustomParseAppInstall(t *testing.T) {
	status, reason, exit, restart := customParseAppInstall("noise\r\nFLEET-APP-INSTALL v1\r\ninstall: 4\r\nresult: installed\r\ninstaller_exit: 3010\r\nrestart: needed\r\n")
	assert.Equal(t, customAppInstallInstalled, status)
	assert.Empty(t, reason)
	require.NotNil(t, exit)
	assert.EqualValues(t, 3010, *exit)
	assert.True(t, restart)

	status, reason, exit, _ = customParseAppInstall("FLEET-APP-INSTALL v1\nresult: failed\nreason: installer_failed\ninstaller_exit: 1603\n")
	assert.Equal(t, customAppInstallFailed, status)
	assert.Equal(t, "installer_failed", reason)
	assert.Equal(t, "The installer ended with an error (exit code 1603).", customAppReasonWords(reason, exit))

	// Nothing a device writes reaches a page: an unknown keyword is "unclear".
	status, reason, _, _ = customParseAppInstall("FLEET-APP-INSTALL v1\nresult: failed\nreason: <b>click here</b>\n")
	assert.Equal(t, customAppInstallFailed, status)
	assert.Equal(t, customAppReasonUnclear, reason)
	assert.Equal(t, customAppInstallReasons[customAppReasonUnclear], customAppReasonWords("<script>", nil))

	for _, out := range []string{"", "result: installed\n", "FLEET-APP-INSTALL v1\n", "FLEET-APP-INSTALL v1\nresult: perhaps\n"} {
		status, reason, _, _ = customParseAppInstall(out)
		assert.Equal(t, customAppInstallFailed, status, "%q", out)
		assert.Equal(t, customAppReasonUnclear, reason, "%q", out)
	}
	// Every keyword the scripts can print has words.
	for _, script := range []string{customInstallAppPS1, customInstallAppSH} {
		for _, m := range regexp.MustCompile(`(?:Finish 'failed' '|finish failed )([a-z_]+)`).FindAllStringSubmatch(script, -1) {
			assert.Contains(t, customAppInstallReasons, m[1])
		}
		for _, m := range regexp.MustCompile(`'?(url_[a-z_]+)'?`).FindAllStringSubmatch(script, -1) {
			if m[1] != "url_problem" {
				assert.Contains(t, customAppInstallReasons, m[1])
			}
		}
	}
	// Where the installer came from, and why the link was not used.
	source, problem := customParseAppInstallLink("FLEET-APP-INSTALL v1\nresult: installed\nsource: file\nurl_problem: url_signer_mismatch\n")
	assert.Equal(t, "file", source)
	assert.Equal(t, "url_signer_mismatch", problem)
	source, problem = customParseAppInstallLink("FLEET-APP-INSTALL v1\nresult: installed\nsource: <b>\nurl_problem: installer_failed\n")
	assert.Empty(t, source)
	assert.Empty(t, problem)
}

func TestCustomAppTextProblem(t *testing.T) {
	assert.Empty(t, customAppTextProblem("Firefox ESR (x64) – 128", 100))
	assert.NotEmpty(t, customAppTextProblem(strings.Repeat("é", 101), 100))
	assert.Empty(t, customAppTextProblem(strings.Repeat("é", 100), 100))
	assert.NotEmpty(t, customAppTextProblem("two\nlines", 100))
	assert.NotEmpty(t, customAppTextProblem("right\u202eto left", 100))
	assert.NotEmpty(t, customAppTextProblem("zero\u200bwidth", 100))
}

////////////////////////////////////////////////////////////////////////////////
// The Windows script, in real Windows PowerShell, with stand-ins for what it would do
// to the PC: nothing is downloaded from a real server and NOTHING IS EVER INSTALLED.
////////////////////////////////////////////////////////////////////////////////

const customAppPSHarness = `param([string]$ConfigFile)
$ErrorActionPreference = 'Stop'
$cfg = Get-Content -Raw -LiteralPath $ConfigFile | ConvertFrom-Json
# The script's own lock: with this set, its real install refuses whatever happens.
$env:FLEET_CUSTOM_TEST_RUN = '1'
$log = $cfg.log
$state = @{ FromLink = $false }
$link = {
    param($Url, $Destination)
    Add-Content -LiteralPath $log -Value "link|$Url|$Destination"
    $state.FromLink = $true
    if ($cfg.linkAnswer) { return $cfg.linkAnswer }
    if ($cfg.linkSource) { Copy-Item -LiteralPath $cfg.linkSource -Destination $Destination }
    return ''
}.GetNewClosure()
$download = {
    param($Url, $Key, $Destination)
    Add-Content -LiteralPath $log -Value "download|$Url|$Key|$Destination"
    $state.FromLink = $false
    if ($cfg.downloadAnswer) { return $cfg.downloadAnswer }
    Copy-Item -LiteralPath $cfg.source -Destination $Destination
    return ''
}.GetNewClosure()
$signature = {
    param($Path)
    Add-Content -LiteralPath $log -Value "signature|$Path"
    if ($cfg.signatureThrows) { throw 'cannot look' }
    if ($state.FromLink) { return [pscustomobject]@{ Status = $cfg.linkSignatureStatus; Thumbprint = 'FF'; SubjectId = $cfg.linkSignatureName } }
    return [pscustomobject]@{ Status = $cfg.signatureStatus; Thumbprint = $cfg.signatureThumbprint; SubjectId = 'somebody' }
}.GetNewClosure()
$install = {
    param($Program, $Line)
    Add-Content -LiteralPath $log -Value "install|$Program|$Line|$(Test-Path -LiteralPath $cfg.expectFile)"
    if ($cfg.installThrows) { throw 'cannot start' }
    return [int]$cfg.installerExit
}.GetNewClosure()
# What the script does with .msix packages: nothing of it touches Windows here.
$package = {
    param($What, $A, $B)
    Add-Content -LiteralPath $log -Value "package|$What|$A|$B"
    if ($What -eq 'identity') {
        if ($cfg.identityThrows) { throw 'cannot read' }
        return [pscustomobject]@{ Name = $cfg.identityName; Version = $cfg.identityVersion }
    }
    if ($What -eq 'provisioned') { return @($cfg.provisioned) }
    if ($What -eq 'remove' -and $cfg.removeThrows) { throw 'cannot remove' }
    if ($What -eq 'install' -and $cfg.installThrows) { throw 'cannot install' }
}.GetNewClosure()
$params = @{ NodeKeyFile = $cfg.nodeKeyFile; WorkRoot = $cfg.workRoot; CertificateFile = $cfg.certificateFile }
if ($cfg.standIns) { $params.DownloadProvider = $download; $params.LinkProvider = $link; $params.SignatureProvider = $signature; $params.InstallProvider = $install; $params.PackageProvider = $package }
if ($cfg.realDownload) { $params.SignatureProvider = $signature; $params.InstallProvider = $install; $params.StopAfterDownload = $true }
if ($cfg.onlyDownloadStandIn) { $params.DownloadProvider = $download; $params.LinkProvider = $link; $params.SignatureProvider = $signature }
& $cfg.script @params
"HARNESS-EXIT $LASTEXITCODE"
`

type customAppPSConfig struct {
	Provisioned         []string `json:"provisioned"`
	IdentityName        string   `json:"identityName"`
	IdentityVersion     string   `json:"identityVersion"`
	IdentityThrows      bool     `json:"identityThrows"`
	RemoveThrows        bool     `json:"removeThrows"`
	LinkAnswer          string   `json:"linkAnswer"`
	LinkSource          string   `json:"linkSource"`
	LinkSignatureStatus string   `json:"linkSignatureStatus"`
	LinkSignatureName   string   `json:"linkSignatureName"`
	Script              string   `json:"script"`
	Log                 string   `json:"log"`
	Source              string   `json:"source"`
	NodeKeyFile         string   `json:"nodeKeyFile"`
	WorkRoot            string   `json:"workRoot"`
	CertificateFile     string   `json:"certificateFile"`
	ExpectFile          string   `json:"expectFile"`
	DownloadAnswer      string   `json:"downloadAnswer"`
	SignatureStatus     string   `json:"signatureStatus"`
	SignatureThumbprint string   `json:"signatureThumbprint"`
	SignatureThrows     bool     `json:"signatureThrows"`
	InstallerExit       int      `json:"installerExit"`
	InstallThrows       bool     `json:"installThrows"`
	StandIns            bool     `json:"standIns"`
	RealDownload        bool     `json:"realDownload"`
	OnlyDownloadStandIn bool     `json:"onlyDownloadStandIn"`
}

type customAppPSRun struct {
	t          *testing.T
	powershell string
	dir        string
	n          int
	payload    []byte
}

func newCustomAppPSRun(t *testing.T) *customAppPSRun {
	t.Helper()
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found: the install script is only exercised where Windows PowerShell is available")
	}
	// Never as administrator: if a stand-in were ever missing, an installer must not get far.
	out, _ := exec.Command(powershell, "-NoProfile", "-Command", //nolint:gosec // fixed command, test only
		"([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)").Output()
	if strings.Contains(string(out), "True") {
		t.Fatal("refusing to run the install script's tests in a shell with administrator rights")
	}
	r := &customAppPSRun{t: t, powershell: powershell, dir: t.TempDir(), payload: []byte("this is not an installer, it is a test file\n")}
	require.NoError(t, os.WriteFile(filepath.Join(r.dir, "harness.ps1"), []byte(customAppPSHarness), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(r.dir, "payload.bin"), r.payload, 0o600))
	// What a vendor's link "gives": the first bytes of an .exe and of an .msi, and a web page.
	require.NoError(t, os.WriteFile(filepath.Join(r.dir, "link.exe"), []byte("MZ\x90\x00not really a program"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(r.dir, "link.msi"), []byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1not really"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(r.dir, "link.msix"), []byte("PK\x03\x04not really a package"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(r.dir, "link.html"), []byte("<html>Download starting...</html>"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(r.dir, "node-key.txt"), []byte("AgentKey0123456789abcdef\r\n"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(r.dir, "work"), 0o700))
	return r
}

func (r *customAppPSRun) sha() string {
	sum := sha256.Sum256(r.payload)
	return hex.EncodeToString(sum[:])
}

func (r *customAppPSRun) app(kind string) *customApp {
	app := customTestApp(kind)
	app.SHA256 = r.sha()
	return app
}

// run executes the script for install number id and returns its answer, its exit code and
// what the stand-ins were asked to do.
func (r *customAppPSRun) run(app *customApp, id uint64, serverURL string, cfg customAppPSConfig) (string, int, []string) {
	r.t.Helper()
	r.n++
	_, script, err := customRenderInstallApp(app, id, serverURL, app.StoredName != "")
	require.NoError(r.t, err)
	scriptPath := filepath.Join(r.dir, fmt.Sprintf("script-%d.ps1", r.n))
	logPath := filepath.Join(r.dir, fmt.Sprintf("log-%d.txt", r.n))
	require.NoError(r.t, os.WriteFile(scriptPath, []byte(script), 0o600))
	require.NoError(r.t, os.WriteFile(logPath, nil, 0o600))
	work := customPSPath(r.t, filepath.Join(r.dir, "work"))
	cfg.Script, cfg.Log = customPSPath(r.t, scriptPath), customPSPath(r.t, logPath)
	cfg.Source = customPSPath(r.t, filepath.Join(r.dir, "payload.bin"))
	if cfg.NodeKeyFile == "" {
		cfg.NodeKeyFile = customPSPath(r.t, filepath.Join(r.dir, "node-key.txt"))
	}
	if cfg.CertificateFile == "" {
		cfg.CertificateFile = customPSPath(r.t, filepath.Join(r.dir, "no-such.pem"))
	}
	if cfg.LinkSource != "" {
		cfg.LinkSource = customPSPath(r.t, filepath.Join(r.dir, cfg.LinkSource))
	}
	cfg.WorkRoot = work
	cfg.ExpectFile = fmt.Sprintf(`%s\install-%d\installer.%s`, work, id, app.Kind)
	raw, err := json.Marshal(cfg)
	require.NoError(r.t, err)
	cfgPath := filepath.Join(r.dir, fmt.Sprintf("config-%d.json", r.n))
	require.NoError(r.t, os.WriteFile(cfgPath, raw, 0o600))

	cmd := exec.Command(r.powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", //nolint:gosec // test only
		customPSPath(r.t, filepath.Join(r.dir, "harness.ps1")), "-ConfigFile", customPSPath(r.t, cfgPath))
	out, err := cmd.CombinedOutput()
	output := strings.ReplaceAll(string(out), "\r\n", "\n")
	require.NoError(r.t, err, output)
	at := strings.LastIndex(output, "HARNESS-EXIT ")
	require.GreaterOrEqual(r.t, at, 0, "the script did not hand back to the harness:\n%s", output)
	var code int
	_, err = fmt.Sscanf(output[at:], "HARNESS-EXIT %d", &code)
	require.NoError(r.t, err, output)
	logged, err := os.ReadFile(logPath)
	require.NoError(r.t, err)
	var lines []string
	for _, line := range strings.Split(strings.ReplaceAll(string(logged), "\r\n", "\n"), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	// Whatever happened, nothing is left behind.
	left, err := os.ReadDir(filepath.Join(r.dir, "work"))
	require.NoError(r.t, err)
	assert.Empty(r.t, left, "the download folder was not cleaned up")
	return output[:at], code, lines
}

func customAppPSCalls(lines []string, what string) []string {
	var out []string
	for _, line := range lines {
		if strings.HasPrefix(line, what+"|") {
			out = append(out, line)
		}
	}
	return out
}

func TestCustomInstallAppScriptInPowerShell(t *testing.T) {
	r := newCustomAppPSRun(t)
	const server = "https://fleet.example.com:1337"
	good := func(app *customApp) customAppPSConfig {
		return customAppPSConfig{StandIns: true, SignatureStatus: "Valid", SignatureThumbprint: app.Thumbprint}
	}
	answer := func(output string) (string, string) {
		status, reason, _, _ := customParseAppInstall(output)
		return status, reason
	}

	t.Run("an .msi is downloaded with the agent's key, checked and installed silently", func(t *testing.T) {
		app := r.app(customAppKindMSI)
		app.InstallArgs = `ALLUSERS=1 TARGETDIR="C:\Program Files\Example App"`
		out, code, log := r.run(app, 11, server, good(app))
		assert.Equal(t, 0, code, out)
		status, _ := answer(out)
		assert.Equal(t, customAppInstallInstalled, status, out)
		assert.Contains(t, out, "install: 11\n")
		downloads := customAppPSCalls(log, "download")
		require.Len(t, downloads, 1)
		assert.Contains(t, downloads[0], "download|"+server+"/api/fleet/orbit/custom/app_installer|AgentKey0123456789abcdef|")
		require.Len(t, customAppPSCalls(log, "signature"), 1)
		installs := customAppPSCalls(log, "install")
		require.Len(t, installs, 1)
		assert.Regexp(t, `^install\|.*\\System32\\msiexec\.exe\|/i ".*\\install-11\\installer\.msi" /qn /norestart ALLUSERS=1 TARGETDIR="C:\\Program Files\\Example App"\|True$`, installs[0])
	})

	t.Run("an .exe is run with exactly the options IT set", func(t *testing.T) {
		app := r.app(customAppKindEXE)
		out, code, log := r.run(app, 12, server, good(app))
		assert.Equal(t, 0, code, out)
		installs := customAppPSCalls(log, "install")
		require.Len(t, installs, 1)
		assert.Equal(t, `\install-12\installer.exe|`+app.InstallArgs+"|True", installs[0][strings.Index(installs[0], `\install-12\`):])
	})

	t.Run("installed, restart wanted", func(t *testing.T) {
		app := r.app(customAppKindMSI)
		cfg := good(app)
		cfg.InstallerExit = 3010
		out, code, _ := r.run(app, 13, server, cfg)
		assert.Equal(t, 0, code, out)
		status, _, exit, restart := customParseAppInstall(out)
		assert.Equal(t, customAppInstallInstalled, status)
		assert.True(t, restart)
		require.NotNil(t, exit)
		assert.EqualValues(t, 3010, *exit)
	})

	t.Run("the installer fails", func(t *testing.T) {
		app := r.app(customAppKindMSI)
		cfg := good(app)
		cfg.InstallerExit = 1603
		out, code, _ := r.run(app, 14, server, cfg)
		assert.Equal(t, 1, code, out)
		status, reason, exit, _ := customParseAppInstall(out)
		assert.Equal(t, customAppInstallFailed, status)
		assert.Equal(t, "installer_failed", reason)
		require.NotNil(t, exit)
		assert.EqualValues(t, 1603, *exit)
	})

	// Everything below ends before the installer: it must never be started.
	notInstalled := func(t *testing.T, app *customApp, id uint64, cfg customAppPSConfig, wantReason string, wantSignatureLooks int) {
		t.Helper()
		out, code, log := r.run(app, id, server, cfg)
		assert.Equal(t, 1, code, out)
		status, reason := answer(out)
		assert.Equal(t, customAppInstallFailed, status, out)
		assert.Equal(t, wantReason, reason, out)
		assert.Empty(t, customAppPSCalls(log, "install"), "the installer was started")
		assert.Len(t, customAppPSCalls(log, "signature"), wantSignatureLooks)
	}

	// The vendor's link comes first.
	// The vendor's signer: the SHA-256 of its certificate's subject.
	vendor := strings.Repeat("5e", 32)
	linked := func(kind string, withFile bool) (*customApp, customAppPSConfig) {
		app := r.app(kind)
		app.SourceURL, app.URLSigner, app.URLSignerID = "https://dl.example.com/latest/setup?arch=x64&lang=en", "Example Software Ltd", vendor
		cfg := good(app)
		cfg.LinkSource, cfg.LinkSignatureStatus, cfg.LinkSignatureName = "link."+kind, "Valid", vendor
		if !withFile {
			app.StoredName = ""
		}
		return app, cfg
	}
	t.Run("from the vendor's link: signed by the expected vendor, Fleet's file is not fetched", func(t *testing.T) {
		for i, withFile := range []bool{true, false} {
			app, cfg := linked(customAppKindEXE, withFile)
			out, code, log := r.run(app, uint64(40+i), server, cfg) //nolint:gosec // test
			assert.Equal(t, 0, code, out)
			status, _ := answer(out)
			assert.Equal(t, customAppInstallInstalled, status, out)
			links := customAppPSCalls(log, "link")
			require.Len(t, links, 1)
			assert.Contains(t, links[0], "link|"+app.SourceURL+"|")
			assert.Empty(t, customAppPSCalls(log, "download"))
			require.Len(t, customAppPSCalls(log, "install"), 1)
			source, problem := customParseAppInstallLink(out)
			assert.Equal(t, "url", source)
			assert.Empty(t, problem)
		}
	})
	linkFails := []struct {
		name   string
		change func(cfg *customAppPSConfig)
		reason string
	}{
		{"the link gives nothing", func(c *customAppPSConfig) { c.LinkAnswer = "url_download_failed" }, "url_download_failed"},
		{"the link says it worked and left no file", func(c *customAppPSConfig) { c.LinkSource = "" }, "url_download_failed"},
		{"the link gives a web page", func(c *customAppPSConfig) { c.LinkSource = "link.html" }, "url_not_installer"},
		{"the link gives another kind of installer", func(c *customAppPSConfig) { c.LinkSource = "link.msi" }, "url_not_installer"},
		{"the link's file is not signed", func(c *customAppPSConfig) { c.LinkSignatureStatus = "NotSigned" }, "url_not_signed"},
		{"Windows does not accept the link's signature", func(c *customAppPSConfig) { c.LinkSignatureStatus = "HashMismatch" }, "url_signature_invalid"},
		{"the link's file is validly signed by someone else", func(c *customAppPSConfig) { c.LinkSignatureName = strings.Repeat("66", 32) }, "url_signer_mismatch"},
		{"the signer differs only in case", func(c *customAppPSConfig) { c.LinkSignatureName = strings.ToUpper(vendor) }, "url_signer_mismatch"},
	}
	for i, tc := range linkFails {
		t.Run("link only: "+tc.name, func(t *testing.T) {
			app, cfg := linked(customAppKindEXE, false)
			tc.change(&cfg)
			out, code, log := r.run(app, uint64(50+i), server, cfg) //nolint:gosec // test
			assert.Equal(t, 1, code, out)
			status, reason := answer(out)
			assert.Equal(t, customAppInstallFailed, status, out)
			assert.Equal(t, tc.reason, reason, out)
			assert.Empty(t, customAppPSCalls(log, "install"), "the installer was started")
			assert.Empty(t, customAppPSCalls(log, "download"), "there is no file in Fleet to fetch")
		})
		t.Run("with a file: "+tc.name+", so Fleet's file is installed", func(t *testing.T) {
			app, cfg := linked(customAppKindEXE, true)
			tc.change(&cfg)
			out, code, log := r.run(app, uint64(70+i), server, cfg) //nolint:gosec // test
			assert.Equal(t, 0, code, out)
			status, _ := answer(out)
			assert.Equal(t, customAppInstallInstalled, status, out)
			require.Len(t, customAppPSCalls(log, "download"), 1)
			installs := customAppPSCalls(log, "install")
			require.Len(t, installs, 1)
			assert.True(t, strings.HasSuffix(installs[0], "|True"))
			source, problem := customParseAppInstallLink(out)
			assert.Equal(t, "file", source)
			assert.Equal(t, tc.reason, problem)
		})
	}
	t.Run("the link fails and Fleet's file is not the catalog's: nothing is installed", func(t *testing.T) {
		app, cfg := linked(customAppKindEXE, true)
		cfg.LinkSignatureName = strings.Repeat("66", 32)
		app.SHA256 = strings.Repeat("0", 64)
		out, code, log := r.run(app, 90, server, cfg)
		assert.Equal(t, 1, code, out)
		_, reason := answer(out)
		assert.Equal(t, "hash_mismatch", reason, out)
		assert.Empty(t, customAppPSCalls(log, "install"))
	})

	t.Run("another file than the catalog's", func(t *testing.T) {
		app := r.app(customAppKindMSI)
		cfg := good(app)
		app.SHA256 = strings.Repeat("0", 64)
		notInstalled(t, app, 20, cfg, "hash_mismatch", 0)
	})
	t.Run("the server refuses", func(t *testing.T) {
		app := r.app(customAppKindMSI)
		cfg := good(app)
		cfg.DownloadAnswer = "download_refused"
		notInstalled(t, app, 21, cfg, "download_refused", 0)
	})
	t.Run("the download says it worked and left no file", func(t *testing.T) {
		app := r.app(customAppKindMSI)
		cfg := good(app)
		cfg.Source = ""
		cfg.DownloadAnswer = " "
		out, _, log := r.run(app, 22, server, cfg)
		status, _ := answer(out)
		assert.Equal(t, customAppInstallFailed, status, out)
		assert.Empty(t, customAppPSCalls(log, "install"))
	})
	t.Run("not signed", func(t *testing.T) {
		app := r.app(customAppKindEXE)
		cfg := good(app)
		cfg.SignatureStatus, cfg.SignatureThumbprint = "NotSigned", ""
		notInstalled(t, app, 23, cfg, "not_signed", 1)
	})
	t.Run("Windows does not accept the signature", func(t *testing.T) {
		for i, verdict := range []string{"HashMismatch", "NotTrusted", "UnknownError", ""} {
			app := r.app(customAppKindEXE)
			cfg := good(app)
			cfg.SignatureStatus = verdict
			notInstalled(t, app, uint64(24+i), cfg, "signature_invalid", 1) //nolint:gosec // test
		}
	})
	t.Run("Windows cannot say", func(t *testing.T) {
		app := r.app(customAppKindEXE)
		cfg := good(app)
		cfg.SignatureThrows = true
		notInstalled(t, app, 30, cfg, "signature_invalid", 1)
	})
	t.Run("validly signed by someone else", func(t *testing.T) {
		app := r.app(customAppKindEXE)
		cfg := good(app)
		cfg.SignatureThumbprint = strings.Repeat("AA", 20)
		notInstalled(t, app, 31, cfg, "signer_mismatch", 1)
	})
	t.Run("no agent key", func(t *testing.T) {
		app := r.app(customAppKindMSI)
		cfg := good(app)
		cfg.NodeKeyFile = customPSPath(t, filepath.Join(r.dir, "no-such-key.txt"))
		out, code, log := r.run(app, 32, server, cfg)
		assert.Equal(t, 1, code, out)
		_, reason := answer(out)
		assert.Equal(t, "no_agent_key", reason)
		assert.Empty(t, log, "nothing may be tried without the key")
	})
	t.Run("the installer cannot be started", func(t *testing.T) {
		app := r.app(customAppKindMSI)
		cfg := good(app)
		cfg.InstallThrows = true
		out, code, _ := r.run(app, 33, server, cfg)
		assert.Equal(t, 1, code, out)
		_, reason := answer(out)
		assert.Equal(t, "installer_not_run", reason)
	})

	t.Run("a file the catalog took without a signature is not asked for one", func(t *testing.T) {
		app := r.app(customAppKindMSI)
		app.Thumbprint = ""
		cfg := good(app)
		cfg.SignatureStatus = "NotSigned"
		out, code, log := r.run(app, 34, server, cfg)
		assert.Equal(t, 0, code, out)
		assert.Empty(t, customAppPSCalls(log, "signature"))
		assert.Len(t, customAppPSCalls(log, "install"), 1)
	})

	t.Run("on a test run the real install refuses", func(t *testing.T) {
		// Only the download and the signature are stood in for: the script's own install
		// function is reached, and must refuse because of the test lock.
		app := r.app(customAppKindMSI)
		cfg := customAppPSConfig{OnlyDownloadStandIn: true, SignatureStatus: "Valid", SignatureThumbprint: app.Thumbprint}
		out, code, _ := r.run(app, 35, server, cfg)
		assert.Equal(t, 1, code, out)
		_, reason := answer(out)
		assert.Equal(t, "installer_not_run", reason)
	})
}

// The lock that keeps a test run from installing anything comes first in the real
// install function, before anything is started.
func TestCustomInstallAppScriptTestLock(t *testing.T) {
	at := strings.Index(customInstallAppPS1, "function Invoke-Installer {")
	require.Positive(t, at)
	body := customInstallAppPS1[at:]
	body = body[:strings.Index(body, "\n}\n")]
	lock := strings.Index(body, "if ($env:FLEET_CUSTOM_TEST_RUN) { throw")
	start := strings.Index(body, "Start-Process")
	require.Positive(t, lock)
	require.Positive(t, start)
	assert.Less(t, lock, start)
	assert.Equal(t, 1, strings.Count(customInstallAppPS1, "Start-Process"), "one place starts a program")
	assert.Equal(t, 1, strings.Count(customInstallAppPS1, "# __REQUEST__\n"))
	assert.Equal(t, 1, strings.Count(customInstallAppSH, "# __REQUEST__\n"))
}

// The script's real download (no stand-in), against a server made here: the request it
// sends, and whom it trusts. The install itself is stood in for and never reached.
func TestCustomInstallAppScriptDownloadsForReal(t *testing.T) {
	r := newCustomAppPSRun(t)
	var mu sync.Mutex
	var bodies []string
	refuse := false
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, _ := io.ReadAll(req.Body)
		mu.Lock()
		bodies = append(bodies, req.Method+" "+req.URL.Path+" "+string(raw))
		no := refuse
		mu.Unlock()
		if no {
			http.Error(w, `{"message": "not found"}`, http.StatusNotFound)
			return
		}
		_, _ = w.Write(r.payload)
	})
	lastBody := func() string {
		mu.Lock()
		defer mu.Unlock()
		if len(bodies) == 0 {
			return ""
		}
		return bodies[len(bodies)-1]
	}
	app := r.app(customAppKindMSI)
	cfg := customAppPSConfig{RealDownload: true, SignatureStatus: "Valid", SignatureThumbprint: app.Thumbprint}
	reasonOf := func(out string) string {
		_, reason, _, _ := customParseAppInstall(out)
		return reason
	}

	// Plain HTTP first: can Windows reach a server on this side at all?
	plain := httptest.NewServer(handler)
	defer plain.Close()
	out, _, log := r.run(app, 51, plain.URL, cfg)
	if reasonOf(out) == "download_failed" {
		t.Skip("Windows PowerShell cannot reach a server on this side (no localhost forwarding)")
	}
	// The file arrived whole and the script stopped where it was told to, before installing.
	assert.Equal(t, "installer_not_run", reasonOf(out), out)
	assert.Equal(t, `POST /api/fleet/orbit/custom/app_installer {"orbit_node_key":"AgentKey0123456789abcdef","install_id":51}`, lastBody())
	assert.Empty(t, customAppPSCalls(log, "install"))

	// HTTPS with a certificate Windows does not know.
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()
	pemFile := func(name string, der []byte) string {
		path := filepath.Join(r.dir, name)
		require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
		return customPSPath(t, path)
	}
	t.Run("not trusted without the agent's certificate file", func(t *testing.T) {
		out, _, _ := r.run(app, 52, secure.URL, cfg)
		assert.Equal(t, "download_failed", reasonOf(out), out)
	})
	t.Run("trusted with it", func(t *testing.T) {
		withCert := cfg
		withCert.CertificateFile = pemFile("server.pem", secure.Certificate().Raw)
		out, _, _ := r.run(app, 53, secure.URL, withCert)
		assert.Equal(t, "installer_not_run", reasonOf(out), out)
		assert.Contains(t, lastBody(), `"install_id":53}`)
	})
	t.Run("not trusted with another certificate in the file", func(t *testing.T) {
		otherCert := filepath.Join(r.dir, "other.exe")
		customTestSignedEXE(t, otherCert, "Somebody Else", true)
		der, err := customReadPESignature(mustOpen(t, otherCert))
		require.NoError(t, err)
		cert, err := customPKCS7Signer(der)
		require.NoError(t, err)
		withOther := cfg
		withOther.CertificateFile = pemFile("other.pem", cert.Raw)
		out, _, _ := r.run(app, 54, secure.URL, withOther)
		assert.Equal(t, "download_failed", reasonOf(out), out)
	})
	t.Run("the server says no", func(t *testing.T) {
		mu.Lock()
		refuse = true
		mu.Unlock()
		out, _, _ := r.run(app, 55, plain.URL, cfg)
		assert.Equal(t, "download_refused", reasonOf(out), out)
	})
}

func customTestThumbprint(der []byte) string {
	sum := sha1.Sum(der) //nolint:gosec // a certificate's thumbprint
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func mustOpen(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	return f
}
