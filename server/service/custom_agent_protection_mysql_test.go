package service

// CUSTOM: agentprotection. What the server does when a Windows device checks in over MDM
// without its agent, against a real database.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/mdm/microsoft/syncml"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const customTestAgentMSI = "testdata/software-installers/fleet-osquery.msi"

func TestCustomAgentProtectionHooks(t *testing.T) {
	for file, line := range map[string]string{
		"handler.go":       "\tne := newNoAuthEndpointer(svc, opts, r, apiVersions...)\n\tattachCustomPublicRoutes(ne) // CUSTOM: core\n",
		"microsoft_mdm.go": "cmd mdm_types.ProtoCmdOperation) error {\n\tcustomOnWindowsMDMSession(ctx, enrolledDevice) // CUSTOM: agentprotection\n",
	} {
		b, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.Contains(t, string(b), line, file)
	}
}

// A request type with a JSON field makes Fleet read a body, and a read (GET) has none:
// it would be answered "bad request" before our code runs.
func TestCustomAgentProtectionReadsHaveNoBody(t *testing.T) {
	b, err := os.ReadFile("custom_agent_protection.go")
	require.NoError(t, err)
	assert.Contains(t, string(b), "customGetHostAgentProtectionEndpoint, customHostAgentProtectionGetRequest{})")
	typ := reflect.TypeOf(customHostAgentProtectionGetRequest{})
	for i := range typ.NumField() {
		assert.Empty(t, typ.Field(i).Tag.Get("json"), typ.Field(i).Name)
	}
}

func TestCustomAgentReadInstaller(t *testing.T) {
	code, version, err := customAgentReadInstaller(customTestAgentMSI)
	require.NoError(t, err)
	assert.Regexp(t, `^\{[0-9A-F-]{36}\}$`, code)
	assert.NotEmpty(t, version)

	notMSI := filepath.Join(t.TempDir(), "x.msi")
	require.NoError(t, os.WriteFile(notMSI, []byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1not really"), 0o600))
	_, _, err = customAgentReadInstaller(notMSI)
	require.Error(t, err)

	// Another vendor's installer, if this PC has one: it is not ours to push to devices.
	found, _ := filepath.Glob("/mnt/c/Windows/Installer/*.msi")
	for _, other := range found {
		if _, _, err := customAgentReadInstaller(other); err != nil {
			var bad *fleet.BadRequestError
			require.ErrorAs(t, err, &bad)
			return
		}
	}
}

func TestCustomAgentInstallCommand(t *testing.T) {
	inst := &customAgentInstaller{ProductCode: "{11111111-2222-3333-4444-555555555555}", SHA256: strings.Repeat("ab", 32)}
	token := strings.Repeat("0f", 32)
	cmd := customAgentInstallCommand("https://fleet.example.com/", token, inst)
	raw := string(cmd.RawCommand)
	const uri = "./Device/Vendor/MSFT/EnterpriseDesktopAppManagement/MSI/%7B11111111-2222-3333-4444-555555555555%7D/DownloadInstall"
	assert.Equal(t, uri, cmd.TargetLocURI)
	assert.Equal(t, 2, strings.Count(raw, "<LocURI>"+uri+"</LocURI>"))
	assert.Contains(t, raw, `<MsiInstallJob id="{11111111-2222-3333-4444-555555555555}">`)
	assert.Contains(t, raw, "<ContentURL>https://fleet.example.com/api/latest/fleet/custom/agent_installer/"+token+"/fleet-agent.msi</ContentURL>")
	assert.Contains(t, raw, "<FileHash>"+inst.SHA256+"</FileHash>")
	assert.Contains(t, raw, "<CmdID>"+cmd.CommandUUID+"</CmdID>")
	// Add before Exec, and the whole of it is XML Windows can read.
	assert.Less(t, strings.Index(raw, "<Add>"), strings.Index(raw, "<Exec>"))
	require.NoError(t, xml.Unmarshal([]byte("<x>"+raw+"</x>"), new(struct{})))
	odd := string(customAgentInstallCommand("https://fleet.example.com/?a=1&b=<2>", token, inst).RawCommand)
	require.NoError(t, xml.Unmarshal([]byte("<x>"+odd+"</x>"), new(struct{})))
	// The address matches the route.
	assert.Regexp(t, `/agent_installer/[a-f0-9]{64}/fleet-agent\.msi<`, raw)
}

type customAgentTest struct {
	*customAppTest
	host   *fleet.Host
	device *customAgentTestDevice
}

// customAgentTestDevice is a device's enrolment as the tests use it.
type customAgentTestDevice struct {
	ID   uint
	UUID string
}

func newCustomAgentTest(t *testing.T) *customAgentTest {
	c := newCustomAppTest(t)
	cfg, err := c.ds.AppConfig(c.ctx)
	require.NoError(t, err)
	cfg.MDM.WindowsEnabledAndConfigured = true
	require.NoError(t, c.ds.SaveAppConfig(c.ctx, cfg))
	a := &customAgentTest{customAppTest: c}
	a.host, a.device = a.enrolled("pc-1")
	return a
}

// enrolled adds a Windows device with an agent and an MDM enrolment whose check-ins
// Fleet has relaxed, as on a real server.
func (a *customAgentTest) enrolled(name string) (*fleet.Host, *customAgentTestDevice) {
	a.t.Helper()
	h := a.newHost(name, "windows", true)
	require.NoError(a.t, a.ds.MDMWindowsInsertEnrolledDevice(a.ctx, &fleet.MDMWindowsEnrolledDevice{
		MDMDeviceID: "dev-" + name, MDMHardwareID: "hw-" + name, MDMDeviceState: "MDMDeviceEnrolledEnrolled",
		MDMDeviceType: "CIMClient_Windows", MDMDeviceName: name, MDMEnrollType: "ProgrammaticEnrollment",
		MDMEnrollUserID: "", MDMEnrollProtoVersion: "5.0", MDMEnrollClientVersion: "10.0.26100",
		MDMNotInOOBE: true, HostUUID: h.UUID,
	}))
	a.exec(`UPDATE mdm_windows_enrollments SET poll_schedule_relaxed = 1 WHERE mdm_device_id = ?`, "dev-"+name)
	d, err := a.ds.MDMWindowsGetEnrolledDeviceWithHostUUID(a.ctx, h.UUID)
	require.NoError(a.t, err)
	return h, &customAgentTestDevice{ID: d.ID, UUID: h.UUID}
}

// session is one MDM check-in of the device at that time, with its enrolment as it is now.
func (a *customAgentTest) session(d *customAgentTestDevice, at time.Time) {
	a.t.Helper()
	dev := customAgentDeviceOf(a.ctx, d.UUID)
	require.NotNil(a.t, dev)
	require.True(a.t, dev.Relaxed)
	require.NoError(a.t, customAgentSession(a.ctx, dev, d.UUID, at))
}

func (a *customAgentTest) turnOn(on bool) {
	a.t.Helper()
	resp, err := customSetAgentProtectionEndpoint(a.as(a.admin), &customSetAgentProtectionRequest{Enabled: on}, nil)
	require.NoError(a.t, err)
	require.NoError(a.t, resp.Error())
	require.Equal(a.t, on, resp.(customAgentProtectionResponse).Enabled)
}

// agentSeen sets when the device's agent last reported.
func (a *customAgentTest) agentSeen(h *fleet.Host, at time.Time) {
	a.t.Helper()
	a.exec(`INSERT INTO host_seen_times (host_id, seen_time) VALUES (?, ?) ON DUPLICATE KEY UPDATE seen_time = VALUES(seen_time)`, h.ID, at.UTC())
}

// commands returns the device's waiting MDM commands as "poll:<minutes>" and "install".
func (a *customAgentTest) commands(d *customAgentTestDevice) []string {
	a.t.Helper()
	pending, err := a.ds.MDMWindowsGetPendingCommands(a.ctx, d.ID)
	require.NoError(a.t, err)
	out := []string{}
	for _, cmd := range pending {
		switch {
		case cmd.TargetLocURI == syncml.DMClientPollIntervalLocURI:
			m := regexp.MustCompile(`<Data>(\d+)</Data>`).FindSubmatch(cmd.RawCommand)
			require.NotNil(a.t, m, string(cmd.RawCommand))
			out = append(out, "poll:"+string(m[1]))
		case strings.Contains(cmd.TargetLocURI, "EnterpriseDesktopAppManagement"):
			out = append(out, "install")
		default:
			out = append(out, cmd.TargetLocURI)
		}
	}
	return out
}

func (a *customAgentTest) state(h *fleet.Host) string {
	a.t.Helper()
	resp, err := customGetHostAgentProtectionEndpoint(a.as(a.admin), &customHostAgentProtectionGetRequest{ID: h.ID}, nil)
	require.NoError(a.t, err)
	require.NoError(a.t, resp.Error())
	return resp.(customHostAgentProtectionResponse).State
}

// uploadInstaller sends the installer the way the console does.
func (a *customAgentTest) uploadInstaller(ctx context.Context, path string) error {
	a.t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(a.t, err)
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", `C:\Users\it\`+filepath.Base(path))
	require.NoError(a.t, err)
	_, err = part.Write(content)
	require.NoError(a.t, err)
	require.NoError(a.t, form.Close())
	r := httptest.NewRequest(http.MethodPost, "/", &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	req, err := customAgentInstallerUpload{}.DecodeRequest(ctx, r)
	if err != nil {
		return err
	}
	resp, err := customAgentUploadInstallerEndpoint(ctx, req, nil)
	require.NoError(a.t, err)
	return resp.Error()
}

// download asks for the installer the way Windows does.
func (a *customAgentTest) download(method, token string, headers map[string]string) *httptest.ResponseRecorder {
	a.t.Helper()
	r := httptest.NewRequest(method, "/", nil)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	req := &customAgentDownloadRequest{Token: token, Method: method, Headers: r.Header}
	resp, err := customAgentDownloadEndpoint(a.ctx, req, nil)
	require.NoError(a.t, err)
	w := httptest.NewRecorder()
	if resp.Error() != nil {
		w.WriteHeader(http.StatusNotFound)
		return w
	}
	resp.(customAgentDownloadResponse).HijackRender(a.ctx, w)
	return w
}

func TestCustomAgentProtectionMySQL(t *testing.T) {
	a := newCustomAgentTest(t)
	h, d := a.host, a.device
	t0 := time.Now().Add(-6 * time.Hour).Truncate(time.Second)
	session := func(at time.Time) { t.Helper(); a.session(d, at) }
	a.agentSeen(h, t0.Add(-time.Hour))

	// A device whose MDM has not checked in: nothing is wrong with it, and there is no time to show.
	resp, err := customGetHostAgentProtectionEndpoint(a.as(a.admin), &customHostAgentProtectionGetRequest{ID: h.ID}, nil)
	require.NoError(t, err)
	require.NoError(t, resp.Error())
	assert.Equal(t, "ok", resp.(customHostAgentProtectionResponse).State)
	assert.Nil(t, resp.(customHostAgentProtectionResponse).MDMSeenAt)

	// Off: an MDM check-in is noted and nothing else happens.
	session(t0)
	assert.Equal(t, "ok", a.state(h))
	assert.Empty(t, a.commands(d))
	assert.Equal(t, 1, a.count(`SELECT COUNT(*) FROM custom_agent_protection_hosts WHERE host_id = ? AND mdm_seen_at IS NOT NULL`, h.ID))

	a.turnOn(true)
	// No installer on the server yet: IT is told, nothing is sent.
	session(t0)
	assert.Equal(t, "watching", a.state(h))
	assert.Equal(t, []string{"poll:1"}, a.commands(d), "check-ins go back to every minute while we wonder")
	session(t0.Add(5 * time.Minute))
	assert.Equal(t, "watching", a.state(h), "a quarter of an hour first")
	assert.Empty(t, a.notifications(customNotifyAgentRemoved, true))
	session(t0.Add(16 * time.Minute))
	assert.Equal(t, "reinstalling", a.state(h))
	require.Len(t, a.notifications(customNotifyAgentRemoved, true), 1)
	assert.Contains(t, a.notifications(customNotifyAgentRemoved, true)[0], "no agent installer is kept")
	assert.Equal(t, []string{"poll:1"}, a.commands(d))

	// With an installer the next check-in sends it.
	require.NoError(t, a.uploadInstaller(a.as(a.admin), customTestAgentMSI))
	session(t0.Add(17 * time.Minute))
	assert.Equal(t, []string{"poll:1", "install"}, a.commands(d))
	assert.Len(t, a.notifications(customNotifyAgentRemoved, true), 1, "one open entry per device")
	session(t0.Add(20 * time.Minute))
	assert.Equal(t, []string{"poll:1", "install"}, a.commands(d), "not again before half an hour")

	// What Windows was told to fetch is the file, to the byte, also in pieces.
	pending, err := a.ds.MDMWindowsGetPendingCommands(a.ctx, d.ID)
	require.NoError(t, err)
	raw := string(pending[len(pending)-1].RawCommand)
	m := regexp.MustCompile(`https://fleet\.example\.com/api/latest/fleet/custom/agent_installer/([a-f0-9]{64})/fleet-agent\.msi`).FindStringSubmatch(raw)
	require.NotNil(t, m, raw)
	want, err := os.ReadFile(customTestAgentMSI)
	require.NoError(t, err)
	sum := sha256.Sum256(want)
	assert.Contains(t, raw, "<FileHash>"+hex.EncodeToString(sum[:])+"</FileHash>")
	// (The check-ins of this test are hours ago, so the address would have run out.)
	a.exec(`UPDATE custom_agent_installer_tokens SET expires_at = NOW(6) + INTERVAL 1 HOUR`)
	got := a.download(http.MethodGet, m[1], nil)
	require.Equal(t, http.StatusOK, got.Code)
	assert.Equal(t, want, got.Body.Bytes())
	head := a.download(http.MethodHead, m[1], nil)
	assert.Equal(t, http.StatusOK, head.Code)
	assert.Empty(t, head.Body.Bytes())
	assert.NotEmpty(t, head.Header().Get("Content-Length"))
	piece := a.download(http.MethodGet, m[1], map[string]string{"Range": "bytes=10-19"})
	require.Equal(t, http.StatusPartialContent, piece.Code)
	assert.Equal(t, want[10:20], piece.Body.Bytes())
	// The token is not in the database as it is, another one opens nothing, an old one neither.
	assert.Zero(t, a.count(`SELECT COUNT(*) FROM custom_agent_installer_tokens WHERE token_sha256 = ?`, m[1]))
	assert.Equal(t, http.StatusNotFound, a.download(http.MethodGet, strings.Repeat("0", 64), nil).Code)
	// Once used it is good for a quarter of an hour at most, and not at all when it ran out.
	assert.Zero(t, a.count(`SELECT COUNT(*) FROM custom_agent_installer_tokens WHERE expires_at > NOW(6) + INTERVAL 16 MINUTE`))
	a.exec(`UPDATE custom_agent_installer_tokens SET expires_at = NOW(6) - INTERVAL 1 MINUTE`)
	assert.Equal(t, http.StatusNotFound, a.download(http.MethodGet, m[1], nil).Code)

	// Sent three times in all, then IT is told that it did not help and check-ins relax again.
	session(t0.Add(48 * time.Minute))
	session(t0.Add(79 * time.Minute))
	assert.Equal(t, []string{"poll:1", "install", "install", "install"}, a.commands(d))
	assert.Empty(t, a.notifications(customNotifyAgentNotBack, true))
	session(t0.Add(110 * time.Minute))
	assert.Equal(t, "not_back", a.state(h))
	require.Len(t, a.notifications(customNotifyAgentNotBack, true), 1)
	assert.Equal(t, []string{"poll:1", "install", "install", "install", "poll:60"}, a.commands(d))
	session(t0.Add(10 * time.Hour))
	assert.Len(t, a.commands(d), 5, "nothing more after giving up")

	// The agent reports again: both entries close, and there is a record of it.
	a.agentSeen(h, time.Now())
	require.NoError(t, customAgentProtectionSweep(a.ctx))
	assert.Equal(t, "ok", a.state(h))
	assert.Empty(t, a.notifications(customNotifyAgentRemoved, true))
	assert.Empty(t, a.notifications(customNotifyAgentNotBack, true))
	require.Len(t, a.notifications(customNotifyAgentBack, false), 1)
	assert.Contains(t, a.notifications(customNotifyAgentBack, false)[0], "after Fleet sent its installer")
	assert.Len(t, a.commands(d), 5, "its check-ins went back to hourly when it gave up")
	assert.Zero(t, a.count(`SELECT COUNT(*) FROM custom_agent_installer_tokens WHERE host_id = ?`, h.ID), "its download addresses are ended")
}

func TestCustomAgentProtectionFalseAlarmsMySQL(t *testing.T) {
	a := newCustomAgentTest(t)
	h, d := a.host, a.device
	a.turnOn(true)
	require.NoError(t, a.uploadInstaller(a.as(a.admin), customTestAgentMSI))
	t0 := time.Now().Add(-3 * time.Hour).Truncate(time.Second)

	// A device that wakes up: MDM is first, the agent follows a moment later.
	a.agentSeen(h, t0.Add(-8*time.Hour))
	a.session(d, t0)
	assert.Equal(t, "watching", a.state(h))
	assert.Equal(t, []string{"poll:1"}, a.commands(d))
	a.agentSeen(h, t0.Add(30*time.Second))
	require.NoError(t, customAgentProtectionSweep(a.ctx))
	assert.Equal(t, "ok", a.state(h))
	assert.Equal(t, []string{"poll:1"}, a.commands(d), "nothing can be sent between two check-ins")
	assert.Empty(t, a.notifications(customNotifyAgentRemoved, false))
	assert.Empty(t, a.notifications(customNotifyAgentBack, false), "nothing happened, so nothing to record")

	// An agent that is fresh at the check-in is never a suspect.
	a.agentSeen(h, t0.Add(time.Hour))
	a.session(d, t0.Add(time.Hour+time.Minute))
	assert.Equal(t, "ok", a.state(h))
	assert.Equal(t, []string{"poll:1", "poll:60"}, a.commands(d), "back to once an hour at its next check-in")

	// Seen after we began to wonder, silent again later: the quarter of an hour starts anew.
	t1 := t0.Add(2 * time.Hour)
	a.session(d, t1)
	assert.Equal(t, "watching", a.state(h))
	a.agentSeen(h, t1.Add(time.Minute))
	a.session(d, t1.Add(20*time.Minute))
	assert.Equal(t, "watching", a.state(h), "not an incident: it reported in between")
	assert.NotContains(t, a.commands(d), "install")

	// Paused by IT: nothing is watched, and what was open is closed in that person's name.
	maintainer := test.NewUser(t, a.ds, "Maint", "maint@example.com", false)
	maintainer.GlobalRole = new(fleet.RoleMaintainer)
	require.NoError(t, a.ds.SaveUser(a.ctx, maintainer))
	paused := true
	resp, err := customSetHostAgentProtectionEndpoint(a.as(maintainer), &customHostAgentProtectionRequest{ID: h.ID, Paused: &paused}, nil)
	require.NoError(t, err)
	require.NoError(t, resp.Error())
	got := resp.(customHostAgentProtectionResponse)
	assert.True(t, got.Paused)
	assert.Equal(t, "maint@example.com", got.PausedBy)
	assert.Equal(t, "ok", got.State)
	a.agentSeen(h, t1.Add(-time.Hour))
	a.session(d, t1.Add(3*time.Hour))
	a.session(d, t1.Add(4*time.Hour))
	assert.Equal(t, "ok", a.state(h))
	assert.NotContains(t, a.commands(d), "install")

	// A locked device does not start Windows: its silent agent is ours.
	h2, d2 := a.enrolled("pc-2")
	a.exec(`INSERT INTO custom_locks (host_id, nonce, user_id, locked_at) VALUES (?, 'n', ?, NOW(6))`, h2.ID, a.admin.ID)
	a.agentSeen(h2, t0)
	a.session(d2, t1)
	assert.Equal(t, "ok", a.state(h2))

	// A device deleted from Fleet is not looked after, and its row goes.
	h3, d3 := a.enrolled("pc-3")
	a.agentSeen(h3, t0)
	a.session(d3, t1)
	require.NoError(t, a.ds.DeleteHost(a.ctx, h3.ID))
	a.session(d3, t1.Add(time.Hour))
	require.NoError(t, customAgentProtectionSweep(a.ctx))
	assert.Zero(t, a.count(`SELECT COUNT(*) FROM custom_agent_protection_hosts WHERE host_id = ?`, h3.ID))

	// Switched off: watching stops, open entries close.
	a.turnOn(false)
	require.NoError(t, customAgentProtectionSweep(a.ctx))
	assert.Zero(t, a.count(`SELECT COUNT(*) FROM custom_notifications WHERE open_key LIKE 'agent%'`))
}

func TestCustomAgentProtectionRightsAndProfileMySQL(t *testing.T) {
	a := newCustomAgentTest(t)
	maintainer := test.NewUser(t, a.ds, "Maint", "maint@example.com", false)
	maintainer.GlobalRole = new(fleet.RoleMaintainer)
	require.NoError(t, a.ds.SaveUser(a.ctx, maintainer))

	// Only an admin switches it and changes the installer; everyone who sees devices reads.
	resp, err := customSetAgentProtectionEndpoint(a.as(maintainer), &customSetAgentProtectionRequest{Enabled: true}, nil)
	require.NoError(t, err)
	require.Error(t, resp.Error())
	require.Error(t, a.uploadInstaller(a.as(maintainer), customTestAgentMSI))
	resp, err = customAgentDeleteInstallerEndpoint(a.as(maintainer), nil, nil)
	require.NoError(t, err)
	require.Error(t, resp.Error())
	resp, err = customGetAgentProtectionEndpoint(a.as(maintainer), nil, nil)
	require.NoError(t, err)
	require.NoError(t, resp.Error())
	assert.False(t, resp.(customAgentProtectionResponse).Enabled)
	assert.True(t, resp.(customAgentProtectionResponse).WindowsMDM)
	resp, err = customGetAgentProtectionEndpoint(a.ctx, nil, nil)
	require.NoError(t, err)
	require.Error(t, resp.Error(), "not without a login")

	// What is not an agent installer is refused and leaves nothing behind.
	notMSI := filepath.Join(t.TempDir(), "x.msi")
	require.NoError(t, os.WriteFile(notMSI, []byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1not really"), 0o600))
	require.Error(t, a.uploadInstaller(a.as(a.admin), notMSI))
	assert.Empty(t, a.files())

	require.NoError(t, a.uploadInstaller(a.as(a.admin), customTestAgentMSI))
	require.Len(t, a.files(), 1)
	first := a.files()[0]
	assert.Regexp(t, `^agent-[0-9a-f]{32}\.msi$`, first)
	resp, err = customGetAgentProtectionEndpoint(a.as(a.admin), nil, nil)
	require.NoError(t, err)
	inst := resp.(customAgentProtectionResponse).Installer
	require.NotNil(t, inst)
	assert.Equal(t, "fleet-osquery.msi", inst.FileName)
	assert.Equal(t, "admin@example.com", inst.UploadedBy)
	// The App catalog's tidy-up leaves it alone, ours removes a replaced file after an hour.
	old := time.Now().Add(-48 * time.Hour)
	require.NoError(t, os.Chtimes(filepath.Join(a.dir, first), old, old))
	require.NoError(t, customAppCatalogSweep(a.ctx))
	require.NoError(t, customAgentInstallerSweep(a.ctx))
	assert.Equal(t, []string{first}, a.files())
	require.NoError(t, a.uploadInstaller(a.as(a.admin), customTestAgentMSI))
	require.NoError(t, customAgentInstallerSweep(a.ctx))
	require.Len(t, a.files(), 2, "a command sent a moment ago may still be fetching the old file")
	require.NoError(t, os.Chtimes(filepath.Join(a.dir, first), old, old))
	require.NoError(t, customAgentInstallerSweep(a.ctx))
	require.Len(t, a.files(), 1)
	assert.NotEqual(t, first, a.files()[0])

	// The profile: there while protection is on, as written, gone when it is off.
	profiles := func() int {
		return a.count(`SELECT COUNT(*) FROM mdm_windows_configuration_profiles WHERE name = ?`, customAgentProfileName)
	}
	assert.Zero(t, profiles())
	a.turnOn(true)
	assert.Equal(t, 1, profiles())
	require.NoError(t, customAgentProtectionSweep(a.ctx))
	assert.Equal(t, 1, profiles())
	// Fleet's own check of an uploaded profile takes it.
	require.NoError(t, (&fleet.MDMWindowsConfigProfile{Name: customAgentProfileName, SyncML: []byte(customAgentUnenrollSyncML)}).ValidateUserProvided(false))
	a.exec(`UPDATE mdm_windows_configuration_profiles SET syncml = '<Replace></Replace>' WHERE name = ?`, customAgentProfileName)
	require.NoError(t, customAgentProtectionSweep(a.ctx))
	assert.Equal(t, 1, a.count(`SELECT COUNT(*) FROM mdm_windows_configuration_profiles WHERE name = ? AND syncml = ?`,
		customAgentProfileName, customAgentUnenrollSyncML), "put back as written")
	a.exec(`DELETE FROM mdm_windows_configuration_profiles WHERE name = ?`, customAgentProfileName)
	require.NoError(t, customAgentProtectionSweep(a.ctx))
	assert.Equal(t, 1, profiles(), "put back when deleted")
	a.turnOn(false)
	assert.Zero(t, profiles())

	// A profile of that name that someone else made is theirs: never changed or deleted.
	_, err = a.ds.NewMDMWindowsConfigProfile(a.ctx, fleet.MDMWindowsConfigProfile{Name: customAgentProfileName, SyncML: []byte("<Replace></Replace>")}, nil)
	require.NoError(t, err)
	require.Error(t, customAgentProfileEnsure(a.ctx, true))
	require.NoError(t, customAgentProfileEnsure(a.ctx, false))
	assert.Equal(t, 1, a.count(`SELECT COUNT(*) FROM mdm_windows_configuration_profiles WHERE name = ? AND syncml = '<Replace></Replace>'`, customAgentProfileName))
	a.exec(`DELETE FROM mdm_windows_configuration_profiles WHERE name = ?`, customAgentProfileName)

	// Without Windows MDM on the server there is no profile to make.
	cfg, err := a.ds.AppConfig(a.ctx)
	require.NoError(t, err)
	cfg.MDM.WindowsEnabledAndConfigured = false
	require.NoError(t, a.ds.SaveAppConfig(a.ctx, cfg))
	a.turnOn(true)
	assert.Zero(t, profiles())
}

func TestCustomDevicesSilentMySQL(t *testing.T) {
	a := newCustomAgentTest(t)
	h := a.host
	mac := a.newHost("mac-1", "darwin", true)
	long := time.Now().Add(-20 * 24 * time.Hour)
	a.agentSeen(h, long)
	a.agentSeen(mac, long)

	require.NoError(t, customAgentProtectionSweep(a.ctx))
	assert.Empty(t, a.notifications(customNotifyDeviceSilent, true), "off: nothing")
	a.turnOn(true)
	require.NoError(t, customAgentProtectionSweep(a.ctx))
	require.NoError(t, customAgentProtectionSweep(a.ctx))
	silent := a.notifications(customNotifyDeviceSilent, true)
	require.Len(t, silent, 1, "the Windows device, once")
	assert.Contains(t, silent[0], "neither from its agent nor over MDM")

	// Heard from over MDM alone is not silent; heard from again closes the entry.
	a.agentSeen(h, time.Now())
	require.NoError(t, customAgentProtectionSweep(a.ctx))
	assert.Empty(t, a.notifications(customNotifyDeviceSilent, true))
	a.agentSeen(h, long)
	a.exec(`INSERT INTO custom_agent_protection_hosts (host_id, mdm_seen_at) VALUES (?, NOW(6))
ON DUPLICATE KEY UPDATE mdm_seen_at = VALUES(mdm_seen_at)`, h.ID)
	require.NoError(t, customAgentProtectionSweep(a.ctx))
	assert.Empty(t, a.notifications(customNotifyDeviceSilent, true))
}

// While protection is on, a device Fleet relaxed to 8 hours checks in every hour, so a
// removed agent is noticed within the hour; off again, it is given Fleet's 8 hours back.
func TestCustomAgentProtectionPollScheduleMySQL(t *testing.T) {
	a := newCustomAgentTest(t)
	h, d := a.host, a.device
	now := time.Now()
	a.agentSeen(h, now)

	a.session(d, now)
	assert.Empty(t, a.commands(d), "off: Fleet's schedule is left alone")
	a.turnOn(true)
	a.session(d, now)
	a.session(d, now.Add(time.Minute))
	assert.Equal(t, []string{"poll:60"}, a.commands(d), "sent once")

	// A device Fleet has not relaxed checks in every minute anyway: nothing is sent, and
	// when Fleet relaxes it (and sends its 8 hours) ours goes out again.
	h2 := a.newHost("pc-fast", "windows", true)
	a.agentSeen(h2, now)
	fast := &customAgentDevice{MDMDeviceID: "dev-pc-1", Relaxed: false}
	require.NoError(t, customAgentSession(a.ctx, fast, h.UUID, now.Add(2*time.Minute)))
	assert.Equal(t, []string{"poll:60"}, a.commands(d))
	a.session(d, now.Add(3*time.Minute))
	assert.Equal(t, []string{"poll:60", "poll:60"}, a.commands(d))

	// Paused devices keep the hour; off gives the 8 hours back at the next check-in.
	a.turnOn(false)
	assert.Equal(t, []string{"poll:60", "poll:60"}, a.commands(d))
	a.session(d, now.Add(4*time.Minute))
	a.session(d, now.Add(5*time.Minute))
	assert.Equal(t, []string{"poll:60", "poll:60", "poll:480"}, a.commands(d))
}
