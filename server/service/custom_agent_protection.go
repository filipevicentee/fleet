package service

// CUSTOM: agentprotection. Windows: putting the agent back after someone removed it.
//
// The agent and Windows' own MDM client are two separate lines to a device. When a device
// still talks over MDM while its agent has gone silent, the agent was stopped for good or
// uninstalled: Fleet then tells Windows, over MDM, to download our agent installer from
// this server and install it. A built-in configuration profile takes the "Disconnect"
// button away (Settings > Accounts > Access work or school), so that MDM is not simply
// switched off first. All of it is off until an admin turns it on.
//
// Fleet relaxes a device's MDM check-ins to one every 8 hours once its agent can wake MDM
// on demand. So a first MDM check-in without a fresh agent only makes the device a
// suspect and sets its check-ins back to once a minute; the installer goes out when the
// agent is still silent a quarter of an hour later.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fleetdm/fleet/v4/pkg/file"
	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/mdm/microsoft/syncml"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jmoiron/sqlx"
)

const (
	customAgentProtectionSetting = "agent_protection"
	customAgentProfileSetting    = "agent_protection_profile"
	customAgentProfileName       = "Keep MDM connected (agent protection)"

	// An agent that reported this recently is there.
	customAgentFresh = 10 * time.Minute
	// A suspect whose agent is still silent after this long gets the installer.
	customAgentConfirm = 15 * time.Minute
	// The installer is sent again after this long without the agent, this many times in all.
	customAgentRetryEvery = 30 * time.Minute
	// While protection is on, a device Fleet had relaxed to one MDM check-in every 8 hours
	// checks in this often instead (minutes), and this often while its agent is silent.
	customAgentPollMinutes        = 60
	customAgentPollMinutesSuspect = 1
	customAgentPollMinutesFleet   = 480
	customAgentMaxAttempts        = 3
	// A download address works this long, and this long after its first use: Fleet shows
	// the text of MDM commands to read-only users too, so an address must not stay good.
	customAgentTokenLife         = time.Hour
	customAgentTokenLifeOnceUsed = 15 * time.Minute
	// A Windows device nobody has heard from for this long is told to IT.
	customAgentSilentAfter = 14 * 24 * time.Hour

	customAgentInstallerMaxSize int64 = 1 << 30
	customAgentInstallerPrefix        = "agent-"
	// Every installer `fleetctl package --type=msi` builds carries this upgrade code
	// (orbit/pkg/packaging/windows_templates.go).
	customAgentUpgradeCode = "{B681CB20-107E-428A-9B14-2D3C1AFED244}"
)

// customAgentUnenrollSyncML is the profile: people cannot disconnect the device from MDM
// in Settings.
const customAgentUnenrollSyncML = `<Replace><Item><Meta><Format xmlns="syncml:metinf">int</Format></Meta>` +
	`<Target><LocURI>./Device/Vendor/MSFT/Policy/Config/Experience/AllowManualMDMUnenrollment</LocURI></Target>` +
	`<Data>0</Data></Item></Replace>`

var customAgentProtectionTables = []string{`
CREATE TABLE IF NOT EXISTS custom_agent_protection_hosts (
  host_id         INT UNSIGNED NOT NULL,
  paused          TINYINT(1) NOT NULL DEFAULT 0,
  paused_by       VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  mdm_seen_at     TIMESTAMP(6) NULL,
  suspect_at      TIMESTAMP(6) NULL,
  fast_poll       TINYINT(1) NOT NULL DEFAULT 0,
  incident_at     TIMESTAMP(6) NULL,
  attempts        INT UNSIGNED NOT NULL DEFAULT 0,
  last_attempt_at TIMESTAMP(6) NULL,
  gave_up_at      TIMESTAMP(6) NULL,
  poll_minutes    INT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_agent_installer (
  id           TINYINT UNSIGNED NOT NULL,
  stored_name  VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  file_name    VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  size         BIGINT UNSIGNED NOT NULL,
  sha256       CHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  product_code VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  version      VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  uploaded_by  VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  uploaded_at  TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_agent_installer_tokens (
  token_sha256 CHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  host_id      INT UNSIGNED NOT NULL,
  stored_name  VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  expires_at   TIMESTAMP(6) NOT NULL,
  PRIMARY KEY (token_sha256)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

// customAgentProtectionColumns are columns added after the table first went out.
// poll_minutes: the MDM check-in schedule we last sent the device (0: none, Fleet's own).
var customAgentProtectionColumns = []customColumn{
	{"custom_agent_protection_hosts", "poll_minutes", "INT UNSIGNED NOT NULL DEFAULT 0"},
}

var (
	customAgentStoredNameRE  = regexp.MustCompile(`^agent-[0-9a-f]{32}\.msi$`)
	customAgentProductCodeRE = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$`)
)

func customAgentOpenKey(hostID uint) string        { return fmt.Sprintf("agent:%d", hostID) }
func customAgentNotBackOpenKey(hostID uint) string { return fmt.Sprintf("agentnotback:%d", hostID) }
func customDeviceSilentOpenKey(hostID uint) string { return fmt.Sprintf("silent:%d", hostID) }

func customAgentProtectionOn(ctx context.Context) (bool, error) {
	value, err := customSetting(ctx, customAgentProtectionSetting)
	return value == "on", err
}

////////////////////////////////////////////////////////////////////////////////
// The installer kept on the server
////////////////////////////////////////////////////////////////////////////////

type customAgentInstaller struct {
	StoredName  string    `json:"-" db:"stored_name"`
	FileName    string    `json:"file_name" db:"file_name"`
	Size        int64     `json:"size" db:"size"`
	SHA256      string    `json:"sha256" db:"sha256"`
	ProductCode string    `json:"-" db:"product_code"`
	Version     string    `json:"version" db:"version"`
	UploadedBy  string    `json:"uploaded_by" db:"uploaded_by"`
	UploadedAt  time.Time `json:"uploaded_at" db:"uploaded_at"`
}

// customAgentInstallerGet returns the installer, or nil when none was uploaded or its
// file is gone.
func customAgentInstallerGet(ctx context.Context) (*customAgentInstaller, error) {
	var inst customAgentInstaller
	err := sqlx.GetContext(ctx, customCore.db, &inst, `
SELECT stored_name, file_name, size, sha256, product_code, version, uploaded_by, uploaded_at
FROM custom_agent_installer WHERE id = 1`)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select the agent installer")
	}
	if customAppCatalog.dir == "" || !customAgentStoredNameRE.MatchString(inst.StoredName) {
		return nil, nil
	}
	if _, err := os.Stat(filepath.Join(customAppCatalog.dir, inst.StoredName)); err != nil {
		return nil, nil
	}
	return &inst, nil
}

// customAgentReadInstaller says what an uploaded file is, and refuses anything that is
// not an agent installer built by `fleetctl package --type=msi`.
func customAgentReadInstaller(path string) (productCode, version string, err error) {
	tfr, err := fleet.NewKeepFileReader(path)
	if err != nil {
		return "", "", err
	}
	defer tfr.Close()
	meta, err := file.ExtractMSIMetadata(tfr)
	if err != nil || meta == nil || len(meta.PackageIDs) == 0 {
		return "", "", &fleet.BadRequestError{Message: "This is not a Windows installer (.msi) Fleet can read.", InternalErr: err}
	}
	if !strings.EqualFold(meta.UpgradeCode, customAgentUpgradeCode) {
		return "", "", &fleet.BadRequestError{Message: "This .msi is not a Fleet agent installer. Upload the one built with fleetctl package."}
	}
	if !customAgentProductCodeRE.MatchString(meta.PackageIDs[0]) {
		return "", "", &fleet.BadRequestError{Message: "The installer has no product code Fleet can use."}
	}
	return strings.ToUpper(meta.PackageIDs[0]), customCleanText(meta.Version, 64), nil
}

type customAgentInstallerUpload struct {
	FileName string
	TempPath string
	Size     int64
	SHA256   string
	Problem  error
}

func (customAgentInstallerUpload) DecodeRequest(_ context.Context, r *http.Request) (any, error) {
	req := &customAgentInstallerUpload{}
	if customAppCatalog.dir == "" {
		req.Problem = errCustomAppCatalogOff
		return req, nil
	}
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, &fleet.BadRequestError{Message: "The upload must be a form with a file.", InternalErr: err}
	}
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			req.discard()
			return nil, &fleet.BadRequestError{Message: "The upload was cut off.", InternalErr: err}
		}
		if part.FormName() != "file" || req.TempPath != "" {
			continue
		}
		req.FileName = customCleanText(filepath.Base(strings.ReplaceAll(part.FileName(), `\`, "/")), 255)
		if err := req.receive(part); err != nil {
			req.discard()
			return nil, err
		}
	}
	if req.TempPath == "" {
		return nil, &fleet.BadRequestError{Message: "Choose the agent installer (.msi)."}
	}
	return req, nil
}

func (r *customAgentInstallerUpload) receive(from io.Reader) error {
	tmp, err := os.CreateTemp(customAppCatalog.dir, customAppUploadPrefix+"*")
	if err != nil {
		return err
	}
	r.TempPath = tmp.Name()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(from, customAgentInstallerMaxSize+1))
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	switch {
	case err != nil:
		return &fleet.BadRequestError{Message: "The file could not be stored on the server (cut off, or the disk is full).", InternalErr: err}
	case n > customAgentInstallerMaxSize:
		return &fleet.BadRequestError{Message: "The file is larger than 1 GB."}
	case n == 0:
		return &fleet.BadRequestError{Message: "The file is empty."}
	}
	r.Size, r.SHA256 = n, hex.EncodeToString(hash.Sum(nil))
	return nil
}

func (r *customAgentInstallerUpload) discard() {
	if r.TempPath != "" {
		_ = os.Remove(r.TempPath)
		r.TempPath = ""
	}
}

// customAgentAdmin lets global admins through: the installer is what devices are told to
// install, and the switch changes a setting on every Windows device.
func customAgentAdmin(ctx context.Context) (*fleet.User, error) {
	if err := customCoreAuthorize(ctx, &fleet.AppConfig{}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	user, admin := customIsGlobalAdmin(ctx)
	if !admin {
		return nil, fleet.NewPermissionError("Only an admin can change agent protection.")
	}
	return user, nil
}

func customAgentUploadInstallerEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customAgentInstallerUpload)
	kept := false
	defer func() {
		if !kept {
			req.discard()
		}
	}()
	user, err := customAgentAdmin(ctx)
	if err != nil {
		return customAgentProtectionResponse{Err: err}, nil
	}
	if req.Problem != nil {
		return customAgentProtectionResponse{Err: req.Problem}, nil
	}
	productCode, version, err := customAgentReadInstaller(req.TempPath)
	if err != nil {
		return customAgentProtectionResponse{Err: err}, nil
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return customAgentProtectionResponse{Err: ctxerr.Wrap(ctx, err, "name the agent installer")}, nil
	}
	stored := customAgentInstallerPrefix + hex.EncodeToString(random) + ".msi"
	customAgentRetireFiles(ctx)
	if err := os.Rename(req.TempPath, filepath.Join(customAppCatalog.dir, stored)); err != nil {
		return customAgentProtectionResponse{Err: ctxerr.Wrap(ctx, err, "keep the agent installer")}, nil
	}
	kept = true
	if _, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_agent_installer (id, stored_name, file_name, size, sha256, product_code, version, uploaded_by, uploaded_at)
VALUES (1, ?, ?, ?, ?, ?, ?, ?, NOW(6))
ON DUPLICATE KEY UPDATE stored_name = VALUES(stored_name), file_name = VALUES(file_name), size = VALUES(size),
  sha256 = VALUES(sha256), product_code = VALUES(product_code), version = VALUES(version),
  uploaded_by = VALUES(uploaded_by), uploaded_at = VALUES(uploaded_at)`,
		stored, req.FileName, req.Size, req.SHA256, productCode, version, user.Email); err != nil {
		_ = os.Remove(filepath.Join(customAppCatalog.dir, stored))
		return customAgentProtectionResponse{Err: ctxerr.Wrap(ctx, err, "save the agent installer")}, nil
	}
	customCoreLogInfo(ctx, "agent protection: installer replaced", "by", user.Email, "version", version)
	customLog(ctx, svc, customLogAgentInstallerAdded, customLogDetails{"file_name": req.FileName, "version": version})
	return customAgentProtectionOverview(ctx), nil
}

func customAgentDeleteInstallerEndpoint(ctx context.Context, _ interface{}, svc fleet.Service) (fleet.Errorer, error) {
	user, err := customAgentAdmin(ctx)
	if err != nil {
		return customAgentProtectionResponse{Err: err}, nil
	}
	res, err := customCore.db.ExecContext(ctx, `DELETE FROM custom_agent_installer WHERE id = 1`)
	if err != nil {
		return customAgentProtectionResponse{Err: ctxerr.Wrap(ctx, err, "remove the agent installer")}, nil
	}
	// Removed means removed: nothing that was sent before fetches it any more.
	if err := customAgentRevokeTokens(ctx, 0); err != nil {
		return customAgentProtectionResponse{Err: err}, nil
	}
	customCoreLogInfo(ctx, "agent protection: installer removed", "by", user.Email)
	if removed, _ := res.RowsAffected(); removed > 0 {
		customLog(ctx, svc, customLogAgentInstallerDeleted, nil)
	}
	return customAgentProtectionOverview(ctx), nil
}

// customAgentRetireFiles marks the installer files there are as replaced now: the tidy-up
// goes by a file's time, and a command sent a moment ago may still be fetching the old one.
func customAgentRetireFiles(ctx context.Context) {
	entries, err := os.ReadDir(customAppCatalog.dir)
	if err != nil {
		return
	}
	now := time.Now()
	for _, e := range entries {
		if !e.IsDir() && customAgentStoredNameRE.MatchString(e.Name()) {
			if err := os.Chtimes(filepath.Join(customAppCatalog.dir, e.Name()), now, now); err != nil {
				customCoreLogError(ctx, "agent protection: mark a replaced installer", err)
			}
		}
	}
}

// customAgentInstallerSweep removes installer files that were replaced or removed (a
// download that is under way keeps the file it has open), and addresses that ran out.
func customAgentInstallerSweep(ctx context.Context) error {
	if _, err := customCore.db.ExecContext(ctx, `DELETE FROM custom_agent_installer_tokens WHERE expires_at < NOW(6)`); err != nil {
		return ctxerr.Wrap(ctx, err, "delete old installer addresses")
	}
	if customAppCatalog.dir == "" {
		return nil
	}
	var current string
	err := sqlx.GetContext(ctx, customCore.db, &current, `SELECT stored_name FROM custom_agent_installer WHERE id = 1`)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ctxerr.Wrap(ctx, err, "select the agent installer")
	}
	entries, err := os.ReadDir(customAppCatalog.dir)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "read the installer folder")
	}
	for _, e := range entries {
		if e.IsDir() || !customAgentStoredNameRE.MatchString(e.Name()) || e.Name() == current {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > time.Hour {
			_ = os.Remove(filepath.Join(customAppCatalog.dir, e.Name()))
		}
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// The download address Windows is given
////////////////////////////////////////////////////////////////////////////////

// customAgentNewToken makes a download address for one device. Windows fetches the file
// with no login of any kind, and the installer holds the enroll secret: so the address is
// unguessable, short-lived, and only ever written into that device's MDM command.
func customAgentNewToken(ctx context.Context, hostID uint, storedName string, now time.Time) (string, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", ctxerr.Wrap(ctx, err, "make a download address")
	}
	token := hex.EncodeToString(random)
	sum := sha256.Sum256([]byte(token))
	_, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_agent_installer_tokens (token_sha256, host_id, stored_name, expires_at) VALUES (?, ?, ?, ?)`,
		hex.EncodeToString(sum[:]), hostID, storedName, now.Add(customAgentTokenLife).UTC())
	return token, ctxerr.Wrap(ctx, err, "save a download address")
}

// customAgentRevokeTokens ends the download addresses of one device (0: of every device).
func customAgentRevokeTokens(ctx context.Context, hostID uint) error {
	_, err := customCore.db.ExecContext(ctx,
		`DELETE FROM custom_agent_installer_tokens WHERE ? = 0 OR host_id = ?`, hostID, hostID)
	return ctxerr.Wrap(ctx, err, "end download addresses")
}

type customAgentDownloadRequest struct {
	Token   string
	Method  string
	Headers http.Header
}

func (customAgentDownloadRequest) DecodeRequest(_ context.Context, r *http.Request) (any, error) {
	headers := http.Header{}
	// Windows downloads in pieces and asks for the size first.
	for _, name := range []string{"Range", "If-Range", "If-Modified-Since", "If-None-Match"} {
		if v := r.Header.Get(name); v != "" {
			headers.Set(name, v)
		}
	}
	return &customAgentDownloadRequest{Token: mux.Vars(r)["token"], Method: r.Method, Headers: headers}, nil
}

type customAgentDownloadResponse struct {
	Err     error `json:"error,omitempty"`
	file    *os.File
	modTime time.Time
	size    int64
	method  string
	headers http.Header
}

func (r customAgentDownloadResponse) Error() error { return r.Err }

func (r customAgentDownloadResponse) HijackRender(ctx context.Context, w http.ResponseWriter) {
	if r.file == nil {
		return
	}
	defer r.file.Close()
	// As for the App catalog's files: ten minutes, plus the time over a slow line.
	allowed := 10*time.Minute + time.Duration(r.size/(256<<10))*time.Second
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(allowed))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	req, err := http.NewRequestWithContext(ctx, r.method, "/", nil)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	req.Header = r.headers
	http.ServeContent(w, req, "", r.modTime, r.file)
}

type customAgentTokenNotFound struct{}

func (customAgentTokenNotFound) Error() string       { return "Not found." }
func (customAgentTokenNotFound) IsNotFound() bool    { return true }
func (customAgentTokenNotFound) IsClientError() bool { return true }

func customAgentDownloadEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customAgentDownloadRequest)
	// skipauth: Windows' MDM client downloads with no credentials; the address itself is
	// the secret (256 random bits, one device, two hours).
	if customCore.authz == nil || customCore.db == nil || !customCoreReady.Load() {
		return customAgentDownloadResponse{Err: customAgentTokenNotFound{}}, nil
	}
	customCore.authz.SkipAuthorization(ctx)
	sum := sha256.Sum256([]byte(req.Token))
	var stored string
	hashed := hex.EncodeToString(sum[:])
	err := sqlx.GetContext(ctx, customCore.db, &stored, `
SELECT stored_name FROM custom_agent_installer_tokens WHERE token_sha256 = ? AND expires_at > NOW(6)`, hashed)
	if err == nil {
		_, err = customCore.db.ExecContext(ctx, `
UPDATE custom_agent_installer_tokens SET expires_at = LEAST(expires_at, NOW(6) + INTERVAL ? SECOND) WHERE token_sha256 = ?`,
			int(customAgentTokenLifeOnceUsed.Seconds()), hashed)
	}
	if err != nil || customAppCatalog.dir == "" || !customAgentStoredNameRE.MatchString(stored) {
		return customAgentDownloadResponse{Err: customAgentTokenNotFound{}}, nil
	}
	f, err := os.Open(filepath.Join(customAppCatalog.dir, stored))
	if err != nil {
		return customAgentDownloadResponse{Err: customAgentTokenNotFound{}}, nil
	}
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		_ = f.Close()
		return customAgentDownloadResponse{Err: customAgentTokenNotFound{}}, nil
	}
	return customAgentDownloadResponse{file: f, modTime: info.ModTime(), size: info.Size(), method: req.Method, headers: req.Headers}, nil
}

// attachCustomPublicRoutes registers what is reached without any login.
func attachCustomPublicRoutes(ne *eu.CommonEndpointer[handlerFunc]) {
	const path = "/api/_version_/fleet/custom/agent_installer/{token:[a-f0-9]{64}}/fleet-agent.msi"
	ne.GET(path, customAgentDownloadEndpoint, customAgentDownloadRequest{})
	ne.HEAD(path, customAgentDownloadEndpoint, customAgentDownloadRequest{})
}

////////////////////////////////////////////////////////////////////////////////
// The MDM command
////////////////////////////////////////////////////////////////////////////////

// customAgentInstallCommand is Windows' "download this .msi and install it" (the
// EnterpriseDesktopAppManagement settings Fleet itself uses for its stock agent, see
// buildFleetdInstallCommand). The installer carries the server's address and the enroll
// secret, so the command line has nothing but "quiet".
func customAgentInstallCommand(serverURL, token string, inst *customAgentInstaller) *fleet.MDMWindowsCommand {
	guid := strings.Trim(inst.ProductCode, "{}")
	locURI := "./Device/Vendor/MSFT/EnterpriseDesktopAppManagement/MSI/%7B" + guid + "%7D/DownloadInstall"
	var escaped strings.Builder
	_ = xml.EscapeText(&escaped, []byte(strings.TrimRight(serverURL, "/")))
	contentURL := escaped.String() + "/api/latest/fleet/custom/agent_installer/" + token + "/fleet-agent.msi"
	cmdUUID := uuid.NewString()
	raw := `
<Add>
	<CmdID>` + fleet.FleetInternalCmdIDPrefix + `custom-agent-install-add</CmdID>
	<Item>
		<Target>
			<LocURI>` + locURI + `</LocURI>
		</Target>
	</Item>
</Add>
<Exec>
	<CmdID>` + cmdUUID + `</CmdID>
	<Item>
		<Target>
			<LocURI>` + locURI + `</LocURI>
		</Target>
		<Data>
			<MsiInstallJob id="{` + guid + `}">
			<Product Version="1.0.0.0">
				<Download>
					<ContentURLList>
						<ContentURL>` + contentURL + `</ContentURL>
					</ContentURLList>
				</Download>
				<Validation>
					<FileHash>` + inst.SHA256 + `</FileHash>
				</Validation>
				<Enforcement>
					<CommandLine>/quiet</CommandLine>
					<TimeOut>10</TimeOut>
					<RetryCount>1</RetryCount>
					<RetryInterval>5</RetryInterval>
				</Enforcement>
			</Product>
			</MsiInstallJob>
		</Data>
		<Meta>
			<Type xmlns="syncml:metinf">text/plain</Type>
			<Format xmlns="syncml:metinf">xml</Format>
		</Meta>
	</Item>
</Exec>
`
	return &fleet.MDMWindowsCommand{CommandUUID: cmdUUID, RawCommand: []byte(raw), TargetLocURI: locURI}
}

////////////////////////////////////////////////////////////////////////////////
// Watching: an MDM check-in without an agent
////////////////////////////////////////////////////////////////////////////////

type customAgentHostRow struct {
	HostID        uint       `db:"host_id"`
	Paused        bool       `db:"paused"`
	PausedBy      string     `db:"paused_by"`
	MDMSeenAt     *time.Time `db:"mdm_seen_at"`
	SuspectAt     *time.Time `db:"suspect_at"`
	IncidentAt    *time.Time `db:"incident_at"`
	Attempts      uint       `db:"attempts"`
	LastAttemptAt *time.Time `db:"last_attempt_at"`
	GaveUpAt      *time.Time `db:"gave_up_at"`
	PollMinutes   uint       `db:"poll_minutes"`
}

const customAgentHostColumns = `host_id, paused, paused_by, mdm_seen_at, suspect_at, incident_at, attempts, last_attempt_at, gave_up_at, poll_minutes`

func customAgentHostRowOf(ctx context.Context, hostID uint) (*customAgentHostRow, error) {
	var row customAgentHostRow
	err := sqlx.GetContext(ctx, customCore.db, &row,
		`SELECT `+customAgentHostColumns+` FROM custom_agent_protection_hosts WHERE host_id = ?`, hostID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// Not row: sqlx has already pointed its times at zero values, which are not nil.
		return &customAgentHostRow{HostID: hostID}, nil
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select agent protection of a device")
	}
	return &row, nil
}

// customAgentDevice is what we need of a device's MDM enrolment: where commands go, and
// whether Fleet has relaxed its check-ins.
type customAgentDevice struct {
	MDMDeviceID string `db:"mdm_device_id"`
	Relaxed     bool   `db:"poll_schedule_relaxed"`
}

// customAgentDeviceOf loads it; nil when the device has no MDM enrolment (any more).
func customAgentDeviceOf(ctx context.Context, hostUUID string) *customAgentDevice {
	var d customAgentDevice
	if err := sqlx.GetContext(ctx, customCore.db, &d, `
SELECT mdm_device_id, poll_schedule_relaxed FROM mdm_windows_enrollments
WHERE host_uuid = ? ORDER BY created_at DESC, id DESC LIMIT 1`, hostUUID); err != nil {
		return nil
	}
	return &d
}

// customOnWindowsMDMSession is called when a Windows device starts an MDM check-in
// (hook in processNewSessionAlert). It must never get in the way of the check-in.
func customOnWindowsMDMSession(ctx context.Context, device *fleet.MDMWindowsEnrolledDevice) {
	if device == nil || device.HostUUID == "" || customCore.db == nil || !customCoreReady.Load() {
		return
	}
	if err := customCoreStep(ctx, func(ctx context.Context) error {
		return customAgentSession(ctx, &customAgentDevice{MDMDeviceID: device.MDMDeviceID, Relaxed: device.PollScheduleRelaxed},
			device.HostUUID, time.Now())
	}); err != nil {
		customCoreLogError(ctx, "agent protection: MDM check-in", err, "host_uuid", device.HostUUID)
	}
}

// customAgentSession is one MDM check-in of a device, at the time now.
func customAgentSession(ctx context.Context, device *customAgentDevice, hostUUID string, now time.Time) (err error) {
	var host struct {
		ID   uint      `db:"id"`
		Seen time.Time `db:"seen"`
	}
	err = sqlx.GetContext(ctx, customCore.db, &host, `
SELECT h.id, COALESCE(hst.seen_time, h.created_at) AS seen
FROM hosts h LEFT JOIN host_seen_times hst ON hst.host_id = h.id
WHERE h.uuid = ? AND h.platform = 'windows' ORDER BY h.id LIMIT 1`, hostUUID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // deleted from Fleet: not a device we look after
	}
	if err != nil {
		return ctxerr.Wrap(ctx, err, "find the device of an MDM check-in")
	}
	if _, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_agent_protection_hosts (host_id, mdm_seen_at) VALUES (?, ?)
ON DUPLICATE KEY UPDATE mdm_seen_at = VALUES(mdm_seen_at)`, host.ID, now.UTC()); err != nil {
		return ctxerr.Wrap(ctx, err, "note an MDM check-in")
	}
	// Whatever this check-in changes, the device's schedule is set to match at its end.
	defer func() {
		if pollErr := customAgentPollReconcile(ctx, host.ID, device); err == nil {
			err = pollErr
		}
	}()
	on, err := customAgentProtectionOn(ctx)
	if err != nil {
		return err
	}
	row, err := customAgentHostRowOf(ctx, host.ID)
	if err != nil {
		return err
	}
	if !on || row.Paused {
		return customAgentStandDown(ctx, row, device)
	}
	if now.Sub(host.Seen) < customAgentFresh || (row.SuspectAt != nil && host.Seen.After(*row.SuspectAt)) {
		if err := customAgentIsBack(ctx, row, device); err != nil || now.Sub(host.Seen) < customAgentFresh {
			return err
		}
		// It reported after we began to wonder and is silent again: wonder afresh.
		row.SuspectAt = nil
	}
	// A locked device does not start Windows, and an erased one has no agent on purpose.
	if held, err := customAgentHeld(ctx, host.ID); err != nil || held {
		return err
	}

	if row.SuspectAt == nil {
		_, err := customCore.db.ExecContext(ctx, `
UPDATE custom_agent_protection_hosts SET suspect_at = ?, incident_at = NULL, attempts = 0,
  last_attempt_at = NULL, gave_up_at = NULL WHERE host_id = ?`, now.UTC(), host.ID)
		return ctxerr.Wrap(ctx, err, "note a device whose agent is silent")
	}
	// Two check-ins of one device can be handled at once: each step below is taken by
	// one of them only.
	claim := func(what, set, where string, args ...any) (bool, error) {
		res, err := customCore.db.ExecContext(ctx,
			`UPDATE custom_agent_protection_hosts SET `+set+` WHERE host_id = ? AND `+where, args...)
		if err != nil {
			return false, ctxerr.Wrap(ctx, err, what)
		}
		n, _ := res.RowsAffected()
		return n > 0, nil
	}
	if row.GaveUpAt != nil {
		return nil
	}
	if row.IncidentAt == nil {
		if now.Sub(*row.SuspectAt) < customAgentConfirm {
			return nil
		}
		if mine, err := claim("note a removed agent", "incident_at = ?, last_attempt_at = ?, attempts = 1", "incident_at IS NULL",
			now.UTC(), now.UTC(), host.ID); err != nil || !mine {
			return err
		}
		return customAgentSendInstaller(ctx, host.ID, row, device)
	}
	if row.LastAttemptAt != nil && now.Sub(*row.LastAttemptAt) < customAgentRetryEvery {
		return nil
	}
	if row.Attempts >= customAgentMaxAttempts {
		if mine, err := claim("give up on a removed agent", "gave_up_at = ?", "gave_up_at IS NULL", now.UTC(), host.ID); err != nil || !mine {
			return err
		}
		_, err := customNotify(ctx, customNotification{
			Type: customNotifyAgentNotBack, HostID: host.ID,
			Detail: fmt.Sprintf("Fleet sent the agent installer over MDM %d times and the agent has not reported. "+
				"Install it at the device.", row.Attempts),
		}, customAgentNotBackOpenKey(host.ID))
		return err
	}
	if mine, err := claim("note an installer sent again", "last_attempt_at = ?, attempts = attempts + 1", "attempts = ?",
		now.UTC(), host.ID, row.Attempts); err != nil || !mine {
		return err
	}
	return customAgentSendInstaller(ctx, host.ID, row, device)
}

// customAgentHeld says whether one of our own actions explains a silent agent.
func customAgentHeld(ctx context.Context, hostID uint) (bool, error) {
	locked, err := customLockLive(ctx, hostID)
	if err != nil || locked {
		return locked, err
	}
	var erasing bool
	err = sqlx.GetContext(ctx, customCore.db, &erasing, `
SELECT EXISTS (SELECT 1 FROM custom_erases WHERE host_id = ? AND canceled_at IS NULL AND refused_at IS NULL AND outcome = '')`, hostID)
	return erasing, ctxerr.Wrap(ctx, err, "look for an erase of the device")
}

// customAgentPollReconcile sets how often the device checks in over MDM, when that is
// not what we last sent it: every minute while its agent is silent, every hour otherwise,
// and Fleet's 8 hours again once protection is off. Only a device Fleet has relaxed is
// touched (the others check in every minute anyway), and Fleet's own note of what it
// asked for is left as it is: Fleet sends its schedule again only when that note changes,
// and then the device passes through "not relaxed" here, which sets ours back to none.
func customAgentPollReconcile(ctx context.Context, hostID uint, device *customAgentDevice) error {
	on, err := customAgentProtectionOn(ctx)
	if err != nil {
		return err
	}
	row, err := customAgentHostRowOf(ctx, hostID)
	if err != nil {
		return err
	}
	var want uint
	switch {
	case !device.Relaxed || !on:
	case row.SuspectAt != nil && row.GaveUpAt == nil && !row.Paused:
		want = customAgentPollMinutesSuspect
	default:
		want = customAgentPollMinutes
	}
	if want == row.PollMinutes {
		return nil
	}
	// One of two check-ins handled at once sends it.
	res, err := customCore.db.ExecContext(ctx,
		`UPDATE custom_agent_protection_hosts SET poll_minutes = ? WHERE host_id = ? AND poll_minutes = ?`, want, hostID, row.PollMinutes)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "note the MDM check-in schedule")
	}
	if n, _ := res.RowsAffected(); n == 0 || !device.Relaxed {
		return nil
	}
	minutes := want
	if minutes == 0 {
		minutes = customAgentPollMinutesFleet
	}
	cmdUUID := uuid.NewString()
	cmd := newSyncMLCmdInt(fleet.CmdReplace, syncml.DMClientPollIntervalLocURI, strconv.FormatUint(uint64(minutes), 10))
	cmd.CmdID = fleet.CmdID{Value: cmdUUID}
	raw, err := xml.Marshal(cmd)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "build the MDM check-in schedule")
	}
	err = customCore.ds.MDMWindowsInsertCommandForHosts(ctx, []string{device.MDMDeviceID},
		&fleet.MDMWindowsCommand{CommandUUID: cmdUUID, RawCommand: raw, TargetLocURI: syncml.DMClientPollIntervalLocURI})
	return ctxerr.Wrap(ctx, err, "queue the MDM check-in schedule")
}

// customAgentSendInstaller sends it; the caller has taken the turn and counted it.
func customAgentSendInstaller(ctx context.Context, hostID uint, row *customAgentHostRow, device *customAgentDevice) error {
	inst, err := customAgentInstallerGet(ctx)
	if err != nil {
		return err
	}
	if inst == nil {
		// Not a try: the installer goes out at the first check-in after one is uploaded.
		if _, err := customCore.db.ExecContext(ctx, `
UPDATE custom_agent_protection_hosts SET attempts = attempts - 1, last_attempt_at = NULL WHERE host_id = ? AND attempts > 0`, hostID); err != nil {
			return ctxerr.Wrap(ctx, err, "take back an installer not sent")
		}
		_, err := customNotify(ctx, customNotification{
			Type: customNotifyAgentRemoved, HostID: hostID,
			Detail: "The device still checks in over MDM, but its agent has stopped reporting. " +
				"Nothing was sent: no agent installer is kept on the server (Agent protection).",
		}, customAgentOpenKey(hostID))
		return err
	}
	cfg, err := customCore.ds.AppConfig(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get app config")
	}
	token, err := customAgentNewToken(ctx, hostID, inst.StoredName, time.Now())
	if err != nil {
		return err
	}
	cmd := customAgentInstallCommand(cfg.ServerSettings.ServerURL, token, inst)
	if err := customCore.ds.MDMWindowsInsertCommandForHosts(ctx, []string{device.MDMDeviceID}, cmd); err != nil {
		return ctxerr.Wrap(ctx, err, "queue the agent installer")
	}
	customCoreLogInfo(ctx, "agent protection: installer sent over MDM", "host_id", hostID, "attempt", row.Attempts+1)
	_, err = customNotify(ctx, customNotification{
		Type: customNotifyAgentRemoved, HostID: hostID,
		Detail: "The device still checks in over MDM, but its agent has stopped reporting. " +
			"Fleet told Windows to install the agent again.",
	}, customAgentOpenKey(hostID))
	return err
}

// customAgentIsBack ends the watch of a device whose agent reports again.
func customAgentIsBack(ctx context.Context, row *customAgentHostRow, device *customAgentDevice) error {
	if row.SuspectAt == nil {
		return nil
	}
	if err := customAgentStandDown(ctx, row, device); err != nil {
		return err
	}
	if row.IncidentAt == nil {
		return nil
	}
	if err := customNotifyResolved(ctx, customAgentOpenKey(row.HostID)); err != nil {
		return err
	}
	if err := customNotifyResolved(ctx, customAgentNotBackOpenKey(row.HostID)); err != nil {
		return err
	}
	detail := "The agent reports again."
	if row.Attempts > 0 {
		detail = "The agent reports again, after Fleet sent its installer over MDM."
	}
	_, err := customNotify(ctx, customNotification{Type: customNotifyAgentBack, HostID: row.HostID, Detail: detail}, "")
	return err
}

// customAgentStandDown stops watching a device (the agent is back, the device is paused,
// or protection is off) and gives it its relaxed MDM check-ins back.
func customAgentStandDown(ctx context.Context, row *customAgentHostRow, device *customAgentDevice) error {
	if row.SuspectAt == nil {
		return nil
	}
	if err := customAgentRevokeTokens(ctx, row.HostID); err != nil {
		return err
	}
	_, err := customCore.db.ExecContext(ctx, `
UPDATE custom_agent_protection_hosts SET suspect_at = NULL, fast_poll = 0, incident_at = NULL, attempts = 0,
  last_attempt_at = NULL, gave_up_at = NULL WHERE host_id = ?`, row.HostID)
	return ctxerr.Wrap(ctx, err, "stop watching a device")
}

// customAgentProtectionSweep is the minute's pass: agents that came back between two MDM
// check-ins, devices nobody hears from, the profile, old files.
func customAgentProtectionSweep(ctx context.Context) error {
	on, err := customAgentProtectionOn(ctx)
	if err != nil {
		return err
	}
	if err := customAgentProfileEnsure(ctx, on); err != nil {
		customCoreLogError(ctx, "agent protection: the MDM profile", err)
	}
	if err := customAgentInstallerSweep(ctx); err != nil {
		customCoreLogError(ctx, "agent protection: tidy the installer folder", err)
	}

	var back []struct {
		customAgentHostRow
		UUID string `db:"uuid"`
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &back, `
SELECT p.host_id, p.paused, p.paused_by, p.mdm_seen_at, p.suspect_at, p.incident_at, p.attempts,
  p.last_attempt_at, p.gave_up_at, h.uuid
FROM custom_agent_protection_hosts p
JOIN hosts h ON h.id = p.host_id
JOIN host_seen_times hst ON hst.host_id = p.host_id
WHERE p.suspect_at IS NOT NULL AND hst.seen_time > p.suspect_at`); err != nil {
		return ctxerr.Wrap(ctx, err, "select agents that are back")
	}
	for i := range back {
		if err := customAgentIsBack(ctx, &back[i].customAgentHostRow, customAgentDeviceOf(ctx, back[i].UUID)); err != nil {
			customCoreLogError(ctx, "agent protection: an agent that is back", err, "host_id", back[i].HostID)
		}
	}
	// Rows of devices that were deleted from Fleet.
	if _, err := customCore.db.ExecContext(ctx, `
DELETE p FROM custom_agent_protection_hosts p LEFT JOIN hosts h ON h.id = p.host_id WHERE h.id IS NULL`); err != nil {
		return ctxerr.Wrap(ctx, err, "delete agent protection of deleted devices")
	}
	if !on {
		for _, prefix := range []string{"agent:", "agentnotback:"} {
			if err := customNotifyResolvedLike(ctx, prefix); err != nil {
				return err
			}
		}
	}
	return customDevicesSilentSweep(ctx, on)
}

// customDevicesSilentSweep tells IT about Windows devices nobody has heard from in two
// weeks (agent and MDM), and closes the entry when one is heard from again.
func customDevicesSilentSweep(ctx context.Context, on bool) error {
	cutoff := time.Now().Add(-customAgentSilentAfter).UTC()
	var heard []uint
	if err := sqlx.SelectContext(ctx, customCore.db, &heard, `
SELECT n.host_id FROM custom_notifications n
LEFT JOIN hosts h ON h.id = n.host_id
LEFT JOIN host_seen_times hst ON hst.host_id = n.host_id
WHERE n.type = ? AND n.open_key IS NOT NULL AND (? = 0 OR h.id IS NULL OR hst.seen_time >= ?)`,
		customNotifyDeviceSilent, on, cutoff); err != nil {
		return ctxerr.Wrap(ctx, err, "select devices heard from again")
	}
	for _, id := range heard {
		if err := customNotifyResolved(ctx, customDeviceSilentOpenKey(id)); err != nil {
			return err
		}
	}
	if !on {
		return nil
	}
	var silent []struct {
		ID   uint      `db:"id"`
		Seen time.Time `db:"seen"`
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &silent, `
SELECT h.id, COALESCE(hst.seen_time, h.created_at) AS seen
FROM hosts h
LEFT JOIN host_seen_times hst ON hst.host_id = h.id
LEFT JOIN custom_agent_protection_hosts p ON p.host_id = h.id
WHERE h.platform = 'windows' AND COALESCE(hst.seen_time, h.created_at) < ?
  AND (p.mdm_seen_at IS NULL OR p.mdm_seen_at < ?) AND COALESCE(p.paused, 0) = 0
  AND NOT EXISTS (SELECT 1 FROM custom_notifications n WHERE n.open_key = CONCAT('silent:', h.id))
LIMIT 200`, cutoff, cutoff); err != nil {
		return ctxerr.Wrap(ctx, err, "select silent devices")
	}
	for _, h := range silent {
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyDeviceSilent, HostID: h.ID,
			Detail: "Nothing heard from this device since " + h.Seen.UTC().Format("2 January 2006") +
				", neither from its agent nor over MDM. It may be switched off, or both were removed.",
		}, customDeviceSilentOpenKey(h.ID)); err != nil {
			return err
		}
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// The built-in profile
////////////////////////////////////////////////////////////////////////////////

// customAgentProfileEnsure keeps the profile there while protection is on and Windows
// MDM is on, as written, and takes it away otherwise. Fleet delivers and removes it like
// any profile uploaded under OS settings.
func customAgentProfileEnsure(ctx context.Context, on bool) error {
	cfg, err := customCore.ds.AppConfig(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get app config")
	}
	want := on && cfg.MDM.WindowsEnabledAndConfigured
	// Ours is the one whose ID we wrote down. A profile of that name made by someone
	// else is theirs: it is never changed or deleted here.
	ours, err := customSetting(ctx, customAgentProfileSetting)
	if err != nil {
		return err
	}
	var have []struct {
		UUID   string `db:"profile_uuid"`
		SyncML []byte `db:"syncml"`
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &have,
		`SELECT profile_uuid, syncml FROM mdm_windows_configuration_profiles WHERE team_id = 0 AND name = ?`, customAgentProfileName); err != nil {
		return ctxerr.Wrap(ctx, err, "look for the agent protection profile")
	}
	found := false
	for _, p := range have {
		if ours == "" || p.UUID != ours {
			if want {
				return ctxerr.New(ctx, "a profile named \""+customAgentProfileName+"\" exists that this server did not make: rename or delete it under OS settings")
			}
			return nil
		}
		if want && string(p.SyncML) == customAgentUnenrollSyncML {
			found = true
			continue
		}
		if err := customCore.ds.DeleteMDMWindowsConfigProfile(ctx, p.UUID); err != nil && !fleet.IsNotFound(err) {
			return ctxerr.Wrap(ctx, err, "delete the agent protection profile")
		}
		customCoreLogInfo(ctx, "agent protection: MDM profile removed")
	}
	if !want || found {
		return nil
	}
	created, err := customCore.ds.NewMDMWindowsConfigProfile(ctx, fleet.MDMWindowsConfigProfile{
		Name:        customAgentProfileName,
		Description: "Built in: people cannot disconnect the device from MDM in Settings.",
		SyncML:      []byte(customAgentUnenrollSyncML),
	}, nil)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "create the agent protection profile")
	}
	customCoreLogInfo(ctx, "agent protection: MDM profile created", "profile_uuid", created.ProfileUUID)
	return customSetSetting(ctx, customAgentProfileSetting, created.ProfileUUID)
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints
////////////////////////////////////////////////////////////////////////////////

func attachCustomAgentProtectionRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/agent_protection", customGetAgentProtectionEndpoint, nil)
	ue.PUT("/api/_version_/fleet/custom/agent_protection", customSetAgentProtectionEndpoint, customSetAgentProtectionRequest{})
	ue.DELETE("/api/_version_/fleet/custom/agent_protection/installer", customAgentDeleteInstallerEndpoint, nil)
	ue.GET("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/agent_protection", customGetHostAgentProtectionEndpoint, customHostAgentProtectionGetRequest{})
	ue.PUT("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/agent_protection", customSetHostAgentProtectionEndpoint, customHostAgentProtectionRequest{})
}

type customAgentProtectionResponse struct {
	Enabled bool `json:"enabled"`
	// WindowsMDM is false when Windows MDM is off on this server: nothing can be sent.
	WindowsMDM bool `json:"windows_mdm"`
	// CanStoreFiles is false when the server has no folder for installer files.
	CanStoreFiles bool                  `json:"can_store_files"`
	Installer     *customAgentInstaller `json:"installer"`
	// Watching and Reinstalling count devices whose agent is silent right now.
	Watching     int   `json:"watching"`
	Reinstalling int   `json:"reinstalling"`
	Paused       int   `json:"paused"`
	Err          error `json:"error,omitempty"`
}

func (r customAgentProtectionResponse) Error() error { return r.Err }

func customAgentProtectionOverview(ctx context.Context) customAgentProtectionResponse {
	resp := customAgentProtectionResponse{CanStoreFiles: customAppCatalog.dir != ""}
	var err error
	if resp.Enabled, err = customAgentProtectionOn(ctx); err != nil {
		return customAgentProtectionResponse{Err: err}
	}
	cfg, err := customCore.ds.AppConfig(ctx)
	if err != nil {
		return customAgentProtectionResponse{Err: ctxerr.Wrap(ctx, err, "get app config")}
	}
	resp.WindowsMDM = cfg.MDM.WindowsEnabledAndConfigured
	if resp.Installer, err = customAgentInstallerGet(ctx); err != nil {
		return customAgentProtectionResponse{Err: err}
	}
	var counts struct {
		Watching     int `db:"watching"`
		Reinstalling int `db:"reinstalling"`
		Paused       int `db:"paused"`
	}
	if err := sqlx.GetContext(ctx, customCore.db, &counts, `
SELECT COALESCE(SUM(suspect_at IS NOT NULL AND incident_at IS NULL), 0) AS watching,
  COALESCE(SUM(incident_at IS NOT NULL), 0) AS reinstalling, COALESCE(SUM(paused), 0) AS paused
FROM custom_agent_protection_hosts`); err != nil {
		return customAgentProtectionResponse{Err: ctxerr.Wrap(ctx, err, "count watched devices")}
	}
	resp.Watching, resp.Reinstalling, resp.Paused = counts.Watching, counts.Reinstalling, counts.Paused
	return resp
}

func customGetAgentProtectionEndpoint(ctx context.Context, _ interface{}, _ fleet.Service) (fleet.Errorer, error) {
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customAgentProtectionResponse{Err: err}, nil
	}
	return customAgentProtectionOverview(ctx), nil
}

type customSetAgentProtectionRequest struct {
	Enabled bool `json:"enabled"`
}

func customSetAgentProtectionEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customSetAgentProtectionRequest)
	user, err := customAgentAdmin(ctx)
	if err != nil {
		return customAgentProtectionResponse{Err: err}, nil
	}
	value := "off"
	if req.Enabled {
		value = "on"
	}
	if err := customSetSetting(ctx, customAgentProtectionSetting, value); err != nil {
		return customAgentProtectionResponse{Err: err}, nil
	}
	customCoreLogInfo(ctx, "agent protection: switched "+value, "by", user.Email)
	kind := customLogAgentProtectionOn
	if !req.Enabled {
		kind = customLogAgentProtectionOff
	}
	customLog(ctx, svc, kind, nil)
	// The profile now, not at the next minute: the page shows what is true.
	if err := customAgentProfileEnsure(ctx, req.Enabled); err != nil {
		customCoreLogError(ctx, "agent protection: the MDM profile", err)
	}
	return customAgentProtectionOverview(ctx), nil
}

// A read has no body: a request type with a JSON field would make Fleet look for one.
type customHostAgentProtectionGetRequest struct {
	ID uint `url:"id"`
}

type customHostAgentProtectionRequest struct {
	ID     uint  `url:"id"`
	Paused *bool `json:"paused"`
}

type customHostAgentProtectionResponse struct {
	// Applies is false for a device that is not a Windows device.
	Applies bool `json:"applies"`
	Enabled bool `json:"enabled"`
	Paused  bool `json:"paused"`
	// PausedBy is who paused it.
	PausedBy string `json:"paused_by,omitempty"`
	// State: "ok", "watching" (MDM checks in, the agent is silent), "reinstalling" (the
	// installer was sent) or "not_back" (sent as often as we do, and no agent).
	State       string     `json:"state"`
	Attempts    uint       `json:"attempts"`
	MDMSeenAt   *time.Time `json:"mdm_seen_at"`
	AgentSeenAt *time.Time `json:"agent_seen_at"`
	Err         error      `json:"error,omitempty"`
}

func (r customHostAgentProtectionResponse) Error() error { return r.Err }

func customHostAgentProtection(ctx context.Context, host *fleet.Host) customHostAgentProtectionResponse {
	resp := customHostAgentProtectionResponse{Applies: host.Platform == "windows", State: "ok"}
	var err error
	if resp.Enabled, err = customAgentProtectionOn(ctx); err != nil {
		return customHostAgentProtectionResponse{Err: err}
	}
	row, err := customAgentHostRowOf(ctx, host.ID)
	if err != nil {
		return customHostAgentProtectionResponse{Err: err}
	}
	resp.Paused, resp.PausedBy, resp.Attempts, resp.MDMSeenAt = row.Paused, row.PausedBy, row.Attempts, row.MDMSeenAt
	switch {
	case row.GaveUpAt != nil:
		resp.State = "not_back"
	case row.IncidentAt != nil:
		resp.State = "reinstalling"
	case row.SuspectAt != nil:
		resp.State = "watching"
	}
	var seen time.Time
	if err := sqlx.GetContext(ctx, customCore.db, &seen, `SELECT seen_time FROM host_seen_times WHERE host_id = ?`, host.ID); err == nil {
		resp.AgentSeenAt = &seen
	}
	return resp
}

func customGetHostAgentProtectionEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customHostAgentProtectionGetRequest)
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customHostAgentProtectionResponse{Err: err}, nil
	}
	host, err := customCore.ds.Host(ctx, req.ID)
	if err != nil {
		return customHostAgentProtectionResponse{Err: ctxerr.Wrap(ctx, err, "get host")}, nil
	}
	if err := customCore.authz.Authorize(ctx, host, fleet.ActionRead); err != nil {
		return customHostAgentProtectionResponse{Err: err}, nil
	}
	return customHostAgentProtection(ctx, host), nil
}

// customSetHostAgentProtectionEndpoint pauses protection for one device, for IT's own
// work on it (taking the agent off, a reinstall), and switches it on again.
func customSetHostAgentProtectionEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customHostAgentProtectionRequest)
	if _, err := customAppsAuthorize(ctx); err != nil {
		return customHostAgentProtectionResponse{Err: err}, nil
	}
	host, err := customCore.ds.Host(ctx, req.ID)
	if err != nil {
		return customHostAgentProtectionResponse{Err: ctxerr.Wrap(ctx, err, "get host")}, nil
	}
	if err := customCore.authz.Authorize(ctx, host, fleet.ActionRead); err != nil {
		return customHostAgentProtectionResponse{Err: err}, nil
	}
	if req.Paused == nil {
		return customHostAgentProtectionResponse{Err: fleet.NewInvalidArgumentError("paused", "say whether protection is paused")}, nil
	}
	if host.Platform != "windows" {
		return customHostAgentProtectionResponse{Err: &fleet.BadRequestError{Message: "Agent protection is for Windows devices."}}, nil
	}
	who := ""
	if vc, ok := viewer.FromContext(ctx); ok && vc.User != nil && *req.Paused {
		who = vc.User.Email
	}
	if _, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_agent_protection_hosts (host_id, paused, paused_by) VALUES (?, ?, ?)
ON DUPLICATE KEY UPDATE paused = VALUES(paused), paused_by = VALUES(paused_by)`, host.ID, *req.Paused, who); err != nil {
		return customHostAgentProtectionResponse{Err: ctxerr.Wrap(ctx, err, "pause agent protection")}, nil
	}
	if *req.Paused {
		// What was under way for this device stops here.
		row, err := customAgentHostRowOf(ctx, host.ID)
		if err != nil {
			return customHostAgentProtectionResponse{Err: err}, nil
		}
		if err := customAgentStandDown(ctx, row, customAgentDeviceOf(ctx, host.UUID)); err != nil {
			return customHostAgentProtectionResponse{Err: err}, nil
		}
		for _, key := range []string{customAgentOpenKey(host.ID), customAgentNotBackOpenKey(host.ID), customDeviceSilentOpenKey(host.ID)} {
			if err := customNotifyClosedBy(ctx, key, who); err != nil {
				return customHostAgentProtectionResponse{Err: err}, nil
			}
		}
	}
	kind := customLogAgentPaused
	if !*req.Paused {
		kind = customLogAgentResumed
	}
	customLogHost(ctx, svc, kind, host, nil)
	return customHostAgentProtection(ctx, host), nil
}
