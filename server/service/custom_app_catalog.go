package service

// CUSTOM: appcatalog. The App catalog: installer files IT uploads, offered to devices by
// group and platform. This file holds the catalog itself (tables, the files on disk, the
// endpoints of the admin page). Installing and the device's own page are in
// custom_app_installs.go, the signature reader in custom_app_signer.go.
//
// The files are kept in a folder on the server's disk (CUSTOM_APP_CATALOG_DIR), never in
// the database; the database has each file's name, size and SHA-256.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fleetdm/fleet/v4/pkg/file"
	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	mysql_driver "github.com/go-sql-driver/mysql"
	"github.com/gorilla/mux"
	"github.com/jmoiron/sqlx"
)

const (
	// customAppCatalogDirEnv names the folder the installer files are kept in.
	customAppCatalogDirEnv = "CUSTOM_APP_CATALOG_DIR"

	customAppKindMSI = "msi"
	customAppKindEXE = "exe"
	customAppKindPKG = "pkg"

	customAppNameMaxLen    = 100
	customAppVersionMaxLen = 50
	customAppArgsMaxLen    = 500
	customAppDescMaxLen    = 300
	// customAppMaxSize is the largest installer file that is taken.
	customAppMaxSize int64 = 4 << 30
	// An upload that was cut off leaves a file behind; it is removed after this long.
	customAppStrayUploadAge = 24 * time.Hour
	customAppUploadPrefix   = "upload-"
)

// customAppCatalog holds the folder. Empty: the catalog is not set up, and nothing can
// be uploaded or installed.
var customAppCatalog struct {
	dir string
}

// InitCustomAppCatalog is called once at startup by InitCustomCore.
func InitCustomAppCatalog(ctx context.Context) {
	dir := strings.TrimSpace(os.Getenv(customAppCatalogDirEnv))
	if dir == "" {
		customCoreLogInfo(ctx, "app catalog: "+customAppCatalogDirEnv+" is not set, the catalog is off")
		return
	}
	if err := customAppCatalogUseDir(dir); err != nil {
		customCoreLogError(ctx, "app catalog: the folder cannot be used, the catalog is off", err, "dir", dir)
		return
	}
	customCoreLogInfo(ctx, "app catalog: installer files are kept in "+dir)
}

// customAppCatalogUseDir checks that files can be written to the folder, and takes it.
func customAppCatalogUseDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return err
	}
	probe, err := os.CreateTemp(abs, customAppUploadPrefix+"probe-*")
	if err != nil {
		return err
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	customAppCatalog.dir = abs
	return nil
}

var customAppCatalogTables = []string{`
CREATE TABLE IF NOT EXISTS custom_apps (
  id                INT UNSIGNED NOT NULL AUTO_INCREMENT,
  name              VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
  platform          VARCHAR(16) COLLATE utf8mb4_unicode_ci NOT NULL,
  kind              VARCHAR(8) COLLATE utf8mb4_unicode_ci NOT NULL,
  version           VARCHAR(50) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  file_name         VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  stored_name       VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
  size              BIGINT UNSIGNED NOT NULL,
  sha256            CHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  install_args      VARCHAR(500) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  signer            VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  signer_thumbprint VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  inventory_name    VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  bundle_id         VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  all_groups        TINYINT(1) NOT NULL DEFAULT 1,
  uploaded_by       VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  uploaded_at       TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  source_url        VARCHAR(1000) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  url_signer        VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  url_signer_id     VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  link_checked_at   TIMESTAMP(6) NULL,
  link_problem      VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  link_problem_at   TIMESTAMP(6) NULL,
  created_at        TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  package_name      VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  package_version   VARCHAR(50) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  remove_old        TINYINT(1) NOT NULL DEFAULT 0,
  software_title_id     INT UNSIGNED NOT NULL DEFAULT 0,
  software_title_manual TINYINT(1) NOT NULL DEFAULT 0,
  file_version          VARCHAR(50) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  link_version          VARCHAR(50) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  link_etag             VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  link_last_modified    VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  link_recheck_at       TIMESTAMP(6) NULL,
  link_check_problem    VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  fleet_updates         TINYINT(1) NOT NULL DEFAULT 0,
  required              TINYINT(1) NOT NULL DEFAULT 0,
  required_tries_from   TIMESTAMP(6) NULL,
  hidden                TINYINT(1) NOT NULL DEFAULT 0,
  description           VARCHAR(500) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  PRIMARY KEY (id),
  UNIQUE KEY idx_custom_apps_name (name, platform)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_app_groups (
  app_id   INT UNSIGNED NOT NULL,
  group_id INT UNSIGNED NOT NULL,
  PRIMARY KEY (app_id, group_id),
  KEY idx_custom_app_groups_group (group_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_app_installs (
  id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  app_id       INT UNSIGNED NOT NULL,
  app_name     VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  app_version  VARCHAR(50) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  sha256       CHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  host_id      INT UNSIGNED NOT NULL,
  status       VARCHAR(16) COLLATE utf8mb4_unicode_ci NOT NULL,
  reason       VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  source       VARCHAR(16) COLLATE utf8mb4_unicode_ci NOT NULL,
  requested_by VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  run_id       BIGINT UNSIGNED NULL,
  pending_key  VARCHAR(64) COLLATE utf8mb4_unicode_ci NULL,
  created_at   TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  finished_at  TIMESTAMP(6) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY idx_custom_app_installs_pending (pending_key),
  KEY idx_custom_app_installs_host (host_id, app_id, id),
  KEY idx_custom_app_installs_run (run_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

// customAppAddedColumns came after the table first went out to a server (custom14).
var customAppAddedColumns = []customColumn{
	{"custom_apps", "package_name", "VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT ''"},
	{"custom_apps", "package_version", "VARCHAR(50) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT ''"},
	{"custom_apps", "remove_old", "TINYINT(1) NOT NULL DEFAULT 0"},
	{"custom_apps", "software_title_id", "INT UNSIGNED NOT NULL DEFAULT 0"},
	{"custom_apps", "software_title_manual", "TINYINT(1) NOT NULL DEFAULT 0"},
	{"custom_apps", "file_version", "VARCHAR(50) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT ''"},
	{"custom_apps", "link_version", "VARCHAR(50) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT ''"},
	{"custom_apps", "link_etag", "VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT ''"},
	{"custom_apps", "link_last_modified", "VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT ''"},
	{"custom_apps", "link_recheck_at", "TIMESTAMP(6) NULL"},
	{"custom_apps", "link_check_problem", "VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT ''"},
	{"custom_apps", "fleet_updates", "TINYINT(1) NOT NULL DEFAULT 0"},
	{"custom_apps", "description", "VARCHAR(500) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT ''"},
	{"custom_apps", "required", "TINYINT(1) NOT NULL DEFAULT 0"},
	{"custom_apps", "required_tries_from", "TIMESTAMP(6) NULL"},
	{"custom_apps", "hidden", "TINYINT(1) NOT NULL DEFAULT 0"},
	{"custom_app_installs", "seen_at", "TIMESTAMP(6) NULL"}, // when the device first reported the app after it
	{"custom_app_installs", "target_version", "VARCHAR(50) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT ''"},
}

// customApp is one app of the catalog.
type customApp struct {
	ID          uint      `json:"id" db:"id"`
	Name        string    `json:"name" db:"name"`
	Platform    string    `json:"platform" db:"platform"`
	Kind        string    `json:"kind" db:"kind"`
	Version     string    `json:"version" db:"version"`
	FileName    string    `json:"file_name" db:"file_name"`
	StoredName  string    `json:"-" db:"stored_name"`
	Size        uint64    `json:"size" db:"size"`
	SHA256      string    `json:"sha256" db:"sha256"`
	InstallArgs string    `json:"install_args" db:"install_args"`
	Signer      string    `json:"signer" db:"signer"`
	Thumbprint  string    `json:"-" db:"signer_thumbprint"`
	Inventory   string    `json:"-" db:"inventory_name"`
	BundleID    string    `json:"-" db:"bundle_id"`
	AllGroups   bool      `json:"all_groups" db:"all_groups"`
	UploadedBy  string    `json:"uploaded_by" db:"uploaded_by"`
	UploadedAt  time.Time `json:"uploaded_at" db:"uploaded_at"`
	// SourceURL is where devices download the installer from first (the vendor's link);
	// the file kept on the Fleet server, if there is one, is used when that fails.
	SourceURL string `json:"url" db:"source_url"`
	// URLSigner is who signed what the link gave when it was checked: what it gives a
	// device must be signed by the same name.
	URLSigner string `json:"url_signer" db:"url_signer"`
	// URLSignerID is the SHA-256 of that signer's whole certificate subject: what a
	// Windows device compares (a name alone could be had by somebody else).
	URLSignerID   string     `json:"-" db:"url_signer_id"`
	LinkCheckedAt *time.Time `json:"link_checked_at,omitempty" db:"link_checked_at"`
	// LinkProblem is the keyword of why the link last failed on a device, if it did
	// since it was checked; LinkProblemWords is that for people.
	LinkProblem      string     `json:"-" db:"link_problem"`
	LinkProblemAt    *time.Time `json:"link_problem_at,omitempty" db:"link_problem_at"`
	LinkProblemWords string     `json:"link_problem,omitempty" db:"-"`
	// PackageName is an .msix package's own name, by which a device tells whether the same
	// or a newer version is there already.
	PackageName string `json:"-" db:"package_name"`
	// PackageVersion is the version the package itself gives (of the file, or of what the
	// link gave when it was checked): never what IT typed as the version to show.
	PackageVersion string `json:"-" db:"package_version"`
	// RemoveOld (.msix only): older versions of the package are taken off the device, for
	// every user, before the new one is installed.
	RemoveOld bool `json:"remove_old" db:"remove_old"`
	// Description says what the app is for, to the people who may install it.
	Description string `json:"description" db:"description"`
	customAppVersionFields
	// HasFile says whether an installer file is kept on the Fleet server for the app.
	HasFile bool `json:"has_file" db:"-"`
	// GroupIDs are the groups the app is offered to when AllGroups is off, with
	// customNoGroupID for the devices in no group.
	GroupIDs []uint `json:"group_ids" db:"-"`
}

const customAppColumns = `id, name, platform, kind, version, file_name, stored_name, size, sha256, install_args,
  signer, signer_thumbprint, inventory_name, bundle_id, all_groups, uploaded_by, uploaded_at,
  source_url, url_signer, url_signer_id, link_checked_at, link_problem, link_problem_at, package_name, package_version, remove_old,
  software_title_id, software_title_manual, file_version, link_version, link_etag, link_last_modified, link_recheck_at, link_check_problem, fleet_updates, required, required_tries_from, hidden, description`

func customAppPlatformOfKind(kind string) string {
	if kind == customAppKindPKG {
		return "darwin"
	}
	return "windows"
}

// customAppSniffKind tells the kind of installer from the file's first bytes; the name
// it was uploaded under is not trusted.
func customAppSniffKind(head []byte) string {
	switch {
	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		return customAppKindEXE
	case len(head) >= 8 && string(head[:8]) == "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1":
		return customAppKindMSI
	case len(head) >= 4 && string(head[:4]) == "xar!":
		return customAppKindPKG
	}
	return ""
}

// customAppTextProblem says what is wrong with a line of text IT typed, or "".
func customAppTextProblem(text string, maxRunes int) string {
	if utf8.RuneCountInString(text) > maxRunes {
		return fmt.Sprintf("must be %d characters or fewer", maxRunes)
	}
	for _, r := range text {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "must not contain line breaks or invisible characters"
		}
	}
	return ""
}

// customAppStoredNameRE is the form of the names we give installer files in the folder.
var customAppStoredNameRE = regexp.MustCompile(`^[0-9a-f]{32}\.(msi|exe|msix|pkg)$`)

func customAppPath(storedName string) string {
	return filepath.Join(customAppCatalog.dir, storedName)
}

type customAppNotFound struct{}

func (customAppNotFound) Error() string       { return "This app is not in the catalog (any more)." }
func (customAppNotFound) IsNotFound() bool    { return true }
func (customAppNotFound) IsClientError() bool { return true }

var errCustomAppCatalogOff = &fleet.BadRequestError{
	Message: "The App catalog has no folder for its files yet: set " + customAppCatalogDirEnv + " on the Fleet server.",
}

func customAppByID(ctx context.Context, id uint) (*customApp, error) {
	var app customApp
	err := sqlx.GetContext(ctx, customCore.db, &app, `SELECT `+customAppColumns+` FROM custom_apps WHERE id = ?`, id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, customAppNotFound{}
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select app")
	}
	if err := customAppsLoadGroups(ctx, []*customApp{&app}); err != nil {
		return nil, err
	}
	return &app, nil
}

func customAppsLoadGroups(ctx context.Context, apps []*customApp) error {
	var rows []struct {
		AppID   uint `db:"app_id"`
		GroupID uint `db:"group_id"`
	}
	// Only groups that still exist: a deleted group is not offered anything.
	err := sqlx.SelectContext(ctx, customCore.db, &rows, `
SELECT ag.app_id, ag.group_id FROM custom_app_groups ag LEFT JOIN custom_groups g ON g.id = ag.group_id
WHERE g.id IS NOT NULL OR ag.group_id = ? ORDER BY g.name`, customNoGroupID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select app groups")
	}
	byApp := map[uint][]uint{}
	for _, r := range rows {
		byApp[r.AppID] = append(byApp[r.AppID], r.GroupID)
	}
	for _, app := range apps {
		if app.GroupIDs = byApp[app.ID]; app.GroupIDs == nil {
			app.GroupIDs = []uint{}
		}
		app.HasFile = app.StoredName != ""
		app.fillVersion(ctx)
		if app.LinkProblem != "" {
			app.LinkProblemWords = customAppReasonWords(app.LinkProblem, nil)
		}
	}
	return nil
}

func customAppsList(ctx context.Context) ([]*customApp, error) {
	apps := []*customApp{}
	if err := sqlx.SelectContext(ctx, customCore.db, &apps,
		`SELECT `+customAppColumns+` FROM custom_apps ORDER BY name, platform`); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select apps")
	}
	return apps, customAppsLoadGroups(ctx, apps)
}

// customAppsOnlyForGroup names the apps that are offered to this group and to nobody else.
func customAppsOnlyForGroup(ctx context.Context, groupID uint) ([]string, error) {
	if !customCoreReady.Load() {
		return nil, nil // the App catalog did not start: there are no apps to look at
	}
	apps, err := customAppsList(ctx)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, app := range apps {
		if !app.AllGroups && len(app.GroupIDs) == 1 && app.GroupIDs[0] == groupID {
			names = append(names, app.Name)
		}
	}
	return names, nil
}

// offeredTo says whether the app is on the list of a device of that platform in that group
// (customNoGroupID: in no group).
func (a *customApp) offeredTo(platform string, groupID uint) bool {
	if a.Platform != platform {
		return false
	}
	return a.AllGroups || slices.Contains(a.GroupIDs, groupID)
}

// canBeInstalled says whether there is anything to install the app from.
func (a *customApp) canBeInstalled() bool {
	return a.SourceURL != "" || (a.StoredName != "" && customAppCatalog.dir != "")
}

// customAppsAuthorize lets through who may manage the catalog: whoever may both upload
// scripts and run them on devices, which is what an installer amounts to (global admins
// and maintainers).
func customAppsAuthorize(ctx context.Context) (*fleet.User, error) {
	if err := customCoreAuthorize(ctx, &fleet.Script{}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	if err := customCore.authz.Authorize(ctx, &fleet.HostScriptResult{}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	vc, ok := viewer.FromContext(ctx)
	if !ok || vc.User == nil {
		return nil, fleet.ErrNoContext
	}
	return vc.User, nil
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints of the admin page
////////////////////////////////////////////////////////////////////////////////

func attachCustomAppCatalogRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/apps", customListAppsEndpoint, nil)
	ue.DELETE("/api/_version_/fleet/custom/apps/{id:[0-9]+}", customDeleteAppEndpoint, customAppRequest{})
	ue.DELETE("/api/_version_/fleet/custom/apps/{id:[0-9]+}/file", customDeleteAppFileEndpoint, customAppRequest{})
	ue.POST("/api/_version_/fleet/custom/apps/{id:[0-9]+}/install", customInstallAppEndpoint, customInstallAppRequest{})
	ue.GET("/api/_version_/fleet/custom/apps/{id:[0-9]+}/devices", customAppDevicesEndpoint, customAppRequest{})
	ue.GET("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/apps", customHostAppsEndpoint, customAppRequest{})
}

// attachCustomUploadRoutes gets an endpointer without Fleet's limit on the size of a
// request and with Fleet's own check, before the file is read, that the sender is signed
// in and may upload at all (as for Fleet's software packages).
// customUploadPreAuth is Fleet's check of the login before an upload's body is read, and
// then takes the server's time limit for writing the answer off this request: a large
// file takes longer to arrive than that limit, and the answer would be cut.
func customUploadPreAuth(svc fleet.Service, logger *slog.Logger) func(http.Handler) http.Handler {
	inner := uploadPreAuth(svc, logger)
	return func(next http.Handler) http.Handler {
		return inner(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
			next.ServeHTTP(w, r)
		}))
	}
}

const (
	customAppCatalogMutexName = "custom_app_catalog"
	customAppCatalogMutexWait = 60 * time.Second
)

// customAppCatalogMutex lets one change to the catalog through at a time (edit, replace
// file, remove), so that none of them writes back what it read before another one's
// change. It is MySQL's lock, so it also holds between two servers.
func customAppCatalogMutex(ctx context.Context) (func(), error) {
	return customAppMutex(ctx, customAppCatalogMutexName, "The app catalog is being changed right now. Try again in a moment.")
}

// customAppMutex takes MySQL's lock of that name, and returns what gives it back.
func customAppMutex(ctx context.Context, name, busy string) (func(), error) {
	conn, err := customCore.db.Conn(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get a connection for the app catalog")
	}
	var got sql.NullInt64
	err = conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, ?)`, name, int(customAppCatalogMutexWait.Seconds())).Scan(&got)
	if err != nil || got.Int64 != 1 {
		_ = conn.Close()
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "wait for another change to the app catalog")
		}
		return nil, &fleet.ConflictError{Message: busy}
	}
	return func() {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT RELEASE_LOCK(?)`, name)
		_ = conn.Close()
	}, nil
}

func attachCustomUploadRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.POST("/api/_version_/fleet/custom/apps", customUploadAppEndpoint, customUploadAppRequest{})
	ue.POST("/api/_version_/fleet/custom/apps/{id:[0-9]+}/file", customUploadAppEndpoint, customUploadAppRequest{})
	// These two may check a download link, which takes as long as the download.
	ue.POST("/api/_version_/fleet/custom/apps/link", customAddLinkAppEndpoint, customAddLinkAppRequest{})
	ue.PATCH("/api/_version_/fleet/custom/apps/{id:[0-9]+}", customEditAppEndpoint, customEditAppRequest{})
	ue.POST("/api/_version_/fleet/custom/apps/{id:[0-9]+}/check_link", customAppCheckLinkNowEndpoint, customAppRequest{})
	ue.POST("/api/_version_/fleet/custom/agent_protection/installer", customAgentUploadInstallerEndpoint, customAgentInstallerUpload{})
}

type customAppGroup struct {
	ID   uint   `json:"id" db:"id"`
	Name string `json:"name" db:"name"`
}

type customListAppsResponse struct {
	Apps   []*customApp     `json:"apps"`
	Groups []customAppGroup `json:"groups"`
	// Ready is false while the server has no folder for the files.
	Ready   bool   `json:"ready"`
	Setting string `json:"setting"`
	MaxSize int64  `json:"max_size"`
	Err     error  `json:"error,omitempty"`
}

func (r customListAppsResponse) Error() error { return r.Err }

func customListAppsEndpoint(ctx context.Context, _ interface{}, _ fleet.Service) (fleet.Errorer, error) {
	if _, err := customAppsAuthorize(ctx); err != nil {
		return customListAppsResponse{Err: err}, nil
	}
	apps, err := customAppsList(ctx)
	if err != nil {
		return customListAppsResponse{Err: err}, nil
	}
	if err := customAppsFillCounts(ctx, apps); err != nil {
		return customListAppsResponse{Err: err}, nil
	}
	groups := []customAppGroup{}
	if err := sqlx.SelectContext(ctx, customCore.db, &groups, `SELECT id, name FROM custom_groups ORDER BY name`); err != nil {
		return customListAppsResponse{Err: ctxerr.Wrap(ctx, err, "select groups")}, nil
	}
	return customListAppsResponse{
		Apps: apps, Groups: groups, Ready: customAppCatalog.dir != "", Setting: customAppCatalogDirEnv, MaxSize: customAppMaxSize,
	}, nil
}

type customAppRequest struct {
	ID uint `url:"id"`
}

type customAppResponse struct {
	App *customApp `json:"app,omitempty"`
	Err error      `json:"error,omitempty"`
}

func (r customAppResponse) Error() error { return r.Err }

// customAppSettings is what IT can set on an app besides its file.
type customAppSettings struct {
	Name        *string `json:"name"`
	Version     *string `json:"version"`
	InstallArgs *string `json:"install_args"`
	AllGroups   *bool   `json:"all_groups"`
	GroupIDs    *[]uint `json:"group_ids"`
	// URL is the vendor's download link; "" takes it off an app that has a file.
	URL *string `json:"url"`
	// RemoveOld: see customApp. Only an .msix can have it.
	RemoveOld *bool `json:"remove_old"`
	// SoftwareTitleID: the entry of Fleet's software list the app points to; 0 = found by name again.
	SoftwareTitleID *uint `json:"software_title_id"`
	// FleetUpdates: Fleet installs the current version on devices that have an older one.
	FleetUpdates *bool `json:"fleet_updates"`
	// Required: Fleet installs the app on every device it is offered to that lacks it.
	Required *bool `json:"required"`
	// Hidden: see customAppVersionFields.
	Hidden *bool `json:"hidden"`
	// Description: what the app is for, shown on the device. Kept as one line.
	Description *string `json:"description"`
}

// apply checks the settings and puts them on the app.
func (s customAppSettings) apply(ctx context.Context, app *customApp) error {
	invalid := &fleet.InvalidArgumentError{}
	if s.Name != nil {
		app.Name = strings.TrimSpace(*s.Name)
	}
	if s.Version != nil {
		app.Version = strings.TrimSpace(*s.Version)
	}
	if s.InstallArgs != nil {
		app.InstallArgs = strings.TrimSpace(*s.InstallArgs)
	}
	if s.AllGroups != nil {
		app.AllGroups = *s.AllGroups
	}
	if s.RemoveOld != nil {
		app.RemoveOld = *s.RemoveOld
	}
	if s.FleetUpdates != nil {
		app.FleetUpdates = *s.FleetUpdates
	}
	if s.Required != nil {
		app.Required = *s.Required
	}
	if s.Hidden != nil {
		app.Hidden = *s.Hidden
	}
	now := time.Now()
	app.RequiredTriesFrom = &now
	if s.SoftwareTitleID != nil {
		if err := app.pointTo(ctx, *s.SoftwareTitleID); err != nil {
			return err
		}
	}
	if app.Kind != customAppKindMSIX {
		app.RemoveOld = false
	}
	if s.GroupIDs != nil {
		app.GroupIDs = slices.Compact(slices.Sorted(slices.Values(*s.GroupIDs)))
	}
	if s.Description != nil {
		app.Description = strings.Join(strings.Fields(*s.Description), " ")
	}
	if problem := customAppTextProblem(app.Description, customAppDescMaxLen); problem != "" {
		invalid.Append("description", "The description "+problem)
	}
	if app.Name == "" {
		invalid.Append("name", "Enter the app's name")
	} else if problem := customAppTextProblem(app.Name, customAppNameMaxLen); problem != "" {
		invalid.Append("name", "The name "+problem)
	}
	if problem := customAppTextProblem(app.Version, customAppVersionMaxLen); problem != "" {
		invalid.Append("version", "The version "+problem)
	}
	if problem := customAppTextProblem(app.InstallArgs, customAppArgsMaxLen); problem != "" {
		invalid.Append("install_args", "The install options "+problem)
	}
	switch {
	case app.Kind == customAppKindEXE && app.InstallArgs == "":
		invalid.Append("install_args", "Enter the options that make this .exe install without asking anything (for example /S)")
	case app.Kind == customAppKindMSIX && app.InstallArgs != "":
		invalid.Append("install_args", "An .msix takes no install options")
	case app.Kind == customAppKindPKG && app.InstallArgs != "":
		invalid.Append("install_args", "A .pkg takes no install options")
	}
	if groupIDs := slices.DeleteFunc(slices.Clone(app.GroupIDs), func(id uint) bool { return id == customNoGroupID }); len(groupIDs) > 0 {
		var known []uint
		query, args, err := sqlx.In(`SELECT id FROM custom_groups WHERE id IN (?)`, groupIDs)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "build groups query")
		}
		if err := sqlx.SelectContext(ctx, customCore.db, &known, query, args...); err != nil {
			return ctxerr.Wrap(ctx, err, "select groups")
		}
		if len(known) != len(groupIDs) {
			invalid.Append("group_ids", "One of the groups no longer exists")
		}
	}
	if !app.AllGroups && len(app.GroupIDs) == 0 {
		invalid.Append("group_ids", "Pick at least one group, or offer the app to every device")
	}
	if invalid.HasErrors() {
		return invalid
	}
	return nil
}

// customAppSave writes the app's row and its groups. A new app has ID 0.
func customAppSave(ctx context.Context, app *customApp) error {
	tx, err := customCore.db.BeginTxx(ctx, nil)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "begin")
	}
	defer func() { _ = tx.Rollback() }()
	if app.ID == 0 {
		res, err := tx.ExecContext(ctx, `
INSERT INTO custom_apps (name, platform, kind, version, file_name, stored_name, size, sha256, install_args,
  signer, signer_thumbprint, inventory_name, bundle_id, all_groups, uploaded_by, uploaded_at,
  source_url, url_signer, url_signer_id, link_checked_at, link_problem, link_problem_at, package_name, package_version, remove_old, description)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(6), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			app.Name, app.Platform, app.Kind, app.Version, app.FileName, app.StoredName, app.Size, app.SHA256, app.InstallArgs,
			app.Signer, app.Thumbprint, app.Inventory, app.BundleID, app.AllGroups, app.UploadedBy,
			app.SourceURL, app.URLSigner, app.URLSignerID, app.LinkCheckedAt, app.LinkProblem, app.LinkProblemAt,
			app.PackageName, app.PackageVersion, app.RemoveOld, app.Description)
		if err != nil {
			return customAppSaveError(ctx, err)
		}
		id, _ := res.LastInsertId()
		app.ID = uint(id) //nolint:gosec // auto-increment id
	} else {
		_, err := tx.ExecContext(ctx, `
UPDATE custom_apps SET name = ?, kind = ?, version = ?, file_name = ?, stored_name = ?, size = ?, sha256 = ?, install_args = ?,
  signer = ?, signer_thumbprint = ?, inventory_name = ?, bundle_id = ?, all_groups = ?, uploaded_by = ?, uploaded_at = ?,
  source_url = ?, url_signer = ?, url_signer_id = ?, link_checked_at = ?, link_problem = ?, link_problem_at = ?,
  package_name = ?, package_version = ?, remove_old = ?, description = ?
WHERE id = ?`,
			app.Name, app.Kind, app.Version, app.FileName, app.StoredName, app.Size, app.SHA256, app.InstallArgs,
			app.Signer, app.Thumbprint, app.Inventory, app.BundleID, app.AllGroups, app.UploadedBy, app.UploadedAt,
			app.SourceURL, app.URLSigner, app.URLSignerID, app.LinkCheckedAt, app.LinkProblem, app.LinkProblemAt,
			app.PackageName, app.PackageVersion, app.RemoveOld, app.Description, app.ID)
		if err != nil {
			return customAppSaveError(ctx, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM custom_app_groups WHERE app_id = ?`, app.ID); err != nil {
		return ctxerr.Wrap(ctx, err, "clear app groups")
	}
	for _, groupID := range app.GroupIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO custom_app_groups (app_id, group_id) VALUES (?, ?)`, app.ID, groupID); err != nil {
			return ctxerr.Wrap(ctx, err, "insert app group")
		}
	}
	if err := customAppSaveVersionFields(ctx, tx, app); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return ctxerr.Wrap(ctx, err, "commit app")
	}
	app.fillVersion(ctx)
	// What IT changed (required, the groups) is acted on at the next minute's pass.
	customAppVersionsLast.Store(0)
	return nil
}

func customAppSaveError(ctx context.Context, err error) error {
	var mysqlErr *mysql_driver.MySQLError
	if errors.As(err, &mysqlErr) && mysqlErr.Number == 1062 {
		return &fleet.ConflictError{Message: "The catalog already has an app of that name for this platform. To put a newer file in its place, use \"Replace file\" on that app."}
	}
	return ctxerr.Wrap(ctx, err, "save app")
}

type customEditAppRequest struct {
	ID uint `url:"id"`
	customAppSettings
}

func customEditAppEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customEditAppRequest)
	user, err := customAppsAuthorize(ctx)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	// A new link is checked first: that takes as long as the download, and nobody else's
	// change should wait for it.
	var link *string
	var info *customAppLinkInfo
	if req.URL != nil {
		typed := strings.TrimSpace(*req.URL)
		before, err := customAppByID(ctx, req.ID)
		if err != nil {
			return customAppResponse{Err: err}, nil
		}
		if typed != before.SourceURL {
			link = &typed
			if typed != "" {
				if info, err = customAppCheckLink(ctx, typed); err != nil {
					return customAppResponse{Err: err}, nil
				}
			}
		}
	}
	unlock, err := customAppCatalogMutex(ctx)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	defer unlock()
	app, err := customAppByID(ctx, req.ID)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	before := *app
	switch {
	case link == nil:
	case *link == "" && app.StoredName == "":
		return customAppResponse{Err: fleet.NewInvalidArgumentError("url",
			"This app has no file on the Fleet server: without its link it could not be installed. Upload a file first, or remove the app")}, nil
	case *link == "":
		app.dropLink()
	default:
		if err := app.useLink(*link, info); err != nil {
			return customAppResponse{Err: err}, nil
		}
	}
	if err := req.customAppSettings.apply(ctx, app); err != nil {
		return customAppResponse{Err: err}, nil
	}
	ctx = context.WithoutCancel(ctx)
	if err := customAppSave(ctx, app); err != nil {
		return customAppResponse{Err: err}, nil
	}
	if link != nil {
		// Installs that have not started name the link as it was.
		if err := customAppInstallsCallOff(ctx, app.ID); err != nil {
			customCoreLogError(ctx, "app catalog: call off installs of a changed link", err, "app_id", app.ID)
		}
	}
	customCoreLogInfo(ctx, "app catalog: app changed", "app_id", app.ID, "name", app.Name, "user_email", user.Email)
	if changed := customLogAppChanges(&before, app); len(changed) > 0 {
		customLog(ctx, svc, customLogAppEdited, customLogDetails{"app_id": app.ID, "app_name": app.Name, "platform": app.Platform, "changed": changed})
	}
	return customAppResponse{App: app}, nil
}

func customDeleteAppEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customAppRequest)
	user, err := customAppsAuthorize(ctx)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	unlock, err := customAppCatalogMutex(ctx)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	defer unlock()
	app, err := customAppByID(ctx, req.ID)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	// What follows must not stop half-way because the browser went away.
	ctx = context.WithoutCancel(ctx)
	// Installs that have not started are called off: their file is about to go.
	if err := customAppInstallsCallOff(ctx, app.ID); err != nil {
		return customAppResponse{Err: err}, nil
	}
	if _, err := customCore.db.ExecContext(ctx, `DELETE FROM custom_apps WHERE id = ?`, app.ID); err != nil {
		return customAppResponse{Err: ctxerr.Wrap(ctx, err, "delete app")}, nil
	}
	if _, err := customCore.db.ExecContext(ctx, `DELETE FROM custom_app_groups WHERE app_id = ?`, app.ID); err != nil {
		customCoreLogError(ctx, "app catalog: delete the app's groups", err, "app_id", app.ID)
	}
	customAppRemoveFile(ctx, app.StoredName)
	customCoreLogInfo(ctx, "app catalog: app deleted", "app_id", app.ID, "name", app.Name, "user_email", user.Email)
	customLog(ctx, svc, customLogAppDeleted, customLogDetails{"app_name": app.Name, "platform": app.Platform})
	return customAppResponse{}, nil
}

func customAppRemoveFile(ctx context.Context, storedName string) {
	if customAppCatalog.dir == "" || storedName == "" {
		return
	}
	if err := os.Remove(customAppPath(storedName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		customCoreLogError(ctx, "app catalog: remove installer file", err, "file", storedName)
	}
}

////////////////////////////////////////////////////////////////////////////////
// Upload
////////////////////////////////////////////////////////////////////////////////

// customUploadAppRequest is a multipart form: the file ("file") and the settings as one
// JSON field ("settings"). The file is written straight into the catalog's folder under a
// temporary name while it is read, so that an installer of some gigabytes never sits in
// memory or in the container's own temp folder.
type customUploadAppRequest struct {
	ID            uint
	Settings      customAppSettings
	AllowUnsigned bool
	FileName      string
	TempPath      string
	Size          int64
	SHA256        string
	Head          []byte
	// Problem is what was wrong with the upload, told once the sender's rights are known.
	Problem error
}

func (customUploadAppRequest) DecodeRequest(ctx context.Context, r *http.Request) (any, error) {
	req := &customUploadAppRequest{}
	if raw := mux.Vars(r)["id"]; raw != "" {
		id, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return nil, &fleet.BadRequestError{Message: "invalid app id"}
		}
		req.ID = uint(id)
	}
	if customAppCatalog.dir == "" {
		req.Problem = errCustomAppCatalogOff
		return req, nil
	}
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, &fleet.BadRequestError{Message: "The upload must be a form with a file.", InternalErr: err}
	}
	fail := func(err error) (any, error) {
		req.discard()
		return nil, err
	}
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fail(&fleet.BadRequestError{Message: "The upload was cut off.", InternalErr: err})
		}
		switch part.FormName() {
		case "settings":
			raw, err := io.ReadAll(io.LimitReader(part, 64<<10))
			if err != nil {
				return fail(&fleet.BadRequestError{Message: "The upload was cut off.", InternalErr: err})
			}
			var settings struct {
				customAppSettings
				AllowUnsigned bool `json:"allow_unsigned"`
			}
			if err := json.Unmarshal(raw, &settings); err != nil {
				return fail(&fleet.BadRequestError{Message: "The app's settings could not be read.", InternalErr: err})
			}
			req.Settings, req.AllowUnsigned = settings.customAppSettings, settings.AllowUnsigned
		case "file":
			if req.TempPath != "" {
				return fail(&fleet.BadRequestError{Message: "Upload one file at a time."})
			}
			req.FileName = filepath.Base(strings.ReplaceAll(part.FileName(), `\`, "/"))
			if err := req.receive(part); err != nil {
				return fail(err)
			}
		}
	}
	if req.TempPath == "" {
		return nil, &fleet.BadRequestError{Message: "Choose an installer file."}
	}
	return req, nil
}

// receive writes the file to the catalog's folder and works out its SHA-256 on the way.
func (r *customUploadAppRequest) receive(from io.Reader) error {
	tmp, err := os.CreateTemp(customAppCatalog.dir, customAppUploadPrefix+"*")
	if err != nil {
		return err
	}
	r.TempPath = tmp.Name()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(from, customAppMaxSize+1))
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	switch {
	case err != nil:
		return &fleet.BadRequestError{Message: "The file could not be stored on the server (cut off, or the disk is full).", InternalErr: err}
	case n > customAppMaxSize:
		return &fleet.BadRequestError{Message: fmt.Sprintf("The file is larger than %d GB.", customAppMaxSize>>30)}
	case n == 0:
		return &fleet.BadRequestError{Message: "The file is empty."}
	}
	r.Size, r.SHA256 = n, hex.EncodeToString(hash.Sum(nil))
	f, err := os.Open(r.TempPath)
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, 8)
	got, _ := io.ReadFull(f, head)
	r.Head = head[:got]
	return nil
}

func (r *customUploadAppRequest) discard() {
	if r.TempPath != "" {
		_ = os.Remove(r.TempPath)
		r.TempPath = ""
	}
}

// customUploadAppEndpoint adds an app, or (with an ID) puts a new file in an app's place.
func customUploadAppEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customUploadAppRequest)
	kept := false
	defer func() {
		if !kept {
			req.discard()
		}
	}()
	fail := func(err error) (fleet.Errorer, error) { return customAppResponse{Err: err}, nil }
	user, err := customAppsAuthorize(ctx)
	if err != nil {
		return fail(err)
	}
	if req.Problem != nil {
		return fail(req.Problem)
	}
	kind := customAppKindOfFile(req.TempPath, req.Head)
	if kind == "" {
		return fail(fleet.NewInvalidArgumentError("file", "Choose a .msi, .exe or .msix installer (Windows) or a .pkg installer (Mac)"))
	}

	// A download link sent along with the file is checked before anything is changed.
	link := ""
	var info *customAppLinkInfo
	if req.ID == 0 && req.Settings.URL != nil {
		if link = strings.TrimSpace(*req.Settings.URL); link != "" {
			if info, err = customAppCheckLink(ctx, link); err != nil {
				return fail(err)
			}
			if info.Kind != kind {
				return fail(fleet.NewInvalidArgumentError("url", fmt.Sprintf(
					"The link gives a .%s installer and the file is a .%s. Both must be the same kind", info.Kind, kind)))
			}
		}
	}
	unlock, err := customAppCatalogMutex(ctx)
	if err != nil {
		return fail(err)
	}
	defer unlock()
	app := &customApp{AllGroups: true, GroupIDs: []uint{}}
	var oldStored string
	if req.ID != 0 {
		if app, err = customAppByID(ctx, req.ID); err != nil {
			return fail(err)
		}
		if customAppPlatformOfKind(kind) != app.Platform {
			return fail(fleet.NewInvalidArgumentError("file", "This installer is for another platform than the app it should replace"))
		}
		if app.SourceURL != "" && kind != app.Kind {
			return fail(fleet.NewInvalidArgumentError("file", fmt.Sprintf(
				"The app's download link gives a .%s installer and this file is a .%s. Both must be the same kind", app.Kind, kind)))
		}
		oldStored = app.StoredName
		// The old file's options do not carry over to another kind of installer.
		if kind != app.Kind && req.Settings.InstallArgs == nil {
			app.InstallArgs = ""
		}
	}
	app.Kind, app.Platform = kind, customAppPlatformOfKind(kind)
	app.FileName = customCleanText(req.FileName, 255)
	if app.FileName == "" || app.FileName == "." {
		app.FileName = "installer." + kind
	}
	app.Size, app.SHA256 = uint64(req.Size), req.SHA256 //nolint:gosec // a file's size

	// What the file says about itself: name, version, and what the device's software list
	// will call it. Best effort; an installer that says nothing is still an installer.
	app.Inventory, app.BundleID = "", ""
	var readName, readVersion string
	if tfr, err := fleet.NewKeepFileReader(req.TempPath); err == nil {
		if meta, err := file.ExtractInstallerMetadata(tfr); err == nil && meta != nil {
			readName, readVersion = customCleanText(meta.Name, customAppNameMaxLen), customCleanText(meta.Version, customAppVersionMaxLen)
			app.Inventory, app.BundleID = customCleanText(meta.Name, 255), customCleanText(meta.BundleIdentifier, 255)
		}
		_ = tfr.Close()
	}
	app.FileVersion = readVersion
	app.PackageName, app.PackageVersion = "", ""
	if kind == customAppKindMSIX {
		if pkg, err := customReadMSIX(req.TempPath); err == nil {
			readName, readVersion = customCleanText(pkg.DisplayName, customAppNameMaxLen), pkg.Version
			app.Inventory, app.PackageName, app.PackageVersion = customCleanText(pkg.DisplayName, 255), pkg.Name, pkg.Version
			app.FileVersion = pkg.Version
		}
	}
	if req.ID == 0 && (req.Settings.Name == nil || strings.TrimSpace(*req.Settings.Name) == "") {
		if readName == "" {
			readName = strings.TrimSuffix(app.FileName, filepath.Ext(app.FileName))
		}
		req.Settings.Name = &readName
	}
	if req.Settings.Version == nil || strings.TrimSpace(*req.Settings.Version) == "" {
		// A new file brings its own version, also when it replaces an older one.
		req.Settings.Version = &readVersion
	}

	signer, err := customReadAppSigner(req.TempPath, kind)
	switch {
	case err == nil:
		app.Signer, app.Thumbprint = customCleanText(signer.Name, 255), signer.Thumbprint
	case req.AllowUnsigned:
		app.Signer, app.Thumbprint = "", ""
	case errors.Is(err, errCustomAppNotSigned):
		return fail(fleet.NewInvalidArgumentError("file",
			"This file is not signed by its vendor. If you trust where it came from, tick \"Allow a file without a vendor signature\" and upload it again"))
	default:
		customCoreLogError(ctx, "app catalog: read the installer's signature", err, "file", app.FileName)
		return fail(fleet.NewInvalidArgumentError("file",
			"The vendor signature of this file could not be read. If you trust where it came from, tick \"Allow a file without a vendor signature\" and upload it again"))
	}

	if info != nil {
		now := time.Now()
		app.SourceURL, app.URLSigner, app.URLSignerID, app.LinkCheckedAt = link, info.Signer, info.SignerID, &now
		app.linkChecked(info, now)
	}
	if err := req.Settings.apply(ctx, app); err != nil {
		return fail(err)
	}
	stored, err := customAppNewStoredName(kind)
	if err != nil {
		return fail(ctxerr.Wrap(ctx, err, "name the installer file"))
	}
	if err := os.Rename(req.TempPath, customAppPath(stored)); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "keep the installer file"))
	}
	kept = true
	app.StoredName, app.UploadedBy, app.UploadedAt = stored, user.Email, time.Now()
	ctx = context.WithoutCancel(ctx)
	if err := customAppSave(ctx, app); err != nil {
		customAppRemoveFile(ctx, stored)
		return fail(err)
	}
	if oldStored != "" {
		// Installs of the old file that have not started would fail its SHA-256 check.
		if err := customAppInstallsCallOff(ctx, app.ID); err != nil {
			customCoreLogError(ctx, "app catalog: call off installs of the replaced file", err, "app_id", app.ID)
		}
		customAppRemoveFile(ctx, oldStored)
	}
	app.HasFile = true
	customCoreLogInfo(ctx, "app catalog: file stored", "app_id", app.ID, "name", app.Name, "version", app.Version,
		"sha256", app.SHA256, "size", app.Size, "signer", app.Signer, "replaced", oldStored != "", "user_email", user.Email)
	kindOfLog := customLogAppAdded
	if req.ID != 0 {
		kindOfLog = customLogAppFileReplaced
	}
	customLog(ctx, svc, kindOfLog, customLogDetails{"app_id": app.ID, "app_name": app.Name, "platform": app.Platform, "version": app.Version})
	return customAppResponse{App: app}, nil
}

func customAppNewStoredName(kind string) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b) + "." + kind, nil
}

// customAppCatalogSweep removes what a cut-off upload left in the folder.
func customAppCatalogSweep(ctx context.Context) error {
	if customAppCatalog.dir == "" {
		return nil
	}
	entries, err := os.ReadDir(customAppCatalog.dir)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "read the app catalog's folder")
	}
	var stored []string
	if err := sqlx.SelectContext(ctx, customCore.db, &stored, `SELECT stored_name FROM custom_apps`); err != nil {
		return ctxerr.Wrap(ctx, err, "select the catalog's files")
	}
	for _, e := range entries {
		// Ours are a cut-off upload, and an installer no app points to any more (two
		// changes at once, a server stopped half-way). Anything else is not ours to touch.
		stray := strings.HasPrefix(e.Name(), customAppUploadPrefix) ||
			(customAppStoredNameRE.MatchString(e.Name()) && !slices.Contains(stored, e.Name()))
		if e.IsDir() || !stray {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > customAppStrayUploadAge {
			_ = os.Remove(filepath.Join(customAppCatalog.dir, e.Name()))
		}
	}
	return nil
}
