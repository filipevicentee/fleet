// CUSTOM: appcatalog. Versions: which version each device has of a catalog app (from
// Fleet's own software inventory), which version is current (the file's, or what the
// download link gives, checked again every day), which devices are behind, and for the
// apps IT ticked, updating those devices.
package service

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/jmoiron/sqlx"
)

const (
	// A link is asked again this long after it was last asked.
	customAppLinkRecheckEvery = 24 * time.Hour
	// A device that is behind for this long is worth an entry on the Notifications page.
	customAppBehindGrace = 14 * 24 * time.Hour
	// Matching, "behind" and updates are worked out this often: the inventory they are
	// read from changes about hourly.
	customAppVersionsEvery = 10 * time.Minute

	customAppVersionVerified    = "verified"
	customAppVersionNotVerified = "not_verified" // the link could not be checked
	customAppVersionUnknown     = "unknown"      // the installer names no version
)

func customAppBehindKey(appID uint) string { return fmt.Sprintf("app-behind:%d", appID) }
func customAppLinkKey(appID uint) string   { return fmt.Sprintf("app-link:%d", appID) }

var customAppVersionTables = []string{`
CREATE TABLE IF NOT EXISTS custom_app_behind (
  app_id      INT UNSIGNED NOT NULL,
  host_id     INT UNSIGNED NOT NULL,
  since       TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  notified_at TIMESTAMP(6) NULL,
  PRIMARY KEY (app_id, host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

type customAppVersionCount struct {
	Version string `json:"version"`
	Devices int    `json:"devices"`
	Behind  bool   `json:"behind"`
}

// customAppVersionFields is the part of an app that is about versions.
type customAppVersionFields struct {
	// SoftwareTitleID is the entry of Fleet's software list the app points to (0: none
	// found yet). Manual: IT chose it, so it is not looked for by name again.
	SoftwareTitleID     uint `json:"software_title_id" db:"software_title_id"`
	SoftwareTitleManual bool `json:"software_title_manual" db:"software_title_manual"`
	// FileVersion and LinkVersion are what the installers themselves say.
	FileVersion      string     `json:"-" db:"file_version"`
	LinkVersion      string     `json:"-" db:"link_version"`
	LinkETag         string     `json:"-" db:"link_etag"`
	LinkLastModified string     `json:"-" db:"link_last_modified"`
	LinkRecheckAt    *time.Time `json:"link_rechecked_at" db:"link_recheck_at"`
	// LinkCheckProblem is why the server's last check of the link failed, in our words.
	LinkCheckProblem string `json:"link_check_problem" db:"link_check_problem"`
	FleetUpdates     bool   `json:"fleet_updates" db:"fleet_updates"`

	SoftwareTitleName string `json:"software_title_name" db:"-"`
	// CurrentVersion is what devices are compared with; empty unless VersionState is
	// "verified". Never guessed from what devices have.
	CurrentVersion   string                  `json:"current_version" db:"-"`
	VersionState     string                  `json:"version_state" db:"-"`
	Versions         []customAppVersionCount `json:"versions" db:"-"`
	DevicesInstalled int                     `json:"devices_installed" db:"-"`
	DevicesBehind    int                     `json:"devices_behind" db:"-"`
}

// customVersionParts reads the first three numbers of a version: "4.41.105.0" and
// "4.41.105" are the same version, and so are "4.41" and "4.41.0".
func customVersionParts(version string) (parts [3]int, ok bool) {
	fields := strings.Split(strings.TrimSpace(version), ".")
	for i := 0; i < len(fields) && i < 3; i++ {
		digits := 0
		for digits < len(fields[i]) && fields[i][digits] >= '0' && fields[i][digits] <= '9' {
			digits++
		}
		if digits > 9 {
			return parts, false // a build stamp, not a number to compare
		}
		if digits == 0 {
			return parts, i > 0
		}
		parts[i], _ = strconv.Atoi(fields[i][:digits])
		if digits < len(fields[i]) {
			return parts, true // "105-beta", "105 (64-bit)": the number counts, the rest ends it
		}
	}
	return parts, true
}

// customVersionCompare is -1, 0 or 1; ok is false when either is not a version number.
func customVersionCompare(a, b string) (result int, ok bool) {
	pa, okA := customVersionParts(a)
	pb, okB := customVersionParts(b)
	if !okA || !okB {
		return 0, false
	}
	return slices.Compare(pa[:], pb[:]), true
}

// customVersionBehind says whether a device with `have` is behind `current`. What cannot
// be compared is not behind.
func customVersionBehind(have, current string) bool {
	result, ok := customVersionCompare(have, current)
	return ok && current != "" && result < 0
}

// fillVersion works out the current version from what is stored.
func (a *customApp) fillVersion(ctx context.Context) {
	switch {
	case a.SourceURL != "" && (a.LinkCheckProblem != "" || a.LinkRecheckAt == nil):
		a.CurrentVersion, a.VersionState = "", customAppVersionNotVerified
	case a.SourceURL != "":
		a.CurrentVersion = a.LinkVersion
	case a.FileVersion != "":
		a.CurrentVersion = a.FileVersion
	default:
		// An in-house installer that names no version: what IT typed for it.
		a.CurrentVersion = a.Version
	}
	if a.VersionState != customAppVersionNotVerified {
		a.VersionState = customAppVersionVerified
		if _, ok := customVersionParts(a.CurrentVersion); !ok || a.CurrentVersion == "" {
			a.CurrentVersion, a.VersionState = "", customAppVersionUnknown
		}
	}
	a.SoftwareTitleName = ""
	if a.SoftwareTitleID != 0 && customCore.db != nil {
		err := sqlx.GetContext(ctx, customCore.db, &a.SoftwareTitleName, `SELECT name FROM software_titles WHERE id = ?`, a.SoftwareTitleID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			customCoreLogError(ctx, "app catalog: name of the software an app points to", err, "app_id", a.ID)
		}
	}
	if a.Versions == nil {
		a.Versions = []customAppVersionCount{}
	}
}

// linkChecked notes what a successful check of the link read.
func (a *customApp) linkChecked(info *customAppLinkInfo, now time.Time) {
	a.LinkVersion, a.LinkETag, a.LinkLastModified = info.Version, info.ETag, info.LastModified
	a.LinkRecheckAt, a.LinkCheckProblem = &now, ""
}

// pointTo sets the software entry by IT's choice; 0 gives the choice back to the name.
func (a *customApp) pointTo(ctx context.Context, titleID uint) error {
	if titleID == 0 {
		a.SoftwareTitleID, a.SoftwareTitleManual = 0, false
		return nil
	}
	var source string
	err := sqlx.GetContext(ctx, customCore.db, &source, `SELECT source FROM software_titles WHERE id = ?`, titleID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fleet.NewInvalidArgumentError("software_title_id", "This software is not in Fleet's software list (any more). Pick another")
	case err != nil:
		return ctxerr.Wrap(ctx, err, "select software title")
	}
	a.SoftwareTitleID, a.SoftwareTitleManual = titleID, true
	return nil
}

// customAppMatchTitle looks in Fleet's software list for the entry an app is, by what the
// installer calls itself and by the app's name. 0 when there is none, or more than one
// that could be it.
func customAppMatchTitle(ctx context.Context, app *customApp) (uint, error) {
	var id uint
	get := func(query string, args ...any) (bool, error) {
		var ids []uint
		if err := sqlx.SelectContext(ctx, customCore.db, &ids, query, args...); err != nil {
			return false, ctxerr.Wrap(ctx, err, "match an app to Fleet's software list")
		}
		if len(ids) == 1 {
			id = ids[0]
		}
		return len(ids) == 1, nil
	}
	if app.Platform == "darwin" {
		if app.BundleID != "" {
			if ok, err := get(`SELECT id FROM software_titles WHERE source = 'apps' AND bundle_identifier = ? LIMIT 2`, app.BundleID); ok || err != nil {
				return id, err
			}
		}
	}
	source := "programs"
	if app.Platform == "darwin" {
		source = "apps"
	}
	for _, name := range []string{app.Inventory, app.Name} {
		if name == "" {
			continue
		}
		if ok, err := get(`SELECT id FROM software_titles WHERE source = ? AND name = ? LIMIT 2`, source, name); ok || err != nil {
			return id, err
		}
	}
	// "7-Zip 24.08 (x64)" for an app called "7-Zip": only when exactly one entry starts so.
	if len(app.Name) >= 3 {
		like := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(app.Name) + " %"
		if _, err := get(`SELECT id FROM software_titles WHERE source = ? AND name LIKE ? LIMIT 2`, source, like); err != nil {
			return 0, err
		}
	}
	return id, nil
}

func customAppSaveVersionFields(ctx context.Context, tx *sqlx.Tx, app *customApp) error {
	if app.SoftwareTitleID == 0 && !app.SoftwareTitleManual {
		id, err := customAppMatchTitle(ctx, app)
		if err != nil {
			return err
		}
		app.SoftwareTitleID = id
	}
	if app.StoredName == "" {
		app.FileVersion = ""
	}
	_, err := tx.ExecContext(ctx, `
UPDATE custom_apps SET software_title_id = ?, software_title_manual = ?, file_version = ?, link_version = ?, link_etag = ?,
  link_last_modified = ?, link_recheck_at = ?, link_check_problem = ?, fleet_updates = ?
WHERE id = ?`,
		app.SoftwareTitleID, app.SoftwareTitleManual, app.FileVersion, app.LinkVersion, app.LinkETag, app.LinkLastModified,
		app.LinkRecheckAt, app.LinkCheckProblem, app.FleetUpdates, app.ID)
	return ctxerr.Wrap(ctx, err, "save an app's version fields")
}

// customAppsInstalled reads from Fleet's software inventory which version of each app
// each device has: app → host → version. A device that reports several has the highest.
// hostID 0 = every device.
func customAppsInstalled(ctx context.Context, apps []*customApp, hostID uint) (map[uint]map[uint]string, error) {
	byTitle := map[uint][]*customApp{}
	var titles []uint
	for _, app := range apps {
		if app.SoftwareTitleID == 0 {
			continue
		}
		if byTitle[app.SoftwareTitleID] == nil {
			titles = append(titles, app.SoftwareTitleID)
		}
		byTitle[app.SoftwareTitleID] = append(byTitle[app.SoftwareTitleID], app)
	}
	installed := make(map[uint]map[uint]string, len(apps))
	if len(titles) == 0 {
		return installed, nil
	}
	query, args, err := sqlx.In(`
SELECT s.title_id, hs.host_id, s.version, h.platform FROM host_software hs
JOIN software s ON s.id = hs.software_id JOIN hosts h ON h.id = hs.host_id
WHERE s.title_id IN (?) AND (? = 0 OR hs.host_id = ?)`, titles, hostID, hostID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "build installed versions query")
	}
	var rows []struct {
		TitleID  uint   `db:"title_id"`
		HostID   uint   `db:"host_id"`
		Version  string `db:"version"`
		Platform string `db:"platform"`
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &rows, query, args...); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select installed versions")
	}
	for _, r := range rows {
		for _, app := range byTitle[r.TitleID] {
			if r.Platform != app.Platform {
				continue
			}
			if installed[app.ID] == nil {
				installed[app.ID] = map[uint]string{}
			}
			have, seen := installed[app.ID][r.HostID]
			if result, ok := customVersionCompare(have, r.Version); !seen || (ok && result < 0) || (!ok && have == "") {
				installed[app.ID][r.HostID] = r.Version
			}
		}
	}
	return installed, nil
}

// customAppsFillCounts puts on each app how many devices have which version.
func customAppsFillCounts(ctx context.Context, apps []*customApp) error {
	installed, err := customAppsInstalled(ctx, apps, 0)
	if err != nil {
		return err
	}
	for _, app := range apps {
		counts := map[string]int{}
		app.DevicesInstalled, app.DevicesBehind = len(installed[app.ID]), 0
		for _, version := range installed[app.ID] {
			counts[version]++
			if customVersionBehind(version, app.CurrentVersion) {
				app.DevicesBehind++
			}
		}
		app.Versions = make([]customAppVersionCount, 0, len(counts))
		for version, n := range counts {
			app.Versions = append(app.Versions, customAppVersionCount{Version: version, Devices: n, Behind: customVersionBehind(version, app.CurrentVersion)})
		}
		slices.SortFunc(app.Versions, func(x, y customAppVersionCount) int {
			if result, ok := customVersionCompare(y.Version, x.Version); ok && result != 0 {
				return result
			}
			return cmp.Compare(y.Version, x.Version)
		})
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints
////////////////////////////////////////////////////////////////////////////////

type customAppDevice struct {
	HostID  uint   `json:"host_id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Behind  bool   `json:"behind"`
	// BehindSince is when Fleet first saw the device behind.
	BehindSince *time.Time `json:"behind_since,omitempty"`
	// Installing: an install or update of this app is waiting for the device.
	Installing bool `json:"installing"`
}

type customAppDevicesResponse struct {
	Devices []customAppDevice `json:"devices"`
	Err     error             `json:"error,omitempty"`
}

func (r customAppDevicesResponse) Error() error { return r.Err }

// customAppPendingHosts: the devices an install of the app is waiting for.
func customAppPendingHosts(ctx context.Context, appID uint) (map[uint]struct{}, error) {
	return customAppPendingSet(ctx, `SELECT host_id FROM custom_app_installs WHERE status = ? AND app_id = ?`, appID)
}

// customAppPendingApps: the apps waiting to be installed on the device.
func customAppPendingApps(ctx context.Context, hostID uint) (map[uint]struct{}, error) {
	return customAppPendingSet(ctx, `SELECT app_id FROM custom_app_installs WHERE status = ? AND host_id = ?`, hostID)
}

func customAppPendingSet(ctx context.Context, query string, id uint) (map[uint]struct{}, error) {
	var ids []uint
	if err := sqlx.SelectContext(ctx, customCore.db, &ids, query, customAppInstallPending, id); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select waiting installs")
	}
	set := make(map[uint]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return set, nil
}

// customAppDevicesEndpoint lists the devices that have the app, with their version.
func customAppDevicesEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customAppRequest)
	if _, err := customAppsAuthorize(ctx); err != nil {
		return customAppDevicesResponse{Err: err}, nil
	}
	app, err := customAppByID(ctx, req.ID)
	if err != nil {
		return customAppDevicesResponse{Err: err}, nil
	}
	installed, err := customAppsInstalled(ctx, []*customApp{app}, 0)
	if err != nil {
		return customAppDevicesResponse{Err: err}, nil
	}
	hostIDs := make([]uint, 0, len(installed[app.ID]))
	for hostID := range installed[app.ID] {
		hostIDs = append(hostIDs, hostID)
	}
	labels, err := customHostLabels(ctx, hostIDs)
	if err != nil {
		return customAppDevicesResponse{Err: err}, nil
	}
	pending, err := customAppPendingHosts(ctx, app.ID)
	if err != nil {
		return customAppDevicesResponse{Err: err}, nil
	}
	var since []struct {
		HostID uint      `db:"host_id"`
		Since  time.Time `db:"since"`
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &since, `SELECT host_id, since FROM custom_app_behind WHERE app_id = ?`, app.ID); err != nil {
		return customAppDevicesResponse{Err: ctxerr.Wrap(ctx, err, "select behind devices")}, nil
	}
	sinceOf := make(map[uint]*time.Time, len(since))
	for i := range since {
		sinceOf[since[i].HostID] = &since[i].Since
	}
	resp := customAppDevicesResponse{Devices: make([]customAppDevice, 0, len(hostIDs))}
	for _, hostID := range hostIDs {
		version := installed[app.ID][hostID]
		d := customAppDevice{HostID: hostID, Name: labels[hostID].Name, Version: version, Behind: customVersionBehind(version, app.CurrentVersion)}
		if d.Behind {
			d.BehindSince = sinceOf[hostID]
		}
		_, d.Installing = pending[hostID]
		resp.Devices = append(resp.Devices, d)
	}
	slices.SortFunc(resp.Devices, func(x, y customAppDevice) int {
		return cmp.Or(cmp.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name)), cmp.Compare(x.HostID, y.HostID))
	})
	return resp, nil
}

type customHostApp struct {
	ID               uint   `json:"id"`
	Name             string `json:"name"`
	CurrentVersion   string `json:"current_version"`
	VersionState     string `json:"version_state"`
	InstalledVersion string `json:"installed_version"`
	Installed        bool   `json:"installed"`
	Behind           bool   `json:"behind"`
	// Offered: the app is on this device's own list (its platform and group).
	Offered      bool `json:"offered"`
	FleetUpdates bool `json:"fleet_updates"`
	Installing   bool `json:"installing"`
}

type customHostAppsResponse struct {
	Apps []customHostApp `json:"apps"`
	Err  error           `json:"error,omitempty"`
}

func (r customHostAppsResponse) Error() error { return r.Err }

// customHostAppsEndpoint lists, for one device, the catalog's apps it is offered or has.
func customHostAppsEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customAppRequest)
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customHostAppsResponse{Err: err}, nil
	}
	host, err := customCore.ds.HostLite(ctx, req.ID)
	if err != nil {
		return customHostAppsResponse{Err: ctxerr.Wrap(ctx, err, "get host")}, nil
	}
	if err := customCore.authz.Authorize(ctx, host, fleet.ActionRead); err != nil {
		return customHostAppsResponse{Err: err}, nil
	}
	apps, err := customAppsList(ctx)
	if err != nil {
		return customHostAppsResponse{Err: err}, nil
	}
	groupID, err := customHostGroupID(ctx, host.ID)
	if err != nil {
		return customHostAppsResponse{Err: err}, nil
	}
	installed, err := customAppsInstalled(ctx, apps, host.ID)
	if err != nil {
		return customHostAppsResponse{Err: err}, nil
	}
	pending, err := customAppPendingApps(ctx, host.ID)
	if err != nil {
		return customHostAppsResponse{Err: err}, nil
	}
	resp := customHostAppsResponse{Apps: []customHostApp{}}
	for _, app := range apps {
		version, has := installed[app.ID][host.ID]
		offered := app.offeredTo(host.Platform, groupID)
		if !has && !offered {
			continue
		}
		_, installing := pending[app.ID]
		resp.Apps = append(resp.Apps, customHostApp{
			ID: app.ID, Name: app.Name, CurrentVersion: app.CurrentVersion, VersionState: app.VersionState,
			InstalledVersion: version, Installed: has, Behind: has && customVersionBehind(version, app.CurrentVersion),
			Offered: offered, FleetUpdates: app.FleetUpdates, Installing: installing,
		})
	}
	return resp, nil
}

// customAppCheckLinkNowEndpoint checks an app's link at once, as the daily check would.
func customAppCheckLinkNowEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customAppRequest)
	user, err := customAppsAuthorize(ctx)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	app, err := customAppByID(ctx, req.ID)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	if app.SourceURL == "" {
		return customAppResponse{Err: &fleet.ConflictError{Message: "This app has no download link to check."}}, nil
	}
	if err := customAppRecheckLink(ctx, app.ID); err != nil {
		return customAppResponse{Err: err}, nil
	}
	customCoreLogInfo(ctx, "app catalog: link checked on request", "app_id", app.ID, "user_email", user.Email)
	app, err = customAppByID(ctx, req.ID)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	return customAppResponse{App: app}, nil
}

////////////////////////////////////////////////////////////////////////////////
// The scheduled check of download links
////////////////////////////////////////////////////////////////////////////////

func customAppLinkCheckWords(err error) string {
	var invalid *fleet.InvalidArgumentError
	if errors.As(err, &invalid) {
		if list := invalid.Invalid(); len(list) > 0 && list[0]["reason"] != "" {
			return customCleanText(list[0]["reason"], 255)
		}
	}
	return "The link could not be checked"
}

// customAppRecheckLink asks the vendor's server whether the file behind an app's link
// changed, downloads it again only if it did, and notes the version it has now. A link
// that cannot be checked, or that now gives something signed by someone else, leaves the
// app "Not verified"; nothing is guessed. It returns an error only when nothing could be
// noted at all (another link is being checked, the database).
func customAppRecheckLink(ctx context.Context, appID uint) error {
	app, err := customAppByID(ctx, appID)
	if err != nil {
		return err
	}
	if app.SourceURL == "" {
		return nil
	}
	info, unchanged, err := customAppCheckLinkSince(ctx, app.SourceURL, app.LinkETag, app.LinkLastModified)
	var busy *fleet.ConflictError
	if errors.As(err, &busy) || ctx.Err() != nil {
		return cmp.Or(err, ctx.Err())
	}
	problem, signerChanged := "", false
	switch {
	case err != nil:
		problem = customAppLinkCheckWords(err)
	case unchanged:
	case info.Kind != app.Kind:
		problem = fmt.Sprintf("The link now gives a .%s installer, and this app is a .%s. Correct the link, or save it again", info.Kind, app.Kind)
		signerChanged = true
	case info.SignerID != app.URLSignerID:
		problem = fmt.Sprintf("The installer behind the link is now signed by %q, not by %q as when the link was saved. Devices refuse it. If the vendor changed its certificate, save the link again",
			info.Signer, app.URLSigner)
		signerChanged = true
	}
	ctx = context.WithoutCancel(ctx)
	// Only while the link is still the one that was checked.
	const guard = ` WHERE id = ? AND source_url = ? AND stored_name = ?`
	switch {
	case problem != "":
		_, err = customCore.db.ExecContext(ctx, `UPDATE custom_apps SET link_recheck_at = NOW(6), link_check_problem = ?`+guard,
			customCleanText(problem, 255), app.ID, app.SourceURL, app.StoredName)
	case unchanged:
		_, err = customCore.db.ExecContext(ctx,
			`UPDATE custom_apps SET link_recheck_at = NOW(6), link_checked_at = NOW(6), link_check_problem = ''`+guard, app.ID, app.SourceURL, app.StoredName)
	default:
		// The label follows the link; an installer that names no version leaves it alone.
		label := app.Version
		if info.Version != "" {
			label = info.Version
		}
		size, packageVersion := app.Size, app.PackageVersion
		if app.StoredName == "" {
			size = info.Size
			if info.Kind == customAppKindMSIX && info.Package == app.PackageName {
				packageVersion = info.PackageV
			}
		}
		_, err = customCore.db.ExecContext(ctx, `
UPDATE custom_apps SET link_recheck_at = NOW(6), link_checked_at = NOW(6), link_check_problem = '', link_version = ?, link_etag = ?,
  link_last_modified = ?, version = ?, size = ?, package_version = ?`+guard,
			info.Version, info.ETag, info.LastModified, label, size, packageVersion, app.ID, app.SourceURL, app.StoredName)
		if err == nil && info.Version != app.LinkVersion {
			customCoreLogInfo(ctx, "app catalog: a link gives a new version", "app_id", app.ID, "name", app.Name, "was", app.LinkVersion, "now", info.Version)
		}
	}
	if err != nil {
		return ctxerr.Wrap(ctx, err, "note the check of a link")
	}
	if signerChanged {
		if _, err := customNotify(ctx, customNotification{Type: customNotifyAppLinkChanged, Subject: app.Name, Detail: problem + "."}, customAppLinkKey(app.ID)); err != nil {
			return err
		}
	} else if problem == "" {
		return customNotifyResolved(ctx, customAppLinkKey(app.ID))
	}
	return nil
}

// customAppUpdatesPerPass caps the automatic updates one app starts per pass.
const customAppUpdatesPerPass = 20

var customAppLinkRechecking atomic.Bool

// customAppLinksRecheckDue checks the one link that has waited longest, in the
// background: a download can take minutes, and the minute's pass must not wait for it.
func customAppLinksRecheckDue(ctx context.Context) error {
	var appID uint
	err := sqlx.GetContext(ctx, customCore.db, &appID, `
SELECT id FROM custom_apps WHERE source_url <> '' AND (link_recheck_at IS NULL OR link_recheck_at < ?)
ORDER BY link_recheck_at IS NOT NULL, link_recheck_at LIMIT 1`, time.Now().Add(-customAppLinkRecheckEvery))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return ctxerr.Wrap(ctx, err, "select a link to check")
	}
	if !customAppLinkRechecking.CompareAndSwap(false, true) {
		return nil
	}
	ctx = context.WithoutCancel(ctx)
	go func() {
		defer customAppLinkRechecking.Store(false)
		var busy *fleet.ConflictError
		if err := customCoreStep(ctx, func(ctx context.Context) error { return customAppRecheckLink(ctx, appID) }); err != nil && !errors.As(err, &busy) {
			customCoreLogError(ctx, "app catalog: check a download link again", err, "app_id", appID)
		}
	}()
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// Behind: the warning, the notification, and the updates Fleet does itself
////////////////////////////////////////////////////////////////////////////////

var customAppVersionsLast atomic.Int64

func customAppVersionsSweep(ctx context.Context) error {
	if err := customAppLinksRecheckDue(ctx); err != nil {
		return err
	}
	if last := customAppVersionsLast.Load(); time.Since(time.Unix(last, 0)) < customAppVersionsEvery {
		return nil
	}
	customAppVersionsLast.Store(time.Now().Unix())
	if err := customAppsMatchTitles(ctx); err != nil {
		return err
	}
	return customAppBehindSweep(ctx, time.Now())
}

// customAppsMatchTitles looks again for the software entry of apps that have none: the
// inventory often only has it once the first device installed the app.
func customAppsMatchTitles(ctx context.Context) error {
	apps, err := customAppsList(ctx)
	if err != nil {
		return err
	}
	for _, app := range apps {
		if app.SoftwareTitleID != 0 || app.SoftwareTitleManual {
			continue
		}
		id, err := customAppMatchTitle(ctx, app)
		if err != nil {
			return err
		}
		if id == 0 {
			continue
		}
		if _, err := customCore.db.ExecContext(ctx,
			`UPDATE custom_apps SET software_title_id = ? WHERE id = ? AND software_title_id = 0 AND software_title_manual = 0`, id, app.ID); err != nil {
			return ctxerr.Wrap(ctx, err, "save an app's software entry")
		}
	}
	return nil
}

// customAppBehindSweep keeps the list of devices that are behind (and since when), tells
// IT once per app when devices have been behind for longer than the grace period, and
// for apps with "Fleet updates it" installs the current version on them.
func customAppBehindSweep(ctx context.Context, now time.Time) error {
	apps, err := customAppsList(ctx)
	if err != nil {
		return err
	}
	installed, err := customAppsInstalled(ctx, apps, 0)
	if err != nil {
		return err
	}
	if _, err := customCore.db.ExecContext(ctx, `DELETE FROM custom_app_behind WHERE app_id NOT IN (SELECT id FROM custom_apps)`); err != nil {
		return ctxerr.Wrap(ctx, err, "forget removed apps' behind devices")
	}
	for _, app := range apps {
		if app.VersionState != customAppVersionVerified {
			// No judgement while the current version is not known: nothing is added or dropped.
			continue
		}
		behind := map[uint]struct{}{}
		for hostID, version := range installed[app.ID] {
			if customVersionBehind(version, app.CurrentVersion) {
				behind[hostID] = struct{}{}
			}
		}
		var rows []struct {
			HostID     uint       `db:"host_id"`
			Since      time.Time  `db:"since"`
			NotifiedAt *time.Time `db:"notified_at"`
		}
		if err := sqlx.SelectContext(ctx, customCore.db, &rows, `SELECT host_id, since, notified_at FROM custom_app_behind WHERE app_id = ?`, app.ID); err != nil {
			return ctxerr.Wrap(ctx, err, "select behind devices")
		}
		known := make(map[uint]struct{}, len(rows))
		var late, lateNew []uint
		for _, r := range rows {
			if _, still := behind[r.HostID]; !still {
				if _, err := customCore.db.ExecContext(ctx, `DELETE FROM custom_app_behind WHERE app_id = ? AND host_id = ?`, app.ID, r.HostID); err != nil {
					return ctxerr.Wrap(ctx, err, "forget a device that caught up")
				}
				continue
			}
			known[r.HostID] = struct{}{}
			if now.Sub(r.Since) > customAppBehindGrace {
				late = append(late, r.HostID)
				if r.NotifiedAt == nil {
					lateNew = append(lateNew, r.HostID)
				}
			}
		}
		for hostID := range behind {
			if _, ok := known[hostID]; !ok {
				if _, err := customCore.db.ExecContext(ctx, `INSERT IGNORE INTO custom_app_behind (app_id, host_id, since) VALUES (?, ?, ?)`, app.ID, hostID, now); err != nil {
					return ctxerr.Wrap(ctx, err, "note a device that is behind")
				}
			}
		}
		if err := customAppBehindNotify(ctx, app, late, lateNew); err != nil {
			return err
		}
		if app.FleetUpdates {
			customAppUpdateBehind(ctx, app, behind)
		}
	}
	return nil
}

// customAppBehindNotify keeps one entry per app, not per device. An entry IT marked as
// done comes back only when another device crosses the grace period.
func customAppBehindNotify(ctx context.Context, app *customApp, late, lateNew []uint) error {
	key := customAppBehindKey(app.ID)
	if len(late) == 0 {
		return customNotifyResolved(ctx, key)
	}
	slices.Sort(late)
	labels, err := customHostLabels(ctx, late)
	if err != nil {
		return err
	}
	names := make([]string, 0, 5)
	for _, hostID := range late {
		if len(names) == 5 {
			break
		}
		names = append(names, labels[hostID].Name)
	}
	list := strings.Join(names, ", ")
	if len(late) > len(names) {
		list += fmt.Sprintf(" and %d more", len(late)-len(names))
	}
	days := int(customAppBehindGrace / (24 * time.Hour))
	detail := fmt.Sprintf("%d devices have had a version older than %s for more than %d days: %s.", len(late), app.CurrentVersion, days, list)
	if len(late) == 1 {
		detail = fmt.Sprintf("1 device has had a version older than %s for more than %d days: %s.", app.CurrentVersion, days, list)
	}
	if len(lateNew) > 0 {
		if _, err := customNotify(ctx, customNotification{Type: customNotifyAppBehind, Subject: app.Name, Detail: detail}, key); err != nil {
			return err
		}
		query, args, err := sqlx.In(`UPDATE custom_app_behind SET notified_at = NOW(6) WHERE app_id = ? AND host_id IN (?)`, app.ID, lateNew)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "build notified query")
		}
		if _, err := customCore.db.ExecContext(ctx, query, args...); err != nil {
			return ctxerr.Wrap(ctx, err, "note that IT was told")
		}
	}
	// An entry that is still open says how things are now.
	_, err = customCore.db.ExecContext(ctx, `UPDATE custom_notifications SET detail = ? WHERE open_key = ?`,
		customCleanText(detail, customNotifyDetailMaxLen), key)
	return ctxerr.Wrap(ctx, err, "bring the behind entry up to date")
}

// customAppUpdateBehind installs the current version on the devices that are behind: one
// try per device and version. A device that is not offered the app is left alone.
func customAppUpdateBehind(ctx context.Context, app *customApp, behind map[uint]struct{}) {
	if app.SourceURL == "" && (app.StoredName == "" || customAppCatalog.dir == "") {
		return // nothing to install from
	}
	queued := 0
	for hostID := range behind {
		if queued >= customAppUpdatesPerPass {
			return // the rest at the next pass: not every device downloads at once
		}
		// An update that got no answer (the device was off) or was called off may be tried again.
		var tried int
		err := sqlx.GetContext(ctx, customCore.db, &tried, `
SELECT COUNT(*) FROM custom_app_installs WHERE app_id = ? AND host_id = ?
  AND (status = ? OR (target_version = ? AND (status = ? OR (source = ? AND reason NOT IN (?, ?, ?)))))`,
			app.ID, hostID, customAppInstallPending, app.CurrentVersion, customAppInstallInstalled, customAppInstallByUpdate,
			customAppReasonNoAnswer, customAppReasonCanceled, customAppReasonWithdrawn)
		if err != nil {
			customCoreLogError(ctx, "app catalog: look for earlier updates", err, "app_id", app.ID, "host_id", hostID)
			return
		}
		if tried > 0 {
			continue
		}
		host, err := customCore.ds.Host(ctx, hostID)
		if err != nil {
			customCoreLogError(ctx, "app catalog: get a device to update", err, "host_id", hostID)
			continue
		}
		groupID, err := customHostGroupID(ctx, hostID)
		if err != nil || !app.offeredTo(host.Platform, groupID) || customHostCanRunScripts(ctx, host) != nil {
			continue
		}
		// Never in front of a lock or an erase.
		var held bool
		if locked, err := customLockLive(ctx, hostID); err != nil || locked {
			continue
		}
		if err := sqlx.GetContext(ctx, customCore.db, &held, `
SELECT EXISTS (SELECT 1 FROM custom_erases WHERE host_id = ? AND canceled_at IS NULL AND refused_at IS NULL AND outcome = '')`, hostID); err != nil || held {
			continue
		}
		queued++
		if _, err := customAppQueueInstall(ctx, host, app, customAppInstallByUpdate, "", nil); err != nil {
			customCoreLogError(ctx, "app catalog: update a device that is behind", err, "app_id", app.ID, "host_id", hostID)
			continue
		}
		customCoreLogInfo(ctx, "app catalog: updating a device that is behind", "app_id", app.ID, "name", app.Name,
			"host_id", hostID, "to", app.CurrentVersion)
	}
}
