// CUSTOM: appcatalog. Required apps: Fleet installs them by itself on every device they
// are offered to that does not have them, and again when one goes missing.
package service

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/jmoiron/sqlx"
)

// customAppRequiredTriesMax is how often a required app is tried on one device within
// seven days. It also ends a circle: an app that is installed and never stays.
const customAppRequiredTriesMax = 3

// customAppReportedSQL: the device h reports the app as installed, in whatever version. By
// name only among installed programs: a browser extension can be called the same.
const customAppReportedSQL = `EXISTS (
  SELECT 1 FROM host_software hs JOIN software s ON s.id = hs.software_id
  WHERE hs.host_id = h.id AND (s.title_id = ? OR (s.source IN ('programs', 'apps')
    AND (s.name = NULLIF(?, '') OR s.bundle_identifier = NULLIF(?, '') OR s.name REGEXP ?))))`

func (a *customApp) reportedArgs() []any {
	return []any{a.SoftwareTitleID, a.Inventory, a.BundleID, a.versionedNames()}
}

var customAppNameVersionRE = regexp.MustCompile(` v?\d+\.\d.*$`)

// versionedNames is a pattern for programs that carry their version in their name: another
// version of "7-Zip 24.08 (x64)" goes by another name, and is not a missing 7-Zip. Nil
// when the app has no name to go by.
func (a *customApp) versionedNames() any {
	var names []string
	for _, name := range []string{a.Name, a.Inventory} {
		if name = customAppNameVersionRE.ReplaceAllString(name, ""); len(name) >= 3 {
			names = append(names, regexp.QuoteMeta(name))
		}
	}
	if len(names) == 0 {
		return nil
	}
	return "^(" + strings.Join(names, "|") + ") v?[0-9]+[.][0-9]"
}

func customAppsRequiredSweep(ctx context.Context) error {
	// Asked for, and not wanted any more: the app is no longer required, or no longer
	// offered to the device.
	if err := customAppInstallsWithdraw(ctx, `i.source = ? AND NOT EXISTS (
  SELECT 1 FROM custom_apps a WHERE a.id = i.app_id AND a.required = 1 AND (a.all_groups = 1 OR EXISTS (
    SELECT 1 FROM custom_app_groups ag JOIN custom_group_hosts gh ON gh.group_id = ag.group_id
    WHERE ag.app_id = a.id AND gh.host_id = i.host_id)))`, customAppInstallByRequired); err != nil {
		return err
	}
	apps, err := customAppsList(ctx)
	if err != nil {
		return err
	}
	for _, app := range apps {
		// Fleet's list does not know every app. Only one that a device did report after we
		// installed it can go missing; otherwise our own install is all there is to go by.
		if _, err := customCore.db.ExecContext(ctx, `
UPDATE custom_app_installs i JOIN hosts h ON h.id = i.host_id SET i.seen_at = NOW(6)
WHERE i.app_id = ? AND i.status = ? AND i.seen_at IS NULL AND `+customAppReportedSQL,
			append([]any{app.ID, customAppInstallInstalled}, app.reportedArgs()...)...); err != nil {
			return ctxerr.Wrap(ctx, err, "note installs that devices report")
		}
		if app.Required {
			if err := customAppInstallMissing(ctx, app); err != nil {
				return err
			}
		}
	}
	return nil
}

// customAppInstallMissing installs a required app on devices that do not have it. Only on
// those that have told Fleet what is installed on them, and that were there in the last
// day: a device in a drawer would collect installs. An install that worked and that the
// device never reported counts when it was one of these (once is enough for an app Fleet's
// list does not know); any other only for a day, the app may be long gone.
func customAppInstallMissing(ctx context.Context, app *customApp) error {
	if !app.canBeInstalled() || (app.StoredName == "" && app.LinkCheckProblem != "") {
		return nil // a link that does not work, and no file behind it, would fail everywhere
	}
	var missing []struct {
		HostID  uint `db:"host_id"`
		GroupID uint `db:"group_id"`
	}
	args := append([]any{app.Platform}, app.reportedArgs()...)
	args = append(args, app.ID, customAppInstallPending, customAppInstallInstalled, customAppInstallByRequired, customAppReasonWithdrawn)
	if err := sqlx.SelectContext(ctx, customCore.db, &missing, `
SELECT h.id AS host_id, COALESCE(g.id, 0) AS group_id FROM hosts h
JOIN host_updates hu ON hu.host_id = h.id AND hu.software_updated_at IS NOT NULL
JOIN host_seen_times st ON st.host_id = h.id AND st.seen_time > NOW() - INTERVAL 1 DAY
LEFT JOIN custom_group_hosts gh ON gh.host_id = h.id
LEFT JOIN custom_groups g ON g.id = gh.group_id
WHERE h.platform = ? AND NOT `+customAppReportedSQL+`
  AND NOT EXISTS (
    SELECT 1 FROM custom_app_installs i WHERE i.host_id = h.id AND i.app_id = ? AND (
      i.status = ?
      OR (i.status = ? AND i.seen_at IS NULL AND i.finished_at >= h.last_enrolled_at
        AND (i.source = ? OR i.finished_at > NOW(6) - INTERVAL 1 DAY))
      OR (i.finished_at > NOW(6) - INTERVAL 1 HOUR AND i.reason <> ?)))
ORDER BY st.seen_time DESC, h.id`, args...); err != nil {
		return ctxerr.Wrap(ctx, err, "select devices without a required app")
	}
	queued := 0
	for _, m := range missing {
		if queued >= customAppUnaskedPerPass {
			return nil // the rest at the next pass: not every device downloads at once
		}
		if !app.offeredTo(app.Platform, m.GroupID) {
			continue
		}
		tries, err := customAppRequiredTries(ctx, app.ID, m.HostID)
		if err != nil {
			return err
		}
		if tries >= customAppRequiredTriesMax {
			continue
		}
		if customAppInstallUnasked(ctx, app, m.HostID, customAppInstallByRequired) {
			queued++
		}
	}
	return nil
}

// customAppRequiredTries counts how often Fleet has tried the app on the device by itself:
// in the last seven days, since IT last saved the app, and since the device was set up.
func customAppRequiredTries(ctx context.Context, appID, hostID uint) (int, error) {
	var tries int
	err := sqlx.GetContext(ctx, customCore.db, &tries, `
SELECT COUNT(*) FROM custom_app_installs i JOIN custom_apps a ON a.id = i.app_id JOIN hosts h ON h.id = i.host_id
WHERE i.app_id = ? AND i.host_id = ? AND i.source = ? AND i.reason NOT IN (?, ?, ?)
  AND i.created_at > NOW(6) - INTERVAL 7 DAY AND i.created_at >= h.last_enrolled_at
  AND (a.required_tries_from IS NULL OR i.created_at >= a.required_tries_from)`,
		appID, hostID, customAppInstallByRequired, customAppReasonNoAnswer, customAppReasonCanceled, customAppReasonWithdrawn)
	return tries, ctxerr.Wrap(ctx, err, "count the tries of a required app")
}

// customAppRequiredFailed says whether IT is to be told that a required app could not be
// installed, and how: not while Fleet is going to try again soon anyway.
func customAppRequiredFailed(ctx context.Context, install *customAppInstall, reason string) (tell bool, words string, err error) {
	if reason == customAppReasonNoAnswer {
		return false, "", nil
	}
	tries, err := customAppRequiredTries(ctx, install.AppID, install.HostID)
	if err != nil || tries < customAppRequiredTriesMax {
		return false, "", err
	}
	return true, fmt.Sprintf(" The app is required: Fleet tried %d times, and tries again within a week or when the app is saved in the catalog.", tries), nil
}

// customAppInstallUnasked installs the app on the device without anybody asking for it, if
// that may be: the device can run scripts, is offered the app, and is not being locked or
// erased (nothing goes in front of that). It says whether an install was tried.
func customAppInstallUnasked(ctx context.Context, app *customApp, hostID uint, source string) bool {
	host, err := customCore.ds.Host(ctx, hostID)
	if err != nil {
		customCoreLogError(ctx, "app catalog: get a device to install on", err, "host_id", hostID)
		return false
	}
	groupID, err := customHostGroupID(ctx, hostID)
	if err != nil || !app.offeredTo(host.Platform, groupID) || customHostCanRunScripts(ctx, host) != nil {
		return false
	}
	// A lock or an erase asked for in this moment waits, and then sees this install.
	for _, mutex := range []func(context.Context, uint) (func(), error){customLockMutex, customEraseLock} {
		release, err := mutex(ctx, hostID)
		if err != nil {
			return false
		}
		defer release()
	}
	if locked, err := customLockLive(ctx, hostID); err != nil || locked {
		return false
	}
	var erasing bool
	if err := sqlx.GetContext(ctx, customCore.db, &erasing, `
SELECT EXISTS (SELECT 1 FROM custom_erases WHERE host_id = ? AND canceled_at IS NULL AND refused_at IS NULL AND outcome = '')`, hostID); err != nil || erasing {
		return false
	}
	if _, err := customAppQueueInstall(ctx, host, app, source, "", nil); err != nil {
		customCoreLogError(ctx, "app catalog: automatic install", err, "app_id", app.ID, "host_id", hostID, "source", source)
		return true
	}
	customCoreLogInfo(ctx, "app catalog: automatic install", "app_id", app.ID, "name", app.Name, "host_id", hostID,
		"source", source, "version", app.CurrentVersion)
	return true
}

// customAppUnaskedStepAside takes the installs Fleet started by itself out of a device's
// queue: a lock or an erase that IT asks for does not wait behind them.
func customAppUnaskedStepAside(ctx context.Context, hostID uint) {
	if err := customAppInstallsWithdraw(ctx, `i.host_id = ? AND i.source IN (?, ?)`,
		hostID, customAppInstallByRequired, customAppInstallByUpdate); err != nil {
		customCoreLogError(ctx, "app catalog: take automatic installs out of the way", err, "host_id", hostID)
	}
}
