package service

// CUSTOM: onboarding. Devices that are being set up and have not been given to anybody yet.
//
// A device is in onboarding from the moment it gets its record in Fleet until someone hands
// it over; the devices that were there before this feature are not. Nothing is written for
// a new device: the ID of the newest one at the first start is remembered, and every
// younger one that has not been handed over is in onboarding.
//
// Each one has a checklist of what Fleet can see for itself, worked out when it is asked
// for: MDM, required apps, policies, "Used by". It only informs: a device can be handed over
// at any time, whatever is open. Handing over can also have Windows ask the person for a new
// password (custom_new_password.go).
//
// Alerts wait until the device is handed over (customNotify holds them back); whatever is
// wrong by then becomes an ordinary alert. Fixes and app installs run as on any device.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	common_mysql "github.com/fleetdm/fleet/v4/server/platform/mysql"
	"github.com/jmoiron/sqlx"
)

const (
	// Kept in custom_settings: the newest device at the first start.
	customOnboardingAfter = "onboarding_after_host_id"

	// customOnboardingUndoFor is how long a hand-over can be taken back. Alerts wait that
	// long too, so that a click taken back leaves no trace in them.
	customOnboardingUndoFor = time.Minute

	customOnboardingHostsMax = 500 // devices handed over in one request
	customOnboardingNamesMax = 5   // names spelled out in an item's detail

	customOnboardingDone    = "done"
	customOnboardingOpen    = "open"
	customOnboardingUnknown = "unknown" // the device has not told Fleet yet
)

var customOnboardingTables = []string{`
CREATE TABLE IF NOT EXISTS custom_onboarding_hosts (
  host_id        INT UNSIGNED NOT NULL,
  due_on         DATE NULL,
  due_set_at     TIMESTAMP(6) NULL,
  due_told_at    TIMESTAMP(6) NULL,
  handed_over_at TIMESTAMP(6) NULL,
  handed_over_by VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  PRIMARY KEY (host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

// customOnboardingSetUp draws the line between the devices in use today and those to come,
// once, right after the table was made.
func customOnboardingSetUp(ctx context.Context) error {
	_, err := customCore.db.ExecContext(ctx, `
INSERT IGNORE INTO custom_settings (name, value) SELECT ?, COALESCE(MAX(id), 0) FROM hosts`, customOnboardingAfter)
	return ctxerr.Wrap(ctx, err, "note the newest device before onboarding")
}

// customOnboardingSQL says whether a device is in onboarding; host is a column. Without the
// line drawn at the first start, no device is.
func customOnboardingSQL(host string) string {
	return customOnboardingWhere(host, `co.handed_over_at IS NOT NULL`)
}

// customOnboardingQuietSQL says whether a device's alerts wait: it is in onboarding, or was
// until a moment ago.
func customOnboardingQuietSQL(host string) string {
	return customOnboardingWhere(host, fmt.Sprintf(`co.handed_over_at <= NOW(6) - INTERVAL %d SECOND`, int(customOnboardingUndoFor.Seconds())))
}

func customOnboardingWhere(host, over string) string {
	return `(` + host + ` > COALESCE((SELECT CAST(cs.value AS UNSIGNED) FROM custom_settings cs WHERE cs.name = '` + customOnboardingAfter + `'), 4294967295)
  AND NOT EXISTS (SELECT 1 FROM custom_onboarding_hosts co WHERE co.host_id = ` + host + ` AND ` + over + `))`
}

////////////////////////////////////////////////////////////////////////////////
// The checklist
////////////////////////////////////////////////////////////////////////////////

// customOnboardingItem is one line of a device's checklist.
type customOnboardingItem struct {
	// Key is "mdm", "apps", "policies" or "used_by".
	Key    string `json:"key"`
	Name   string `json:"name"`
	State  string `json:"state"` // done, open or unknown
	Detail string `json:"detail,omitempty"`
}

type customOnboardingDevice struct {
	HostID  uint      `json:"host_id" db:"host_id"`
	AddedAt time.Time `json:"added_at" db:"added_at"`
	// DueOn is the day it is to be handed over ("2027-01-31"), if IT set one.
	DueOn     string                 `json:"due_on" db:"due_on"`
	Checklist []customOnboardingItem `json:"checklist" db:"-"`
	// Accounts are the ones that can be asked for a new password, Account the one that is
	// most likely the person's ("" if nobody can tell). Windows only.
	Accounts []string `json:"accounts,omitempty" db:"-"`
	Account  string   `json:"account,omitempty" db:"-"`

	Platform     string `json:"-" db:"platform"`
	GroupID      uint   `json:"-" db:"group_id"`
	UsedBy       string `json:"-" db:"used_by"`
	ToldSoftware bool   `json:"-" db:"told_software"`
	MDMOn        *bool  `json:"-" db:"mdm_on"`
	MDMName      string `json:"-" db:"mdm_name"`
	// ReportedAt is when the device last told Fleet about itself.
	ReportedAt time.Time `json:"-" db:"detail_updated_at"`
}

// open lists the items that are not done, by name.
func (d *customOnboardingDevice) open() []string {
	names := []string{}
	for _, item := range d.Checklist {
		if item.State != customOnboardingDone {
			names = append(names, item.Name)
		}
	}
	return names
}

// customNamesInWords is "A, B, C and 4 more".
func customNamesInWords(names []string) string {
	if more := len(names) - customOnboardingNamesMax; more > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:customOnboardingNamesMax], ", "), more)
	}
	return strings.Join(names, ", ")
}

// customOnboardingDevices returns the devices in onboarding with their checklists: all of
// them, or those among ids. Fleet's tables are only read.
func customOnboardingDevices(ctx context.Context, ids []uint) ([]*customOnboardingDevice, error) {
	devices := []*customOnboardingDevice{}
	if ids != nil && len(ids) == 0 {
		return devices, nil
	}
	query := `
SELECT h.id AS host_id, h.platform, h.created_at AS added_at, COALESCE(DATE_FORMAT(o.due_on, '%Y-%m-%d'), '') AS due_on,
  ` + customGroupsOfHostSQL("h.id") + ` AS group_id,
  COALESCE((SELECT he.email FROM host_emails he WHERE he.host_id = h.id AND he.email <> '' AND he.source IN (?, ?)
    ORDER BY he.source = ? DESC, he.id DESC LIMIT 1), '') AS used_by,
  COALESCE(h.detail_updated_at, h.created_at) AS detail_updated_at,
  (hu.software_updated_at IS NOT NULL) AS told_software, hm.enrolled AS mdm_on, COALESCE(ms.name, '') AS mdm_name
FROM hosts h
LEFT JOIN custom_onboarding_hosts o ON o.host_id = h.id
LEFT JOIN host_updates hu ON hu.host_id = h.id
LEFT JOIN host_mdm hm ON hm.host_id = h.id
LEFT JOIN mobile_device_management_solutions ms ON ms.id = hm.mdm_id
WHERE ` + customOnboardingSQL("h.id")
	args := []any{fleet.DeviceMappingCustomOverride, fleet.DeviceMappingCustomInstaller, fleet.DeviceMappingCustomOverride}
	if ids != nil {
		query += ` AND h.id IN (?)`
		args = append(args, ids)
	}
	query, args, err := sqlx.In(query+` ORDER BY h.id`, args...)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "build onboarding query")
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &devices, query, args...); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select devices in onboarding")
	}
	if len(devices) == 0 {
		return devices, nil
	}
	found := make([]uint, 0, len(devices))
	for _, d := range devices {
		found = append(found, d.HostID)
	}

	cfg, err := customCore.ds.AppConfig(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get app config")
	}
	policies, err := customOnboardingPolicies(ctx, found)
	if err != nil {
		return nil, err
	}
	apps, err := customOnboardingApps(ctx, devices, found)
	if err != nil {
		return nil, err
	}
	if err := customOnboardingAccounts(ctx, devices, found); err != nil {
		return nil, err
	}
	for _, d := range devices {
		d.Checklist = []customOnboardingItem{}
		if (d.Platform == "windows" && cfg.MDM.WindowsEnabledAndConfigured) || (d.Platform == "darwin" && cfg.MDM.EnabledAndConfigured) {
			d.Checklist = append(d.Checklist, d.mdmItem())
		}
		if item := apps[d.HostID]; item != nil {
			d.Checklist = append(d.Checklist, *item)
		}
		if item := policies[d.HostID]; item != nil {
			d.Checklist = append(d.Checklist, *item)
		}
		user := customOnboardingItem{Key: "used_by", Name: `"Used by" is filled in`, State: customOnboardingOpen}
		if d.UsedBy != "" {
			user.State = customOnboardingDone
		}
		d.Checklist = append(d.Checklist, user)
	}
	return devices, nil
}

func (d *customOnboardingDevice) mdmItem() customOnboardingItem {
	item := customOnboardingItem{Key: "mdm", Name: "MDM is on", State: customOnboardingOpen}
	switch {
	case d.MDMOn == nil:
		item.State, item.Detail = customOnboardingUnknown, "Not checked yet"
	case *d.MDMOn && d.MDMName == fleet.WellKnownMDMFleet:
		item.State = customOnboardingDone
	case *d.MDMOn:
		item.Detail = "Managed by another MDM"
		if d.MDMName != "" {
			item.Detail = "Managed by " + d.MDMName
		}
	}
	return item
}

// customOnboardingPolicies sums up the policies that are for each device, by the rule Fleet
// itself runs them by. A device without any has no such item.
func customOnboardingPolicies(ctx context.Context, ids []uint) (map[uint]*customOnboardingItem, error) {
	query, args, err := sqlx.In(`
SELECT h.id AS host_id, p.name, pm.passes
FROM hosts h
JOIN policies p ON p.team_id IS NULL AND (p.platforms = '' OR FIND_IN_SET(h.platform, p.platforms) > 0)
LEFT JOIN policy_membership pm ON pm.policy_id = p.id AND pm.host_id = h.id
WHERE h.id IN (?) AND h.platform IN ('darwin', 'windows') AND `+customGroupsPolicyAppliesSQL("p.id", "h.id")+`
ORDER BY p.name`, ids)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "build onboarding policies query")
	}
	var rows []struct {
		HostID uint   `db:"host_id"`
		Name   string `db:"name"`
		Passes *bool  `db:"passes"`
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &rows, query, args...); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select policies of devices in onboarding")
	}
	type tally struct {
		total, unanswered int
		failing           []string
	}
	tallies := map[uint]*tally{}
	for _, r := range rows {
		t := tallies[r.HostID]
		if t == nil {
			t = &tally{}
			tallies[r.HostID] = t
		}
		t.total++
		switch {
		case r.Passes == nil:
			t.unanswered++
		case !*r.Passes:
			t.failing = append(t.failing, r.Name)
		}
	}
	items := make(map[uint]*customOnboardingItem, len(tallies))
	for id, t := range tallies {
		item := &customOnboardingItem{Key: "policies", Name: "All policies pass", State: customOnboardingDone}
		switch {
		case len(t.failing) > 0:
			item.State, item.Detail = customOnboardingOpen, "Failing: "+customNamesInWords(t.failing)
		case t.unanswered == t.total:
			item.State, item.Detail = customOnboardingUnknown, "Not checked yet"
		case t.unanswered > 0:
			item.State, item.Detail = customOnboardingUnknown, fmt.Sprintf("%d of %d not checked yet", t.unanswered, t.total)
		}
		items[id] = item
	}
	return items, nil
}

// customOnboardingApps says for each device whether the apps that are required on it are
// there, by the rule the automatic installs go by (custom_app_required.go). A device that
// is offered no required app has no such item.
func customOnboardingApps(ctx context.Context, devices []*customOnboardingDevice, ids []uint) (map[uint]*customOnboardingItem, error) {
	apps, err := customAppsList(ctx)
	if err != nil {
		return nil, err
	}
	missing, items := map[uint][]string{}, map[uint]*customOnboardingItem{}
	for _, app := range apps {
		if !app.Required || !slices.ContainsFunc(devices, func(d *customOnboardingDevice) bool { return app.offeredTo(d.Platform, d.GroupID) }) {
			continue
		}
		args := append([]any{ids}, app.reportedArgs()...)
		args = append(args, app.ID, customAppInstallInstalled, customAppInstallByRequired)
		query, args, err := sqlx.In(`
SELECT h.id FROM hosts h WHERE h.id IN (?) AND (`+customAppReportedSQL+`
  OR EXISTS (SELECT 1 FROM custom_app_installs i WHERE i.host_id = h.id AND i.app_id = ? AND i.status = ?
    AND i.seen_at IS NULL AND i.finished_at >= h.last_enrolled_at
    AND (i.source = ? OR i.finished_at > NOW(6) - INTERVAL 1 DAY)))`, args...)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "build required app query")
		}
		var have []uint
		if err := sqlx.SelectContext(ctx, customCore.db, &have, query, args...); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "select devices that have a required app")
		}
		pending, err := customAppPendingHosts(ctx, app.ID)
		if err != nil {
			return nil, err
		}
		for _, d := range devices {
			if !app.offeredTo(d.Platform, d.GroupID) {
				continue
			}
			if items[d.HostID] == nil {
				items[d.HostID] = &customOnboardingItem{Key: "apps", Name: "Required apps are installed", State: customOnboardingDone}
			}
			if slices.Contains(have, d.HostID) {
				continue
			}
			name := app.Name
			if _, ok := pending[d.HostID]; ok {
				name += " (installing)"
			}
			missing[d.HostID] = append(missing[d.HostID], name)
		}
	}
	for _, d := range devices {
		names := missing[d.HostID]
		if len(names) == 0 {
			continue
		}
		item := items[d.HostID]
		if item.State, item.Detail = customOnboardingOpen, "Missing: "+customNamesInWords(names); !d.ToldSoftware {
			item.State, item.Detail = customOnboardingUnknown, "Not checked yet"
		}
	}
	return items, nil
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints (registered by attachCustomRoutes in custom.go)
////////////////////////////////////////////////////////////////////////////////

func attachCustomOnboardingRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/onboarding", customListOnboardingEndpoint, nil)
	ue.POST("/api/_version_/fleet/custom/onboarding/hand_over", customHandOverEndpoint, customHandOverRequest{})
	ue.POST("/api/_version_/fleet/custom/onboarding/undo_hand_over", customUndoHandOverEndpoint, customHandOverRequest{})
	ue.PUT("/api/_version_/fleet/custom/onboarding/hosts/{id:[0-9]+}", customSetHandOverDateEndpoint, customSetHandOverDateRequest{})
}

type customOnboardingResponse struct {
	Devices []*customOnboardingDevice `json:"devices"`
	Err     error                     `json:"error,omitempty"`
}

func (r customOnboardingResponse) Error() error { return r.Err }

func customListOnboardingEndpoint(ctx context.Context, _ interface{}, _ fleet.Service) (fleet.Errorer, error) {
	// Whoever may see the devices may see which of them are being set up.
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customOnboardingResponse{Err: err}, nil
	}
	devices, err := customOnboardingDevices(ctx, nil)
	return customOnboardingResponse{Devices: devices, Err: err}, nil
}

// customOnboardingWritableHosts reads the devices and checks that the person may change
// each of them (admins and maintainers), before anything is changed.
func customOnboardingWritableHosts(ctx context.Context, ids []uint) ([]*fleet.Host, *fleet.User, error) {
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return nil, nil, err
	}
	hosts := make([]*fleet.Host, 0, len(ids))
	for _, id := range ids {
		host, err := customCore.ds.HostLite(ctx, id)
		if fleet.IsNotFound(err) && len(ids) > 1 {
			continue // deleted meanwhile: the others can go on
		}
		if err != nil {
			return nil, nil, ctxerr.Wrap(ctx, err, "get host")
		}
		if err := customCore.authz.Authorize(ctx, host, fleet.ActionWrite); err != nil {
			return nil, nil, err
		}
		hosts = append(hosts, host)
	}
	vc, ok := viewer.FromContext(ctx)
	if !ok || vc.User == nil {
		return nil, nil, fleet.ErrNoContext
	}
	return hosts, vc.User, nil
}

func customHandOverOpenKey(hostID uint) string { return fmt.Sprintf("handover:%d", hostID) }

type customHandOverRequest struct {
	HostIDs []uint `json:"host_ids"`
	// NewPassword are the accounts Windows is to ask for a new password at their next sign-in,
	// at most one on each of the devices.
	NewPassword []customNewPasswordFor `json:"new_password"`
}

type customNewPasswordFor struct {
	HostID   uint   `json:"host_id"`
	Username string `json:"username"`
}

// customNotAsked says why a device that was handed over will not ask for a new password.
type customNotAsked struct {
	HostID uint   `json:"host_id"`
	Reason string `json:"reason"`
}

type customHandOverResponse struct {
	// HostIDs are the devices it was done for: not those that were handed over before.
	HostIDs  []uint           `json:"host_ids"`
	NotAsked []customNotAsked `json:"not_asked,omitempty"`
	// StillAsking are devices whose hand-over was taken back, but where Windows had been told
	// to ask for a new password before that.
	StillAsking []uint `json:"still_asking,omitempty"`
	Err         error  `json:"error,omitempty"`
}

func (r customHandOverResponse) Error() error { return r.Err }

// customHandOverHosts is what handing over and taking it back have in common.
func customHandOverHosts(ctx context.Context, request interface{}) ([]*fleet.Host, *fleet.User, error) {
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return nil, nil, err
	}
	ids := slices.Compact(slices.Sorted(slices.Values(request.(*customHandOverRequest).HostIDs)))
	if len(ids) == 0 {
		return nil, nil, fleet.NewInvalidArgumentError("host_ids", "cannot be empty")
	}
	if len(ids) > customOnboardingHostsMax {
		return nil, nil, fleet.NewInvalidArgumentError("host_ids", fmt.Sprintf("at most %d devices at a time", customOnboardingHostsMax))
	}
	return customOnboardingWritableHosts(ctx, ids)
}

// customHandOverEndpoint hands devices over, whatever is still open on their checklists:
// the log says what was. Neither a checklist that cannot be read nor a device that cannot
// be told to ask for a new password stands in the way: the answer says which those are.
func customHandOverEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	fail := func(err error) (fleet.Errorer, error) { return customHandOverResponse{Err: err}, nil }
	hosts, user, err := customHandOverHosts(ctx, request)
	if err != nil {
		return fail(err)
	}
	askFor, err := customHandOverAccounts(ctx, request.(*customHandOverRequest).NewPassword)
	if err != nil {
		return fail(err)
	}
	// Half a list done and half not, because the browser went away, would help nobody.
	ctx = context.WithoutCancel(ctx)
	ids := make([]uint, 0, len(hosts))
	for _, h := range hosts {
		ids = append(ids, h.ID)
	}
	checklists := map[uint]*customOnboardingDevice{}
	devices, err := customOnboardingDevices(ctx, ids)
	if err != nil {
		customCoreLogError(ctx, "read the checklists of devices that are handed over", err)
	}
	for _, d := range devices {
		checklists[d.HostID] = d
	}
	resp := customHandOverResponse{HostIDs: []uint{}}
	for _, host := range hosts {
		if _, err := customCore.db.ExecContext(ctx, `
INSERT IGNORE INTO custom_onboarding_hosts (host_id) SELECT h.id FROM hosts h WHERE h.id = ? AND `+customOnboardingSQL("h.id"), host.ID); err != nil {
			return fail(ctxerr.Wrap(ctx, err, "make onboarding record"))
		}
		res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_onboarding_hosts SET handed_over_at = NOW(6), handed_over_by = ? WHERE host_id = ? AND handed_over_at IS NULL`, user.Email, host.ID)
		if err != nil {
			return fail(ctxerr.Wrap(ctx, err, "hand over device"))
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue // it is in use already
		}
		resp.HostIDs = append(resp.HostIDs, host.ID)
		if err := customNotifyClosedBy(ctx, customHandOverOpenKey(host.ID), user.Email); err != nil {
			customCoreLogError(ctx, "close the hand-over alert", err, "host_id", host.ID)
		}
		customCoreLogInfo(ctx, "device handed over", "host_id", host.ID, "user_email", user.Email)
		details := customLogDetails{}
		if d := checklists[host.ID]; d != nil { // without one nobody can say what was open
			details["open"], details["items"] = d.open(), len(d.Checklist)
		}
		if ask, ok := askFor[host.ID]; ok {
			account, err := customAskNewPassword(ctx, ask.host, user, ask.username)
			var cannot customScriptCannotRun
			switch {
			case err == nil:
				details["new_password"] = account
			case errors.As(err, &cannot):
				resp.NotAsked = append(resp.NotAsked, customNotAsked{host.ID, cannot.reason})
			default:
				customCoreLogError(ctx, "ask for a new password at hand-over", err, "host_id", host.ID)
				resp.NotAsked = append(resp.NotAsked, customNotAsked{host.ID, "Something went wrong on the server."})
			}
		}
		customLogHost(ctx, svc, customLogHandedOver, host, details)
	}
	return resp, nil
}

type customHandOverAccount struct {
	host     *fleet.Host
	username string
}

// customHandOverAccounts reads the devices that are to ask for a new password, and checks
// that the person may have that done.
func customHandOverAccounts(ctx context.Context, wanted []customNewPasswordFor) (map[uint]customHandOverAccount, error) {
	accounts := map[uint]customHandOverAccount{}
	for _, w := range wanted {
		host, _, err := customPasswordsAuthorize(ctx, w.HostID)
		if fleet.IsNotFound(err) {
			continue // deleted meanwhile
		}
		if err != nil {
			return nil, err
		}
		accounts[w.HostID] = customHandOverAccount{host, w.Username}
	}
	return accounts, nil
}

// customUndoHandOverEndpoint takes a hand-over back that was clicked a moment ago.
func customUndoHandOverEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	fail := func(err error) (fleet.Errorer, error) { return customHandOverResponse{Err: err}, nil }
	hosts, user, err := customHandOverHosts(ctx, request)
	if err != nil {
		return fail(err)
	}
	ctx = context.WithoutCancel(ctx)
	resp := customHandOverResponse{HostIDs: []uint{}}
	for _, host := range hosts {
		// The alert about the hand-over date was closed: it may come back.
		res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_onboarding_hosts SET handed_over_at = NULL, handed_over_by = '', due_told_at = NULL
WHERE host_id = ? AND handed_over_at > NOW(6) - INTERVAL ? SECOND`, host.ID, int(customOnboardingUndoFor.Seconds()))
		if err != nil {
			return fail(ctxerr.Wrap(ctx, err, "take back a hand-over"))
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		resp.HostIDs = append(resp.HostIDs, host.ID)
		asks, err := customTakeBackNewPassword(ctx, host.ID)
		if err != nil {
			customCoreLogError(ctx, "take back asking for a new password", err, "host_id", host.ID)
			asks = true // it may well still be on its way
		}
		if asks {
			resp.StillAsking = append(resp.StillAsking, host.ID)
		}
		customCoreLogInfo(ctx, "hand-over taken back", "host_id", host.ID, "user_email", user.Email)
		customLogHost(ctx, svc, customLogHandOverUndone, host, nil)
	}
	if len(resp.HostIDs) == 0 {
		return fail(&fleet.ConflictError{Message: "A hand-over can only be undone in the first minute."})
	}
	return resp, nil
}

var errCustomNotInOnboarding = &fleet.ConflictError{Message: "This device has been handed over already."}

// customOnboardingHost reads one device that is in onboarding and that the person may change.
func customOnboardingHost(ctx context.Context, id uint) (*fleet.Host, *customOnboardingDevice, *fleet.User, error) {
	hosts, user, err := customOnboardingWritableHosts(ctx, []uint{id})
	if err != nil {
		return nil, nil, nil, err
	}
	devices, err := customOnboardingDevices(ctx, []uint{id})
	if err != nil {
		return nil, nil, nil, err
	}
	if len(devices) == 0 {
		return nil, nil, nil, errCustomNotInOnboarding
	}
	return hosts[0], devices[0], user, nil
}

type customSetHandOverDateRequest struct {
	ID uint `url:"id"`
	// DueOn is a day ("2027-01-31"), or "" for none.
	DueOn string `json:"due_on"`
}

type customEmptyResponse struct {
	Err error `json:"error,omitempty"`
}

func (r customEmptyResponse) Error() error { return r.Err }

func customSetHandOverDateEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customSetHandOverDateRequest)
	host, device, _, err := customOnboardingHost(ctx, req.ID)
	if err != nil {
		return customEmptyResponse{Err: err}, nil
	}
	var due any
	if req.DueOn != "" {
		day, err := time.Parse(time.DateOnly, req.DueOn)
		if err != nil || day.Year() < 2000 || day.Year() > 2100 {
			return customEmptyResponse{Err: fleet.NewInvalidArgumentError("due_on", "Enter a date")}, nil
		}
		due = req.DueOn
	}
	if req.DueOn == device.DueOn {
		return customEmptyResponse{}, nil
	}
	if _, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_onboarding_hosts (host_id, due_on, due_set_at) VALUES (?, ?, NOW(6))
ON DUPLICATE KEY UPDATE due_on = VALUES(due_on), due_set_at = VALUES(due_set_at), due_told_at = NULL`, host.ID, due); err != nil {
		return customEmptyResponse{Err: ctxerr.Wrap(ctx, err, "save hand-over date")}, nil
	}
	// The alert was about the day it had.
	if err := customNotifyResolved(ctx, customHandOverOpenKey(host.ID)); err != nil {
		customCoreLogError(ctx, "close the hand-over alert", err, "host_id", host.ID)
	}
	customLogHost(ctx, svc, customLogHandOverDate, host, customLogDetails{"date": req.DueOn})
	return customEmptyResponse{}, nil
}

////////////////////////////////////////////////////////////////////////////////
// Every minute (from customCoreLoop)
////////////////////////////////////////////////////////////////////////////////

func customOnboardingSweep(ctx context.Context) error {
	for _, stmt := range []string{
		`DELETE o FROM custom_onboarding_hosts o LEFT JOIN hosts h ON h.id = o.host_id WHERE h.id IS NULL`,
		`DELETE r FROM custom_account_renames r LEFT JOIN hosts h ON h.id = r.host_id WHERE h.id IS NULL`,
	} {
		if _, err := customCore.db.ExecContext(ctx, stmt); err != nil {
			return ctxerr.Wrap(ctx, err, "forget the onboarding of deleted devices")
		}
	}
	if err := customHeldAlertsSweep(ctx); err != nil {
		return err
	}
	return customHandOverDatesSweep(ctx)
}

// customHandOverDatesSweep tells IT the day before a hand-over that something is still
// open, once per date, and closes the alert when nothing is any more. A date set on the day
// itself or the day before is not news to whoever just set it: that one is told a day later.
func customHandOverDatesSweep(ctx context.Context) error {
	// A date changed or a device handed over while this last ran: the alert is about nothing.
	var stale []string
	if err := sqlx.SelectContext(ctx, customCore.db, &stale, `
SELECT n.open_key FROM custom_notifications n
LEFT JOIN custom_onboarding_hosts o ON o.host_id = n.host_id AND o.handed_over_at IS NULL AND o.due_told_at IS NOT NULL
WHERE n.open_key LIKE 'handover:%' AND o.host_id IS NULL`); err != nil {
		return ctxerr.Wrap(ctx, err, "select hand-over alerts about nothing")
	}
	for _, key := range stale {
		if err := customNotifyResolved(ctx, key); err != nil {
			return err
		}
	}
	var rows []struct {
		HostID uint `db:"host_id"`
		Told   bool `db:"told"`
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &rows, `
SELECT o.host_id, (o.due_told_at IS NOT NULL) AS told FROM custom_onboarding_hosts o
WHERE o.handed_over_at IS NULL AND o.due_on <= CURDATE() + INTERVAL 1 DAY AND o.due_set_at < CURDATE()
  AND (o.due_told_at IS NULL OR EXISTS (SELECT 1 FROM custom_notifications n WHERE n.open_key = CONCAT('handover:', o.host_id)))`); err != nil {
		return ctxerr.Wrap(ctx, err, "select hand-overs that are close")
	}
	told, ids := map[uint]bool{}, []uint{}
	for _, r := range rows {
		told[r.HostID] = r.Told
		ids = append(ids, r.HostID)
	}
	devices, err := customOnboardingDevices(ctx, ids)
	if err != nil {
		return err
	}
	for _, d := range devices {
		open := d.open()
		if len(open) == 0 {
			if err := customNotifyResolved(ctx, customHandOverOpenKey(d.HostID)); err != nil {
				return err
			}
			continue
		}
		if told[d.HostID] {
			continue
		}
		day, err := time.Parse(time.DateOnly, d.DueOn)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "read hand-over date")
		}
		// Noted first, and only for this very date: it may just have been changed.
		res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_onboarding_hosts SET due_told_at = NOW(6) WHERE host_id = ? AND due_on = ? AND due_told_at IS NULL AND handed_over_at IS NULL`, d.HostID, d.DueOn)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "note that a hand-over date is told")
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyHandOverDue, HostID: d.HostID,
			Detail: "Hand-over is on " + day.Format("2 January 2006") + ". Still open: " + strings.Join(open, ", ") + ".",
		}, customHandOverOpenKey(d.HostID)); err != nil {
			_, undoErr := customCore.db.ExecContext(ctx, `UPDATE custom_onboarding_hosts SET due_told_at = NULL WHERE host_id = ?`, d.HostID)
			return errors.Join(err, undoErr)
		}
	}
	return nil
}

// customAlertWaits says whether an alert is held back because its device is in onboarding.
// Only what Fleet finds by itself waits: not what someone asked for and is waiting for (a
// lock, an erase, an app, a new password), nor an agent that was removed.
func customAlertWaits(ctx context.Context, n customNotification) (bool, error) {
	switch n.Type {
	case customNotifyPolicyFailed, customNotifyFixDidNotHelp, customNotifyNoAnswer, customNotifyDeviceSilent:
	case customNotifyScriptFailed:
		if n.Script == customScriptAskNewPassword {
			return false, nil
		}
	case customNotifyAppInstallFailed:
		if !n.Unasked {
			return false, nil
		}
	default:
		return false, nil
	}
	var quiet bool
	err := sqlx.GetContext(ctx, customCore.db, &quiet, `SELECT `+customOnboardingQuietSQL("h.id")+` FROM hosts h WHERE h.id = ?`, n.HostID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, ctxerr.Wrap(ctx, err, "look whether a device is in onboarding")
	}
	return quiet, nil
}

// customHeldAlertsSweep lets the alerts of devices that were handed over go. Those that
// settled themselves meanwhile are dropped: nobody was ever told.
func customHeldAlertsSweep(ctx context.Context) error {
	// Looked up first: most of the time there is none, and a delete would lock the whole table.
	var settled []uint
	if err := sqlx.SelectContext(ctx, customCore.db, &settled, `SELECT id FROM custom_notifications WHERE held = 1 AND open_key IS NULL`); err != nil {
		return ctxerr.Wrap(ctx, err, "select settled alerts that were held back")
	}
	for _, id := range settled {
		if _, err := customCore.db.ExecContext(ctx, `DELETE FROM custom_notifications WHERE id = ?`, id); err != nil {
			return ctxerr.Wrap(ctx, err, "drop a settled alert that was held back")
		}
	}
	var due []struct {
		customNotification
		OpenKey string `db:"open_key"`
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &due, `
SELECT n.id, n.type, n.host_id, n.host_name, n.policy_id, n.policy_name, n.script, n.script_name, n.actor, n.detail, n.subject, n.link, n.open_key
FROM custom_notifications n WHERE n.held = 1 AND n.open_key IS NOT NULL AND NOT `+customOnboardingQuietSQL("n.host_id")+`
ORDER BY n.id`); err != nil {
		return ctxerr.Wrap(ctx, err, "select alerts to let go")
	}
	for _, n := range due {
		// As a new entry, so that it is where the newest ones are.
		err := common_mysql.WithTxx(ctx, customCore.db, func(tx sqlx.ExtContext) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM custom_notifications WHERE id = ? AND open_key = ?`, n.ID, n.OpenKey)
			if err != nil {
				return err
			}
			if gone, _ := res.RowsAffected(); gone == 0 {
				return nil // settled in this very moment
			}
			return customInsertNotification(ctx, tx, n.customNotification, n.OpenKey, false)
		}, customCore.logger)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "let an alert go")
		}
	}
	return nil
}
