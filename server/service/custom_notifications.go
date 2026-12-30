package service

// CUSTOM: notifications. The Notifications page: things IT should know about, written by
// our own features (policy automation, the recovery key store) into our own table.
//
// Four kinds need attention and stay open until the problem is gone or someone marks
// them as done: a device fails a policy, a fix did not help, a script failed, a check is
// not answering. There is at most one open entry per device and subject, so the same
// problem is not reported again at every check-in. Four kinds are a record to read:
// a recovery key was shown, a new device was added, an account's password was changed,
// that new password was shown.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	mysql_driver "github.com/go-sql-driver/mysql"
	"github.com/jmoiron/sqlx"
)

const (
	customNotifyPolicyFailed  = "policy_failed"
	customNotifyFixDidNotHelp = "fix_did_not_help"
	customNotifyScriptFailed  = "script_failed"
	customNotifyNoAnswer      = "check_not_answering"
	customNotifyKeyShown      = "recovery_key_shown"
	customNotifyNewDevice     = "new_device"
	// customNotifyPasswordChanged: a device changed an account's password as asked (custom_passwords.go).
	customNotifyPasswordChanged = "password_changed"
	// customNotifyPasswordShown: someone read that new password in Fleet.
	customNotifyPasswordShown = "password_shown"
	// Erasing a device (custom_erase.go): an admin asked for it, the device accepted it,
	// and, needing attention, it could not be done.
	customNotifyEraseRequested = "erase_requested"
	customNotifyEraseStarted   = "erase_started"
	customNotifyEraseFailed    = "erase_failed"
	// An erase that had been canceled in Fleet and that the device carried out all the same.
	customNotifyEraseNotStopped = "erase_not_stopped"
	// A record: a device picked an erase up, never answered, and was then set up again.
	customNotifyEraseUnconfirmed = "erase_unconfirmed"
	// A device ran the erase script and did not say whether the erase was started.
	customNotifyEraseUnclear = "erase_unclear"
	// A record: an admin dismissed "Erase did not go through" for a device.
	customNotifyEraseDismissed = "erase_dismissed"
	// Locking a device (custom_lock.go). Records: an admin asked for it, the device locked
	// itself, the device was unlocked and starts by itself again. Needing attention: it
	// was not locked, it did not say whether it was, it is locked but has not restarted,
	// it was unlocked and the key someone read could not be replaced.
	customNotifyLockRequested    = "lock_requested"
	customNotifyLockDone         = "lock_done"
	customNotifyLockLifted       = "lock_lifted"
	customNotifyLockFailed       = "lock_failed"
	customNotifyLockUnclear      = "lock_unclear"
	customNotifyLockNotRestarted = "lock_not_restarted"
	customNotifyLockKeyKept      = "lock_key_kept"

	// The App catalog. Requested: someone at a device asked for an app that is not on its
	// list (Subject: the app, Link: its web address, Detail: why, Actor: the device's
	// "Used by" email). Install failed: Subject is the app, Detail the reason.
	customNotifyAppRequested     = "app_requested"
	customNotifyAppInstallFailed = "app_install_failed"
	// Devices behind: one entry per app (Subject) once devices have had an older version
	// than the current one for longer than the grace period. Link changed: the installer
	// behind an app's download link is now signed by someone else, or of another kind.
	customNotifyAppBehind      = "app_devices_behind"
	customNotifyAppLinkChanged = "app_link_changed"
	// Agent protection (custom_agent_protection.go). Needing attention: a Windows device
	// checks in over MDM without its agent, the agent did not come back after its
	// installer was sent, nothing was heard from a device for two weeks. A record: the
	// agent reports again.
	customNotifyAgentRemoved = "agent_removed"
	customNotifyAgentNotBack = "agent_not_back"
	customNotifyAgentBack    = "agent_back"
	customNotifyDeviceSilent = "device_silent"
	// Onboarding (custom_onboarding.go): a device is to be handed over tomorrow, and
	// something on its checklist is still open.
	customNotifyHandOverDue = "hand_over_due"

	customNotificationsListMax = 500
	customNotifyDetailMaxLen   = 1000

	// customNewDeviceSettle gives a new device time to report its name before it is announced.
	customNewDeviceSettle        = 90 * time.Second
	customNewDeviceWatermark     = "new_device_last_host_id"
	customNewDevicesPerTick      = 200
	customNotifyClosedByResolved = "resolved"
)

var customNotificationTables = []string{`
CREATE TABLE IF NOT EXISTS custom_notifications (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  type        VARCHAR(32) COLLATE utf8mb4_unicode_ci NOT NULL,
  host_id     INT UNSIGNED NOT NULL DEFAULT 0,
  host_name   VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  policy_id   INT UNSIGNED NULL,
  policy_name VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  script      VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  script_name VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  actor       VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  detail      VARCHAR(1000) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  open_key    VARCHAR(160) COLLATE utf8mb4_unicode_ci NULL,
  created_at  TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  closed_at   TIMESTAMP(6) NULL,
  closed_by   VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  subject     VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  link        VARCHAR(500) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  held        TINYINT(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY idx_custom_notifications_open (open_key),
  KEY idx_custom_notifications_created (created_at),
  KEY idx_custom_notifications_host (host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

// customNotification is one entry. An entry that needs attention carries an open key
// while it is open; MySQL's unique index on it is what keeps it to one per subject.
type customNotification struct {
	ID         uint64 `json:"id" db:"id"`
	Type       string `json:"type" db:"type"`
	HostID     uint   `json:"host_id" db:"host_id"`
	HostName   string `json:"host_name" db:"host_name"`
	PolicyID   *uint  `json:"policy_id,omitempty" db:"policy_id"`
	PolicyName string `json:"policy_name,omitempty" db:"policy_name"`
	Script     string `json:"-" db:"script"`
	ScriptName string `json:"script_name,omitempty" db:"script_name"`
	Actor      string `json:"actor,omitempty" db:"actor"`
	Detail     string `json:"detail,omitempty" db:"detail"`
	// Subject and Link are only used by the App catalog's entries: the app, and the web
	// address someone gave for it.
	Subject   string     `json:"subject,omitempty" db:"subject"`
	Link      string     `json:"link,omitempty" db:"link"`
	CreatedAt time.Time  `json:"created_at" db:"created_at"`
	ClosedAt  *time.Time `json:"closed_at,omitempty" db:"closed_at"`
	ClosedBy  string     `json:"closed_by,omitempty" db:"closed_by"`

	// Unasked is for a failed app install that Fleet started by itself. Not stored.
	Unasked bool `json:"-" db:"-"`
	// HostExists is false once the device was deleted from Fleet; HostName is then the name it had.
	HostExists bool `json:"host_exists" db:"-"`
	// HostPlatform is Fleet's platform of a device that still exists ("windows", "darwin", ...).
	HostPlatform string `json:"host_platform,omitempty" db:"-"`
	// NeedsAttention is false for the kinds that are only a record.
	NeedsAttention bool `json:"needs_attention" db:"-"`
	Open           bool `json:"open" db:"is_open"`
}

func customNotificationNeedsAttention(kind string) bool {
	switch kind {
	case customNotifyPolicyFailed, customNotifyFixDidNotHelp, customNotifyScriptFailed, customNotifyNoAnswer,
		customNotifyEraseFailed, customNotifyEraseNotStopped, customNotifyEraseUnclear,
		customNotifyLockFailed, customNotifyLockUnclear, customNotifyLockNotRestarted, customNotifyLockKeyKept,
		customNotifyAppRequested, customNotifyAppInstallFailed, customNotifyAppBehind, customNotifyAppLinkChanged,
		customNotifyAgentRemoved, customNotifyAgentNotBack, customNotifyDeviceSilent, customNotifyHandOverDue:
		return true
	}
	return false
}

// Open keys. A failing policy has one entry per device whatever its kind ("failed" or
// "fix did not help"), so the two share a key.
func customPolicyOpenKey(hostID, policyID uint) string {
	return fmt.Sprintf("policy:%d:%d", hostID, policyID)
}

func customNoAnswerOpenKey(hostID, policyID uint) string {
	return fmt.Sprintf("noanswer:%d:%d", hostID, policyID)
}

func customScriptOpenKey(hostID uint, script string) string {
	return fmt.Sprintf("script:%d:%s", hostID, script)
}

// customCleanText makes device- or user-supplied text safe to store and show in one line.
func customCleanText(text string, maxRunes int) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	text = strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(text) > maxRunes {
		text = string([]rune(text)[:maxRunes-1]) + "…"
	}
	return text
}

// customNotify stores an entry. With an open key it is an entry that needs attention, and
// nothing is stored (false is returned) while one with that key is still open. An alert of
// a device in onboarding is stored too, and shown once the device was handed over.
func customNotify(ctx context.Context, n customNotification, openKey string) (bool, error) {
	if n.HostName == "" && n.HostID != 0 {
		if label, ok := customHostLabelOf(ctx, n.HostID); ok {
			n.HostName = label.Name
		}
	}
	held, err := customAlertWaits(ctx, n)
	if err != nil {
		return false, err
	}
	err = customInsertNotification(ctx, customCore.db, n, openKey, held)
	var mysqlErr *mysql_driver.MySQLError
	isOpen := func() bool { return errors.As(err, &mysqlErr) && mysqlErr.Number == 1062 }
	if isOpen() && !held {
		// One that is held back, so that nobody sees it, makes room for this one.
		res, delErr := customCore.db.ExecContext(ctx, `DELETE FROM custom_notifications WHERE open_key = ? AND held = 1`, openKey)
		if delErr != nil {
			return false, ctxerr.Wrap(ctx, delErr, "replace a custom notification that is held back")
		}
		if gone, _ := res.RowsAffected(); gone > 0 {
			err = customInsertNotification(ctx, customCore.db, n, openKey, false)
		}
	}
	switch {
	case isOpen():
		return false, nil // one with this key is open already
	case err != nil:
		return false, ctxerr.Wrap(ctx, err, "insert custom notification")
	}
	return true, nil
}

func customInsertNotification(ctx context.Context, db sqlx.ExecerContext, n customNotification, openKey string, held bool) error {
	var key any
	if openKey != "" {
		key = openKey
	}
	_, err := db.ExecContext(ctx, `
INSERT INTO custom_notifications
  (type, host_id, host_name, policy_id, policy_name, script, script_name, actor, detail, subject, link, open_key, held)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		n.Type, n.HostID, customCleanText(n.HostName, 255), n.PolicyID, customCleanText(n.PolicyName, 255),
		n.Script, customCleanText(n.ScriptName, 255), customCleanText(n.Actor, 255),
		customCleanText(n.Detail, customNotifyDetailMaxLen), customCleanText(n.Subject, 255), customCleanText(n.Link, 500), key, held)
	return err
}

// customNotifyResolved closes the open entry with that key, if there is one, because the
// problem is gone.
func customNotifyResolved(ctx context.Context, openKey string) error {
	return customNotifyClosedBy(ctx, openKey, customNotifyClosedByResolved)
}

// customNotifyClosedBy closes the open entry with that key, if there is one, in the name
// of who settled it (a user's email when a person did, on the device's own page).
func customNotifyClosedBy(ctx context.Context, openKey, who string) error {
	_, err := customCore.db.ExecContext(ctx, `
UPDATE custom_notifications SET closed_at = NOW(6), closed_by = ?, open_key = NULL WHERE open_key = ?`,
		customCleanText(who, 255), openKey)
	return ctxerr.Wrap(ctx, err, "close custom notification")
}

// customNotifyResolvedLike closes every open entry whose key starts with prefix.
func customNotifyResolvedLike(ctx context.Context, prefix string) error {
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(prefix)
	_, err := customCore.db.ExecContext(ctx, `
UPDATE custom_notifications SET closed_at = NOW(6), closed_by = ?, open_key = NULL WHERE open_key LIKE ?`,
		customNotifyClosedByResolved, escaped+"%")
	return ctxerr.Wrap(ctx, err, "close custom notifications")
}

////////////////////////////////////////////////////////////////////////////////
// New devices
////////////////////////////////////////////////////////////////////////////////

// customNotifyNewDevices announces host records created since the last look. Fleet gives a
// device a new record only when it enrolls for the first time (or again after it was
// deleted), so a new record is a new device. There is no hook in the enrollment code: the
// records are simply read in order of their ID.
func customNotifyNewDevices(ctx context.Context) error {
	mark, err := customSetting(ctx, customNewDeviceWatermark)
	if err != nil {
		return err
	}
	if mark == "" {
		// First run: the devices that are already here are not news.
		var maxID uint
		if err := sqlx.GetContext(ctx, customCore.db, &maxID, `SELECT COALESCE(MAX(id), 0) FROM hosts`); err != nil {
			return ctxerr.Wrap(ctx, err, "select newest host")
		}
		return customSetSetting(ctx, customNewDeviceWatermark, strconv.FormatUint(uint64(maxID), 10))
	}
	last, err := strconv.ParseUint(mark, 10, 32)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "parse new device watermark")
	}

	var hosts []struct {
		ID    uint `db:"id"`
		Ready bool `db:"ready"`
	}
	err = sqlx.SelectContext(ctx, customCore.db, &hosts, `
SELECT id, (created_at <= NOW() - INTERVAL ? SECOND) AS ready
FROM hosts WHERE id > ? ORDER BY id LIMIT ?`,
		int(customNewDeviceSettle.Seconds()), last, customNewDevicesPerTick)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select new hosts")
	}
	for _, h := range hosts {
		if !h.Ready {
			break // in ID order, so that none is skipped
		}
		detail := "No group"
		if fleet.CustomGroupsReady.Load() {
			if group, err := customGroupsOfHost(ctx, h.ID); err == nil && group != nil {
				detail = "Group: " + group.Name
			}
		}
		if _, err := customNotify(ctx, customNotification{Type: customNotifyNewDevice, HostID: h.ID, Detail: detail}, ""); err != nil {
			return err
		}
		if err := customSetSetting(ctx, customNewDeviceWatermark, strconv.FormatUint(uint64(h.ID), 10)); err != nil {
			return err
		}
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints (registered by attachCustomRoutes in custom.go)
////////////////////////////////////////////////////////////////////////////////

func attachCustomNotificationRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/notifications", customListNotificationsEndpoint, customListNotificationsRequest{})
	ue.GET("/api/_version_/fleet/custom/notifications/count", customCountNotificationsEndpoint, nil)
	ue.POST("/api/_version_/fleet/custom/notifications/{id:[0-9]+}/done", customDoneNotificationEndpoint, customDoneNotificationRequest{})
}

type customListNotificationsRequest struct {
	// Show is "attention" (open entries that need attention, the default), "info", "closed" or "all".
	Show string `query:"show,optional"`
	// Type narrows the list to one kind of entry (one of customNotificationTypes); empty is every kind.
	Type string `query:"type,optional"`
	// BeforeID reads on from an earlier answer: only entries older than this one.
	BeforeID uint `query:"before_id,optional"`
}

type customListNotificationsResponse struct {
	Notifications []customNotification `json:"notifications"`
	// OpenCount is the number of open entries that need attention, whatever is listed.
	OpenCount uint  `json:"open_count"`
	Err       error `json:"error,omitempty"`
}

func (r customListNotificationsResponse) Error() error { return r.Err }

type customCountNotificationsResponse struct {
	Open uint  `json:"open"`
	Err  error `json:"error,omitempty"`
}

func (r customCountNotificationsResponse) Error() error { return r.Err }

type customDoneNotificationRequest struct {
	ID uint64 `url:"id"`
}

type customDoneNotificationResponse struct {
	Err error `json:"error,omitempty"`
}

func (r customDoneNotificationResponse) Error() error { return r.Err }

type customNotificationNotFound struct{}

func (customNotificationNotFound) Error() string       { return "Notification not found." }
func (customNotificationNotFound) IsNotFound() bool    { return true }
func (customNotificationNotFound) IsClientError() bool { return true }

// customNotificationTypes is every kind of entry there is: what the list can be narrowed
// to. A new kind goes here (a test compares this list with the constants above) and in
// the web interface's TYPE_LABELS.
var customNotificationTypes = []string{
	customNotifyPolicyFailed, customNotifyFixDidNotHelp, customNotifyScriptFailed, customNotifyNoAnswer,
	customNotifyKeyShown, customNotifyNewDevice, customNotifyPasswordChanged, customNotifyPasswordShown,
	customNotifyEraseRequested, customNotifyEraseStarted, customNotifyEraseFailed, customNotifyEraseNotStopped,
	customNotifyEraseUnconfirmed, customNotifyEraseUnclear, customNotifyEraseDismissed,
	customNotifyLockRequested, customNotifyLockDone, customNotifyLockLifted, customNotifyLockFailed,
	customNotifyLockUnclear, customNotifyLockNotRestarted, customNotifyLockKeyKept,
	customNotifyAppRequested, customNotifyAppInstallFailed, customNotifyAppBehind, customNotifyAppLinkChanged,
	customNotifyAgentRemoved, customNotifyAgentNotBack, customNotifyAgentBack, customNotifyDeviceSilent, customNotifyHandOverDue,
}

// customNotificationColumns are columns added after the table first went out.
var customNotificationColumns = []customColumn{
	{"custom_notifications", "subject", "VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT ''"},
	{"custom_notifications", "link", "VARCHAR(500) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT ''"},
	// An alert of a device in onboarding: open like any other, and shown to nobody until
	// the device is handed over (custom_onboarding.go).
	{"custom_notifications", "held", "TINYINT(1) NOT NULL DEFAULT 0"},
}

var customAttentionTypes = []string{
	customNotifyPolicyFailed, customNotifyFixDidNotHelp, customNotifyScriptFailed, customNotifyNoAnswer,
	customNotifyEraseFailed, customNotifyEraseNotStopped, customNotifyEraseUnclear,
	customNotifyLockFailed, customNotifyLockUnclear, customNotifyLockNotRestarted, customNotifyLockKeyKept,
	customNotifyAppRequested, customNotifyAppInstallFailed, customNotifyAppBehind, customNotifyAppLinkChanged,
	customNotifyAgentRemoved, customNotifyAgentNotBack, customNotifyDeviceSilent, customNotifyHandOverDue,
}

func customListNotificationsEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customListNotificationsRequest)
	// Whoever may see the devices may see what happened to them.
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customListNotificationsResponse{Err: err}, nil
	}
	var where string
	switch req.Show {
	case "", "attention":
		where = `open_key IS NOT NULL`
	case "info":
		// Every kind that is only a record.
		where = `type NOT IN ('` + strings.Join(customAttentionTypes, `', '`) + `')`
	case "closed":
		where = `closed_at IS NOT NULL`
	case "all":
		where = `1 = 1`
	default:
		return customListNotificationsResponse{Err: fleet.NewInvalidArgumentError("show", "must be attention, info, closed or all")}, nil
	}
	args := []any{}
	if req.Type != "" {
		if !slices.Contains(customNotificationTypes, req.Type) {
			return customListNotificationsResponse{Err: fleet.NewInvalidArgumentError("type", "is not a kind of notification")}, nil
		}
		// In the query, so that the limit counts entries of this kind only: older ones
		// are found however much else has happened since.
		where += ` AND type = ?`
		args = append(args, req.Type)
	}
	if req.BeforeID != 0 {
		where += ` AND id < ?`
		args = append(args, req.BeforeID)
	}
	args = append(args, customNotificationsListMax)
	list := []customNotification{}
	err := sqlx.SelectContext(ctx, customCore.db, &list, `
SELECT id, type, host_id, host_name, policy_id, policy_name, script, script_name, actor, detail, subject, link,
  created_at, closed_at, closed_by, (open_key IS NOT NULL) AS is_open
FROM custom_notifications WHERE held = 0 AND `+where+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return customListNotificationsResponse{Err: ctxerr.Wrap(ctx, err, "select custom notifications")}, nil
	}

	// Show devices by the name they have now; a deleted device keeps the name it had.
	ids := make([]uint, 0, len(list))
	seen := make(map[uint]struct{}, len(list))
	for _, n := range list {
		if _, ok := seen[n.HostID]; !ok && n.HostID != 0 {
			seen[n.HostID] = struct{}{}
			ids = append(ids, n.HostID)
		}
	}
	labels, err := customHostLabels(ctx, ids)
	if err != nil {
		return customListNotificationsResponse{Err: err}, nil
	}
	for i := range list {
		n := &list[i]
		n.NeedsAttention = customNotificationNeedsAttention(n.Type)
		if label, ok := labels[n.HostID]; ok {
			n.HostExists, n.HostName, n.HostPlatform = true, label.Name, label.Platform
		}
	}

	open, err := customNotificationsOpenCount(ctx)
	if err != nil {
		return customListNotificationsResponse{Err: err}, nil
	}
	return customListNotificationsResponse{Notifications: list, OpenCount: open}, nil
}

func customCountNotificationsEndpoint(ctx context.Context, _ interface{}, _ fleet.Service) (fleet.Errorer, error) {
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customCountNotificationsResponse{Err: err}, nil
	}
	open, err := customNotificationsOpenCount(ctx)
	if err != nil {
		return customCountNotificationsResponse{Err: err}, nil
	}
	return customCountNotificationsResponse{Open: open}, nil
}

func customNotificationsOpenCount(ctx context.Context) (uint, error) {
	var open uint
	err := sqlx.GetContext(ctx, customCore.db, &open, `SELECT COUNT(*) FROM custom_notifications WHERE open_key IS NOT NULL AND held = 0`)
	return open, ctxerr.Wrap(ctx, err, "count open custom notifications")
}

func customDoneNotificationEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customDoneNotificationRequest)
	// Same right as setting up what produces them: managing policies (admins and maintainers).
	if err := customCoreAuthorize(ctx, &fleet.Policy{}, fleet.ActionWrite); err != nil {
		return customDoneNotificationResponse{Err: err}, nil
	}
	vc, ok := viewer.FromContext(ctx)
	if !ok || vc.User == nil {
		return customDoneNotificationResponse{Err: fleet.ErrNoContext}, nil
	}
	var entry struct {
		Kind     string `db:"type"`
		HostID   uint   `db:"host_id"`
		HostName string `db:"host_name"`
	}
	if err := sqlx.GetContext(ctx, customCore.db, &entry, `SELECT type, host_id, host_name FROM custom_notifications WHERE id = ?`, req.ID); err != nil {
		return customDoneNotificationResponse{Err: customNotificationNotFound{}}, nil //nolint:nilerr // not found, or unreadable: nothing to mark
	}
	if !customNotificationNeedsAttention(entry.Kind) {
		return customDoneNotificationResponse{Err: fleet.NewInvalidArgumentError("id", "this entry is a record, there is nothing to mark as done")}, nil
	}
	// The open key goes, so a new entry can be opened if the problem is reported again.
	res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_notifications SET closed_at = NOW(6), closed_by = ?, open_key = NULL WHERE id = ? AND closed_at IS NULL`,
		vc.User.Email, req.ID)
	if err != nil {
		return customDoneNotificationResponse{Err: ctxerr.Wrap(ctx, err, "mark custom notification as done")}, nil
	}
	if n, _ := res.RowsAffected(); n > 0 {
		customLog(ctx, svc, customLogAlertDone, customLogDetails{"alert_type": entry.Kind, "host_id": entry.HostID, "host_display_name": entry.HostName})
	}
	return customDoneNotificationResponse{}, nil
}
