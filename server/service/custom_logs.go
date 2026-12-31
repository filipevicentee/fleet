package service

// CUSTOM: logs. What people do with our own features is written to Fleet's activity feed,
// beside Fleet's own entries (the console's Logs page). An entry says who did what to
// which device, group, policy or app. NEVER put a secret in one (a password, recovery key,
// enroll secret or token): everyone who may sign in can read the feed.

import (
	"context"
	"encoding/json"
	"slices"

	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/jmoiron/sqlx"
)

// The kinds of entries. Fleet's own dashboard shows a kind it does not know as these words
// followed by the first detail whose key contains "_name", so they read as a sentence. A
// kind Fleet has itself must not be used (TestCustomLogKindsAreOurs).
const (
	customLogGroupCreated        = "created_device_group"
	customLogGroupEdited         = "edited_device_group"
	customLogGroupDeleted        = "deleted_device_group"
	customLogGroupPolicies       = "edited_device_group_policies"
	customLogPolicyGroups        = "edited_policy_groups"
	customLogGroupSecretLinked   = "linked_device_group_enroll_secret"
	customLogGroupSecretUnlinked = "unlinked_device_group_enroll_secret"
	customLogGroupJoined         = "moved_device_to_group"
	customLogGroupLeft           = "removed_device_from_group"

	customLogDeviceRenamed     = "renamed_device"
	customLogUsedBySet         = "set_device_user"
	customLogUsedByRemoved     = "removed_device_user"
	customLogRestart           = "requested_device_restart"
	customLogShutdown          = "requested_device_shutdown"
	customLogPasswordChange    = "requested_password_change"
	customLogPasswordShown     = "viewed_device_password"
	customLogRecoveryKeyShown  = "viewed_recovery_key"
	customLogArchivedKeyShown  = "viewed_archived_recovery_key"
	customLogRecoveryKeyScript = "requested_new_recovery_key"
	customLogLock              = "requested_device_lock"
	customLogLockWithdrawn     = "withdrew_device_lock"
	customLogErase             = "requested_device_erase"
	customLogEraseWithdrawn    = "withdrew_device_erase"
	customLogEraseDismissed    = "dismissed_device_erase"

	customLogAppAdded        = "added_catalog_app"
	customLogAppEdited       = "edited_catalog_app"
	customLogAppFileReplaced = "replaced_catalog_app_file"
	customLogAppFileDeleted  = "deleted_catalog_app_file"
	customLogAppDeleted      = "deleted_catalog_app"
	customLogAppInstall      = "requested_catalog_app_install"

	customLogAutomationOn       = "enabled_automatic_script_runs"
	customLogAutomationOff      = "disabled_automatic_script_runs"
	customLogPolicyAutomation   = "edited_policy_automation"
	customLogBuiltinPoliciesOn  = "enabled_builtin_policies"
	customLogBuiltinPoliciesOff = "disabled_builtin_policies"
	customLogAlertDone          = "closed_alert"

	customLogAgentProtectionOn     = "enabled_agent_protection"
	customLogAgentProtectionOff    = "disabled_agent_protection"
	customLogAgentInstallerAdded   = "added_agent_installer"
	customLogAgentInstallerDeleted = "deleted_agent_installer"
	customLogAgentPaused           = "paused_agent_protection"
	customLogAgentResumed          = "resumed_agent_protection"

	customLogHandedOver     = "handed_over_device"
	customLogHandOverUndone = "took_back_device_hand_over"
	customLogHandOverDate   = "set_device_hand_over_date"
	customLogNameChange     = "requested_account_name_change"
	customLogAssist         = "requested_remote_assist"
)

// customLogDetails is what an entry says besides who and when. "host_id" together with
// "host_display_name" is shown with the device's name of today (customActivityOverlay).
type customLogDetails map[string]any

type customLogEntry struct {
	kind    string
	details customLogDetails
}

var _ activity_api.ActivityDetails = customLogEntry{}

func (e customLogEntry) ActivityName() string         { return e.kind }
func (e customLogEntry) MarshalJSON() ([]byte, error) { return json.Marshal(e.details) }

// customLog records what the signed-in user has just done. It is called after the work is
// done, so it never fails the request: an entry that cannot be written is only reported in
// the server's own log.
//
// What changed nothing is no entry, where the console can ask for it. A switch set again to
// what it was, which takes a direct API call, is one.
//
// The entries are not linked to the device's own activity list on Fleet's host page: that
// page breaks on kinds it does not know.
func customLog(ctx context.Context, svc fleet.Service, kind string, details customLogDetails) {
	if svc == nil {
		return // our unit tests call the endpoints without a service
	}
	if details == nil {
		details = customLogDetails{}
	}
	// The browser may be gone by now; the entry is written all the same.
	ctx = context.WithoutCancel(ctx)
	if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), customLogEntry{kind: kind, details: details}); err != nil {
		customCoreLogError(ctx, "write a log entry", err, "kind", kind)
	}
}

// customLogHost is customLog for something done to one device.
func customLogHost(ctx context.Context, svc fleet.Service, kind string, host *fleet.Host, details customLogDetails) {
	if svc == nil || host == nil {
		return
	}
	if details == nil {
		details = customLogDetails{}
	}
	ctx = context.WithoutCancel(ctx) // the name is looked up, also when the browser is gone
	details["host_id"], details["host_display_name"] = host.ID, customLogHostName(ctx, host)
	customLog(ctx, svc, kind, details)
}

func customLogHostName(ctx context.Context, host *fleet.Host) string {
	if customCore.db != nil {
		if label, ok := customHostLabelOf(ctx, host.ID); ok && label.Name != "" {
			return label.Name
		}
	}
	return host.DisplayName()
}

// customLogUsedBySetting is hooked into Fleet's endpoint that sets a device's "Used by"
// email. Fleet itself records only the emails that come from an identity provider.
func customLogUsedBySetting(ctx context.Context, svc fleet.Service, hostID uint, source, email string) {
	if customCore.ds == nil || (source != "" && source != "custom") {
		return
	}
	ctx = context.WithoutCancel(ctx)
	host, err := customCore.ds.HostLite(ctx, hostID)
	if err != nil {
		customCoreLogError(ctx, "look up a device for a log entry", err, "host_id", hostID)
		return
	}
	customLogHost(ctx, svc, customLogUsedBySet, host, customLogDetails{"email": email})
}

// customLogPolicyNames gives the names of policies, for an entry that lists them.
func customLogPolicyNames(ctx context.Context, db sqlx.QueryerContext, ids []uint) []string {
	names := []string{}
	if len(ids) == 0 {
		return names
	}
	query, args, err := sqlx.In(`SELECT name FROM policies WHERE id IN (?) ORDER BY name`, ids)
	if err == nil {
		err = sqlx.SelectContext(ctx, db, &names, query, args...)
	}
	if err != nil {
		customCoreLogError(ctx, "look up policies for a log entry", ctxerr.Wrap(ctx, err, "select policy names"))
	}
	return names
}

// customLogAppChanges says which of an app's settings an edit changed, in the words of the
// console's form. The values are left out: a link or an install option can hold a key.
func customLogAppChanges(before, after *customApp) []string {
	changed := []string{}
	for _, c := range []struct {
		words string
		is    bool
	}{
		{"name", before.Name != after.Name},
		{"description", before.Description != after.Description},
		{"version", before.Version != after.Version},
		{"download link", before.SourceURL != after.SourceURL},
		{"install options", before.InstallArgs != after.InstallArgs},
		{"groups", before.AllGroups != after.AllGroups || !slices.Equal(slices.Sorted(slices.Values(before.GroupIDs)), slices.Sorted(slices.Values(after.GroupIDs)))},
		{"required", before.Required != after.Required},
		{"hidden on devices", before.Hidden != after.Hidden},
		{"updates by Fleet", before.FleetUpdates != after.FleetUpdates},
		{"removing older versions", before.RemoveOld != after.RemoveOld},
		{"software list entry", before.SoftwareTitleID != after.SoftwareTitleID},
	} {
		if c.is {
			changed = append(changed, c.words)
		}
	}
	return changed
}
