package service

// CUSTOM: automation. What happens when a device fails a policy. Each policy is set to
// one of three things: check only (Fleet's normal behaviour), notify IT, or run a script
// and notify IT if the device still fails afterwards.
//
// This is our own engine on our own tables. Fleet's policy automations (scripts, software
// and profiles on failure) are a Premium feature and are neither used nor switched on:
// our settings live in custom_policy_automations, and scripts are queued as ordinary
// script runs (see custom_scripts.go).
//
// Rules:
//   - Only a failing answer starts anything. A device that has not answered a policy is
//     never sent a script; if it is online and still has not answered after a day, IT is
//     told (the check itself is broken there).
//   - A script runs when the device is online and its failing answer is recent. Then
//     nothing happens until the script has finished and the policy's waiting time is over.
//     The device is then asked to report, and is judged on that report, never on one from
//     before. Still failing: the script runs again while attempts are left, otherwise IT
//     is notified.
//   - If several policies ask for the same script on a device at the same time, it runs once.
//   - When the device passes, everything is forgotten: a later failure starts afresh.

import (
	"context"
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
	customActionCheck  = "check"
	customActionNotify = "notify"
	customActionScript = "script"

	customExhaustedNotify  = "notify"
	customExhaustedNothing = "nothing"

	// customAutomationEnabled is the one switch for all automatic script runs. Only "0" is off.
	customAutomationEnabled = "automation_enabled"

	customAutomationMaxAttempts    = 5
	customAutomationMinWaitMinutes = 5
	customAutomationMaxWaitMinutes = 7 * 24 * 60
	customAutomationDefaultWait    = 60

	// customAutomationFreshAnswer: a script only runs if the device reported its policies
	// this recently. A device that was away for weeks reports first and is judged on that.
	customAutomationFreshAnswer = 6 * time.Hour

	customNoAnswerAfter      = 24 * time.Hour
	customNoAnswerEveryTicks = 10

	// What the engine last did for a device failing a policy.
	customStateWaiting    = "waiting"    // a script was queued
	customStateRechecking = "rechecking" // the waiting time is over, the device was asked to report
	customStateNotified   = "notified"   // "policy failed" was opened
	customStateExhausted  = "exhausted"  // nothing more will be tried for this failure
)

var customAutomationTables = []string{`
CREATE TABLE IF NOT EXISTS custom_policy_automations (
  policy_id      INT UNSIGNED NOT NULL,
  action         VARCHAR(16) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'check',
  script_windows VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  script_macos   VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  attempts       TINYINT UNSIGNED NOT NULL DEFAULT 1,
  wait_minutes   INT UNSIGNED NOT NULL DEFAULT 60,
  when_exhausted VARCHAR(16) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'notify',
  paused         TINYINT(1) NOT NULL DEFAULT 0,
  updated_by     VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  updated_at     TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (policy_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_policy_automation_state (
  policy_id     INT UNSIGNED NOT NULL,
  host_id       INT UNSIGNED NOT NULL,
  attempts_used TINYINT UNSIGNED NOT NULL DEFAULT 0,
  last_run_id   BIGINT UNSIGNED NULL,
  status        VARCHAR(16) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  PRIMARY KEY (policy_id, host_id),
  KEY idx_custom_policy_automation_state_host (host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_policy_no_answer (
  policy_id INT UNSIGNED NOT NULL,
  host_id   INT UNSIGNED NOT NULL,
  since     TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  notified  TINYINT(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (policy_id, host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

// customPolicyAutomation is what one policy is set to do when a device fails it.
type customPolicyAutomation struct {
	PolicyID uint `json:"policy_id" db:"policy_id"`
	// Action is "check" (nothing more), "notify" or "script".
	Action string `json:"action" db:"action"`
	// ScriptWindows and ScriptMacOS name the script per platform: "builtin:<name>",
	// "saved:<id of a saved script>" or "" for none.
	ScriptWindows string `json:"script_windows" db:"script_windows"`
	ScriptMacOS   string `json:"script_macos" db:"script_macos"`
	// Attempts is how many times the script may run for one failure.
	Attempts uint `json:"attempts" db:"attempts"`
	// WaitMinutes is how long after a run "still failing" starts to count.
	WaitMinutes uint `json:"wait_minutes" db:"wait_minutes"`
	// WhenExhausted is "notify" or "nothing".
	WhenExhausted string `json:"when_exhausted" db:"when_exhausted"`
	Paused        bool   `json:"paused" db:"paused"`

	PolicyName string `json:"-" db:"policy_name"`
}

func customDefaultAutomation(policyID uint) customPolicyAutomation {
	return customPolicyAutomation{
		PolicyID: policyID, Action: customActionCheck, Attempts: 1,
		WaitMinutes: customAutomationDefaultWait, WhenExhausted: customExhaustedNotify,
	}
}

// scriptFor returns the script for a host's platform, or "" if the policy has none for it.
func (a customPolicyAutomation) scriptFor(platform string) string {
	switch platform {
	case "windows":
		return a.ScriptWindows
	case "darwin":
		return a.ScriptMacOS
	}
	return ""
}

// customScriptChoice is a script a policy can be set to run.
type customScriptChoice struct {
	Value    string `json:"value"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	Builtin  bool   `json:"builtin"`
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints (registered by attachCustomRoutes in custom.go)
////////////////////////////////////////////////////////////////////////////////

func attachCustomAutomationRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/automation", customGetAutomationEndpoint, nil)
	ue.PUT("/api/_version_/fleet/custom/automation", customSetAutomationEnabledEndpoint, customSetAutomationEnabledRequest{})
	ue.PUT("/api/_version_/fleet/custom/automation/policies/{id:[0-9]+}", customSetPolicyAutomationEndpoint, customSetPolicyAutomationRequest{})
}

type customAutomationResponse struct {
	// Enabled is the switch for all automatic script runs.
	Enabled bool `json:"enabled"`
	// Policies holds the policies that are set to something other than the default.
	Policies map[uint]customPolicyAutomation `json:"policies"`
	Scripts  []customScriptChoice            `json:"scripts"`
	Err      error                           `json:"error,omitempty"`
}

func (r customAutomationResponse) Error() error { return r.Err }

type customSetAutomationEnabledRequest struct {
	Enabled bool `json:"enabled"`
}

type customSetPolicyAutomationRequest struct {
	ID            uint   `url:"id"`
	Action        string `json:"action"`
	ScriptWindows string `json:"script_windows"`
	ScriptMacOS   string `json:"script_macos"`
	Attempts      uint   `json:"attempts"`
	WaitMinutes   uint   `json:"wait_minutes"`
	WhenExhausted string `json:"when_exhausted"`
	Paused        bool   `json:"paused"`
}

type customPolicyAutomationResponse struct {
	Automation *customPolicyAutomation `json:"automation,omitempty"`
	Err        error                   `json:"error,omitempty"`
}

func (r customPolicyAutomationResponse) Error() error { return r.Err }

func customGetAutomationEndpoint(ctx context.Context, _ interface{}, _ fleet.Service) (fleet.Errorer, error) {
	// Shown on the Policies page, to whoever may see the policies.
	if err := customCoreAuthorize(ctx, &fleet.Policy{}, fleet.ActionRead); err != nil {
		return customAutomationResponse{Err: err}, nil
	}
	resp, err := customAutomationOverview(ctx)
	if err != nil {
		return customAutomationResponse{Err: err}, nil
	}
	return *resp, nil
}

func customAutomationOverview(ctx context.Context) (*customAutomationResponse, error) {
	enabled, err := customAutomationIsEnabled(ctx)
	if err != nil {
		return nil, err
	}
	automations, err := customAutomationsLoad(ctx)
	if err != nil {
		return nil, err
	}
	scripts, err := customScriptChoices(ctx)
	if err != nil {
		return nil, err
	}
	resp := &customAutomationResponse{Enabled: enabled, Policies: make(map[uint]customPolicyAutomation, len(automations)), Scripts: scripts}
	for _, a := range automations {
		resp.Policies[a.PolicyID] = a
	}
	return resp, nil
}

func customSetAutomationEnabledEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customSetAutomationEnabledRequest)
	if err := customCoreAuthorize(ctx, &fleet.Policy{}, fleet.ActionWrite); err != nil {
		return customAutomationResponse{Err: err}, nil
	}
	value := "1"
	if !req.Enabled {
		value = "0"
	}
	if err := customSetSetting(ctx, customAutomationEnabled, value); err != nil {
		return customAutomationResponse{Err: err}, nil
	}
	customAutomationLog(ctx, "automatic script runs switched", "enabled", req.Enabled)
	kind := customLogAutomationOn
	if !req.Enabled {
		kind = customLogAutomationOff
	}
	customLog(ctx, svc, kind, nil)
	resp, err := customAutomationOverview(ctx)
	if err != nil {
		return customAutomationResponse{Err: err}, nil
	}
	return *resp, nil
}

func customSetPolicyAutomationEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customSetPolicyAutomationRequest)
	if err := customCoreAuthorize(ctx, &fleet.Policy{}, fleet.ActionWrite); err != nil {
		return customPolicyAutomationResponse{Err: err}, nil
	}
	policies, err := customCore.ds.PoliciesByID(ctx, []uint{req.ID})
	if err != nil && !fleet.IsNotFound(err) {
		return customPolicyAutomationResponse{Err: ctxerr.Wrap(ctx, err, "get policy")}, nil
	}
	policy := policies[req.ID]
	switch {
	case policy == nil:
		return customPolicyAutomationResponse{Err: fleet.NewInvalidArgumentError("id", "this policy does not exist")}, nil
	case policy.TeamID != nil:
		return customPolicyAutomationResponse{Err: fleet.NewInvalidArgumentError("id", "this policy belongs to a fleet")}, nil
	}

	want := customPolicyAutomation{
		PolicyID: req.ID, Action: req.Action, ScriptWindows: req.ScriptWindows, ScriptMacOS: req.ScriptMacOS,
		Attempts: req.Attempts, WaitMinutes: req.WaitMinutes, WhenExhausted: req.WhenExhausted, Paused: req.Paused,
	}
	if err := customValidateAutomation(ctx, &want); err != nil {
		return customPolicyAutomationResponse{Err: err}, nil
	}

	before := customDefaultAutomation(req.ID)
	current, err := customAutomationsLoad(ctx)
	if err != nil {
		return customPolicyAutomationResponse{Err: err}, nil
	}
	for _, a := range current {
		if a.PolicyID == req.ID {
			before = a
		}
	}
	var by string
	if vc, ok := viewer.FromContext(ctx); ok && vc.User != nil {
		by = vc.User.Email
	}
	err = common_mysql.WithTxx(ctx, customCore.db, func(tx sqlx.ExtContext) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO custom_policy_automations (policy_id, action, script_windows, script_macos, attempts, wait_minutes, when_exhausted, paused, updated_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE action = VALUES(action), script_windows = VALUES(script_windows), script_macos = VALUES(script_macos),
  attempts = VALUES(attempts), wait_minutes = VALUES(wait_minutes), when_exhausted = VALUES(when_exhausted),
  paused = VALUES(paused), updated_by = VALUES(updated_by)`,
			want.PolicyID, want.Action, want.ScriptWindows, want.ScriptMacOS, want.Attempts, want.WaitMinutes, want.WhenExhausted, want.Paused, by)
		if err != nil {
			return err
		}
		// A different action or script is a different plan: devices that are failing now
		// start afresh under it. Changing only the numbers leaves what is under way alone.
		if before.Action != want.Action || before.ScriptWindows != want.ScriptWindows || before.ScriptMacOS != want.ScriptMacOS {
			return customAutomationForgetPolicy(ctx, tx, want.PolicyID)
		}
		return nil
	}, customCore.logger)
	if err != nil {
		return customPolicyAutomationResponse{Err: ctxerr.Wrap(ctx, err, "save policy automation")}, nil
	}
	customAutomationLog(ctx, "policy automation changed", "policy_id", want.PolicyID, "action", want.Action,
		"script_windows", want.ScriptWindows, "script_macos", want.ScriptMacOS, "attempts", want.Attempts,
		"wait_minutes", want.WaitMinutes, "when_exhausted", want.WhenExhausted, "paused", want.Paused)
	// Saving a policy in the console saves this too, changed or not.
	if before.PolicyName = ""; before != want {
		customLog(ctx, svc, customLogPolicyAutomation, customLogDetails{"policy_id": policy.ID, "policy_name": policy.Name, "action": want.Action, "paused": want.Paused})
	}
	return customPolicyAutomationResponse{Automation: &want}, nil
}

// customAutomationForgetPolicy drops what the engine remembers about a policy and closes
// its open notifications.
func customAutomationForgetPolicy(ctx context.Context, tx sqlx.ExtContext, policyID uint) error {
	for _, stmt := range []string{
		`DELETE FROM custom_policy_automation_state WHERE policy_id = ?`,
		`DELETE FROM custom_policy_no_answer WHERE policy_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, stmt, policyID); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `
UPDATE custom_notifications SET closed_at = NOW(6), closed_by = ?, open_key = NULL
WHERE open_key IS NOT NULL AND policy_id = ? AND type IN (?, ?, ?)`,
		customNotifyClosedByResolved, policyID, customNotifyPolicyFailed, customNotifyFixDidNotHelp, customNotifyNoAnswer)
	return err
}

// customValidateAutomation checks the settings and fills in what "check" and "notify" don't use.
func customValidateAutomation(ctx context.Context, a *customPolicyAutomation) error {
	invalid := &fleet.InvalidArgumentError{}
	if !slices.Contains([]string{customActionCheck, customActionNotify, customActionScript}, a.Action) {
		invalid.Append("action", "must be check, notify or script")
	}
	if a.Action != customActionScript {
		// These settings only matter with a script: whatever was sent, they go back to
		// the defaults.
		def := customDefaultAutomation(a.PolicyID)
		a.ScriptWindows, a.ScriptMacOS = "", ""
		a.Attempts, a.WaitMinutes, a.WhenExhausted = def.Attempts, def.WaitMinutes, def.WhenExhausted
	}
	if a.Attempts < 1 || a.Attempts > customAutomationMaxAttempts {
		invalid.Append("attempts", fmt.Sprintf("must be between 1 and %d", customAutomationMaxAttempts))
	}
	if a.WaitMinutes < customAutomationMinWaitMinutes || a.WaitMinutes > customAutomationMaxWaitMinutes {
		invalid.Append("wait_minutes", fmt.Sprintf("must be between %d minutes and 7 days", customAutomationMinWaitMinutes))
	}
	if !slices.Contains([]string{customExhaustedNotify, customExhaustedNothing}, a.WhenExhausted) {
		invalid.Append("when_exhausted", "must be notify or nothing")
	}
	if a.Action == customActionScript {
		if a.ScriptWindows == "" && a.ScriptMacOS == "" {
			invalid.Append("script_windows", "choose a script for Windows or for macOS")
		}
		choices, err := customScriptChoices(ctx)
		if err != nil {
			return err
		}
		check := func(field, value, platform string) {
			if value == "" {
				return
			}
			ok := slices.ContainsFunc(choices, func(c customScriptChoice) bool { return c.Value == value && c.Platform == platform })
			if !ok {
				invalid.Append(field, "this script does not exist or does not run on that platform")
			}
		}
		check("script_windows", a.ScriptWindows, "windows")
		check("script_macos", a.ScriptMacOS, "darwin")
	}
	if invalid.HasErrors() {
		return invalid
	}
	return nil
}

// customScriptChoices lists the scripts a policy can run: our built-in ones and the
// scripts saved in Fleet (Controls > Scripts) that run on Windows or macOS.
func customScriptChoices(ctx context.Context) ([]customScriptChoice, error) {
	choices := []customScriptChoice{}
	for ref, s := range customBuiltinScripts {
		if s.Offered {
			choices = append(choices, customScriptChoice{Value: ref, Name: s.Name, Platform: s.Platform, Builtin: true})
		}
	}
	slices.SortFunc(choices, func(a, b customScriptChoice) int { return strings.Compare(a.Name, b.Name) })

	var saved []struct {
		ID   uint   `db:"id"`
		Name string `db:"name"`
	}
	// scripts is Fleet's table; it is only read. global_or_team_id 0: not in a fleet.
	if err := sqlx.SelectContext(ctx, customCore.db, &saved, `SELECT id, name FROM scripts WHERE global_or_team_id = 0 ORDER BY name`); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select saved scripts")
	}
	for _, s := range saved {
		if platform := customScriptPlatform(s.Name); platform != "" {
			choices = append(choices, customScriptChoice{Value: customSavedScriptRef(s.ID), Name: s.Name, Platform: platform})
		}
	}
	return choices, nil
}

func customAutomationIsEnabled(ctx context.Context) (bool, error) {
	value, err := customSetting(ctx, customAutomationEnabled)
	return value != "0", err
}

// customAutomationsLoad returns the settings of every policy that still exists and is not in a fleet.
func customAutomationsLoad(ctx context.Context) ([]customPolicyAutomation, error) {
	var list []customPolicyAutomation
	err := sqlx.SelectContext(ctx, customCore.db, &list, `
SELECT a.policy_id, a.action, a.script_windows, a.script_macos, a.attempts, a.wait_minutes, a.when_exhausted, a.paused,
  p.name AS policy_name
FROM custom_policy_automations a JOIN policies p ON p.id = a.policy_id
WHERE p.team_id IS NULL ORDER BY a.policy_id`)
	return list, ctxerr.Wrap(ctx, err, "select policy automations")
}

func customAutomationLog(ctx context.Context, msg string, keyvals ...any) {
	if vc, ok := viewer.FromContext(ctx); ok && vc.User != nil {
		keyvals = append(keyvals, "user_id", vc.User.ID, "user_email", vc.User.Email)
	}
	customCoreLogInfo(ctx, msg, keyvals...)
}

////////////////////////////////////////////////////////////////////////////////
// The engine (one pass a minute, from customCoreLoop)
////////////////////////////////////////////////////////////////////////////////

// customHostOnlineSQL is Fleet's own definition of an online host (see hosts list and
// targets); it needs hosts as h and host_seen_times as hst.
var customHostOnlineSQL = fmt.Sprintf(
	`(DATE_ADD(COALESCE(hst.seen_time, h.created_at), INTERVAL LEAST(h.distributed_interval, h.config_tls_refresh) + %d SECOND) > NOW())`,
	fleet.OnlineIntervalBuffer)

// customFailingRow is one device failing one policy, with what the engine remembers about it.
type customFailingRow struct {
	PolicyID uint   `db:"policy_id"`
	HostID   uint   `db:"host_id"`
	Platform string `db:"platform"`
	Online   bool   `db:"online"`
	// Fresh: the device reported its policies recently.
	Fresh        bool    `db:"fresh"`
	AttemptsUsed uint    `db:"attempts_used"`
	Status       string  `db:"status"`
	RunID        *uint64 `db:"run_id"`
	RunPending   bool    `db:"run_pending"`
	// RunCanceled: the last script was canceled in Fleet before it ran.
	RunCanceled bool   `db:"run_canceled"`
	RunExitCode *int64 `db:"run_exit_code"`
	// WaitOver: the last script finished longer ago than the policy's waiting time.
	WaitOver bool `db:"wait_over"`
	// AnsweredAfterWait: the device has reported its policies since the waiting time ended.
	AnsweredAfterWait bool   `db:"answered_after_wait"`
	RunScriptName     string `db:"run_script_name"`
}

func customAutomationRun(ctx context.Context) error {
	if err := customAutomationCleanUp(ctx); err != nil {
		return err
	}
	if err := customAutomationResolve(ctx); err != nil {
		return err
	}
	automations, err := customAutomationsLoad(ctx)
	if err != nil {
		return err
	}
	active := make(map[uint]customPolicyAutomation)
	var policyIDs []uint
	for _, a := range automations {
		if a.Action != customActionCheck && !a.Paused {
			active[a.PolicyID] = a
			policyIDs = append(policyIDs, a.PolicyID)
		}
	}
	if len(policyIDs) == 0 {
		return nil
	}
	enabled, err := customAutomationIsEnabled(ctx)
	if err != nil {
		return err
	}

	// policy_membership, hosts and host_seen_times are Fleet's tables; they are only read.
	// policy_membership.updated_at is when the answer last changed, not when the device
	// last answered; hosts.policy_updated_at is when the device last reported its policies.
	query, args, err := sqlx.In(`
SELECT pm.policy_id, pm.host_id, h.platform, `+customHostOnlineSQL+` AS online,
  (h.policy_updated_at > NOW() - INTERVAL ? SECOND) AS fresh,
  COALESCE(s.attempts_used, 0) AS attempts_used, COALESCE(s.status, '') AS status,
  r.id AS run_id, (r.id IS NOT NULL AND r.finished_at IS NULL) AS run_pending,
  (r.finished_at IS NOT NULL AND r.exit_code IS NULL) AS run_canceled, r.exit_code AS run_exit_code,
  (r.finished_at IS NOT NULL AND r.finished_at + INTERVAL a.wait_minutes MINUTE <= NOW(6)) AS wait_over,
  (r.finished_at IS NOT NULL AND h.policy_updated_at > r.finished_at + INTERVAL a.wait_minutes MINUTE) AS answered_after_wait,
  COALESCE(r.script_name, '') AS run_script_name
FROM policy_membership pm
JOIN custom_policy_automations a ON a.policy_id = pm.policy_id
JOIN hosts h ON h.id = pm.host_id
LEFT JOIN host_seen_times hst ON hst.host_id = h.id
LEFT JOIN custom_policy_automation_state s ON s.policy_id = pm.policy_id AND s.host_id = pm.host_id
LEFT JOIN custom_script_runs r ON r.id = s.last_run_id
WHERE pm.passes = 0 AND pm.policy_id IN (?)
ORDER BY pm.host_id, pm.policy_id`, int(customAutomationFreshAnswer.Seconds()), policyIDs)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "build failing policies query")
	}
	var rows []customFailingRow
	if err := sqlx.SelectContext(ctx, customCore.db, &rows, query, args...); err != nil {
		return ctxerr.Wrap(ctx, err, "select failing policies")
	}
	// One device's trouble must not stop the others, and a lasting problem (say, the
	// database) must not fill the log with a line per device every minute.
	var firstErr error
	failed := 0
	for _, row := range rows {
		if err := customAutomationHandle(ctx, row, active[row.PolicyID], enabled); err != nil {
			if failed++; firstErr == nil {
				firstErr = ctxerr.Wrapf(ctx, err, "host %d, policy %d", row.HostID, row.PolicyID)
			}
		}
	}
	if firstErr != nil {
		customCoreLogError(ctx, "policy automation failed for some devices", firstErr, "devices", failed)
	}
	return nil
}

// customAutomationHandle decides the next step for one device failing one policy.
func customAutomationHandle(ctx context.Context, row customFailingRow, a customPolicyAutomation, enabled bool) error {
	script := a.scriptFor(row.Platform)
	if a.Action == customActionNotify || script == "" {
		// "Notify", or "run a script" on a platform the policy has no script for.
		return customAutomationNotifyFailing(ctx, row, a, "")
	}
	if !enabled || row.RunPending {
		return nil
	}
	if row.RunCanceled {
		// Someone canceled the script in Fleet: taken as "not on this device". Nothing
		// more is tried for this failure, and there is nothing to report.
		if row.Status == customStateExhausted {
			return nil
		}
		return customAutomationSetStatus(ctx, row, customStateExhausted)
	}
	if row.AttemptsUsed > 0 {
		if !row.WaitOver {
			return nil // give the last run time to take effect
		}
		if !row.AnsweredAfterWait {
			// Judge on an answer from after the waiting time, never on one from before
			// (the device also reported right after the script, when it may still have
			// been failing). Ask for that answer once.
			if row.Status == customStateRechecking {
				return nil
			}
			if err := customCore.ds.UpdateHostRefetchRequested(ctx, row.HostID, true); err != nil {
				return ctxerr.Wrap(ctx, err, "request host refetch")
			}
			return customAutomationSetStatus(ctx, row, customStateRechecking)
		}
		if row.AttemptsUsed >= a.Attempts {
			return customAutomationExhausted(ctx, row, a)
		}
	}
	if !row.Online || !row.Fresh {
		return nil
	}
	if script == customScriptBitLocker {
		// A device that is being locked from Fleet, or is locked, is left alone: its drive
		// has no TPM protector on purpose, and its key is replaced once it is unlocked.
		if locked, err := customLockLive(ctx, row.HostID); err != nil || locked {
			return err
		}
	}

	host, err := customCore.ds.Host(ctx, row.HostID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get host")
	}
	run, err := customAutomationStartRun(ctx, host, script, a)
	var cannot customScriptCannotRun
	switch {
	case errors.As(err, &cannot):
		return customAutomationNotifyFailing(ctx, row, a, "The fix could not be started: "+cannot.reason)
	case err != nil:
		return err
	case run == nil:
		return nil // asked to be locked in this very moment: left alone, like above
	}
	if row.Status == customStateNotified {
		// "The fix could not be started" is no longer true; whatever comes next is news.
		if err := customNotifyResolved(ctx, customPolicyOpenKey(row.HostID, row.PolicyID)); err != nil {
			return err
		}
	}
	_, err = customCore.db.ExecContext(ctx, `
INSERT INTO custom_policy_automation_state (policy_id, host_id, attempts_used, last_run_id, status) VALUES (?, ?, 1, ?, ?)
ON DUPLICATE KEY UPDATE attempts_used = attempts_used + 1, last_run_id = VALUES(last_run_id), status = VALUES(status)`,
		row.PolicyID, row.HostID, run.ID, customStateWaiting)
	return ctxerr.Wrap(ctx, err, "save policy automation state")
}

// customAutomationStartRun queues the script, or joins a run of it that is already queued
// or running on that device (for another policy that failed at the same check-in, or
// started with a button). No run and no error: the BitLocker script, on a device that is
// being locked from Fleet.
func customAutomationStartRun(ctx context.Context, host *fleet.Host, script string, a customPolicyAutomation) (*customScriptRun, error) {
	pending, err := customScriptRunPending(ctx, host.ID, script)
	if err != nil {
		return nil, err
	}
	if pending == nil && script == customScriptBitLocker {
		// A key is on its way to being confirmed: that is the fix under way, wait for it.
		if pending, err = customScriptRunPending(ctx, host.ID, customScriptBitLockerConfirm); err != nil {
			return nil, err
		}
	}
	if pending != nil {
		return pending, nil
	}
	job := customScriptJob{Host: host, Script: script}
	if script == customScriptBitLocker {
		if job, err = customBitLockerEscrowJob(host, false); err != nil {
			return nil, err
		}
	}
	job.Source, job.PolicyID, job.PolicyName = customRunByPolicy, &a.PolicyID, a.PolicyName
	if script == customScriptBitLocker {
		run, _, err := customQueueBitLockerUnlessLocked(ctx, job)
		return run, err
	}
	return customQueueScript(ctx, job)
}

// customAutomationNotifyFailing opens the "policy failed" entry for a device, once per failure.
func customAutomationNotifyFailing(ctx context.Context, row customFailingRow, a customPolicyAutomation, detail string) error {
	if row.Status == customStateNotified {
		return nil
	}
	if _, err := customNotify(ctx, customNotification{
		Type: customNotifyPolicyFailed, HostID: row.HostID, PolicyID: &a.PolicyID, PolicyName: a.PolicyName, Detail: detail,
	}, customPolicyOpenKey(row.HostID, a.PolicyID)); err != nil {
		return err
	}
	return customAutomationSetStatus(ctx, row, customStateNotified)
}

// customAutomationExhausted: the script ran as often as allowed and the device still fails.
func customAutomationExhausted(ctx context.Context, row customFailingRow, a customPolicyAutomation) error {
	if row.Status == customStateExhausted {
		return nil
	}
	// A run that failed (or was canceled) has its own "script failed" entry, or was
	// stopped by someone on purpose. Only a script that ran fine and did not help is news.
	if a.WhenExhausted == customExhaustedNotify && row.RunExitCode != nil && *row.RunExitCode == 0 {
		times := "once"
		if row.AttemptsUsed > 1 {
			times = fmt.Sprintf("%d times", row.AttemptsUsed)
		}
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyFixDidNotHelp, HostID: row.HostID, PolicyID: &a.PolicyID, PolicyName: a.PolicyName,
			ScriptName: row.RunScriptName, Detail: "The script ran " + times + " and the device still fails.",
		}, customPolicyOpenKey(row.HostID, a.PolicyID)); err != nil {
			return err
		}
	}
	return customAutomationSetStatus(ctx, row, customStateExhausted)
}

func customAutomationSetStatus(ctx context.Context, row customFailingRow, status string) error {
	_, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_policy_automation_state (policy_id, host_id, status) VALUES (?, ?, ?)
ON DUPLICATE KEY UPDATE status = VALUES(status)`, row.PolicyID, row.HostID, status)
	return ctxerr.Wrap(ctx, err, "save policy automation state")
}

// customAutomationResolve forgets every failure that is over: the device passes again, or
// the policy no longer applies to it. Its notification closes, and a later failure starts
// afresh with all attempts.
func customAutomationResolve(ctx context.Context) error {
	// By the notifications themselves, not by what the engine remembers: an entry must
	// close even if the engine's memory of it was lost.
	_, err := customCore.db.ExecContext(ctx, `
UPDATE custom_notifications n
LEFT JOIN policy_membership pm ON pm.policy_id = n.policy_id AND pm.host_id = n.host_id
SET n.closed_at = NOW(6), n.closed_by = ?, n.open_key = NULL
WHERE n.open_key IS NOT NULL AND n.type IN (?, ?) AND (pm.passes IS NULL OR pm.passes = 1)`,
		customNotifyClosedByResolved, customNotifyPolicyFailed, customNotifyFixDidNotHelp)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "close notifications of resolved policy failures")
	}
	_, err = customCore.db.ExecContext(ctx, `
DELETE s FROM custom_policy_automation_state s
LEFT JOIN policy_membership pm ON pm.policy_id = s.policy_id AND pm.host_id = s.host_id
WHERE pm.passes IS NULL OR pm.passes = 1`)
	return ctxerr.Wrap(ctx, err, "forget resolved policy failures")
}

// customAutomationCleanUp removes what belongs to policies and devices that were deleted
// from Fleet. Our tables have no foreign keys to Fleet's, so nothing disappears by itself.
func customAutomationCleanUp(ctx context.Context) error {
	for _, stmt := range []string{
		`DELETE a FROM custom_policy_automations a LEFT JOIN policies p ON p.id = a.policy_id WHERE p.id IS NULL`,
		`DELETE s FROM custom_policy_automation_state s LEFT JOIN policies p ON p.id = s.policy_id WHERE p.id IS NULL`,
		`DELETE s FROM custom_policy_automation_state s LEFT JOIN hosts h ON h.id = s.host_id WHERE h.id IS NULL`,
		`DELETE n FROM custom_policy_no_answer n LEFT JOIN policies p ON p.id = n.policy_id WHERE p.id IS NULL`,
		`DELETE n FROM custom_policy_no_answer n LEFT JOIN hosts h ON h.id = n.host_id WHERE h.id IS NULL`,
	} {
		if _, err := customCore.db.ExecContext(ctx, stmt); err != nil {
			return ctxerr.Wrap(ctx, err, "clean up policy automation tables")
		}
	}
	// Nothing is left to fix for a deleted policy or device.
	_, err := customCore.db.ExecContext(ctx, `
UPDATE custom_notifications n
LEFT JOIN hosts h ON h.id = n.host_id
LEFT JOIN policies p ON p.id = n.policy_id
SET n.closed_at = NOW(6), n.closed_by = ?, n.open_key = NULL
WHERE n.open_key IS NOT NULL AND (h.id IS NULL OR (n.policy_id IS NOT NULL AND p.id IS NULL))`, customNotifyClosedByResolved)
	return ctxerr.Wrap(ctx, err, "close notifications of deleted devices and policies")
}

////////////////////////////////////////////////////////////////////////////////
// Checks that are not answering
////////////////////////////////////////////////////////////////////////////////

// customAutomationNoAnswer looks for devices that are online and have no answer for a
// policy that should apply to them. One that still has none a day after it was first seen
// like that gets a notification; it closes when the device answers. Only Macs and Windows
// PCs are looked at, and only policies that are set to notify or to run a script.
func customAutomationNoAnswer(ctx context.Context) error {
	scope := ``
	if fleet.CustomGroupsReady.Load() {
		// A policy with groups applies only to the devices in them (see custom_groups.go).
		scope = `
  AND (NOT EXISTS (SELECT 1 FROM custom_group_policies gp WHERE gp.policy_id = p.id)
       OR EXISTS (SELECT 1 FROM custom_group_policies gp JOIN custom_group_hosts gh ON gh.group_id = gp.group_id
                  WHERE gp.policy_id = p.id AND gh.host_id = h.id))`
	}
	type pair struct {
		PolicyID uint `db:"policy_id"`
		HostID   uint `db:"host_id"`
	}
	var silent []struct {
		pair
		Online     bool   `db:"online"`
		PolicyName string `db:"policy_name"`
	}
	err := sqlx.SelectContext(ctx, customCore.db, &silent, `
SELECT p.id AS policy_id, h.id AS host_id, p.name AS policy_name, `+customHostOnlineSQL+` AS online
FROM custom_policy_automations a
JOIN policies p ON p.id = a.policy_id AND p.team_id IS NULL
JOIN hosts h ON h.team_id IS NULL AND h.platform IN ('darwin', 'windows')
  AND (p.platforms = '' OR FIND_IN_SET(h.platform, p.platforms) > 0)
LEFT JOIN host_seen_times hst ON hst.host_id = h.id
LEFT JOIN policy_membership pm ON pm.policy_id = p.id AND pm.host_id = h.id
WHERE a.action <> ? AND a.paused = 0 AND pm.passes IS NULL`+scope, customActionCheck)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select devices without an answer")
	}
	var known []pair
	if err := sqlx.SelectContext(ctx, customCore.db, &known, `SELECT policy_id, host_id FROM custom_policy_no_answer`); err != nil {
		return ctxerr.Wrap(ctx, err, "select known unanswered checks")
	}
	isKnown := make(map[pair]struct{}, len(known))
	for _, k := range known {
		isKnown[k] = struct{}{}
	}
	isSilent := make(map[pair]struct{}, len(silent))
	names := make(map[uint]string)
	for _, s := range silent {
		isSilent[s.pair] = struct{}{}
		names[s.PolicyID] = s.PolicyName
		if _, ok := isKnown[s.pair]; !ok && s.Online {
			if _, err := customCore.db.ExecContext(ctx,
				`INSERT IGNORE INTO custom_policy_no_answer (policy_id, host_id) VALUES (?, ?)`, s.PolicyID, s.HostID); err != nil {
				return ctxerr.Wrap(ctx, err, "record unanswered check")
			}
		}
	}
	// Answered, or the policy no longer applies: forget it and close its notification.
	for _, k := range known {
		if _, still := isSilent[k]; still {
			continue
		}
		if err := customNotifyResolved(ctx, customNoAnswerOpenKey(k.HostID, k.PolicyID)); err != nil {
			return err
		}
		if _, err := customCore.db.ExecContext(ctx,
			`DELETE FROM custom_policy_no_answer WHERE policy_id = ? AND host_id = ?`, k.PolicyID, k.HostID); err != nil {
			return ctxerr.Wrap(ctx, err, "forget answered check")
		}
	}

	var due []pair
	err = sqlx.SelectContext(ctx, customCore.db, &due, `
SELECT policy_id, host_id FROM custom_policy_no_answer
WHERE notified = 0 AND since <= NOW(6) - INTERVAL ? SECOND`, int(customNoAnswerAfter.Seconds()))
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select overdue checks")
	}
	online := make(map[pair]struct{})
	for _, s := range silent {
		if s.Online {
			online[s.pair] = struct{}{}
		}
	}
	for _, d := range due {
		if _, ok := online[d]; !ok {
			continue // told when the device is online and still silent
		}
		policyID := d.PolicyID
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyNoAnswer, HostID: d.HostID, PolicyID: &policyID, PolicyName: names[d.PolicyID],
		}, customNoAnswerOpenKey(d.HostID, d.PolicyID)); err != nil {
			return err
		}
		if _, err := customCore.db.ExecContext(ctx,
			`UPDATE custom_policy_no_answer SET notified = 1 WHERE policy_id = ? AND host_id = ?`, d.PolicyID, d.HostID); err != nil {
			return ctxerr.Wrap(ctx, err, "mark unanswered check as notified")
		}
	}
	return nil
}
