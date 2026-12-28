package service

// CUSTOM: logs. Who had asked for a script run that somebody then cancels. Fleet writes a
// "ran" entry only when a script has finished, and forgets a canceled run except for its
// script's name and who canceled it. So we read the run just before it is canceled and keep
// what is lost; the activity lists then carry it in the entry's "started" detail (the
// console's Logs page makes an entry of its own of it, the device's page names the person).

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/jmoiron/sqlx"
)

var customCanceledRunTables = []string{`
CREATE TABLE IF NOT EXISTS custom_canceled_runs (
  activity_id      INT UNSIGNED NOT NULL,
  host_id          INT UNSIGNED NOT NULL,
  execution_id     VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  script_name      VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  started_by_name  VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  started_by_email VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  by_fleet         TINYINT(1) NOT NULL DEFAULT 0,
  policy_name      VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  logged           TINYINT(1) NOT NULL DEFAULT 0,
  asked_at         TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (activity_id),
  KEY idx_custom_canceled_runs_host (host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

// customCanceledRun is also the "started" detail of the entry.
type customCanceledRun struct {
	ActivityID  uint   `json:"-" db:"activity_id"`
	HostID      uint   `json:"-" db:"host_id"`
	ExecutionID string `json:"execution_id" db:"execution_id"`
	ScriptName  string `json:"-" db:"script_name"`
	Name        string `json:"name" db:"started_by_name"`
	Email       string `json:"email" db:"started_by_email"`
	// ByFleet: nobody asked for it, a failing policy or a follow-up of ours did.
	ByFleet    bool   `json:"by_fleet" db:"by_fleet"`
	PolicyName string `json:"policy_name,omitempty" db:"policy_name"`
	// Logged: the feed has an entry of the asking already (a run on several devices, a
	// restart, ...).
	Logged bool      `json:"logged" db:"logged"`
	At     time.Time `json:"at" db:"asked_at"`
}

// customCancelHostActivity is hooked into Fleet's endpoint that cancels something waiting
// for a device. Whatever goes wrong with our note, the cancel is Fleet's own, unchanged; it
// also does the authorization (nothing read before it is shown to anyone).
func customCancelHostActivity(ctx context.Context, svc fleet.Service, hostID uint, executionID string) error {
	run, savedName, lastActivity := customRunToCancel(ctx, hostID, executionID)
	if err := svc.CancelHostUpcomingActivity(ctx, hostID, executionID); err != nil {
		return err
	}
	if run != nil {
		customKeepCanceledRun(context.WithoutCancel(ctx), run, savedName, lastActivity)
	}
	return nil
}

// customRunToCancel reads the script run while Fleet still has it (nil: not a script). It
// also returns the name Fleet's own entry will have, and the newest entry of the feed now.
func customRunToCancel(ctx context.Context, hostID uint, executionID string) (*customCanceledRun, string, uint) {
	if !customCoreReady.Load() {
		return nil, "", 0
	}
	var row struct {
		customCanceledRun
		SavedName    string `db:"saved_name"`
		Source       string `db:"source"`
		RunEmail     string `db:"run_email"`
		LastActivity uint   `db:"last_activity"`
	}
	err := sqlx.GetContext(ctx, customCore.db, &row, `
SELECT
  ua.host_id, ua.execution_id, ua.created_at AS asked_at, ua.fleet_initiated AS by_fleet,
  COALESCE(u.name, ua.payload->>'$.user.name', '') AS started_by_name,
  COALESCE(u.email, ua.payload->>'$.user.email', '') AS started_by_email,
  COALESCE(ses.name, scr.name, '') AS saved_name,
  COALESCE(ses.name, scr.name, r.script_name, '') AS script_name,
  COALESCE(p.name, r.policy_name, '') AS policy_name,
  COALESCE(r.source, '') AS source, COALESCE(r.user_email, '') AS run_email,
  EXISTS (SELECT 1 FROM batch_activity_host_results b WHERE b.host_execution_id = ua.execution_id) AS logged,
  (SELECT COALESCE(MAX(id), 0) FROM activity_past) AS last_activity
FROM upcoming_activities ua
JOIN script_upcoming_activities sua ON sua.upcoming_activity_id = ua.id
LEFT JOIN users u ON u.id = ua.user_id
LEFT JOIN policies p ON p.id = sua.policy_id
LEFT JOIN scripts scr ON scr.id = sua.script_id
LEFT JOIN setup_experience_scripts ses ON ses.id = sua.setup_experience_script_id
LEFT JOIN custom_script_runs r ON r.execution_id = ua.execution_id
WHERE ua.host_id = ? AND ua.execution_id = ? AND ua.activity_type = 'script'`, hostID, executionID)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			customCoreLogError(ctx, "look up who asked for a run about to be canceled", err, "host_id", hostID)
		}
		return nil, "", 0
	}
	run := row.customCanceledRun
	switch row.Source {
	case customRunByUser: // every button of ours writes an entry when it is pressed
		run.Email, run.Logged = cmp.Or(run.Email, row.RunEmail), true
	case customRunByDevice: // the person at the device, who has no account in Fleet
		run.Name, run.Email, run.ByFleet = "", row.RunEmail, false
	case customRunByPolicy, customRunBySystem:
		run.Name, run.Email, run.ByFleet = "", "", true
	}
	return &run, row.SavedName, row.LastActivity
}

// customKeepCanceledRun ties the run to the entry Fleet has just written about its cancel.
func customKeepCanceledRun(ctx context.Context, run *customCanceledRun, savedName string, lastActivity uint) {
	var canceledBy uint
	if vc, ok := viewer.FromContext(ctx); ok {
		canceledBy = vc.UserID()
	}
	err := sqlx.GetContext(ctx, customCore.db, &run.ActivityID, `
SELECT a.id
FROM activity_past a JOIN activity_host_past ha ON ha.activity_id = a.id
WHERE ha.host_id = ? AND a.id > ? AND a.activity_type = ? AND a.details->>'$.script_name' = ? AND a.user_id = ?
  AND NOT EXISTS (SELECT 1 FROM custom_canceled_runs c WHERE c.activity_id = a.id)
ORDER BY a.id LIMIT 1`, run.HostID, lastActivity, fleet.ActivityTypeCanceledRunScript{}.ActivityName(), savedName, canceledBy)
	if errors.Is(err, sql.ErrNoRows) {
		return // Fleet writes no entry for some runs of its own
	}
	if err == nil {
		_, err = sqlx.NamedExecContext(ctx, customCore.db, `
INSERT INTO custom_canceled_runs
  (activity_id, host_id, execution_id, script_name, started_by_name, started_by_email, by_fleet, policy_name, logged, asked_at)
VALUES
  (:activity_id, :host_id, :execution_id, :script_name, :started_by_name, :started_by_email, :by_fleet, :policy_name, :logged, :asked_at)`, run)
	}
	if err == nil { // Fleet deletes old entries when it is set to: ours about them go too
		_, err = customCore.db.ExecContext(ctx, `
DELETE c FROM custom_canceled_runs c LEFT JOIN activity_past a ON a.id = c.activity_id WHERE a.id IS NULL`)
	}
	if err != nil {
		customCoreLogError(ctx, "keep who asked for a canceled run", err, "host_id", run.HostID, "execution_id", run.ExecutionID)
	}
}

// customOverlayCanceledRuns is chained into the activity overlay (customActivityOverlay). It
// adds what we kept to Fleet's entries about canceled runs, and the name of a built-in
// script, which Fleet does not know. Stored activities are not changed.
func customOverlayCanceledRuns(ctx context.Context, activities []*activity_api.Activity) {
	if !customCoreReady.Load() {
		return
	}
	canceled := make(map[uint]*activity_api.Activity)
	var ids []uint
	for _, a := range activities {
		if a != nil && a.Details != nil && a.Type == (fleet.ActivityTypeCanceledRunScript{}).ActivityName() {
			canceled[a.ID] = a
			ids = append(ids, a.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	var runs []customCanceledRun
	query, args, err := sqlx.In(`
SELECT activity_id, host_id, execution_id, script_name, started_by_name, started_by_email, by_fleet, policy_name, logged, asked_at
FROM custom_canceled_runs WHERE activity_id IN (?)`, ids)
	if err == nil {
		err = sqlx.SelectContext(ctx, customCore.db, &runs, query, args...)
	}
	if err != nil {
		customCoreLogError(ctx, "overlay who asked for canceled runs", err)
		return
	}
	for _, run := range runs {
		a := canceled[run.ActivityID]
		details := map[string]any{}
		if json.Unmarshal(*a.Details, &details) != nil {
			continue
		}
		details["started"] = run
		if name, _ := details["script_name"].(string); name == "" {
			details["script_name"] = run.ScriptName
		}
		if updated, err := json.Marshal(details); err == nil {
			raw := json.RawMessage(updated)
			a.Details = &raw
		}
	}
}
