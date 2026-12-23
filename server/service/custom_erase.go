package service

// CUSTOM: erase. "Erase device" in a host's Actions dropdown: an admin types the device's
// name to confirm, and the device erases itself. Windows only for now; macOS needs Apple's
// own erase command (and a decision about Fleet's check on it).
//
// How: a built-in script (custom_scripts/erase-device.ps1), queued like every other script
// of ours. It first checks on the device that Windows can erase it at all (the Windows
// Recovery Environment is on, no other built-in drive is in the way, the system drive has
// room) and says why if not. Then it asks Windows for its own remote wipe, the ordinary
// kind, with a minute's delay so that the agent can still report "accepted". After that
// the device is gone: the wipe removes the agent too, so nothing ever reports that it
// finished. (Not the protected kind: it left PCs with HP's recovery partitions unable to
// start, see the script.)
//
// What we can still tell afterwards, from the device's host record (which is kept):
//   - it enrolled again after the erase: the erase went through, and it was set up again.
//     The marker next to its name goes at that moment;
//   - it is reporting again with the agent it had before, and goes on doing so: the erase
//     did not go through, or the device was put back as it was (a backup, a virtual
//     machine's checkpoint). Fleet cannot tell those two apart. That raises a
//     notification, and an admin can erase again or dismiss it.
// A device that is never seen again is the normal case.
//
// Only global admins may erase a device or withdraw a request that has not reached it.
// (That is about who gets the button, not a wall: in stock Fleet a maintainer can run any
// script on a device, and can cancel a queued one in the device's activity.)
//
// What Fleet says about an erase must be certain, so:
//   - Fleet itself does not record that a device fetched a script. We do, for this one
//     (customOnScriptFetch, hooked into Fleet's hand-over of a script to a device): from
//     that moment the erase can no longer be withdrawn, and a withdrawn erase is never
//     handed over. The two are decided by one row (canceled_at / fetched_at).
//   - "Nothing was erased" is said in exactly two cases: the request is withdrawn
//     (canceled_at) and was never fetched, or the device answered that it did not start.
//     Never because something is merely missing (a run record, a queue entry).
//   - Only the device's own words count as its answer: the script prints one line when the
//     erase is set to start and another when it has made sure that none is (refused_at).
//     Any other answer (the script was stopped half-way, say) is "unclear": the device may
//     be erasing itself, and Fleet says that, not that nothing happened.
//   - A request is live until it is accepted, withdrawn or answered. While one is live,
//     no second one is taken for the device.
//   - A result that arrives for an erase that was canceled in Fleet's own activity list
//     counts: a device that answers did run it.
//   - The erase is tied to the agent's enrolment at the time of the request (the SHA-256
//     of its enrolment key, as for the BitLocker note): it is withdrawn when the device
//     enrolls afresh, it is not handed to an agent with another key, and the script
//     itself refuses on a device whose key differs or whose Windows is newer than the
//     request. So it cannot reach a device that was set up again, nor any other device.
//   - "Not erased" is only said of a device that keeps reporting, not of one that was
//     seen once (it may have slept through the minute).

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed" // the built-in script
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	"github.com/jmoiron/sqlx"
)

//go:embed custom_scripts/erase-device.ps1
var customEraseDevicePS1 string

const (
	customScriptEraseDevice = "builtin:erase-device"

	// customEraseMarker is the line the script prints when Windows took the erase, and
	// customEraseNotStartedMarker the one it prints when it has made sure, on the device,
	// that it left no erase set to start. An answer with neither says nothing either way.
	customEraseMarker           = "FLEET-ERASE-STARTED v1"
	customEraseNotStartedMarker = "FLEET-ERASE-NOT-STARTED v1"
	// customEraseOlderCalledOffLine: the script found an erase that an earlier request
	// had set to start on the device, and took it away.
	customEraseOlderCalledOffLine = "older_erase: called off"
	// Where the script gets the request's one-time value, its time, and the fingerprint
	// of the agent enrolment it was made for.
	customEraseRequestIDPlaceholder   = "__REQUEST_ID__"
	customEraseRequestedAtPlaceholder = "__REQUESTED_AT__"
	customEraseAgentKeyPlaceholder    = "__AGENT_KEY_SHA256__"
	// A device that accepted the erase, is seen again customEraseStillThereAfter later, and
	// goes on being seen for customEraseStillThereFor after that, was not erased. (One
	// sighting is not enough: a device that slept through the minute wakes, reports, and
	// only then starts erasing.)
	customEraseStillThereAfter = 15 * time.Minute
	customEraseStillThereFor   = 20 * time.Minute
	// customEraseNoAnswerAfter: a device that picked the erase up and has not answered
	// for this long will not answer any more.
	customEraseNoAnswerAfter   = 10 * time.Minute
	customEraseOnEnrollTimeout = 10 * time.Second
	// A request without a record of its script run (the server stopped, or the database
	// failed, between queueing the script and writing the record down): the script is
	// looked for in the device's queue and the record made up; if it is not there
	// customEraseQueueGrace after the request, the request is withdrawn.
	customEraseQueueGrace = 2 * time.Minute
	// customEraseTidyFor: how long the sweep goes on looking for a withdrawn erase's
	// script in the device's queue.
	customEraseTidyFor = time.Hour

	customErasePending  = "pending"
	customEraseAccepted = "accepted"
	customEraseFailed   = "failed"
	customEraseCanceled = "canceled"
	// customEraseUnclear: the device had the script, and what became of it is not known.
	customEraseUnclear = "unclear"

	// What became of a device that accepted the erase, as far as it can be told.
	customEraseReturned   = "returned"    // it enrolled again: erased, and set up again
	customEraseStillThere = "still_there" // it went on reporting: not erased
	// customEraseDismissed: it went on reporting, an admin has looked at it and settled it.
	customEraseDismissed = "dismissed"
)

var customEraseTables = []string{`
CREATE TABLE IF NOT EXISTS custom_erases (
  id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  host_id      INT UNSIGNED NOT NULL,
  host_name    VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  nonce        VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  agent_key_sha256 CHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  user_id      INT UNSIGNED NOT NULL,
  user_email   VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  requested_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  canceled_at  TIMESTAMP(6) NULL,
  canceled_by  VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  fetched_at   TIMESTAMP(6) NULL,
  accepted_at  TIMESTAMP(6) NULL,
  refused_at   TIMESTAMP(6) NULL,
  told_at      TIMESTAMP(6) NULL,
  seen_again_at TIMESTAMP(6) NULL,
  outcome      VARCHAR(16) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  outcome_at   TIMESTAMP(6) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY idx_custom_erases_nonce (nonce),
  KEY idx_custom_erases_host (host_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

// customEraseOpenKey: one open "could not be erased" entry per device.
func customEraseOpenKey(hostID uint) string {
	return fmt.Sprintf("erase:%d", hostID)
}

// customEraseLockWait is how long a request waits for another one for the same device.
var customEraseLockWait = 5 * time.Second

// customRenderErase returns the script for one request: the built-in text with the
// request's one-time value (by which a fetch is recognised), its time (which the device
// compares with the age of its Windows) and the fingerprint of the agent enrolment it was
// made for (which the device compares with its own).
func customRenderErase(nonce string, requestedAt time.Time, agentKeyHash string) string {
	return strings.NewReplacer(
		customEraseRequestIDPlaceholder, nonce,
		customEraseRequestedAtPlaceholder, requestedAt.UTC().Format(time.RFC3339),
		customEraseAgentKeyPlaceholder, agentKeyHash,
	).Replace(customEraseDevicePS1)
}

var customEraseRequestIDRe = regexp.MustCompile(`(?m)^\$RequestId = '([0-9a-f]{32})'\r?$`)

// customEraseRequestID returns the one-time value of the erase request a script text
// belongs to, if it is such a text.
func customEraseRequestID(contents string) (string, bool) {
	if !strings.Contains(contents, customEraseMarker) {
		return "", false
	}
	m := customEraseRequestIDRe.FindStringSubmatch(contents)
	if m == nil {
		return "", false // the text as it lies in the repository: it refuses to run by itself
	}
	return m[1], true
}

// customEraseAgentKeyNow returns the fingerprint of the device's agent enrolment as it
// is now. hosts is Fleet's table; only read.
func customEraseAgentKeyNow(ctx context.Context, hostID uint) (string, error) {
	var key sql.NullString
	err := sqlx.GetContext(ctx, customCore.db, &key, `SELECT orbit_node_key FROM hosts WHERE id = ?`, hostID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil
	case err != nil:
		return "", ctxerr.Wrap(ctx, err, "read the device's agent key")
	}
	return customEnrollmentFingerprint(&fleet.Host{OrbitNodeKey: &key.String}), nil
}

// customEraseFindExecution looks for a request's script in what Fleet holds for the
// device, by the one-time value in its text. Fleet's tables; only read.
func customEraseFindExecution(ctx context.Context, hostID uint, nonce string) (string, error) {
	needle := "$RequestId = '" + nonce + "'"
	var ids []string
	err := sqlx.SelectContext(ctx, customCore.db, &ids, `
SELECT ua.execution_id FROM upcoming_activities ua
JOIN script_upcoming_activities sua ON sua.upcoming_activity_id = ua.id
JOIN script_contents sc ON sc.id = sua.script_content_id
WHERE ua.host_id = ? AND INSTR(sc.contents, ?) > 0
UNION
SELECT hsr.execution_id FROM host_script_results hsr
JOIN script_contents sc ON sc.id = hsr.script_content_id
WHERE hsr.host_id = ? AND INSTR(sc.contents, ?) > 0
LIMIT 1`, hostID, needle, hostID, needle)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "look for an erase in the device's queue")
	}
	if len(ids) == 0 {
		return "", nil
	}
	return ids[0], nil
}

// customEraseRequestInFlight says whether a request for the device is being made at this
// moment (it holds the device's lock from before the request is on record until its
// script run is, see customEraseHostEndpoint). A request without a record of its run is
// only made up for, or given up on, when this says no: then it was cut off.
func customEraseRequestInFlight(ctx context.Context, hostID uint) (bool, error) {
	var inFlight bool
	if err := sqlx.GetContext(ctx, customCore.db, &inFlight, `SELECT IS_USED_LOCK(?) IS NOT NULL`, customEraseLockName(hostID)); err != nil {
		return false, ctxerr.Wrap(ctx, err, "look at the erase lock")
	}
	return inFlight, nil
}

// customEraseAdopt makes up the record of a request's script run where it is missing
// (without it the device's answer would be nobody's), and returns the execution that is
// on record for the request afterwards: this one, unless another got there first.
func customEraseAdopt(ctx context.Context, hostID uint, nonce, executionID string) (string, error) {
	_, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_script_runs (host_id, host_name, script, script_name, source, policy_name, user_email, execution_id, nonce)
SELECT e.host_id, e.host_name, ?, ?, ?, '', e.user_email, ?, e.nonce FROM custom_erases e
WHERE e.host_id = ? AND e.nonce = ? AND NOT EXISTS (
  SELECT 1 FROM custom_script_runs r WHERE r.host_id = e.host_id AND r.script = ? AND r.nonce = e.nonce)`,
		customScriptEraseDevice, customBuiltinScripts[customScriptEraseDevice].Name, customRunByUser, executionID,
		hostID, nonce, customScriptEraseDevice)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "make up the record of an erase's script run")
	}
	var onRecord string
	if err := sqlx.GetContext(ctx, customCore.db, &onRecord, `
SELECT execution_id FROM custom_script_runs WHERE host_id = ? AND script = ? AND nonce = ? ORDER BY id LIMIT 1`,
		hostID, customScriptEraseDevice, nonce); err != nil {
		return "", ctxerr.Wrap(ctx, err, "read the record of an erase's script run")
	}
	return onRecord, nil
}

////////////////////////////////////////////////////////////////////////////////
// When a device fetches the script
////////////////////////////////////////////////////////////////////////////////

// customEraseNotHandedOut is what a device is told when it asks for an erase that is not
// (or no longer) for it: the same as Fleet says for a script that was canceled.
func customEraseNotHandedOut(ctx context.Context, why string) error {
	return ctxerr.Wrap(ctx, newNotFoundError(), why)
}

// customEraseOnScriptFetch is called when a device is about to be handed the script of
// an erase request (see customOnScriptFetch in custom.go). It records that the device has
// it, and returns an error instead where the script must not go out: the request was
// withdrawn or is over, the agent is not the enrolment it was made for, or the fetch
// cannot be recorded (the device asks again). Withdrawing and fetching are decided by
// the same row, so an erase is either withdrawn or handed over, never both.
func customEraseOnScriptFetch(ctx context.Context, hostID uint, executionID, nonce string) error {
	var row struct {
		ID           uint64  `db:"id"`
		UserEmail    string  `db:"user_email"`
		AgentKey     string  `db:"agent_key_sha256"`
		Closed       bool    `db:"closed"`
		RunExecution *string `db:"run_execution_id"`
	}
	err := sqlx.GetContext(ctx, customCore.db, &row, `
SELECT e.id, e.user_email, e.agent_key_sha256,
  (e.canceled_at IS NOT NULL OR e.accepted_at IS NOT NULL OR r.exit_code IS NOT NULL OR r.finished_at IS NOT NULL) AS closed,
  r.execution_id AS run_execution_id
FROM custom_erases e
LEFT JOIN custom_script_runs r ON r.host_id = e.host_id AND r.script = ? AND r.nonce = e.nonce
WHERE e.host_id = ? AND e.nonce = ?`, customScriptEraseDevice, hostID, nonce)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// No request of ours for this device: a copy of another device's script, put into
		// Fleet by hand. It is Fleet's to hand out, and it refuses to run on this device.
		return nil
	case err != nil:
		return ctxerr.Wrap(ctx, err, "look up the erase a device is fetching")
	case row.Closed:
		// (Also when its script run was closed as canceled in Fleet: Fleet itself hands
		// out nothing that was canceled, unless it read that from a database copy that
		// lags behind.)
		customCoreLogInfo(ctx, "an erase that is withdrawn or over was not handed to its device", "host_id", hostID)
		return customEraseRefuse(ctx, hostID, executionID, "this erase was withdrawn or is over")
	case row.RunExecution != nil && *row.RunExecution != executionID:
		// The request's own script is another one: this is a copy of it, queued by hand.
		return customEraseRefuse(ctx, hostID, executionID, "this is not the script of a request")
	}
	if row.RunExecution == nil {
		// The record of the script run is missing: still being written (the device asks
		// again in a moment), or the request was cut off, and it is made up here.
		if inFlight, err := customEraseRequestInFlight(ctx, hostID); err != nil {
			return err
		} else if inFlight {
			return ctxerr.New(ctx, "the record of this erase is still being written")
		}
		onRecord, err := customEraseAdopt(ctx, hostID, nonce, executionID)
		if err != nil {
			return err
		}
		if onRecord != executionID {
			return customEraseRefuse(ctx, hostID, executionID, "this is not the script of a request")
		}
		customCoreLogInfo(ctx, "made up the record of an erase's script run", "host_id", hostID, "execution_id", executionID)
	}
	// Only the agent enrolment the erase was asked for gets it. (A device that enrolled
	// afresh normally had the request withdrawn at that moment, see customErasesOnEnroll;
	// this holds also when that was missed.)
	now, err := customEraseAgentKeyNow(ctx, hostID)
	if err != nil {
		return err
	}
	if row.AgentKey == "" || now != row.AgentKey {
		if err := customEraseCloseAtEnrollment(ctx, hostID, row.ID, row.UserEmail, executionID); err != nil {
			return err
		}
		return customEraseNotHandedOut(ctx, "the device enrolled afresh since this erase was asked for")
	}
	res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_erases SET fetched_at = NOW(6) WHERE id = ? AND canceled_at IS NULL AND fetched_at IS NULL`, row.ID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "record that the device fetched its erase")
	}
	if first, _ := res.RowsAffected(); first == 1 {
		customCoreLogInfo(ctx, "device picked up its erase", "host_id", hostID, "execution_id", executionID)
		return nil
	}
	// Not the first fetch, or withdrawn in this very moment.
	var withdrawn bool
	if err := sqlx.GetContext(ctx, customCore.db, &withdrawn,
		`SELECT (canceled_at IS NOT NULL) FROM custom_erases WHERE id = ?`, row.ID); err != nil {
		return ctxerr.Wrap(ctx, err, "look again at the erase a device is fetching")
	}
	if withdrawn {
		return customEraseRefuse(ctx, hostID, executionID, "this erase was withdrawn")
	}
	return nil // fetched before: the device is asking again
}

// customEraseRefuse is customEraseNotHandedOut for a script that will never be handed
// out: it is also taken out of the device's queue, because the agent does not go on to
// the scripts behind one it cannot fetch.
func customEraseRefuse(ctx context.Context, hostID uint, executionID, why string) error {
	if _, err := customCore.ds.CancelHostUpcomingActivity(context.WithoutCancel(ctx), hostID, executionID); err != nil && !fleet.IsNotFound(err) {
		customCoreLogError(ctx, "take an erase that is not handed out from the device's queue", err, "host_id", hostID) // the sweep tries again
	}
	return customEraseNotHandedOut(ctx, why)
}

// customEraseCloseAtEnrollment withdraws a request whose device enrolled afresh, takes
// its script out of the device's queue and tells IT. Safe to do twice.
func customEraseCloseAtEnrollment(ctx context.Context, hostID uint, eraseID uint64, userEmail, executionID string) error {
	res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_erases SET canceled_at = NOW(6), canceled_by = ? WHERE id = ? AND canceled_at IS NULL AND accepted_at IS NULL`,
		customEraseClosedByEnrollment, eraseID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "record erase withdrawn at enrolment")
	}
	if executionID != "" {
		if _, err := customCore.ds.CancelHostUpcomingActivity(ctx, hostID, executionID); err != nil && !fleet.IsNotFound(err) {
			customCoreLogError(ctx, "take a withdrawn erase out of the device's queue", err, "host_id", hostID) // the sweep tries again
		}
	}
	if first, _ := res.RowsAffected(); first == 0 {
		return nil
	}
	// Whether the device had picked it up is read now, from the row as the withdrawal left
	// it: a pick-up in the moment before must not be told as "nothing was erased".
	var fetched bool
	if err := sqlx.GetContext(ctx, customCore.db, &fetched, `SELECT (fetched_at IS NOT NULL) FROM custom_erases WHERE id = ?`, eraseID); err != nil {
		return ctxerr.Wrap(ctx, err, "look at the erase withdrawn at enrolment")
	}
	// Never picked up: it did not happen, and IT has to decide again. Picked up and
	// silent: most likely it did happen; that is a record, not something to do.
	n, openKey := customNotification{
		Type: customNotifyEraseFailed, HostID: hostID, Actor: userEmail,
		Detail: "An erase was still waiting for this device when it enrolled afresh, which means it was set up again. " +
			"The erase was withdrawn; nothing was erased by it. Ask again if the device should still be erased.",
	}, customEraseOpenKey(hostID)
	if fetched {
		n.Type, openKey = customNotifyEraseUnconfirmed, ""
		n.Detail = "This device had picked an erase up and never answered. It has now enrolled afresh, which means it was " +
			"set up again: most likely it was erased. The request is closed."
	}
	if _, err := customNotify(ctx, n, openKey); err != nil {
		customCoreLogError(ctx, "notify about erase withdrawn at enrolment", err)
	}
	customCoreLogInfo(ctx, "erase withdrawn: the device enrolled afresh", "host_id", hostID, "fetched", fetched)
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// When the device reports, and afterwards
////////////////////////////////////////////////////////////////////////////////

// customEraseNeverRan: exit codes that say the script never ran on the device (the agent
// has scripts switched off, or Fleet could not make the script up to hand it over).
func customEraseNeverRan(exitCode int64) bool {
	return exitCode == fleet.ExitCodeScriptsDisabled || exitCode == fleet.ExitCodeFleetVarResolutionFailed
}

// customEraseOnScriptResult is called for every finished run of a script our server
// queued, and for an erase also when the run had been canceled before its result came:
// a device that answers has run the script, whatever Fleet thought. An error means "try
// again later". Safe to do twice: what the device said is written down first, and what
// follows from it (telling IT) is done until it has been done once (told_at).
func customEraseOnScriptResult(ctx context.Context, run *customScriptRun, output string) error {
	if run.Script != customScriptEraseDevice || run.ExitCode == nil {
		return nil
	}
	// The answer came for a run that was canceled in Fleet: written down before anything
	// else, so that it is still known should the rest have to be done again.
	if run.Canceled {
		if _, err := customCore.db.ExecContext(ctx, `
UPDATE custom_erases SET canceled_at = NOW(6), canceled_by = ? WHERE host_id = ? AND nonce = ? AND canceled_at IS NULL`,
			customEraseCanceledInFleet, run.HostID, run.Nonce); err != nil {
			return ctxerr.Wrap(ctx, err, "record that an answered erase had been canceled")
		}
	}
	var erase struct {
		ID        uint64 `db:"id"`
		Accepted  bool   `db:"is_accepted"`
		Refused   bool   `db:"is_refused"`
		Withdrawn bool   `db:"is_withdrawn"`
		Told      bool   `db:"is_told"`
	}
	err := sqlx.GetContext(ctx, customCore.db, &erase, `
SELECT id, (accepted_at IS NOT NULL) AS is_accepted, (refused_at IS NOT NULL) AS is_refused,
  (canceled_at IS NOT NULL) AS is_withdrawn, (told_at IS NOT NULL) AS is_told
FROM custom_erases WHERE host_id = ? AND nonce = ?`, run.HostID, run.Nonce)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return ctxerr.Wrap(ctx, err, "select erase request")
	}
	// What the device said, in its own words: "set to start", "certainly not set to
	// start", or neither.
	started := *run.ExitCode == 0 && strings.Contains(output, customEraseMarker)
	refused := !started && !strings.Contains(output, customEraseMarker) &&
		(customEraseNeverRan(*run.ExitCode) || strings.Contains(output, customEraseNotStartedMarker))
	switch {
	case started && !erase.Accepted:
		// host_script_results is Fleet's; only read. The time Fleet got the answer, not the
		// time we came to look at it: what happens to the device is measured from it.
		if _, err := customCore.db.ExecContext(ctx, `
UPDATE custom_erases
SET accepted_at = COALESCE((SELECT updated_at FROM host_script_results WHERE execution_id = ? LIMIT 1), NOW(6)),
  fetched_at = COALESCE(fetched_at, accepted_at)
WHERE id = ? AND accepted_at IS NULL`, run.ExecutionID, erase.ID); err != nil {
			return ctxerr.Wrap(ctx, err, "record accepted erase")
		}
	case refused && !erase.Refused:
		if _, err := customCore.db.ExecContext(ctx,
			`UPDATE custom_erases SET refused_at = NOW(6) WHERE id = ? AND refused_at IS NULL AND accepted_at IS NULL`, erase.ID); err != nil {
			return ctxerr.Wrap(ctx, err, "record refused erase")
		}
	}
	if erase.Told {
		return nil
	}
	summary := customScriptSummary(output, *run.ExitCode)
	unclearKey := customEraseOpenKey(run.HostID) + ":unclear"
	// An older request's "did not say whether it started" stays open until the device
	// says something certain: that it is erasing itself, or (in the script's own words,
	// which it only says after taking an older request's task away) that nothing is set
	// to start. A script that never ran has not looked.
	if started || (refused && strings.Contains(output, customEraseNotStartedMarker)) {
		if err := customNotifyResolved(ctx, unclearKey); err != nil {
			return err
		}
	}
	switch {
	case started && erase.Withdrawn:
		// Someone withdrew or canceled it (in Fleet's activity list, which cannot know that
		// the device had it already) and believes the erase is off: this must be seen.
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyEraseNotStopped, HostID: run.HostID, Actor: run.UserEmail,
			Detail: "The erase had been withdrawn or canceled in Fleet, but the device already had it: it accepted the erase and is erasing itself.",
		}, customEraseOpenKey(run.HostID)+":unstopped"); err != nil {
			return err
		}
		customCoreLogError(ctx, "a withdrawn erase had already reached its device", errors.New("device accepted the erase"),
			"host_id", run.HostID, "execution_id", run.ExecutionID)
	case started:
		if err := customNotifyResolved(ctx, customEraseOpenKey(run.HostID)); err != nil {
			return err
		}
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyEraseStarted, HostID: run.HostID, Actor: run.UserEmail,
			Detail: "The device accepted the erase. It erases itself and does not report again.",
		}, ""); err != nil {
			return err
		}
		customCoreLogInfo(ctx, "device accepted erase", "host_id", run.HostID, "requested_by", run.UserEmail, "execution_id", run.ExecutionID)
	case refused && erase.Withdrawn:
		// It was not wanted any more, and the device did not start it either.
	case refused:
		// Whoever asked may have closed the window long ago (the device was offline): this
		// one needs to be seen.
		detail := summary
		if strings.Contains(output, customEraseOlderCalledOffLine) {
			detail += " An erase that an earlier request had set to start on this device was called off."
		}
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyEraseFailed, HostID: run.HostID, Actor: run.UserEmail, Detail: detail,
		}, customEraseOpenKey(run.HostID)); err != nil {
			return err
		}
	default:
		// The device had the script and did not say what became of it (it was stopped
		// half-way, most likely). Nobody may take that for "nothing happened". An entry
		// left open by an older request gives way to this one, with this answer in it.
		if err := customNotifyResolved(ctx, unclearKey); err != nil {
			return err
		}
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyEraseUnclear, HostID: run.HostID, Actor: run.UserEmail,
			Detail: customCleanText("The device ran the erase script and did not say whether the erase was started. It may be erasing itself. "+
				"If it goes on reporting to Fleet, it was not erased. What it answered: "+summary, customNotifyDetailMaxLen),
		}, unclearKey); err != nil {
			return err
		}
		customCoreLogError(ctx, "unclear answer to an erase", errors.New("neither started nor not started"),
			"host_id", run.HostID, "execution_id", run.ExecutionID, "exit_code", *run.ExitCode)
	}
	if _, err := customCore.db.ExecContext(ctx, `UPDATE custom_erases SET told_at = NOW(6) WHERE id = ? AND told_at IS NULL`, erase.ID); err != nil {
		return ctxerr.Wrap(ctx, err, "record that the erase's answer was followed up")
	}
	return nil
}

// customErasesOnEnroll is called when a device enrolls (from the enrolment hook, see
// customGroupsOnEnroll). A device whose agent enrolls afresh was set up again: an erase
// that was still waiting for it is from before that, and must not run on what is there
// now. (Fleet's two enrolment paths both come here; only a new agent key counts, not
// osquery alone asking for a new key of its own.) The fetch hook and the script have
// their own checks for this; here the request is taken out of the queue before the
// device can even ask for it, and IT is told.
func customErasesOnEnroll(ctx context.Context, hostID uint) {
	if !customCoreReady.Load() || customCore.db == nil || customCore.ds == nil || hostID == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), customEraseOnEnrollTimeout)
	defer cancel()
	var waiting []struct {
		ID          uint64 `db:"id"`
		UserEmail   string `db:"user_email"`
		AgentKey    string `db:"agent_key_sha256"`
		ExecutionID string `db:"execution_id"`
	}
	err := sqlx.SelectContext(ctx, customCore.db, &waiting, `
SELECT e.id, e.user_email, e.agent_key_sha256, COALESCE(r.execution_id, '') AS execution_id
FROM custom_erases e
LEFT JOIN custom_script_runs r ON r.host_id = e.host_id AND r.script = ? AND r.nonce = e.nonce
WHERE e.host_id = ? AND e.accepted_at IS NULL AND e.canceled_at IS NULL AND (r.id IS NULL OR r.exit_code IS NULL)`,
		customScriptEraseDevice, hostID)
	if err != nil {
		customCoreLogError(ctx, "look for erases waiting for an enrolling device", err, "host_id", hostID)
		return
	}
	if len(waiting) == 0 {
		return
	}
	now, err := customEraseAgentKeyNow(ctx, hostID)
	if err != nil {
		customCoreLogError(ctx, "read the agent key of an enrolling device", err, "host_id", hostID)
		now = "" // unknown: treated as changed
	}
	for _, w := range waiting {
		if now != "" && w.AgentKey == now {
			continue // the same agent enrolment as when the erase was asked for
		}
		if err := customEraseCloseAtEnrollment(ctx, hostID, w.ID, w.UserEmail, w.ExecutionID); err != nil {
			customCoreLogError(ctx, "withdraw an erase from a device that enrolled afresh", err, "host_id", hostID)
		}
	}
}

// customErasesSweep is the loop's step for this feature.
func customErasesSweep(ctx context.Context) error {
	// Each step on its own: one that fails must not keep the others from being done (least
	// of all the one that finds answers nobody told us about). The first error is returned.
	var first error
	for _, step := range []func(context.Context) error{
		customErasesOrphans, customErasesCanceledInFleet, customErasesTidyQueue, customErasesLateResults, customErasesFollowUp,
	} {
		if err := step(ctx); err != nil {
			customCoreLogError(ctx, "erase sweep step", err)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// customEraseStillThereDetail says what Fleet saw, and no more: the same agent enrolment
// reporting again is also what a device put back from a backup looks like.
const customEraseStillThereDetail = "The device accepted the erase and is reporting to Fleet again with the same agent as before. " +
	"So it was not erased, or it was put back as it was (from a backup or a virtual machine checkpoint). " +
	"Look at the device. On its page an admin can erase it again, or dismiss this."

// customEraseReturnedSQL says, of an accepted erase e and its device's record h (Fleet's
// hosts, only read), that the device came back after the erase: it enrolled again since
// (Fleet sets last_enrolled_at when osquery enrolls) AND its agent is another enrolment
// than the one the erase was for (the fingerprint of customEnrollmentFingerprint, worked
// out in SQL). Both, because an erase is tied to one agent enrolment everywhere else:
// osquery asking for a new key of its own on a device that was not erased must not make
// "did not go through" go away. The status endpoint and the sweep both go by this.
const customEraseReturnedSQL = `(h.last_enrolled_at > e.accepted_at
  AND (e.agent_key_sha256 = '' OR SHA2(COALESCE(h.orbit_node_key, ''), 256) <> e.agent_key_sha256))`

// customErasesFollowUp works out what became of the devices that accepted an erase.
func customErasesFollowUp(ctx context.Context) error {
	// hosts and host_seen_times are Fleet's; only read.
	var rows []struct {
		ID         uint64 `db:"id"`
		HostID     uint   `db:"host_id"`
		UserEmail  string `db:"user_email"`
		Outcome    string `db:"outcome"`
		Returned   bool   `db:"returned"`
		SeenAgain  bool   `db:"seen_again"`
		StillThere bool   `db:"still_there"`
	}
	err := sqlx.SelectContext(ctx, customCore.db, &rows, `
SELECT e.id, e.host_id, e.user_email, e.outcome,
  `+customEraseReturnedSQL+` AS returned,
  (e.seen_again_at IS NOT NULL) AS seen_again,
  (e.seen_again_at IS NOT NULL AND COALESCE(hst.seen_time > e.seen_again_at + INTERVAL ? SECOND, 0)) AS still_there
FROM custom_erases e
JOIN hosts h ON h.id = e.host_id
LEFT JOIN host_seen_times hst ON hst.host_id = e.host_id
WHERE e.accepted_at IS NOT NULL AND (
  (e.outcome <> ? AND `+customEraseReturnedSQL+`)
  OR (e.outcome = '' AND hst.seen_time > e.accepted_at + INTERVAL ? SECOND
      AND (e.seen_again_at IS NULL OR hst.seen_time > e.seen_again_at + INTERVAL ? SECOND)))
ORDER BY e.id LIMIT 100`, int(customEraseStillThereFor.Seconds()), customEraseReturned, int(customEraseStillThereAfter.Seconds()),
		int(customEraseStillThereFor.Seconds()))
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select erases to follow up")
	}
	// Each device on its own. What IT is told comes before the verdict is written down
	// (the verdict takes the row out of this list): should the telling fail, it is done
	// again the next time round, and an entry that is open already is not made twice.
	var first error
	for _, r := range rows {
		var err error
		switch {
		case r.Returned:
			// Enrolled again after accepting: erased, and set up again. Also puts right an
			// earlier "still there".
			if r.Outcome == customEraseStillThere {
				err = customNotifyResolved(ctx, customEraseOpenKey(r.HostID))
			}
			if err == nil {
				_, err = customCore.db.ExecContext(ctx,
					`UPDATE custom_erases SET outcome = ?, outcome_at = NOW(6) WHERE id = ? AND outcome <> ?`,
					customEraseReturned, r.ID, customEraseReturned)
				err = ctxerr.Wrap(ctx, err, "record returned device")
			}
		case !r.SeenAgain:
			// The first sighting after the erase should have started. Not yet a verdict.
			_, err = customCore.db.ExecContext(ctx,
				`UPDATE custom_erases SET seen_again_at = NOW(6) WHERE id = ? AND seen_again_at IS NULL`, r.ID)
			err = ctxerr.Wrap(ctx, err, "record device seen after accepting an erase")
		case r.StillThere:
			_, err = customNotify(ctx, customNotification{
				Type: customNotifyEraseFailed, HostID: r.HostID, Actor: r.UserEmail,
				Detail: customEraseStillThereDetail,
			}, customEraseOpenKey(r.HostID))
			if err == nil {
				_, err = customCore.db.ExecContext(ctx,
					`UPDATE custom_erases SET outcome = ?, outcome_at = NOW(6) WHERE id = ? AND outcome = ''`, customEraseStillThere, r.ID)
				err = ctxerr.Wrap(ctx, err, "record device that was not erased")
			}
		}
		if err != nil {
			customCoreLogError(ctx, "follow up on an accepted erase", err, "host_id", r.HostID)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// customErasesOrphans looks after requests that have no record of their script run: the
// server stopped, or the database failed, between queueing the script and writing the
// record down. If the script is in the device's queue the record is made up, and the
// request goes on like any other. If it is not there after a while, the request is
// withdrawn; only then, with the withdrawal recorded, is it said that nothing was erased.
func customErasesOrphans(ctx context.Context) error {
	var orphans []struct {
		ID        uint64 `db:"id"`
		HostID    uint   `db:"host_id"`
		Nonce     string `db:"nonce"`
		UserEmail string `db:"user_email"`
		Old       bool   `db:"old"`
	}
	err := sqlx.SelectContext(ctx, customCore.db, &orphans, `
SELECT e.id, e.host_id, e.nonce, e.user_email, (e.requested_at < NOW(6) - INTERVAL ? SECOND) AS old FROM custom_erases e
WHERE e.accepted_at IS NULL AND e.canceled_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM custom_script_runs r WHERE r.host_id = e.host_id AND r.script = ? AND r.nonce = e.nonce)
ORDER BY e.id LIMIT 100`, int(customEraseQueueGrace.Seconds()), customScriptEraseDevice)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select erases without a script run")
	}
	var first error
	for _, o := range orphans {
		if err := customEraseOrphan(ctx, o.ID, o.HostID, o.Nonce, o.UserEmail, o.Old); err != nil {
			customCoreLogError(ctx, "look after an erase without a script run", err, "host_id", o.HostID)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

func customEraseOrphan(ctx context.Context, eraseID uint64, hostID uint, nonce, userEmail string, old bool) error {
	if inFlight, err := customEraseRequestInFlight(ctx, hostID); err != nil {
		return err
	} else if inFlight {
		return nil // the request is being made right now
	}
	executionID, err := customEraseFindExecution(ctx, hostID, nonce)
	if err != nil {
		return err
	}
	if executionID != "" {
		if _, err := customEraseAdopt(ctx, hostID, nonce, executionID); err != nil {
			return err
		}
		customCoreLogInfo(ctx, "made up the record of an erase's script run", "host_id", hostID, "execution_id", executionID)
		return nil
	}
	if !old {
		return nil
	}
	// Withdrawn like any other: should the script turn up after all, it is not handed over.
	res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_erases SET canceled_at = NOW(6), canceled_by = ? WHERE id = ? AND canceled_at IS NULL AND fetched_at IS NULL AND accepted_at IS NULL`,
		customEraseNotQueued, eraseID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "withdraw an erase that was never queued")
	}
	if first, _ := res.RowsAffected(); first == 0 {
		return nil
	}
	// Whoever asked may never have been told (the server stopped under the request).
	_, err = customNotify(ctx, customNotification{
		Type: customNotifyEraseFailed, HostID: hostID, Actor: userEmail,
		Detail: "The request to erase this device never reached the device's queue (Fleet was interrupted while it was made). " +
			"Nothing was erased. Ask again if the device should still be erased.",
	}, customEraseOpenKey(hostID))
	return err
}

// customErasesCanceledInFleet withdraws requests whose script was canceled in Fleet's
// own activity list (or went with a deleted device) before any device fetched it, so
// that "canceled, nothing was erased" rests on a recorded withdrawal like every other.
func customErasesCanceledInFleet(ctx context.Context) error {
	_, err := customCore.db.ExecContext(ctx, `
UPDATE custom_erases e
JOIN custom_script_runs r ON r.host_id = e.host_id AND r.script = ? AND r.nonce = e.nonce
SET e.canceled_at = NOW(6), e.canceled_by = ?
WHERE e.canceled_at IS NULL AND e.fetched_at IS NULL AND e.accepted_at IS NULL
  AND r.finished_at IS NOT NULL AND r.exit_code IS NULL`, customScriptEraseDevice, customEraseCanceledInFleet)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "withdraw erases canceled in Fleet")
	}
	return nil
}

// customErasesTidyQueue takes withdrawn erases out of their devices' queues where that
// did not work at the time. (They are not handed over in any case; but a script that
// stays at the head of a device's queue holds up everything behind it.)
func customErasesTidyQueue(ctx context.Context) error {
	var left []struct {
		HostID      uint   `db:"host_id"`
		Nonce       string `db:"nonce"`
		ExecutionID string `db:"execution_id"`
	}
	// With a record of the run: as long as Fleet still has the script queued (Fleet's
	// tables; only read). Without one: looked for by its text, for a while.
	err := sqlx.SelectContext(ctx, customCore.db, &left, `
SELECT e.host_id, e.nonce, COALESCE(r.execution_id, '') AS execution_id FROM custom_erases e
LEFT JOIN custom_script_runs r ON r.host_id = e.host_id AND r.script = ? AND r.nonce = e.nonce
WHERE e.canceled_at IS NOT NULL AND e.accepted_at IS NULL AND (
  (r.id IS NOT NULL AND r.exit_code IS NULL AND (
     EXISTS (SELECT 1 FROM upcoming_activities ua WHERE ua.execution_id = r.execution_id)
     OR EXISTS (SELECT 1 FROM host_script_results hsr WHERE hsr.execution_id = r.execution_id AND hsr.canceled = 0 AND hsr.exit_code IS NULL)))
  OR (r.id IS NULL AND e.canceled_at > NOW(6) - INTERVAL ? SECOND))
ORDER BY e.id LIMIT 100`, customScriptEraseDevice, int(customEraseTidyFor.Seconds()))
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select withdrawn erases still queued")
	}
	var first error
	for _, l := range left {
		executionID := l.ExecutionID
		if executionID == "" {
			found, err := customEraseFindExecution(ctx, l.HostID, l.Nonce)
			if err != nil {
				customCoreLogError(ctx, "look for a withdrawn erase in the device's queue", err, "host_id", l.HostID)
				if first == nil {
					first = err
				}
				continue
			}
			if found == "" {
				continue
			}
			executionID = found
		}
		if _, err := customCore.ds.CancelHostUpcomingActivity(ctx, l.HostID, executionID); err != nil && !fleet.IsNotFound(err) {
			customCoreLogError(ctx, "take a withdrawn erase out of the device's queue", err, "host_id", l.HostID)
		}
	}
	return first
}

// customErasesLateResults finds answers to erases whose run was already closed as
// canceled, and that we were not told about when they came (the server was restarting,
// say). Rare, but it is the one answer that must not be missed.
func customErasesLateResults(ctx context.Context) error {
	var late []struct {
		HostID      uint    `db:"host_id"`
		ExecutionID string  `db:"execution_id"`
		ExitCode    int64   `db:"exit_code"`
		Output      *string `db:"output"`
	}
	// host_script_results is Fleet's; only read.
	err := sqlx.SelectContext(ctx, customCore.db, &late, `
SELECT r.host_id, r.execution_id, hsr.exit_code, hsr.output FROM custom_erases e
JOIN custom_script_runs r ON r.host_id = e.host_id AND r.script = ? AND r.nonce = e.nonce
JOIN host_script_results hsr ON hsr.execution_id = r.execution_id
WHERE e.accepted_at IS NULL AND r.finished_at IS NOT NULL AND r.exit_code IS NULL
  AND hsr.exit_code IS NOT NULL AND hsr.canceled = 1
ORDER BY e.id LIMIT 100`, customScriptEraseDevice)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select late answers to erases")
	}
	for _, l := range late {
		output := ""
		if l.Output != nil {
			output = *l.Output
		}
		customScriptRunFinished(ctx, l.HostID, l.ExecutionID, l.ExitCode, output, true)
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints (registered by attachCustomRoutes in custom.go)
////////////////////////////////////////////////////////////////////////////////

func attachCustomEraseRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/erase", customGetEraseStatusEndpoint, customEraseRequest{})
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/erase", customEraseHostEndpoint, customEraseHostRequest{})
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/erase/cancel", customCancelEraseEndpoint, customEraseRequest{})
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/erase/dismiss", customDismissEraseEndpoint, customEraseRequest{})
}

type customEraseRequest struct {
	ID uint `url:"id"`
}

type customEraseHostRequest struct {
	ID uint `url:"id"`
	// Confirm must be the device's name as Fleet shows it, typed by the admin.
	Confirm string `json:"confirm"`
}

// customEraseClosedByEnrollment is who withdrew an erase when it was the device's fresh
// enrolment that did.
const customEraseClosedByEnrollment = "Fleet (the device enrolled afresh)"

// customEraseNotQueued is who withdrew an erase that could not be put in the device's queue.
const customEraseNotQueued = "Fleet (it could not be queued)"

// customEraseCanceledInFleet is who withdrew an erase whose script was canceled in
// Fleet's own activity list.
const customEraseCanceledInFleet = "Fleet's activity list"

// customErase is one request to erase a device, as the UI shows it.
type customErase struct {
	ID uint64 `json:"id" db:"id"`
	// Status: pending (queued for the device, or picked up by it and not answered yet:
	// see PickedUpAt), accepted (the device took it and is erasing itself, or has), failed
	// (the device refused, with Detail), canceled, unclear (the device had the script, and
	// what became of it is not known).
	Status string `json:"status" db:"-"`
	Detail string `json:"detail,omitempty" db:"-"`
	// Outcome, for an accepted erase once it can be told: "returned" (the device enrolled
	// again afterwards), "still_there" (it went on reporting: not erased, or put back as
	// it was) or "dismissed" (still there, and an admin settled it).
	Outcome     string    `json:"outcome,omitempty" db:"outcome"`
	RequestedBy string    `json:"requested_by" db:"user_email"`
	RequestedAt time.Time `json:"requested_at" db:"requested_at"`
	// PickedUpAt: when the device fetched the script. From then on it cannot be withdrawn.
	PickedUpAt *time.Time `json:"picked_up_at,omitempty" db:"fetched_at"`
	AcceptedAt *time.Time `json:"accepted_at,omitempty" db:"accepted_at"`
	CanceledAt *time.Time `json:"canceled_at,omitempty" db:"canceled_at"`
	CanceledBy string     `json:"canceled_by,omitempty" db:"canceled_by"`
	// CanWithdraw: still queued, and not picked up.
	CanWithdraw bool `json:"can_withdraw" db:"-"`

	Nonce     string     `json:"-" db:"nonce"`
	RefusedAt *time.Time `json:"-" db:"refused_at"`
	// CameBack: the device enrolled again, as a new agent enrolment, after it accepted
	// the erase (customEraseReturnedSQL).
	CameBack    bool       `json:"-" db:"came_back"`
	RunFinished *time.Time `json:"-" db:"run_finished_at"`
	RunHandled  *time.Time `json:"-" db:"run_handled_at"`
	RunExitCode *int64     `json:"-" db:"run_exit_code"`
	RunSummary  string     `json:"-" db:"run_summary"`
	ExecutionID string     `json:"-" db:"execution_id"`
}

// resolve works out what to say. A request is live (pending) until it is accepted,
// withdrawn or answered; "Nothing was erased" is only said of a request that is withdrawn
// and was never fetched; "did not go through" only of one the device itself answered with
// "not started". Where the device had the script and that much is not known, the status
// is "unclear".
func (e *customErase) resolve(now time.Time) {
	withdrawn, pickedUp := e.CanceledAt != nil, e.PickedUpAt != nil
	switch {
	case e.AcceptedAt != nil:
		e.Status = customEraseAccepted
		if withdrawn {
			e.Detail = "It had been withdrawn or canceled in Fleet, but the device already had it."
		}
		// Known from the moment the device enrolls, not only once the sweep has written it
		// down: a device that was set up again shows no erase.
		if e.CameBack {
			e.Outcome = customEraseReturned
		}
	case e.RunExitCode != nil && e.RunHandled == nil:
		e.Status = customErasePending // the answer just arrived and is being read
	case e.RefusedAt != nil:
		// The device answered that no erase was started.
		e.Status, e.Detail = customEraseFailed, e.RunSummary
		if e.Detail == "" {
			e.Detail = "The device reported that the erase was not started."
		}
	case e.RunExitCode != nil:
		e.Status = customEraseUnclear
		e.Detail = "The device ran the erase script and did not say whether the erase was started (the script may have been stopped half-way). " +
			"It may be erasing itself. If it goes on reporting to Fleet, it was not erased, and you can ask again."
		if e.RunSummary != "" {
			e.Detail += " What it answered: " + e.RunSummary
		}
	case pickedUp && withdrawn:
		e.Status = customEraseCanceled
		e.Detail = "The device had picked the erase up and never answered; then it enrolled afresh. Most likely it was erased."
	case pickedUp && e.RunFinished != nil:
		// Canceled in Fleet's own activity list after the device had it: Fleet hands it
		// out no more, but the device may have run what it got.
		e.Status = customEraseUnclear
		e.Detail = "The device had picked the erase up when it was canceled in Fleet's activity list, and it has not answered. " +
			"It may be erasing itself. If it goes on reporting to Fleet, it was not erased, and you can ask again."
	case pickedUp && now.Sub(*e.PickedUpAt) > customEraseNoAnswerAfter:
		e.Status = customErasePending
		e.Detail = "The device picked the erase up and has not answered since. It may have erased itself without being able to say so. It can no longer be withdrawn."
	case pickedUp:
		e.Status, e.Detail = customErasePending, "The device has picked the erase up. It can no longer be withdrawn."
	case withdrawn && e.CanceledBy == customEraseClosedByEnrollment:
		e.Status = customEraseCanceled
		e.Detail = "Withdrawn by Fleet: the device enrolled afresh (it was set up again) before it picked the erase up. Nothing was erased by it."
	case withdrawn && e.CanceledBy == customEraseNotQueued:
		e.Status, e.Detail = customEraseFailed, "The request could not be put in the device's queue. Nothing was erased."
	case withdrawn && e.CanceledBy == customEraseCanceledInFleet:
		e.Status, e.Detail = customEraseCanceled, "Canceled in Fleet before the device picked it up. Nothing was erased."
	case withdrawn:
		e.Status, e.Detail = customEraseCanceled, "Withdrawn before the device picked it up. Nothing was erased."
	default:
		// Not picked up, not withdrawn: on its way, whatever else is or is not on record.
		e.Status, e.CanWithdraw = customErasePending, true
	}
}

type customEraseStatusResponse struct {
	HostID uint `json:"host_id"`
	// Supported is false for platforms this cannot be done on yet.
	Supported bool `json:"supported"`
	// CanErase says whether the one asking may erase devices (global admins).
	CanErase bool `json:"can_erase"`
	// Name is what has to be typed to confirm. Serial tells two devices of one name apart.
	Name   string `json:"name"`
	Serial string `json:"serial,omitempty"`
	// Latest is the most recent request for this device, if any.
	Latest *customErase `json:"latest"`
	Err    error        `json:"error,omitempty"`
}

func (r customEraseStatusResponse) Error() error { return r.Err }

func customLatestErase(ctx context.Context, hostID uint) (*customErase, error) {
	var erase customErase
	// custom_script_runs is ours; the run is found by the one-time value it shares with the
	// request. hosts is Fleet's; only read.
	err := sqlx.GetContext(ctx, customCore.db, &erase, `
SELECT e.id, e.nonce, e.outcome, e.user_email, e.requested_at, e.fetched_at, e.accepted_at, e.refused_at, e.canceled_at, e.canceled_by,
  r.finished_at AS run_finished_at, r.handled_at AS run_handled_at, r.exit_code AS run_exit_code, COALESCE(r.summary, '') AS run_summary, COALESCE(r.execution_id, '') AS execution_id,
  COALESCE((SELECT `+customEraseReturnedSQL+` FROM hosts h WHERE h.id = e.host_id), 0) AS came_back
FROM custom_erases e
LEFT JOIN custom_script_runs r ON r.host_id = e.host_id AND r.script = ? AND r.nonce = e.nonce
WHERE e.host_id = ? ORDER BY e.id DESC LIMIT 1`, customScriptEraseDevice, hostID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select latest erase")
	}
	erase.resolve(time.Now())
	return &erase, nil
}

func customIsGlobalAdmin(ctx context.Context) (*fleet.User, bool) {
	vc, ok := viewer.FromContext(ctx)
	if !ok || vc.User == nil {
		return nil, false
	}
	return vc.User, vc.User.GlobalRole != nil && *vc.User.GlobalRole == fleet.RoleAdmin
}

func customEraseStatus(ctx context.Context, host *fleet.Host) customEraseStatusResponse {
	_, admin := customIsGlobalAdmin(ctx)
	resp := customEraseStatusResponse{
		HostID: host.ID, Supported: host.Platform == "windows", CanErase: admin,
		Name: host.DisplayName(), Serial: host.HardwareSerial,
	}
	if label, ok := customHostLabelOf(ctx, host.ID); ok {
		resp.Name = label.Name
	}
	resp.Latest, resp.Err = customLatestErase(ctx, host.ID)
	return resp
}

// customGetEraseStatusEndpoint is for everyone who may see the device: that an erase is
// on its way to a device, or was accepted by it, is something they should see too.
func customGetEraseStatusEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customEraseRequest)
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customEraseStatusResponse{Err: err}, nil
	}
	host, err := customCore.ds.HostLite(ctx, req.ID)
	if err != nil {
		return customEraseStatusResponse{Err: ctxerr.Wrap(ctx, err, "get host")}, nil
	}
	if err := customCore.authz.Authorize(ctx, host, fleet.ActionRead); err != nil {
		return customEraseStatusResponse{Err: err}, nil
	}
	return customEraseStatus(ctx, host), nil
}

// customEraseAdmin lets only global admins through, and returns the full host (running a
// script needs its agent details).
func customEraseAdmin(ctx context.Context, hostID uint) (*fleet.Host, *fleet.User, error) {
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return nil, nil, err
	}
	user, admin := customIsGlobalAdmin(ctx)
	if user == nil {
		return nil, nil, fleet.ErrNoContext
	}
	if !admin {
		return nil, nil, fleet.NewPermissionError("Only admins can erase a device.")
	}
	host, err := customCore.ds.Host(ctx, hostID)
	if err != nil {
		return nil, nil, ctxerr.Wrap(ctx, err, "get host")
	}
	if err := customCore.authz.Authorize(ctx, host, fleet.ActionWrite); err != nil {
		return nil, nil, err
	}
	if err := customCore.authz.Authorize(ctx, &fleet.HostScriptResult{TeamID: host.TeamID}, fleet.ActionWrite); err != nil {
		return nil, nil, err
	}
	return host, user, nil
}

func customEraseLockName(hostID uint) string {
	return fmt.Sprintf("custom_erase_%d", hostID)
}

// customEraseLock takes the device's lock for erase requests and returns what releases
// it. The lock is MySQL's, so it also holds between two servers.
func customEraseLock(ctx context.Context, hostID uint) (func(), error) {
	conn, err := customCore.db.Conn(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get a connection for the erase lock")
	}
	name := customEraseLockName(hostID)
	var got sql.NullInt64
	err = conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, ?)`, name, int(customEraseLockWait.Seconds())).Scan(&got)
	if err != nil || got.Int64 != 1 {
		_ = conn.Close()
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "take the erase lock")
		}
		return nil, &fleet.ConflictError{Message: "Someone else is asking for this device to be erased right now. Look again in a moment."}
	}
	return func() {
		// The lock belongs to the connection: release it even if ctx is already done.
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT RELEASE_LOCK(?)`, name)
		_ = conn.Close()
	}, nil
}

// customEraseHostEndpoint queues the erase. The device does it when it next talks to
// Fleet: within seconds when it is online, whenever it comes back when it is not.
func customEraseHostEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customEraseHostRequest)
	fail := func(err error) (fleet.Errorer, error) { return customEraseStatusResponse{Err: err}, nil }
	host, user, err := customEraseAdmin(ctx, req.ID)
	if err != nil {
		return fail(err)
	}
	if host.Platform != "windows" {
		return fail(fleet.NewInvalidArgumentError("id", "Erasing a device from Fleet is only available for Windows devices for now."))
	}
	name := host.DisplayName()
	if label, ok := customHostLabelOf(ctx, host.ID); ok {
		name = label.Name
	}
	// The name is the confirmation: it must be typed, exactly, for this very device.
	if name == "" || strings.TrimSpace(req.Confirm) != name {
		return fail(fleet.NewInvalidArgumentError("confirm", "Type the device's name exactly as it is shown, to confirm."))
	}
	// What the admin can put right is said before anything is on record.
	if err := customHostCanRunScripts(ctx, host); err != nil {
		return fail(customScriptUserError(err))
	}
	// From here on nothing depends on the browser staying connected.
	bg := context.WithoutCancel(ctx)
	// One request at a time per device: two admins clicking at once must not queue two.
	unlock, err := customEraseLock(bg, host.ID)
	if err != nil {
		return fail(err)
	}
	defer unlock()
	// Not while ANY request for the device is live: not accepted, withdrawn or answered,
	// and its script not closed in Fleet either (one canceled in Fleet's activity list is
	// handed out no more; if the device had it by then, the answer still counts).
	var live int
	if err := sqlx.GetContext(ctx, customCore.db, &live, `
SELECT COUNT(*) FROM custom_erases e
LEFT JOIN custom_script_runs r ON r.host_id = e.host_id AND r.script = ? AND r.nonce = e.nonce
WHERE e.host_id = ? AND e.accepted_at IS NULL AND e.canceled_at IS NULL AND (r.id IS NULL OR r.finished_at IS NULL)`,
		customScriptEraseDevice, host.ID); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "look for an erase on its way"))
	}
	if live > 0 {
		return fail(&fleet.ConflictError{Message: "An erase is already on its way to this device."})
	}
	// The erase is for this agent enrolment, and for no other.
	agentKey := customEnrollmentFingerprint(host)
	if agentKey == "" {
		return fail(customScriptUserError(customScriptCannotRun{"Fleet does not know this device's agent well enough to erase it. Reinstall the agent."}))
	}

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "make one-time value"))
	}
	nonce := hex.EncodeToString(raw)
	requestedAt := time.Now().UTC().Truncate(time.Second)
	// The request is on record before the script is queued: an erase on its way that
	// Fleet does not show, and that nobody could withdraw, would be the worst outcome.
	if _, err := customCore.db.ExecContext(bg, `
INSERT INTO custom_erases (host_id, host_name, nonce, agent_key_sha256, user_id, user_email, requested_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		host.ID, customCleanText(name, 255), nonce, agentKey, user.ID, user.Email, requestedAt); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "record erase request"))
	}
	customAppUnaskedStepAside(bg, host.ID)
	if _, err := customQueueScript(bg, customScriptJob{
		Host: host, Script: customScriptEraseDevice, Contents: customRenderErase(nonce, requestedAt, agentKey),
		Nonce: nonce, Source: customRunByUser, User: user,
	}); err != nil {
		// Not removed but withdrawn: should the script have reached the queue after all,
		// it is not handed to the device (and the sweep takes it out). If even this cannot
		// be recorded, the request stays on its way, and is shown as that.
		if _, markErr := customCore.db.ExecContext(bg, `
UPDATE custom_erases SET canceled_at = NOW(6), canceled_by = ? WHERE nonce = ? AND canceled_at IS NULL AND fetched_at IS NULL`,
			customEraseNotQueued, nonce); markErr != nil {
			customCoreLogError(bg, "withdraw erase request that was not queued", markErr, "host_id", host.ID)
		}
		return fail(customScriptUserError(err))
	}
	// Asking again is the answer to an earlier erase that did not go through: that entry
	// is settled, and whatever happens to this request is told afresh, with its own reason.
	// Not so an earlier "did not say whether it started": that device may still erase
	// itself before this request reaches it, and stays in front of IT until it answers.
	if err := customNotifyResolved(bg, customEraseOpenKey(host.ID)); err != nil {
		customCoreLogError(bg, "settle the earlier erase notification", err)
	}
	if _, err := customNotify(bg, customNotification{
		Type: customNotifyEraseRequested, HostID: host.ID, HostName: name, Actor: user.Email,
	}, ""); err != nil {
		customCoreLogError(bg, "notify about erase request", err)
	}
	customCoreLogInfo(bg, "erase requested", "host_id", host.ID, "host_name", name, "user_id", user.ID, "user_email", user.Email)
	customLogHost(bg, svc, customLogErase, host, nil)
	return customEraseStatus(ctx, host), nil
}

// customCancelEraseEndpoint withdraws an erase the device has not picked up. Whether it
// has is decided by one row (see customEraseOnScriptFetch): if this succeeds, the device
// never gets the script; if the device has it, this is refused.
func customCancelEraseEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customEraseRequest)
	fail := func(err error) (fleet.Errorer, error) { return customEraseStatusResponse{Err: err}, nil }
	host, user, err := customEraseAdmin(ctx, req.ID)
	if err != nil {
		return fail(err)
	}
	latest, err := customLatestErase(ctx, host.ID)
	if err != nil {
		return fail(err)
	}
	if latest == nil || latest.Status != customErasePending {
		return fail(&fleet.ConflictError{Message: "There is no erase on its way to this device that could be withdrawn."})
	}
	bg := context.WithoutCancel(ctx)
	res, err := customCore.db.ExecContext(bg, `
UPDATE custom_erases SET canceled_at = NOW(6), canceled_by = ?
WHERE id = ? AND fetched_at IS NULL AND accepted_at IS NULL AND canceled_at IS NULL`, user.Email, latest.ID)
	if err != nil {
		return fail(ctxerr.Wrap(ctx, err, "record withdrawn erase"))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fail(&fleet.ConflictError{Message: "Too late: the device has already picked the erase up. It can no longer be withdrawn."})
	}
	// Withdrawn from here on. What is left is tidying: out of the device's queue, so that
	// it does not hold up what comes after it (the sweep tries again if this fails).
	executionID := latest.ExecutionID
	if executionID == "" {
		if executionID, err = customEraseFindExecution(bg, host.ID, latest.Nonce); err != nil {
			customCoreLogError(bg, "look for a withdrawn erase in the device's queue", err, "host_id", host.ID)
		}
	}
	if executionID != "" {
		if _, err := customCore.ds.CancelHostUpcomingActivity(bg, host.ID, executionID); err != nil && !fleet.IsNotFound(err) {
			customCoreLogError(bg, "take a withdrawn erase out of the device's queue", err, "host_id", host.ID)
		}
	}
	customCoreLogInfo(bg, "erase withdrawn", "host_id", host.ID, "user_id", user.ID, "user_email", user.Email)
	customLogHost(bg, svc, customLogEraseWithdrawn, host, nil)
	return customEraseStatus(ctx, host), nil
}

// customDismissEraseEndpoint settles an erase that "did not go through" without asking
// for another: an admin has looked at the device (it was put back from a backup, say, or
// is dealt with some other way). The marker next to its name goes, the open notification
// is closed, and who did it is on record. Only for that one state: an erase that may
// still be under way cannot be waved away.
func customDismissEraseEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customEraseRequest)
	fail := func(err error) (fleet.Errorer, error) { return customEraseStatusResponse{Err: err}, nil }
	host, user, err := customEraseAdmin(ctx, req.ID)
	if err != nil {
		return fail(err)
	}
	bg := context.WithoutCancel(ctx)
	// Under the device's lock for erase requests: what is settled here is the erase that
	// was looked at, and not a newer request's entry that came in between.
	unlock, err := customEraseLock(bg, host.ID)
	if err != nil {
		return fail(err)
	}
	defer unlock()
	latest, err := customLatestErase(ctx, host.ID)
	if err != nil {
		return fail(err)
	}
	nothing := &fleet.ConflictError{Message: "There is no erase that did not go through to dismiss for this device."}
	if latest == nil || latest.Status != customEraseAccepted || latest.Outcome != customEraseStillThere {
		return fail(nothing)
	}
	res, err := customCore.db.ExecContext(bg,
		`UPDATE custom_erases SET outcome = ?, outcome_at = NOW(6) WHERE id = ? AND outcome = ?`,
		customEraseDismissed, latest.ID, customEraseStillThere)
	if err != nil {
		return fail(ctxerr.Wrap(ctx, err, "record dismissed erase"))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fail(nothing) // settled by the sweep in this very moment (the device came back)
	}
	name := host.DisplayName()
	if label, ok := customHostLabelOf(bg, host.ID); ok {
		name = label.Name
	}
	if err := customNotifyClosedBy(bg, customEraseOpenKey(host.ID), user.Email); err != nil {
		customCoreLogError(bg, "close the notification of a dismissed erase", err, "host_id", host.ID)
	}
	detail := "\"Erase did not go through\" was dismissed for this device."
	if latest.AcceptedAt != nil {
		detail = fmt.Sprintf("\"Erase did not go through\" was dismissed for this device. It had accepted an erase on %s and went on reporting to Fleet.",
			latest.AcceptedAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if _, err := customNotify(bg, customNotification{
		Type: customNotifyEraseDismissed, HostID: host.ID, HostName: name, Actor: user.Email, Detail: detail,
	}, ""); err != nil {
		customCoreLogError(bg, "record that an erase was dismissed", err, "host_id", host.ID)
	}
	customCoreLogInfo(bg, "erase that did not go through was dismissed", "host_id", host.ID, "user_id", user.ID, "user_email", user.Email)
	customLogHost(bg, svc, customLogEraseDismissed, host, nil)
	return customEraseStatus(ctx, host), nil
}
