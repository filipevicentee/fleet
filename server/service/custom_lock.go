package service

// CUSTOM: lock. "Lock device" in a host's Actions dropdown: an admin types the device's
// name to confirm, and the device restarts into the BitLocker recovery screen. Only the
// recovery key Fleet holds gets it running again. Windows only for now; macOS needs
// Apple's own lock command (and a decision about Fleet's check on it).
//
// How: a built-in script (custom_scripts/lock-device.ps1), queued like every other script
// of ours. It takes the TPM key protectors off the system drive, which is what makes
// BitLocker ask for the recovery key at every start, and restarts the device half a
// minute later. Nothing else on the device is touched, and it can be undone: someone
// types the recovery key at the device, Windows starts, and when the device reports to
// Fleet again a second built-in script (lock-restore.ps1) puts the TPM protector back.
// Then the recovery key is replaced by the BitLocker script, because someone has seen it.
//
// The one thing that must never happen is a device locked with a key Fleet cannot show.
// So a lock is only asked for when this server holds exactly one key for the device, the
// device has confirmed it, and the server can open it at that moment; and the device
// checks the same from its side before it changes anything: Fleet sends a proof made from
// the recovery password (customLockKeyProof), the device makes it from its own.
//
// What Fleet says about a lock follows the rules of an erase (custom_erase.go):
//   - a lock is withdrawn or handed over, never both (customOnScriptFetch records the
//     moment a device fetches it; from then on it cannot be withdrawn);
//   - only the device's own words count: "done", "certainly not done", or neither. Neither
//     is "unclear": the device may be locked, and Fleet says that. The key opens it either
//     way, and the follow-up script makes sure it starts by itself again;
//   - the lock is tied to the agent's enrolment at the time of the request.
// Unlike an erase it is not final, so less is at stake when something is missed: a device
// that is locked without Fleet knowing shows the recovery screen, and the key is on its page.
//
// Only global admins may lock a device or withdraw a lock. (As for an erase that is about
// who gets the button: a maintainer can run any script on a device in stock Fleet.)

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed" // the built-in scripts
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	"github.com/jmoiron/sqlx"
)

//go:embed custom_scripts/lock-device.ps1
var customLockDevicePS1 string

//go:embed custom_scripts/lock-restore.ps1
var customLockRestorePS1 string

const (
	customScriptLockDevice  = "builtin:lock-device"
	customScriptLockRestore = "builtin:lock-restore"

	// What the lock script prints when the TPM protectors are off the drive, and when it
	// has made sure that one is still on it. An answer with neither says nothing either way.
	customLockDoneMarker    = "FLEET-LOCK-DONE v1"
	customLockNotDoneMarker = "FLEET-LOCK-NOT-DONE v1"
	// What the follow-up script prints when a TPM protector is on the drive (again), and
	// when the device is locked but has not restarted since.
	customLockLiftedMarker  = "FLEET-LOCK-LIFTED v1"
	customLockWaitingMarker = "FLEET-LOCK-WAITING v1"

	customLockRequestIDPlaceholder = "__REQUEST_ID__"
	customLockAgentKeyPlaceholder  = "__AGENT_KEY_SHA256__"
	customLockKeyIDPlaceholder     = "__RECOVERY_KEY_ID__"
	customLockKeyProofPlaceholder  = "__RECOVERY_KEY_PROOF__"

	// customLockRestoreAfter: how long after a lock the follow-up script is queued. By
	// then the device has restarted (it does so half a minute after locking), so the
	// script waits in its queue until someone has typed the recovery key.
	customLockRestoreAfter = 2 * time.Minute
	// customLockNoAnswerAfter: a device that picked the lock up and has not answered for
	// this long has most likely restarted before it could. IT is told, and Fleet says "not
	// known" from then on. The lock stays in the device's queue: when the device reports
	// again it says what became of it (and locks itself then, if it had not).
	customLockNoAnswerAfter = 10 * time.Minute
	// customLockQueueGrace: a request without a record of its script run this long after
	// it was made was cut off, and is withdrawn.
	customLockQueueGrace = 2 * time.Minute
	// The recovery key is replaced once the device is unlocked: tried this often, this far apart.
	customLockReplaceAttempts = 3
	customLockReplaceEvery    = 10 * time.Minute

	customLockPending  = "pending"
	customLockLocked   = "locked"
	customLockFailed   = "failed"
	customLockCanceled = "canceled"
	// customLockUnclear: the device had the script, and whether it locked itself is not known.
	customLockUnclear = "unclear"

	// Who withdrew a lock when it was not a person.
	customLockClosedByEnrollment = "Fleet (the device enrolled afresh)"
	customLockClosedByKey        = "Fleet (the recovery key changed)"
	customLockNotQueued          = "Fleet (it could not be queued)"
	customLockCanceledInFleet    = "Fleet's activity list"

	customLockRestartFailed     = "failed"
	customLockRestartDoneBefore = "done before"

	// customLockedKeyMessage: why the BitLocker script is not run on a device with a live lock.
	customLockedKeyMessage = "This device is being locked from Fleet, or is locked. Its recovery key is replaced by itself once it has been unlocked."
)

var customLockTables = []string{`
CREATE TABLE IF NOT EXISTS custom_locks (
  id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  host_id          INT UNSIGNED NOT NULL,
  host_name        VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  nonce            VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  agent_key_sha256 CHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  recovery_key_id  VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  user_id          INT UNSIGNED NOT NULL,
  user_email       VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  requested_at     TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  canceled_at      TIMESTAMP(6) NULL,
  canceled_by      VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  fetched_at       TIMESTAMP(6) NULL,
  locked_at        TIMESTAMP(6) NULL,
  refused_at       TIMESTAMP(6) NULL,
  unclear_at       TIMESTAMP(6) NULL,
  silent_at        TIMESTAMP(6) NULL,
  restart          VARCHAR(16) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  told_at          TIMESTAMP(6) NULL,
  restore_run_id   BIGINT UNSIGNED NULL,
  restore_attempts INT UNSIGNED NOT NULL DEFAULT 0,
  restore_next_at  TIMESTAMP(6) NULL,
  waiting_at       TIMESTAMP(6) NULL,
  lifted_at        TIMESTAMP(6) NULL,
  replace_attempts INT UNSIGNED NOT NULL DEFAULT 0,
  replace_tried_at TIMESTAMP(6) NULL,
  replace_told_at  TIMESTAMP(6) NULL,
  key_replaced_at  TIMESTAMP(6) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY idx_custom_locks_nonce (nonce),
  KEY idx_custom_locks_host (host_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

// customLockOverSQL says of a lock l that it is over: nothing of it is on its way to the
// device, and the device is not (or no longer) locked by it. It was withdrawn or refused
// before anything happened, or the device starts by itself again. Everything else is
// live, and while a lock is live no second one is taken for the device.
const customLockOverSQL = `(l.lifted_at IS NOT NULL
  OR (l.locked_at IS NULL AND l.unclear_at IS NULL AND (l.refused_at IS NOT NULL OR l.canceled_at IS NOT NULL)))`

// Open keys: one open entry per device for "was not locked", one for "did not say", one
// for "locked, but not restarted", one for "unlocked, and the key was not replaced".
func customLockOpenKey(hostID uint) string        { return fmt.Sprintf("lock:%d", hostID) }
func customLockUnclearOpenKey(hostID uint) string { return fmt.Sprintf("lock:%d:unclear", hostID) }
func customLockRestartOpenKey(hostID uint) string { return fmt.Sprintf("lock:%d:restart", hostID) }
func customLockKeyOpenKey(hostID uint) string     { return fmt.Sprintf("lock:%d:key", hostID) }

// customScriptAnswerAlwaysCounts: scripts whose answer is read even when the run had been
// canceled in Fleet by then (a device that answers did run it), and whose answer is never
// given up on. What they do to a device must not go unnoticed.
func customScriptAnswerAlwaysCounts(script string) bool {
	switch script {
	case customScriptEraseDevice, customScriptLockDevice, customScriptLockRestore:
		return true
	case customScriptInstallApp, customScriptInstallAppMac:
		// "Installed after all" must reach the device's App catalog page.
		return true
	}
	return false
}

////////////////////////////////////////////////////////////////////////////////
// The scripts
////////////////////////////////////////////////////////////////////////////////

// customLockKeyProof is what the device compares with its own before it locks itself: an
// HMAC-SHA256 of the request's one-time value, keyed with the recovery password. Only who
// holds the password can make it, and it says nothing about the password (which has 128
// bits of chance in it) to who reads the script text in Fleet or in a device's log.
func customLockKeyProof(recoveryPassword, nonce string) string {
	mac := hmac.New(sha256.New, []byte(recoveryPassword))
	mac.Write([]byte(nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

// customRenderLock returns the script for one request. All four values end up inside
// PowerShell text, so they are checked letter by letter.
func customRenderLock(nonce, agentKeyHash, keyID, proof string) (string, error) {
	if !customNonceRE.MatchString(nonce) || !customSHA256HexRE.MatchString(agentKeyHash) ||
		!customBitLockerKeyIDRE.MatchString(keyID) || !customSHA256HexRE.MatchString(proof) {
		return "", errors.New("lock request has an unexpected form")
	}
	return strings.NewReplacer(
		customLockRequestIDPlaceholder, nonce,
		customLockAgentKeyPlaceholder, agentKeyHash,
		customLockKeyIDPlaceholder, keyID,
		customLockKeyProofPlaceholder, proof,
	).Replace(customLockDevicePS1), nil
}

func customRenderLockRestore(nonce string) (string, error) {
	if !customNonceRE.MatchString(nonce) {
		return "", errors.New("lock request has an unexpected form")
	}
	return strings.Replace(customLockRestorePS1, customLockRequestIDPlaceholder, nonce, 1), nil
}

// customLockRequestID returns the one-time value of the lock request a script text
// belongs to, if it is such a text.
func customLockRequestID(contents string) (string, bool) {
	if !strings.Contains(contents, customLockDoneMarker) {
		return "", false
	}
	m := customEraseRequestIDRe.FindStringSubmatch(contents)
	if m == nil {
		return "", false // the text as it lies in the repository: it refuses to run by itself
	}
	return m[1], true
}

// What the follow-up script says when it was this lock that had taken the TPM key off the
// drive, and the device has restarted since: someone has typed the recovery key.
var customLockUnlockedRE = regexp.MustCompile(`(?m)^tpm: put back\r?\nnote: this lock\r?$`)

var customLockRestartRE = regexp.MustCompile(`(?m)^restart: ([a-z ]{1,16})\r?$`)

// customLockRestartWord is how the device said its restart was set: "task", "timer",
// "failed", "done before", "given up". Only these words are taken from a device.
func customLockRestartWord(output string) string {
	m := customLockRestartRE.FindStringSubmatch(output)
	if m == nil {
		return ""
	}
	switch m[1] {
	case "task", "timer", customLockRestartFailed, customLockRestartDoneBefore, "given up":
		return m[1]
	}
	return ""
}

// customLockRestoreWait is how long to wait before the follow-up script is tried again.
func customLockRestoreWait(attempts uint) time.Duration {
	switch {
	case attempts <= 1:
		return 5 * time.Minute
	case attempts == 2:
		return 15 * time.Minute
	}
	return time.Hour
}

////////////////////////////////////////////////////////////////////////////////
// The key that opens the device
////////////////////////////////////////////////////////////////////////////////

// customLockKey finds the one recovery key that opens the device, and opens it. A device
// is only locked when that works at this moment: afterwards the key is all there is.
// When it does not, the reason is returned in words for the UI.
func customLockKey(ctx context.Context, hostID uint) (keyID, recoveryPassword, problem string, err error) {
	key := customRecoveryKeys.key
	if key == nil {
		return "", "", "This Fleet server has no escrow key, so it could not show the device's recovery key afterwards.", nil
	}
	busy, err := customBitLockerScriptPending(ctx, hostID)
	if err != nil {
		return "", "", "", err
	}
	keys, err := customRecoveryKeysOfHost(ctx, hostID)
	if err != nil {
		return "", "", "", err
	}
	switch {
	case busy || len(keys) > 1 || (len(keys) == 1 && keys[0].ConfirmedAt == nil):
		return "", "", "A recovery key is being stored or replaced on this device right now, and the device has not confirmed it yet. Ask again in a few minutes.", nil
	case len(keys) == 0:
		return "", "", "Fleet holds no recovery key for this device, so nobody could unlock it again. " +
			"Store its key first: \"Turn on BitLocker and store the key\" in the BitLocker recovery key card on this page.", nil
	case !customBitLockerKeyIDRE.MatchString(keys[0].KeyID):
		return "", "", "The recovery key Fleet holds for this device has an ID Fleet cannot use. Replace the key first.", nil
	}
	secret, openErr := key.open(keys[0].KeyID, keys[0].CMS)
	if openErr != nil {
		customCoreLogError(ctx, "open the recovery key of a device to be locked", openErr, "host_id", hostID)
		return "", "", "The recovery key Fleet holds for this device cannot be opened with this server's escrow key, so nobody could unlock it again.", nil
	}
	return keys[0].KeyID, secret.RecoveryPassword, "", nil
}

// customLockLive says whether a lock is on its way to the device, or the device is locked.
func customLockLive(ctx context.Context, hostID uint) (bool, error) {
	var live bool
	err := sqlx.GetContext(ctx, customCore.db, &live,
		`SELECT EXISTS (SELECT 1 FROM custom_locks l WHERE l.host_id = ? AND NOT `+customLockOverSQL+`)`, hostID)
	return live, ctxerr.Wrap(ctx, err, "look for a lock on the device")
}

// customQueueBitLockerUnlessLocked queues a run of the BitLocker script, unless a lock is
// live for the device: then locked is true and nothing was queued, because nothing of
// ours changes the key of such a device. Under the mutex a lock request takes, so that of
// a lock and a key change asked for in the same moment, one sees the other.
func customQueueBitLockerUnlessLocked(ctx context.Context, job customScriptJob) (run *customScriptRun, locked bool, err error) {
	release, err := customLockMutex(ctx, job.Host.ID)
	if err != nil {
		return nil, false, err
	}
	defer release()
	if locked, err = customLockLive(ctx, job.Host.ID); err != nil || locked {
		return nil, locked, err
	}
	run, err = customQueueScript(ctx, job)
	return run, false, err
}

////////////////////////////////////////////////////////////////////////////////
// When a device fetches the script
////////////////////////////////////////////////////////////////////////////////

// customLockOnScriptFetch is called when a device is about to be handed the script of a
// lock request (see customOnScriptFetch in custom.go). It records that the device has it,
// and returns an error instead where the script must not go out: the request was
// withdrawn or is answered, the agent is not the enrolment it was made for, Fleet can no
// longer show the key the device would ask for, or the fetch cannot be recorded (the
// device asks again). Withdrawing and fetching are decided by the same row, so a lock is
// either withdrawn or handed over, never both.
func customLockOnScriptFetch(ctx context.Context, hostID uint, executionID, nonce string) error {
	var row struct {
		ID           uint64  `db:"id"`
		UserEmail    string  `db:"user_email"`
		AgentKey     string  `db:"agent_key_sha256"`
		KeyID        string  `db:"recovery_key_id"`
		Fetched      bool    `db:"fetched"`
		Closed       bool    `db:"closed"`
		RunExecution *string `db:"run_execution_id"`
	}
	// (Answered, or its run closed: over. A lock the device picked up and was silent about
	// is not: it is handed out again, and the device then says what became of it.)
	err := sqlx.GetContext(ctx, customCore.db, &row, `
SELECT l.id, l.user_email, l.agent_key_sha256, l.recovery_key_id, (l.fetched_at IS NOT NULL) AS fetched,
  (l.canceled_at IS NOT NULL OR l.locked_at IS NOT NULL OR l.refused_at IS NOT NULL
   OR r.exit_code IS NOT NULL OR r.finished_at IS NOT NULL) AS closed,
  r.execution_id AS run_execution_id
FROM custom_locks l
LEFT JOIN custom_script_runs r ON r.host_id = l.host_id AND r.script = ? AND r.nonce = l.nonce
WHERE l.host_id = ? AND l.nonce = ?`, customScriptLockDevice, hostID, nonce)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// No request of ours for this device: a copy of another device's script, put into
		// Fleet by hand. It is Fleet's to hand out, and it refuses to run on this device.
		return nil
	case err != nil:
		return ctxerr.Wrap(ctx, err, "look up the lock a device is fetching")
	case row.Closed:
		customCoreLogInfo(ctx, "a lock that is withdrawn or over was not handed to its device", "host_id", hostID)
		return customEraseRefuse(ctx, hostID, executionID, "this lock was withdrawn or is over")
	case row.RunExecution == nil:
		// The record of the script run is still being written (the device asks again in a
		// moment), or the request was cut off: then the sweep withdraws it.
		return ctxerr.New(ctx, "the record of this lock is still being written")
	case *row.RunExecution != executionID:
		// The request's own script is another one: this is a copy of it, queued by hand.
		return customEraseRefuse(ctx, hostID, executionID, "this is not the script of a request")
	}
	// withdraw closes a lock that must not go out, as long as no device has it, and tells
	// IT. Either way the script is not handed over.
	withdraw := func(by, told, why string) error {
		res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_locks SET canceled_at = NOW(6), canceled_by = ? WHERE id = ? AND canceled_at IS NULL AND fetched_at IS NULL`, by, row.ID)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "record lock withdrawn at hand-over")
		}
		if first, _ := res.RowsAffected(); first == 1 {
			if _, err := customNotify(ctx, customNotification{
				Type: customNotifyLockFailed, HostID: hostID, Actor: row.UserEmail, Detail: told,
			}, customLockOpenKey(hostID)); err != nil {
				customCoreLogError(ctx, "notify about lock withdrawn at hand-over", err)
			}
		}
		return customEraseRefuse(ctx, hostID, executionID, why)
	}
	// Only the agent enrolment the lock was asked for gets it.
	now, err := customEraseAgentKeyNow(ctx, hostID)
	if err != nil {
		return err
	}
	if row.AgentKey == "" || now != row.AgentKey {
		return withdraw(customLockClosedByEnrollment,
			"A lock was still waiting for this device when it enrolled afresh, which means it was set up again. "+
				"The lock was withdrawn; nothing was locked. Ask again if the device should still be locked.",
			"the device enrolled afresh since this lock was asked for")
	}
	if !row.Fetched {
		// The request may have waited a long time for its device. It only goes out if the
		// key it was made with is still the one Fleet holds, and this server can still show it.
		keyID, _, problem, err := customLockKey(ctx, hostID)
		if err != nil {
			return err
		}
		if problem != "" || keyID != row.KeyID {
			return withdraw(customLockClosedByKey,
				"A lock was waiting for this device, and Fleet can no longer show the recovery key it was asked with "+
					"(the key changed, or this server cannot open it), so nobody could have unlocked the device. "+
					"The lock was withdrawn; nothing was locked. Ask again if the device should still be locked.",
				"Fleet can no longer show the recovery key this lock was asked with")
		}
	}
	res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_locks SET fetched_at = NOW(6) WHERE id = ? AND canceled_at IS NULL AND fetched_at IS NULL`, row.ID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "record that the device fetched its lock")
	}
	if first, _ := res.RowsAffected(); first == 1 {
		customCoreLogInfo(ctx, "device picked up its lock", "host_id", hostID, "execution_id", executionID)
		return nil
	}
	// Not the first fetch, or withdrawn in this very moment.
	var withdrawn bool
	if err := sqlx.GetContext(ctx, customCore.db, &withdrawn,
		`SELECT (canceled_at IS NOT NULL) FROM custom_locks WHERE id = ?`, row.ID); err != nil {
		return ctxerr.Wrap(ctx, err, "look again at the lock a device is fetching")
	}
	if withdrawn {
		return customEraseRefuse(ctx, hostID, executionID, "this lock was withdrawn")
	}
	return nil // fetched before: the device is asking again
}

////////////////////////////////////////////////////////////////////////////////
// When the device reports
////////////////////////////////////////////////////////////////////////////////

// customLockOnScriptResult is called for every finished run of a script our server
// queued, and for the two lock scripts also when the run had been canceled before its
// result came. An error means "try again later". Safe to do twice.
func customLockOnScriptResult(ctx context.Context, run *customScriptRun, output string) error {
	if run.ExitCode == nil {
		return nil
	}
	switch run.Script {
	case customScriptLockDevice:
		return customLockAnswered(ctx, run, output)
	case customScriptLockRestore:
		return customLockRestoreAnswered(ctx, run, output)
	}
	return nil
}

// customLockAnswered follows up on the lock script's answer. What the device said is
// written down first; telling IT is done until it has been done once (told_at).
func customLockAnswered(ctx context.Context, run *customScriptRun, output string) error {
	// The answer came for a run that was canceled in Fleet: written down before anything
	// else, so that it is still known should the rest have to be done again.
	if run.Canceled {
		if _, err := customCore.db.ExecContext(ctx, `
UPDATE custom_locks SET canceled_at = NOW(6), canceled_by = ? WHERE host_id = ? AND nonce = ? AND canceled_at IS NULL`,
			customLockCanceledInFleet, run.HostID, run.Nonce); err != nil {
			return ctxerr.Wrap(ctx, err, "record that an answered lock had been canceled")
		}
	}
	var lock struct {
		ID        uint64 `db:"id"`
		KeyID     string `db:"recovery_key_id"`
		Locked    bool   `db:"is_locked"`
		Refused   bool   `db:"is_refused"`
		Withdrawn bool   `db:"is_withdrawn"`
		Told      bool   `db:"is_told"`
	}
	err := sqlx.GetContext(ctx, customCore.db, &lock, `
SELECT id, recovery_key_id, (locked_at IS NOT NULL) AS is_locked, (refused_at IS NOT NULL) AS is_refused,
  (canceled_at IS NOT NULL) AS is_withdrawn, (told_at IS NOT NULL) AS is_told
FROM custom_locks WHERE host_id = ? AND nonce = ?`, run.HostID, run.Nonce)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return ctxerr.Wrap(ctx, err, "select lock request")
	}
	// What the device said, in its own words: "done", "certainly not done", or neither.
	done := *run.ExitCode == 0 && strings.Contains(output, customLockDoneMarker)
	refused := !done && !strings.Contains(output, customLockDoneMarker) &&
		(customEraseNeverRan(*run.ExitCode) || strings.Contains(output, customLockNotDoneMarker))
	restart := customLockRestartWord(output)
	switch {
	case done && !lock.Locked:
		// host_script_results is Fleet's; only read. The time Fleet got the answer, not the
		// time we came to look at it: the follow-up is timed from it. (A follow-up that found
		// nothing to do before the device locked itself does not count: it is done again.)
		if _, err := customCore.db.ExecContext(ctx, `
UPDATE custom_locks
SET locked_at = COALESCE((SELECT updated_at FROM host_script_results WHERE execution_id = ? LIMIT 1), NOW(6)),
  fetched_at = COALESCE(fetched_at, locked_at), restart = ?, refused_at = NULL,
  lifted_at = IF(lifted_at < locked_at, NULL, lifted_at)
WHERE id = ? AND locked_at IS NULL`, run.ExecutionID, restart, lock.ID); err != nil {
			return ctxerr.Wrap(ctx, err, "record locked device")
		}
	case refused && !lock.Refused && !lock.Locked:
		// Certain: whatever was unclear about this request before is not any more.
		if _, err := customCore.db.ExecContext(ctx,
			`UPDATE custom_locks SET refused_at = NOW(6), unclear_at = NULL WHERE id = ? AND refused_at IS NULL AND locked_at IS NULL`, lock.ID); err != nil {
			return ctxerr.Wrap(ctx, err, "record refused lock")
		}
	case !done && !refused && !lock.Locked && !lock.Refused:
		if _, err := customCore.db.ExecContext(ctx,
			`UPDATE custom_locks SET unclear_at = COALESCE(unclear_at, NOW(6)) WHERE id = ? AND locked_at IS NULL AND refused_at IS NULL`, lock.ID); err != nil {
			return ctxerr.Wrap(ctx, err, "record unclear lock")
		}
	}
	if lock.Told {
		return nil
	}
	summary := customScriptSummary(output, *run.ExitCode)
	switch {
	case done:
		for _, key := range []string{customLockOpenKey(run.HostID), customLockUnclearOpenKey(run.HostID)} {
			if err := customNotifyResolved(ctx, key); err != nil {
				return err
			}
		}
		detail := "The device took the TPM key off its drive and restarts into the BitLocker recovery screen. Its recovery key (ID " +
			lock.KeyID + ") opens it."
		switch {
		case lock.Withdrawn:
			detail = "The lock had been withdrawn or canceled in Fleet, but the device already had it. " + detail
		case restart == customLockRestartDoneBefore:
			detail = "The device had taken the TPM key off its drive when it first got the lock, and could only say so now. " +
				"Its recovery key (ID " + lock.KeyID + ") opens it."
		case restart == customLockRestartFailed:
			detail = "The device took the TPM key off its drive, but could not set its own restart: it asks for its recovery key (ID " +
				lock.KeyID + ") from its next restart on. Fleet asks it again to restart."
		}
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyLockDone, HostID: run.HostID, Actor: run.UserEmail, Detail: detail,
		}, ""); err != nil {
			return err
		}
		customCoreLogInfo(ctx, "device locked itself", "host_id", run.HostID, "requested_by", run.UserEmail,
			"execution_id", run.ExecutionID, "restart", restart)
	case refused && lock.Withdrawn:
		// It was not wanted any more, and the device did not do it either.
	case refused:
		if err := customNotifyResolved(ctx, customLockUnclearOpenKey(run.HostID)); err != nil {
			return err
		}
		// Whoever asked may have closed the window long ago (the device was offline).
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyLockFailed, HostID: run.HostID, Actor: run.UserEmail, Detail: summary,
		}, customLockOpenKey(run.HostID)); err != nil {
			return err
		}
	default:
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyLockUnclear, HostID: run.HostID, Actor: run.UserEmail,
			Detail: customCleanText("The device ran the lock and did not say whether it locked itself. It may ask for its recovery key at its next start; "+
				"the key on its page opens it. When it reports again, Fleet makes sure that it starts by itself. What it answered: "+summary, customNotifyDetailMaxLen),
		}, customLockUnclearOpenKey(run.HostID)); err != nil {
			return err
		}
		customCoreLogError(ctx, "unclear answer to a lock", errors.New("neither done nor not done"),
			"host_id", run.HostID, "execution_id", run.ExecutionID, "exit_code", *run.ExitCode)
	}
	if _, err := customCore.db.ExecContext(ctx, `UPDATE custom_locks SET told_at = NOW(6) WHERE id = ? AND told_at IS NULL`, lock.ID); err != nil {
		return ctxerr.Wrap(ctx, err, "record that the lock's answer was followed up")
	}
	return nil
}

// customLockRestoreAnswered follows up on the follow-up script's answer.
func customLockRestoreAnswered(ctx context.Context, run *customScriptRun, output string) error {
	var lock struct {
		ID        uint64 `db:"id"`
		KeyID     string `db:"recovery_key_id"`
		UserEmail string `db:"user_email"`
		Attempts  uint   `db:"restore_attempts"`
		WasLocked bool   `db:"was_locked"`
		Lifted    bool   `db:"is_lifted"`
	}
	err := sqlx.GetContext(ctx, customCore.db, &lock, `
SELECT id, recovery_key_id, user_email, restore_attempts, (locked_at IS NOT NULL) AS was_locked, (lifted_at IS NOT NULL) AS is_lifted
FROM custom_locks WHERE host_id = ? AND restore_run_id = ?`, run.HostID, run.ID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return ctxerr.Wrap(ctx, err, "select the lock of a follow-up run")
	}
	if lock.Lifted {
		return nil
	}
	wait := int(customLockRestoreWait(lock.Attempts).Seconds())
	switch {
	case *run.ExitCode == 0 && strings.Contains(output, customLockLiftedMarker):
		for _, key := range []string{customLockUnclearOpenKey(run.HostID), customLockRestartOpenKey(run.HostID)} {
			if err := customNotifyResolved(ctx, key); err != nil {
				return err
			}
		}
		// Locked after all, though the device never said so: the follow-up found the TPM
		// key taken off by this lock, on a device that has restarted since.
		wasLocked := lock.WasLocked || customLockUnlockedRE.MatchString(output)
		detail := "The device reported to Fleet again. Fleet made sure that it starts by itself."
		if wasLocked {
			detail = "The device was unlocked with its recovery key and reported to Fleet again. It starts by itself again, and its recovery key is being replaced."
		}
		if _, err := customNotify(ctx, customNotification{Type: customNotifyLockLifted, HostID: run.HostID, Detail: detail}, ""); err != nil {
			return err
		}
		if _, err := customCore.db.ExecContext(ctx, `
UPDATE custom_locks SET lifted_at = NOW(6), locked_at = IF(?, COALESCE(locked_at, unclear_at, fetched_at, requested_at), locked_at)
WHERE id = ? AND lifted_at IS NULL`, wasLocked, lock.ID); err != nil {
			return ctxerr.Wrap(ctx, err, "record lifted lock")
		}
		customCoreLogInfo(ctx, "lock lifted: the device starts by itself again", "host_id", run.HostID, "execution_id", run.ExecutionID)
		if wasLocked {
			// Someone has read the key to unlock the device. (Tried again by the sweep.)
			if err := customLockReplaceKey(ctx, lock.ID, run.HostID, lock.KeyID); err != nil {
				customCoreLogError(ctx, "replace the recovery key of an unlocked device", err, "host_id", run.HostID)
			}
		}
	case strings.Contains(output, customLockWaitingMarker):
		// Locked, and the restart did not happen: the lock has not taken effect yet.
		detail := "The device took the TPM key off its drive but has not restarted since, so it is not showing the recovery screen yet. " +
			"Fleet has asked it to restart again. From its next restart on it asks for its recovery key."
		if word := customLockRestartWord(output); word == customLockRestartFailed || word == "given up" {
			detail = "The device took the TPM key off its drive but has not restarted since, and it could not restart itself. " +
				"Restart it (Actions, Restart). From its next restart on it asks for its recovery key."
		}
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyLockNotRestarted, HostID: run.HostID, Actor: lock.UserEmail, Detail: detail,
		}, customLockRestartOpenKey(run.HostID)); err != nil {
			return err
		}
		if _, err := customCore.db.ExecContext(ctx, `
UPDATE custom_locks SET waiting_at = COALESCE(waiting_at, NOW(6)), restore_next_at = NOW(6) + INTERVAL ? SECOND WHERE id = ?`, wait, lock.ID); err != nil {
			return ctxerr.Wrap(ctx, err, "record lock waiting for a restart")
		}
	default:
		// It did not work (the reason is in the "Script failed" entry every failed run of
		// ours gets). Tried again later.
		if _, err := customCore.db.ExecContext(ctx,
			`UPDATE custom_locks SET restore_next_at = NOW(6) + INTERVAL ? SECOND WHERE id = ?`, wait, lock.ID); err != nil {
			return ctxerr.Wrap(ctx, err, "record failed follow-up of a lock")
		}
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// The loop's step
////////////////////////////////////////////////////////////////////////////////

// customLocksSweep is the loop's step for this feature.
func customLocksSweep(ctx context.Context) error {
	// Each step on its own: one that fails must not keep the others from being done. The
	// first error is returned. (Answers that were missed are read before anything is made
	// of a device not having answered.)
	var first error
	for _, step := range []func(context.Context) error{
		customLocksNeverQueued, customLocksLateResults, customLocksCanceledInFleet, customLocksSilent, customLocksTidyQueue,
		customLocksRestore, customLocksReplaceKeys, customLocksKeysKept,
	} {
		if err := step(ctx); err != nil {
			customCoreLogError(ctx, "lock sweep step", err)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// customLocksNeverQueued withdraws requests that have no record of their script run a
// while after they were made: the server stopped, or the database failed, in between.
// Should the script be in the device's queue all the same, it is not handed over.
func customLocksNeverQueued(ctx context.Context) error {
	var orphans []struct {
		ID        uint64 `db:"id"`
		HostID    uint   `db:"host_id"`
		UserEmail string `db:"user_email"`
	}
	err := sqlx.SelectContext(ctx, customCore.db, &orphans, `
SELECT l.id, l.host_id, l.user_email FROM custom_locks l
WHERE l.canceled_at IS NULL AND l.locked_at IS NULL AND l.requested_at < NOW(6) - INTERVAL ? SECOND
  AND NOT EXISTS (SELECT 1 FROM custom_script_runs r WHERE r.host_id = l.host_id AND r.script = ? AND r.nonce = l.nonce)
ORDER BY l.id LIMIT 100`, int(customLockQueueGrace.Seconds()), customScriptLockDevice)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select locks without a script run")
	}
	var first error
	for _, o := range orphans {
		err := func() error {
			var inFlight bool
			if err := sqlx.GetContext(ctx, customCore.db, &inFlight, `SELECT IS_USED_LOCK(?) IS NOT NULL`, customLockMutexName(o.HostID)); err != nil {
				return ctxerr.Wrap(ctx, err, "look at the lock request mutex")
			}
			if inFlight {
				return nil // the request is being made right now
			}
			res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_locks SET canceled_at = NOW(6), canceled_by = ? WHERE id = ? AND canceled_at IS NULL AND fetched_at IS NULL AND locked_at IS NULL`,
				customLockNotQueued, o.ID)
			if err != nil {
				return ctxerr.Wrap(ctx, err, "withdraw a lock that was never queued")
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return nil
			}
			// Whoever asked may never have been told (the server stopped under the request).
			_, err = customNotify(ctx, customNotification{
				Type: customNotifyLockFailed, HostID: o.HostID, Actor: o.UserEmail,
				Detail: "The request to lock this device never reached the device's queue (Fleet was interrupted while it was made). " +
					"Nothing was locked. Ask again if the device should still be locked.",
			}, customLockOpenKey(o.HostID))
			return err
		}()
		if err != nil {
			customCoreLogError(ctx, "look after a lock without a script run", err, "host_id", o.HostID)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// customLockUnanswered is a lock its device picked up and did not answer.
type customLockUnanswered struct {
	ID        uint64 `db:"id"`
	HostID    uint   `db:"host_id"`
	UserEmail string `db:"user_email"`
}

// customLocksCanceledInFleet looks after locks whose script was canceled in Fleet's own
// activity list (or went with a deleted device). Before any device fetched it: withdrawn,
// so that "nothing was locked" rests on a recorded withdrawal like every other. After a
// device fetched it, and with no answer: not known. IT is told, and the follow-up makes sure.
func customLocksCanceledInFleet(ctx context.Context) error {
	if _, err := customCore.db.ExecContext(ctx, `
UPDATE custom_locks l
JOIN custom_script_runs r ON r.host_id = l.host_id AND r.script = ? AND r.nonce = l.nonce
SET l.canceled_at = NOW(6), l.canceled_by = ?
WHERE l.canceled_at IS NULL AND l.fetched_at IS NULL AND l.locked_at IS NULL
  AND r.finished_at IS NOT NULL AND r.exit_code IS NULL`, customScriptLockDevice, customLockCanceledInFleet); err != nil {
		return ctxerr.Wrap(ctx, err, "withdraw locks canceled in Fleet")
	}
	var unanswered []customLockUnanswered
	err := sqlx.SelectContext(ctx, customCore.db, &unanswered, `
SELECT l.id, l.host_id, l.user_email FROM custom_locks l
JOIN custom_script_runs r ON r.host_id = l.host_id AND r.script = ? AND r.nonce = l.nonce
WHERE l.fetched_at IS NOT NULL AND l.locked_at IS NULL AND l.refused_at IS NULL AND l.unclear_at IS NULL
  AND r.finished_at IS NOT NULL AND r.exit_code IS NULL
ORDER BY l.id LIMIT 100`, customScriptLockDevice)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select locks canceled in Fleet after they were picked up")
	}
	var first error
	for _, u := range unanswered {
		res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_locks SET unclear_at = NOW(6) WHERE id = ? AND locked_at IS NULL AND refused_at IS NULL AND unclear_at IS NULL`, u.ID)
		if err == nil {
			if n, _ := res.RowsAffected(); n == 1 {
				_, err = customNotify(ctx, customNotification{
					Type: customNotifyLockUnclear, HostID: u.HostID, Actor: u.UserEmail,
					Detail: "The lock was canceled in Fleet's activity list after the device had picked it up, and the device has not answered. " +
						"It may have locked itself: the key on its page opens it. When it reports again, Fleet makes sure that it starts by itself.",
				}, customLockUnclearOpenKey(u.HostID))
			}
		}
		if err != nil {
			customCoreLogError(ctx, "look after a lock canceled in Fleet after it was picked up", err, "host_id", u.HostID)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// customLocksSilent tells IT about locks a device picked up and has not answered for a
// while: it most likely restarted before it could. Nothing else changes. The lock stays
// in the device's queue, and the device says what became of it when it next reports.
func customLocksSilent(ctx context.Context) error {
	var silent []customLockUnanswered
	err := sqlx.SelectContext(ctx, customCore.db, &silent, `
SELECT l.id, l.host_id, l.user_email FROM custom_locks l
JOIN custom_script_runs r ON r.host_id = l.host_id AND r.script = ? AND r.nonce = l.nonce
WHERE l.fetched_at < NOW(6) - INTERVAL ? SECOND AND l.silent_at IS NULL
  AND l.locked_at IS NULL AND l.refused_at IS NULL AND l.unclear_at IS NULL
  AND r.finished_at IS NULL AND r.exit_code IS NULL
ORDER BY l.id LIMIT 100`, customScriptLockDevice, int(customLockNoAnswerAfter.Seconds()))
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select locks that were picked up and not answered")
	}
	var first error
	for _, u := range silent {
		res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_locks SET silent_at = NOW(6)
WHERE id = ? AND silent_at IS NULL AND locked_at IS NULL AND refused_at IS NULL AND unclear_at IS NULL`, u.ID)
		if err == nil {
			if n, _ := res.RowsAffected(); n == 1 {
				_, err = customNotify(ctx, customNotification{
					Type: customNotifyLockUnclear, HostID: u.HostID, Actor: u.UserEmail,
					Detail: "The device picked the lock up and has not answered since. It may have locked itself without being able to say so: " +
						"the key on its page opens it. When it reports to Fleet again, it says what became of the lock (and locks itself then, if it had not).",
				}, customLockUnclearOpenKey(u.HostID))
			}
		}
		if err != nil {
			customCoreLogError(ctx, "look after a lock that was picked up and not answered", err, "host_id", u.HostID)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// customLocksTidyQueue takes withdrawn locks out of their devices' queues where that did
// not work at the time. (They are not handed over in any case; but a script that stays at
// the head of a device's queue holds up everything behind it.)
func customLocksTidyQueue(ctx context.Context) error {
	var left []struct {
		HostID      uint   `db:"host_id"`
		ExecutionID string `db:"execution_id"`
	}
	// upcoming_activities and host_script_results are Fleet's; only read.
	err := sqlx.SelectContext(ctx, customCore.db, &left, `
SELECT l.host_id, r.execution_id FROM custom_locks l
JOIN custom_script_runs r ON r.host_id = l.host_id AND r.script = ? AND r.nonce = l.nonce
WHERE l.canceled_at IS NOT NULL AND l.fetched_at IS NULL AND l.locked_at IS NULL AND r.exit_code IS NULL AND (
  EXISTS (SELECT 1 FROM upcoming_activities ua WHERE ua.execution_id = r.execution_id)
  OR EXISTS (SELECT 1 FROM host_script_results hsr WHERE hsr.execution_id = r.execution_id AND hsr.canceled = 0 AND hsr.exit_code IS NULL))
ORDER BY l.id LIMIT 100`, customScriptLockDevice)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select withdrawn locks still queued")
	}
	for _, l := range left {
		if _, err := customCore.ds.CancelHostUpcomingActivity(ctx, l.HostID, l.ExecutionID); err != nil && !fleet.IsNotFound(err) {
			customCoreLogError(ctx, "take a withdrawn lock out of the device's queue", err, "host_id", l.HostID)
		}
	}
	return nil
}

// customLocksLateResults finds answers to the lock scripts whose run was already closed
// as canceled, and that we were not told about when they came (the server was restarting,
// say).
func customLocksLateResults(ctx context.Context) error {
	var late []struct {
		HostID      uint    `db:"host_id"`
		ExecutionID string  `db:"execution_id"`
		ExitCode    int64   `db:"exit_code"`
		Output      *string `db:"output"`
	}
	// host_script_results is Fleet's; only read.
	err := sqlx.SelectContext(ctx, customCore.db, &late, `
SELECT r.host_id, r.execution_id, hsr.exit_code, hsr.output FROM custom_script_runs r
JOIN host_script_results hsr ON hsr.execution_id = r.execution_id
WHERE r.script IN (?, ?) AND r.finished_at IS NOT NULL AND r.exit_code IS NULL
  AND hsr.exit_code IS NOT NULL AND hsr.canceled = 1
ORDER BY r.id LIMIT 100`, customScriptLockDevice, customScriptLockRestore)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select late answers to locks")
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

// customLocksRestore queues the follow-up script for devices that locked themselves (or
// may have): it waits in the device's queue until someone has typed the recovery key and
// Windows is running again. Tried again, further and further apart, until the device says
// that it starts by itself.
func customLocksRestore(ctx context.Context) error {
	var due []struct {
		ID       uint64 `db:"id"`
		HostID   uint   `db:"host_id"`
		Nonce    string `db:"nonce"`
		Attempts uint   `db:"restore_attempts"`
	}
	// hosts is Fleet's; only read.
	err := sqlx.SelectContext(ctx, customCore.db, &due, `
SELECT l.id, l.host_id, l.nonce, l.restore_attempts FROM custom_locks l
LEFT JOIN custom_script_runs r ON r.id = l.restore_run_id
WHERE l.lifted_at IS NULL AND (l.locked_at IS NOT NULL OR l.unclear_at IS NOT NULL)
  AND (l.restore_run_id IS NULL OR r.id IS NULL OR r.finished_at IS NOT NULL)
  AND COALESCE(l.restore_next_at, COALESCE(l.locked_at, l.unclear_at) + INTERVAL ? SECOND) <= NOW(6)
  AND EXISTS (SELECT 1 FROM hosts h WHERE h.id = l.host_id)
ORDER BY l.id LIMIT 100`, int(customLockRestoreAfter.Seconds()))
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select locks to follow up")
	}
	var first error
	for _, d := range due {
		if err := customLockQueueRestore(ctx, d.ID, d.HostID, d.Nonce, d.Attempts); err != nil {
			customCoreLogError(ctx, "queue the follow-up of a lock", err, "host_id", d.HostID)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

func customLockQueueRestore(ctx context.Context, lockID uint64, hostID uint, nonce string, attempts uint) error {
	contents, err := customRenderLockRestore(nonce)
	if err != nil {
		return err
	}
	host, err := customCore.ds.Host(ctx, hostID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get host")
	}
	var runID any
	run, err := customQueueScript(ctx, customScriptJob{
		Host: host, Script: customScriptLockRestore, Contents: contents, Source: customRunBySystem,
	})
	var cannot customScriptCannotRun
	switch {
	case errors.As(err, &cannot):
		// Scripts are switched off, say. Counted as a try, so that it is not tried every minute.
		customCoreLogError(ctx, "the follow-up of a lock cannot run on its device", err, "host_id", hostID)
	case err != nil:
		return err
	default:
		runID = run.ID
	}
	_, err = customCore.db.ExecContext(ctx, `
UPDATE custom_locks SET restore_run_id = COALESCE(?, restore_run_id), restore_attempts = restore_attempts + 1,
  restore_next_at = NOW(6) + INTERVAL ? SECOND WHERE id = ?`,
		runID, int(customLockRestoreWait(attempts+1).Seconds()), lockID)
	return ctxerr.Wrap(ctx, err, "record the follow-up of a lock")
}

// customLocksReplaceKeys replaces the recovery key of devices that were locked and are
// unlocked again: someone has read that key in Fleet and typed it at the device.
func customLocksReplaceKeys(ctx context.Context) error {
	var due []struct {
		ID     uint64 `db:"id"`
		HostID uint   `db:"host_id"`
		KeyID  string `db:"recovery_key_id"`
	}
	err := sqlx.SelectContext(ctx, customCore.db, &due, `
SELECT l.id, l.host_id, l.recovery_key_id FROM custom_locks l
WHERE l.locked_at IS NOT NULL AND l.lifted_at IS NOT NULL AND l.key_replaced_at IS NULL AND l.replace_attempts < ?
  AND (l.replace_tried_at IS NULL OR l.replace_tried_at < NOW(6) - INTERVAL ? SECOND)
ORDER BY l.id LIMIT 100`, customLockReplaceAttempts, int(customLockReplaceEvery.Seconds()))
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select unlocked devices whose key is to be replaced")
	}
	var first error
	for _, d := range due {
		if err := customLockReplaceKey(ctx, d.ID, d.HostID, d.KeyID); err != nil {
			customCoreLogError(ctx, "replace the recovery key of an unlocked device", err, "host_id", d.HostID)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// customLockKeyReplaced says whether the key that opened a device is no longer the one
// Fleet holds for it.
func customLockKeyReplaced(ctx context.Context, hostID uint, keyID string) (bool, error) {
	keys, err := customRecoveryKeysOfHost(ctx, hostID)
	if err != nil {
		return false, err
	}
	// The confirmed key comes first. While a new one is waiting to be confirmed, the old
	// one still opens the disk.
	return len(keys) == 0 || (keys[0].ConfirmedAt != nil && keys[0].KeyID != keyID), nil
}

// customLockReplaceKey asks the device for a new recovery key with the BitLocker script,
// unless the key that opened it is no longer the one Fleet holds for it (then it was
// replaced already), or a BitLocker script is on its way (then this waits for it), or
// the device is being locked again (then this waits for that lock to be over).
func customLockReplaceKey(ctx context.Context, lockID uint64, hostID uint, keyID string) error {
	replaced := func() error {
		_, err := customCore.db.ExecContext(ctx,
			`UPDATE custom_locks SET key_replaced_at = NOW(6) WHERE id = ? AND key_replaced_at IS NULL`, lockID)
		return ctxerr.Wrap(ctx, err, "record replaced recovery key")
	}
	if gone, err := customLockKeyReplaced(ctx, hostID, keyID); err != nil {
		return err
	} else if gone {
		return replaced()
	}
	if live, err := customLockLive(ctx, hostID); err != nil || live {
		return err
	}
	if busy, err := customBitLockerScriptPending(ctx, hostID); err != nil || busy {
		return err
	}
	host, err := customCore.ds.Host(ctx, hostID)
	switch {
	case fleet.IsNotFound(err):
		return replaced() // the device was deleted: its key is in the archive
	case err != nil:
		return ctxerr.Wrap(ctx, err, "get host")
	}
	job, err := customBitLockerEscrowJob(host, true)
	if err == nil {
		job.Source = customRunBySystem
		var locked bool
		if _, locked, err = customQueueBitLockerUnlessLocked(ctx, job); locked {
			return nil // asked to be locked again in this very moment
		}
	}
	var cannot customScriptCannotRun
	if err != nil && !errors.As(err, &cannot) {
		return err
	}
	if err != nil {
		customCoreLogError(ctx, "the recovery key of an unlocked device cannot be replaced", err, "host_id", hostID)
	}
	_, err = customCore.db.ExecContext(ctx,
		`UPDATE custom_locks SET replace_attempts = replace_attempts + 1, replace_tried_at = NOW(6) WHERE id = ?`, lockID)
	return ctxerr.Wrap(ctx, err, "record the attempt to replace a recovery key")
}

// customLocksKeysKept looks after devices whose key was not replaced by the attempts
// above: the key someone has read is still the device's key. IT is told once, and the
// entry is settled when the key is replaced after all ("Replace key" on the device's page).
func customLocksKeysKept(ctx context.Context) error {
	var kept []struct {
		ID        uint64 `db:"id"`
		HostID    uint   `db:"host_id"`
		KeyID     string `db:"recovery_key_id"`
		UserEmail string `db:"user_email"`
		Told      bool   `db:"is_told"`
	}
	// hosts is Fleet's; only read.
	err := sqlx.SelectContext(ctx, customCore.db, &kept, `
SELECT l.id, l.host_id, l.recovery_key_id, l.user_email, (l.replace_told_at IS NOT NULL) AS is_told FROM custom_locks l
WHERE l.locked_at IS NOT NULL AND l.lifted_at IS NOT NULL AND l.key_replaced_at IS NULL AND l.replace_attempts >= ?
  AND l.replace_tried_at < NOW(6) - INTERVAL ? SECOND
  AND EXISTS (SELECT 1 FROM hosts h WHERE h.id = l.host_id)
ORDER BY l.id LIMIT 100`, customLockReplaceAttempts, int(customLockReplaceEvery.Seconds()))
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select unlocked devices whose key was not replaced")
	}
	var first error
	for _, k := range kept {
		err := func() error {
			gone, err := customLockKeyReplaced(ctx, k.HostID, k.KeyID)
			switch {
			case err != nil:
				return err
			case gone:
				if _, err := customCore.db.ExecContext(ctx,
					`UPDATE custom_locks SET key_replaced_at = NOW(6) WHERE id = ? AND key_replaced_at IS NULL`, k.ID); err != nil {
					return ctxerr.Wrap(ctx, err, "record replaced recovery key")
				}
				return customNotifyResolved(ctx, customLockKeyOpenKey(k.HostID))
			case k.Told:
				return nil
			}
			res, err := customCore.db.ExecContext(ctx,
				`UPDATE custom_locks SET replace_told_at = NOW(6) WHERE id = ? AND replace_told_at IS NULL`, k.ID)
			if err != nil {
				return ctxerr.Wrap(ctx, err, "record that IT was told about a key that was not replaced")
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return nil
			}
			_, err = customNotify(ctx, customNotification{
				Type: customNotifyLockKeyKept, HostID: k.HostID, Actor: k.UserEmail,
				Detail: fmt.Sprintf("This device was unlocked with its recovery key (ID %s), and that key is still its key: Fleet tried %d times to replace it "+
					"and it did not work (see the BitLocker script's runs). Someone has read this key. "+
					"Use \"Replace key\" in the BitLocker recovery key card on the device's page.", k.KeyID, customLockReplaceAttempts),
			}, customLockKeyOpenKey(k.HostID))
			return err
		}()
		if err != nil {
			customCoreLogError(ctx, "look after a recovery key that was not replaced", err, "host_id", k.HostID)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints (registered by attachCustomRoutes in custom.go)
////////////////////////////////////////////////////////////////////////////////

func attachCustomLockRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/lock", customGetLockStatusEndpoint, customLockRequest{})
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/lock", customLockHostEndpoint, customLockHostRequest{})
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/lock/cancel", customCancelLockEndpoint, customLockRequest{})
}

type customLockRequest struct {
	ID uint `url:"id"`
}

type customLockHostRequest struct {
	ID uint `url:"id"`
	// Confirm must be the device's name as Fleet shows it, typed by the admin.
	Confirm string `json:"confirm"`
}

// customLock is one request to lock a device, as the UI shows it.
type customLock struct {
	ID uint64 `json:"id" db:"id"`
	// Status: pending (queued for the device, or picked up by it and not answered yet:
	// see PickedUpAt), locked (the device took the TPM key off its drive), failed (the
	// device refused, with Detail), canceled, unclear (the device had the script, and
	// whether it locked itself is not known).
	Status      string    `json:"status" db:"-"`
	Detail      string    `json:"detail,omitempty" db:"-"`
	RequestedBy string    `json:"requested_by" db:"user_email"`
	RequestedAt time.Time `json:"requested_at" db:"requested_at"`
	// PickedUpAt: when the device fetched the script. From then on it cannot be withdrawn.
	PickedUpAt *time.Time `json:"picked_up_at,omitempty" db:"fetched_at"`
	LockedAt   *time.Time `json:"locked_at,omitempty" db:"locked_at"`
	// UnlockedAt: when the device reported again and Fleet made sure that it starts by
	// itself. A locked or unclear request with it is over.
	UnlockedAt *time.Time `json:"unlocked_at,omitempty" db:"lifted_at"`
	CanceledAt *time.Time `json:"canceled_at,omitempty" db:"canceled_at"`
	CanceledBy string     `json:"canceled_by,omitempty" db:"canceled_by"`
	// KeyID is the recovery key that opens the device (shown on the recovery screen too).
	KeyID string `json:"recovery_key_id,omitempty" db:"recovery_key_id"`
	// NotRestarted: locked, but the device has not restarted since, so it is not showing
	// the recovery screen yet.
	NotRestarted bool `json:"not_restarted,omitempty" db:"-"`
	// CanWithdraw: still queued, and not picked up.
	CanWithdraw bool `json:"can_withdraw" db:"-"`

	Nonce       string     `json:"-" db:"nonce"`
	RefusedAt   *time.Time `json:"-" db:"refused_at"`
	UnclearAt   *time.Time `json:"-" db:"unclear_at"`
	WaitingAt   *time.Time `json:"-" db:"waiting_at"`
	Restart     string     `json:"-" db:"restart"`
	RunFinished *time.Time `json:"-" db:"run_finished_at"`
	RunHandled  *time.Time `json:"-" db:"run_handled_at"`
	RunExitCode *int64     `json:"-" db:"run_exit_code"`
	RunSummary  string     `json:"-" db:"run_summary"`
	ExecutionID string     `json:"-" db:"execution_id"`
}

// live says whether the request is on its way to the device, or the device is (or may
// be) locked by it. The same rule as customLockOverSQL, on what resolve worked out.
func (l *customLock) live() bool {
	switch l.Status {
	case customLockPending:
		return true
	case customLockLocked, customLockUnclear:
		return l.UnlockedAt == nil
	}
	return false
}

// resolve works out what to say. "Nothing was locked" is only said of a request that is
// withdrawn and was never fetched; "was not locked" only of one the device itself
// answered with "not done". Where the device had the script and that much is not known,
// the status is "unclear".
func (l *customLock) resolve(now time.Time) {
	withdrawn, pickedUp := l.CanceledAt != nil, l.PickedUpAt != nil
	unclear := "It may ask for its recovery key at its next start: the key on this page opens it. " +
		"When it reports to Fleet again, Fleet makes sure that it starts by itself."
	switch {
	case l.LockedAt != nil:
		l.Status = customLockLocked
		switch {
		case l.UnlockedAt != nil:
		case l.WaitingAt != nil:
			l.NotRestarted = true
			l.Detail = "The device has not restarted since it was locked, so it is not showing the recovery screen yet. " +
				"Fleet goes on asking it to restart. From its next restart on it asks for its recovery key."
		case l.Restart == customLockRestartFailed:
			l.NotRestarted = true
			l.Detail = "The device could not set its own restart. From its next restart on it asks for its recovery key. Fleet asks it again to restart."
		case withdrawn:
			l.Detail = "It had been withdrawn or canceled in Fleet, but the device already had it."
		}
	case l.RunExitCode != nil && l.RunHandled == nil:
		l.Status = customLockPending // the answer just arrived and is being read
	case l.RefusedAt != nil:
		// The device answered that it did not lock itself.
		l.Status, l.Detail = customLockFailed, l.RunSummary
		if l.Detail == "" {
			l.Detail = "The device reported that it was not locked."
		}
	case l.UnclearAt != nil && l.RunExitCode == nil:
		// Canceled in Fleet's own activity list after the device had it: Fleet hands it
		// out no more, but the device may have run what it got.
		l.Status = customLockUnclear
		l.Detail = "The device had picked the lock up when it was canceled in Fleet's activity list, and it has not answered. " + unclear
	case l.UnclearAt != nil || l.RunExitCode != nil:
		l.Status = customLockUnclear
		l.Detail = "The device ran the lock and did not say whether it locked itself (the script may have been stopped half-way). " + unclear
		if l.RunSummary != "" {
			l.Detail += " What it answered: " + l.RunSummary
		}
	case pickedUp && l.RunFinished != nil:
		l.Status = customLockUnclear
		l.Detail = "The device had picked the lock up when it was canceled in Fleet's activity list, and it has not answered. " + unclear
	case pickedUp && now.Sub(*l.PickedUpAt) > customLockNoAnswerAfter:
		// Most likely it restarted before it could answer. The lock is still in its queue.
		l.Status = customLockUnclear
		l.Detail = "The device picked the lock up and has not answered since. It may have locked itself without being able to say so: " +
			"the recovery key on this page opens it. When it reports to Fleet again, it says what became of the lock " +
			"(and locks itself then, if it had not)."
	case pickedUp:
		l.Status, l.Detail = customLockPending, "The device has picked the lock up. It can no longer be withdrawn."
	case withdrawn && l.CanceledBy == customLockClosedByEnrollment:
		l.Status = customLockCanceled
		l.Detail = "Withdrawn by Fleet: the device enrolled afresh (it was set up again) before it picked the lock up. Nothing was locked."
	case withdrawn && l.CanceledBy == customLockClosedByKey:
		l.Status = customLockCanceled
		l.Detail = "Withdrawn by Fleet before the device picked it up: Fleet could no longer show the recovery key the lock was asked with. Nothing was locked."
	case withdrawn && l.CanceledBy == customLockNotQueued:
		l.Status, l.Detail = customLockFailed, "The request could not be put in the device's queue. Nothing was locked."
	case withdrawn && l.CanceledBy == customLockCanceledInFleet:
		l.Status, l.Detail = customLockCanceled, "Canceled in Fleet before the device picked it up. Nothing was locked."
	case withdrawn:
		l.Status, l.Detail = customLockCanceled, "Withdrawn before the device picked it up. Nothing was locked."
	default:
		// Not picked up, not withdrawn: on its way, whatever else is or is not on record.
		l.Status, l.CanWithdraw = customLockPending, true
	}
	if l.Status == customLockUnclear && l.UnlockedAt != nil {
		l.Detail = "The device did not say whether it locked itself. It has reported to Fleet again since, and Fleet made sure that it starts by itself."
	}
}

type customLockStatusResponse struct {
	HostID uint `json:"host_id"`
	// Supported is false for platforms this cannot be done on yet.
	Supported bool `json:"supported"`
	// CanLock says whether the one asking may lock devices (global admins).
	CanLock bool `json:"can_lock"`
	// Name is what has to be typed to confirm. Serial tells two devices of one name apart.
	Name   string `json:"name"`
	Serial string `json:"serial,omitempty"`
	// KeyProblem says, to who may lock, why this device cannot be locked now: Fleet could
	// not unlock it again. Empty when it can.
	KeyProblem string `json:"key_problem,omitempty"`
	// Latest is the most recent request for this device, if any.
	Latest *customLock `json:"latest"`
	Err    error       `json:"error,omitempty"`
}

func (r customLockStatusResponse) Error() error { return r.Err }

func customLatestLock(ctx context.Context, hostID uint) (*customLock, error) {
	var lock customLock
	// custom_script_runs is ours; the run is found by the one-time value it shares with the request.
	err := sqlx.GetContext(ctx, customCore.db, &lock, `
SELECT l.id, l.nonce, l.user_email, l.requested_at, l.fetched_at, l.locked_at, l.refused_at, l.unclear_at, l.waiting_at, l.lifted_at,
  l.canceled_at, l.canceled_by, l.recovery_key_id, l.restart,
  r.finished_at AS run_finished_at, r.handled_at AS run_handled_at, r.exit_code AS run_exit_code, COALESCE(r.summary, '') AS run_summary,
  COALESCE(r.execution_id, '') AS execution_id
FROM custom_locks l
LEFT JOIN custom_script_runs r ON r.host_id = l.host_id AND r.script = ? AND r.nonce = l.nonce
WHERE l.host_id = ? ORDER BY l.id DESC LIMIT 1`, customScriptLockDevice, hostID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select latest lock")
	}
	lock.resolve(time.Now())
	return &lock, nil
}

func customLockStatus(ctx context.Context, host *fleet.Host) customLockStatusResponse {
	_, admin := customIsGlobalAdmin(ctx)
	resp := customLockStatusResponse{
		HostID: host.ID, Supported: host.Platform == "windows", CanLock: admin,
		Name: host.DisplayName(), Serial: host.HardwareSerial,
	}
	if label, ok := customHostLabelOf(ctx, host.ID); ok {
		resp.Name = label.Name
	}
	if resp.Latest, resp.Err = customLatestLock(ctx, host.ID); resp.Err != nil {
		return resp
	}
	// Only for who may lock, and only where the answer is needed: before a new request.
	if admin && resp.Supported && (resp.Latest == nil || !resp.Latest.live()) {
		_, _, resp.KeyProblem, resp.Err = customLockKey(ctx, host.ID)
	}
	return resp
}

// customGetLockStatusEndpoint is for everyone who may see the device: that it is locked,
// or about to be, is something they should see too.
func customGetLockStatusEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customLockRequest)
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customLockStatusResponse{Err: err}, nil
	}
	host, err := customCore.ds.HostLite(ctx, req.ID)
	if err != nil {
		return customLockStatusResponse{Err: ctxerr.Wrap(ctx, err, "get host")}, nil
	}
	if err := customCore.authz.Authorize(ctx, host, fleet.ActionRead); err != nil {
		return customLockStatusResponse{Err: err}, nil
	}
	return customLockStatus(ctx, host), nil
}

// customLockAdmin lets only global admins through, and returns the full host (running a
// script needs its agent details).
func customLockAdmin(ctx context.Context, hostID uint) (*fleet.Host, *fleet.User, error) {
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return nil, nil, err
	}
	user, admin := customIsGlobalAdmin(ctx)
	if user == nil {
		return nil, nil, fleet.ErrNoContext
	}
	if !admin {
		return nil, nil, fleet.NewPermissionError("Only admins can lock a device.")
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

func customLockMutexName(hostID uint) string {
	return fmt.Sprintf("custom_lock_%d", hostID)
}

// customLockMutex lets one request at a time through per device, and returns what lets
// the next one in. It is MySQL's lock, so it also holds between two servers.
func customLockMutex(ctx context.Context, hostID uint) (func(), error) {
	conn, err := customCore.db.Conn(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get a connection for the lock request")
	}
	name := customLockMutexName(hostID)
	var got sql.NullInt64
	err = conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, ?)`, name, int(customEraseLockWait.Seconds())).Scan(&got)
	if err != nil || got.Int64 != 1 {
		_ = conn.Close()
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "wait for another lock request")
		}
		return nil, &fleet.ConflictError{Message: "Someone else is asking for this device to be locked right now. Look again in a moment."}
	}
	return func() {
		// It belongs to the connection: released even if ctx is already done.
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT RELEASE_LOCK(?)`, name)
		_ = conn.Close()
	}, nil
}

// customLockHostEndpoint queues the lock. The device does it when it next talks to Fleet:
// within seconds when it is online, whenever it comes back when it is not.
func customLockHostEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customLockHostRequest)
	fail := func(err error) (fleet.Errorer, error) { return customLockStatusResponse{Err: err}, nil }
	host, user, err := customLockAdmin(ctx, req.ID)
	if err != nil {
		return fail(err)
	}
	if host.Platform != "windows" {
		return fail(fleet.NewInvalidArgumentError("id", "Locking a device from Fleet is only available for Windows devices for now."))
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
	release, err := customLockMutex(bg, host.ID)
	if err != nil {
		return fail(err)
	}
	defer release()
	if live, err := customLockLive(ctx, host.ID); err != nil {
		return fail(err)
	} else if live {
		return fail(&fleet.ConflictError{Message: "A lock is already on its way to this device, or the device is locked."})
	}
	// Not while an erase is on its way either: one of the two would be for nothing.
	var erasing bool
	if err := sqlx.GetContext(ctx, customCore.db, &erasing, `
SELECT EXISTS (SELECT 1 FROM custom_erases e
LEFT JOIN custom_script_runs r ON r.host_id = e.host_id AND r.script = ? AND r.nonce = e.nonce
WHERE e.host_id = ? AND e.accepted_at IS NULL AND e.canceled_at IS NULL AND (r.id IS NULL OR r.finished_at IS NULL))`,
		customScriptEraseDevice, host.ID); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "look for an erase on its way"))
	}
	if erasing {
		return fail(&fleet.ConflictError{Message: "An erase is on its way to this device. Withdraw it first if the device should be locked instead."})
	}
	// The lock is for this agent enrolment, and for no other.
	agentKey := customEnrollmentFingerprint(host)
	if agentKey == "" {
		return fail(customScriptUserError(customScriptCannotRun{"Fleet does not know this device's agent well enough to lock it. Reinstall the agent."}))
	}
	// No key that this server can show at this moment, no lock.
	keyID, recoveryPassword, problem, err := customLockKey(ctx, host.ID)
	if err != nil {
		return fail(err)
	}
	if problem != "" {
		return fail(customScriptUserError(customScriptCannotRun{problem}))
	}

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "make one-time value"))
	}
	nonce := hex.EncodeToString(raw)
	contents, err := customRenderLock(nonce, agentKey, keyID, customLockKeyProof(recoveryPassword, nonce))
	if err != nil {
		return fail(ctxerr.Wrap(ctx, err, "make the lock script"))
	}
	// The request is on record before the script is queued: a lock on its way that Fleet
	// does not show, and that nobody could withdraw, would be the worst outcome.
	if _, err := customCore.db.ExecContext(bg, `
INSERT INTO custom_locks (host_id, host_name, nonce, agent_key_sha256, recovery_key_id, user_id, user_email) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		host.ID, customCleanText(name, 255), nonce, agentKey, keyID, user.ID, user.Email); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "record lock request"))
	}
	customAppUnaskedStepAside(bg, host.ID)
	if _, err := customQueueScript(bg, customScriptJob{
		Host: host, Script: customScriptLockDevice, Contents: contents, Nonce: nonce, Source: customRunByUser, User: user,
	}); err != nil {
		// Not removed but withdrawn: should the script have reached the queue after all,
		// it is not handed to the device (and the sweep takes it out).
		if _, markErr := customCore.db.ExecContext(bg, `
UPDATE custom_locks SET canceled_at = NOW(6), canceled_by = ? WHERE nonce = ? AND canceled_at IS NULL AND fetched_at IS NULL`,
			customLockNotQueued, nonce); markErr != nil {
			customCoreLogError(bg, "withdraw lock request that was not queued", markErr, "host_id", host.ID)
		}
		return fail(customScriptUserError(err))
	}
	// Asking again is the answer to an earlier lock that did not happen: that entry is settled.
	if err := customNotifyResolved(bg, customLockOpenKey(host.ID)); err != nil {
		customCoreLogError(bg, "settle the earlier lock notification", err)
	}
	if _, err := customNotify(bg, customNotification{
		Type: customNotifyLockRequested, HostID: host.ID, HostName: name, Actor: user.Email,
	}, ""); err != nil {
		customCoreLogError(bg, "notify about lock request", err)
	}
	customCoreLogInfo(bg, "lock requested", "host_id", host.ID, "host_name", name, "user_id", user.ID, "user_email", user.Email,
		"recovery_key_id", keyID)
	customLogHost(bg, svc, customLogLock, host, nil)
	return customLockStatus(ctx, host), nil
}

// customCancelLockEndpoint withdraws a lock the device has not picked up. Whether it has
// is decided by one row (see customLockOnScriptFetch): if this succeeds, the device never
// gets the script; if the device has it, this is refused.
func customCancelLockEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customLockRequest)
	fail := func(err error) (fleet.Errorer, error) { return customLockStatusResponse{Err: err}, nil }
	host, user, err := customLockAdmin(ctx, req.ID)
	if err != nil {
		return fail(err)
	}
	latest, err := customLatestLock(ctx, host.ID)
	if err != nil {
		return fail(err)
	}
	if latest == nil || latest.Status != customLockPending {
		return fail(&fleet.ConflictError{Message: "There is no lock on its way to this device that could be withdrawn."})
	}
	bg := context.WithoutCancel(ctx)
	res, err := customCore.db.ExecContext(bg, `
UPDATE custom_locks SET canceled_at = NOW(6), canceled_by = ?
WHERE id = ? AND fetched_at IS NULL AND locked_at IS NULL AND canceled_at IS NULL`, user.Email, latest.ID)
	if err != nil {
		return fail(ctxerr.Wrap(ctx, err, "record withdrawn lock"))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fail(&fleet.ConflictError{Message: "Too late: the device has already picked the lock up. It can no longer be withdrawn."})
	}
	// Withdrawn from here on. What is left is tidying: out of the device's queue, so that
	// it does not hold up what comes after it (the sweep tries again if this fails).
	if latest.ExecutionID != "" {
		if _, err := customCore.ds.CancelHostUpcomingActivity(bg, host.ID, latest.ExecutionID); err != nil && !fleet.IsNotFound(err) {
			customCoreLogError(bg, "take a withdrawn lock out of the device's queue", err, "host_id", host.ID)
		}
	}
	customCoreLogInfo(bg, "lock withdrawn", "host_id", host.ID, "user_id", user.ID, "user_email", user.Email)
	customLogHost(bg, svc, customLogLockWithdrawn, host, nil)
	return customLockStatus(ctx, host), nil
}
