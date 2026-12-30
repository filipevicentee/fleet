package service

// CUSTOM: scripts. Scripts that our own features run on devices: the built-in BitLocker
// scripts, and the saved scripts a policy runs when a device fails it. Every run is queued
// through Fleet's own datastore method (the one "Run script" uses), so it reaches the
// device, shows in the host's activity and can be canceled like any other script. We keep
// our own record of each run (who or what started it, and how it ended): the automation
// decides its next step from it, and it is the "Automatic runs" list in the UI.
//
// Nothing here uses Fleet's own policy automations (a Premium feature): no policy ID is
// set on the runs, so Fleet's retry and reporting code for those never sees them.

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed" // the built-in scripts
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	"github.com/jmoiron/sqlx"
)

//go:embed custom_scripts/bitlocker-escrow.ps1
var customBitLockerEscrowPS1 string

//go:embed custom_scripts/bitlocker-confirm.ps1
var customBitLockerConfirmPS1 string

const (
	customScriptBitLocker        = "builtin:bitlocker"
	customScriptBitLockerConfirm = "builtin:bitlocker-confirm"
	customSavedScriptPrefix      = "saved:"

	// Who or what started a run.
	customRunByPolicy = "policy" // a device failed a policy
	customRunBySystem = "system" // a follow-up our server queues by itself
	customRunByUser   = "user"   // a button in the UI

	customEscrowCertificatePlaceholder = "__ESCROW_CERTIFICATE__"
	customScriptRunsListMax            = 500
	customScriptSummaryMaxLen          = 200
	// customScriptCatchUpAfter is how old a run must be before the loop looks after it:
	// one whose result we were not told about, or whose result we did not finish handling.
	customScriptCatchUpAfter = 2 * time.Minute
	// customScriptGiveUpAfter: a result that still cannot be handled after this long is
	// left alone (and logged), so that a lasting problem is not retried every minute for ever.
	customScriptGiveUpAfter = time.Hour
)

// customBuiltinScript describes a script that is part of the server.
type customBuiltinScript struct {
	Name     string
	Platform string
	// Offered is true for scripts a policy can be set to run.
	Offered bool
}

var customBuiltinScripts = map[string]customBuiltinScript{
	customScriptBitLocker:        {Name: "BitLocker: turn on and store the recovery key", Platform: "windows", Offered: true},
	customScriptBitLockerConfirm: {Name: "BitLocker: confirm the stored recovery key", Platform: "windows"},
	customScriptChangePassword:   {Name: "Change password", Platform: "windows"},
	customScriptChangeName:       {Name: "Change name", Platform: "windows"},
	customScriptAskNewPassword:   {Name: "Ask for a new password", Platform: "windows"},
	customScriptEraseDevice:      {Name: "Erase device", Platform: "windows"},
	customScriptLockDevice:       {Name: "Lock device", Platform: "windows"},
	customScriptLockRestore:      {Name: "Lock device: put the automatic start back", Platform: "windows"},
	customScriptInstallApp:       {Name: "Install app", Platform: "windows"},
	customScriptInstallAppMac:    {Name: "Install app", Platform: "darwin"},
}

var customScriptRunTables = []string{`
CREATE TABLE IF NOT EXISTS custom_script_runs (
  id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  host_id      INT UNSIGNED NOT NULL,
  host_name    VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  script       VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  script_name  VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  source       VARCHAR(16) COLLATE utf8mb4_unicode_ci NOT NULL,
  policy_id    INT UNSIGNED NULL,
  policy_name  VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  user_email   VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  execution_id VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  queued_at    TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  finished_at  TIMESTAMP(6) NULL,
  exit_code    INT NULL,
  summary      VARCHAR(500) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  nonce        VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  handled_at   TIMESTAMP(6) NULL,
  picked_up_at TIMESTAMP(6) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY idx_custom_script_runs_execution (execution_id),
  KEY idx_custom_script_runs_host (host_id, script, id),
  KEY idx_custom_script_runs_handled (handled_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

// customScriptRunAddedColumns are columns added after the table first went out.
var customScriptRunAddedColumns = []customColumn{
	{"custom_script_runs", "picked_up_at", "TIMESTAMP(6) NULL"},
}

// customScriptRun is our record of one run.
type customScriptRun struct {
	ID          uint64     `json:"id" db:"id"`
	HostID      uint       `json:"host_id" db:"host_id"`
	HostName    string     `json:"host_name" db:"host_name"`
	Script      string     `json:"script" db:"script"`
	ScriptName  string     `json:"script_name" db:"script_name"`
	Source      string     `json:"source" db:"source"`
	PolicyID    *uint      `json:"policy_id,omitempty" db:"policy_id"`
	PolicyName  string     `json:"policy_name,omitempty" db:"policy_name"`
	UserEmail   string     `json:"user_email,omitempty" db:"user_email"`
	ExecutionID string     `json:"execution_id" db:"execution_id"`
	QueuedAt    time.Time  `json:"queued_at" db:"queued_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty" db:"finished_at"`
	// ExitCode is nil while the run is pending, and stays nil for a run that was canceled.
	ExitCode *int64 `json:"exit_code" db:"exit_code"`
	Summary  string `json:"summary,omitempty" db:"summary"`
	// Nonce is a one-time value the script must send back inside what it encrypts (see
	// customRecoveryKeyStore). Never shown.
	Nonce string `json:"-" db:"nonce"`
	// Canceled: the run had been canceled in Fleet before this answer came (only ever set
	// for an erase or a lock; answers to other canceled runs are not looked at).
	Canceled bool `json:"-" db:"-"`
	// PickedUpAt is when the device fetched the script. Only noted for "Ask for a new password"
	// (an erase and a lock have their own records).
	PickedUpAt *time.Time `json:"-" db:"picked_up_at"`

	HostExists bool `json:"host_exists" db:"-"`
}

const customScriptRunColumns = `id, host_id, host_name, script, script_name, source, policy_id, policy_name,
  user_email, execution_id, queued_at, finished_at, exit_code, summary, nonce, picked_up_at`

// customScriptCannotRun says why a script cannot be run on a device, in words for the UI.
type customScriptCannotRun struct{ reason string }

func (e customScriptCannotRun) Error() string { return e.reason }

// customScriptUserError turns a "cannot run" reason into an HTTP 422 with that text;
// other errors pass through.
func customScriptUserError(err error) error {
	var cannot customScriptCannotRun
	if errors.As(err, &cannot) {
		return fleet.NewUserMessageError(errors.New(cannot.reason), http.StatusUnprocessableEntity)
	}
	return err
}

////////////////////////////////////////////////////////////////////////////////
// The scripts
////////////////////////////////////////////////////////////////////////////////

var (
	// A BitLocker key protector ID, the way Windows writes it.
	customBitLockerKeyIDRE = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)
	customSHA256HexRE      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	customNonceRE          = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// customRenderBitLockerEscrow returns the escrow script with this server's escrow
// certificate in it, so a key is only ever encrypted to a key pair this server can open,
// and with the run's one-time value, which the script puts inside what it encrypts.
func customRenderBitLockerEscrow(replaceKey bool, nonce string) (string, error) {
	key := customRecoveryKeys.key
	if key == nil || key.cert == nil {
		return "", customScriptCannotRun{"This Fleet server has no escrow key, so it cannot store recovery keys."}
	}
	if !customNonceRE.MatchString(nonce) {
		return "", errors.New("one-time value has an unexpected form")
	}
	certPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: key.cert.Raw})))
	script := strings.Replace(customBitLockerEscrowPS1, customEscrowCertificatePlaceholder, certPEM, 1)
	header := "$Nonce = '" + nonce + "'\n"
	if replaceKey {
		header += "$ReplaceKey = $true\n"
	}
	return header + script, nil
}

// customBitLockerEscrowJob prepares a run of the escrow script on a host.
func customBitLockerEscrowJob(host *fleet.Host, replaceKey bool) (customScriptJob, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return customScriptJob{}, err
	}
	nonce := hex.EncodeToString(raw)
	contents, err := customRenderBitLockerEscrow(replaceKey, nonce)
	if err != nil {
		return customScriptJob{}, err
	}
	return customScriptJob{Host: host, Script: customScriptBitLocker, Contents: contents, Nonce: nonce}, nil
}

// customRenderBitLockerConfirm returns the script that tells a device which key Fleet
// holds. Both values end up inside PowerShell text, so they are checked letter by letter.
func customRenderBitLockerConfirm(keyID, enrollment string) (string, error) {
	if !customBitLockerKeyIDRE.MatchString(keyID) || !customSHA256HexRE.MatchString(enrollment) {
		return "", errors.New("recovery key ID or enrolment fingerprint has an unexpected form")
	}
	return "$KeyId = '" + keyID + "'\n$Enrollment = '" + enrollment + "'\n" + customBitLockerConfirmPS1, nil
}

func customSavedScriptRef(id uint) string {
	return customSavedScriptPrefix + strconv.FormatUint(uint64(id), 10)
}

// customSavedScriptID returns the saved script a reference points to.
func customSavedScriptID(ref string) (uint, bool) {
	rest, ok := strings.CutPrefix(ref, customSavedScriptPrefix)
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseUint(rest, 10, 32)
	if err != nil || id == 0 {
		return 0, false
	}
	return uint(id), true
}

// customScriptPlatform says which devices a saved script can run on, going by its name
// the way Fleet does.
func customScriptPlatform(name string) string {
	switch {
	case strings.HasSuffix(strings.ToLower(name), ".ps1"):
		return "windows"
	case strings.HasSuffix(strings.ToLower(name), ".sh"):
		return "darwin"
	}
	return ""
}

////////////////////////////////////////////////////////////////////////////////
// Running a script
////////////////////////////////////////////////////////////////////////////////

// customScriptJob is a request to run a script on one device.
type customScriptJob struct {
	Host   *fleet.Host
	Script string
	// Contents is set for built-in scripts; a saved script's text is read from Fleet.
	Contents string
	// Nonce is the one-time value that was put into Contents, if any.
	Nonce      string
	Source     string
	PolicyID   *uint
	PolicyName string
	User       *fleet.User
	// Email names who asked when no Fleet user did (the person at the device).
	Email string
	// Subject is added to the script's name in our record: which app an install is for.
	Subject string
}

// customHostCanRunScripts mirrors the checks of Fleet's own "Run script".
func customHostCanRunScripts(ctx context.Context, host *fleet.Host) error {
	cfg, err := customCore.ds.AppConfig(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get app config")
	}
	switch {
	case cfg.ServerSettings.ScriptsDisabled:
		return customScriptCannotRun{fleet.RunScriptScriptsDisabledGloballyErrMsg}
	case host.OrbitNodeKey == nil || *host.OrbitNodeKey == "":
		return customScriptCannotRun{fleet.RunScriptDisabledErrMsg}
	case host.ScriptsEnabled != nil && !*host.ScriptsEnabled:
		return customScriptCannotRun{"Scripts are turned off on this device's agent. Install the agent with --enable-scripts."}
	}
	return nil
}

// customQueueScript queues the script for the device and records the run.
func customQueueScript(ctx context.Context, job customScriptJob) (*customScriptRun, error) {
	ds := customCore.ds
	if err := customHostCanRunScripts(ctx, job.Host); err != nil {
		return nil, err
	}
	payload := &fleet.HostScriptRequestPayload{HostID: job.Host.ID}
	var name string
	if builtin, ok := customBuiltinScripts[job.Script]; ok {
		if job.Host.Platform != builtin.Platform {
			return nil, customScriptCannotRun{"This script does not run on this device's platform."}
		}
		if job.Contents == "" {
			return nil, ctxerr.New(ctx, "built-in script without contents")
		}
		name, payload.ScriptContents = builtin.Name, job.Contents
	} else {
		id, ok := customSavedScriptID(job.Script)
		if !ok {
			return nil, ctxerr.New(ctx, "unknown script reference")
		}
		script, err := ds.Script(ctx, id)
		switch {
		case fleet.IsNotFound(err):
			return nil, customScriptCannotRun{"The script chosen for this policy no longer exists in Fleet."}
		case err != nil:
			return nil, ctxerr.Wrap(ctx, err, "get saved script")
		case script.TeamID != nil:
			return nil, customScriptCannotRun{"The script chosen for this policy belongs to a fleet."}
		}
		if platform := customScriptPlatform(script.Name); platform != fleet.PlatformFromHost(job.Host.Platform) {
			return nil, customScriptCannotRun{"The script chosen for this policy does not run on this device's platform."}
		}
		if queued, err := ds.IsExecutionPendingForHost(ctx, job.Host.ID, id); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "check pending script")
		} else if queued {
			return nil, customScriptCannotRun{"The script is already queued on this device."}
		}
		contents, err := ds.GetScriptContents(ctx, id)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "get saved script contents")
		}
		name = script.Name
		payload.ScriptID, payload.ScriptContents, payload.ScriptContentID = &id, string(contents), script.ScriptContentID
	}
	var email string
	if job.User != nil {
		payload.UserID, email = &job.User.ID, job.User.Email
	} else if job.Email != "" {
		email = customCleanText(job.Email, 255)
	}
	if job.Subject != "" {
		name += ": " + job.Subject
	}

	queued, err := ds.NewHostScriptExecutionRequest(ctx, payload)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "queue script")
	}
	hostName := job.Host.DisplayName()
	if label, ok := customHostLabelOf(ctx, job.Host.ID); ok {
		hostName = label.Name
	}
	res, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_script_runs (host_id, host_name, script, script_name, source, policy_id, policy_name, user_email, execution_id, nonce)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		job.Host.ID, customCleanText(hostName, 255), job.Script, customCleanText(name, 255), job.Source,
		job.PolicyID, customCleanText(job.PolicyName, 255), email, queued.ExecutionID, job.Nonce)
	if err != nil {
		// Without our record the result would be nobody's: the automation would start the
		// script again, a new password would never be read. So the script is taken back
		// out of the device's queue.
		if _, cancelErr := ds.CancelHostUpcomingActivity(context.WithoutCancel(ctx), job.Host.ID, queued.ExecutionID); cancelErr != nil {
			customCoreLogError(ctx, "cancel a script whose run could not be recorded", cancelErr,
				"host_id", job.Host.ID, "execution_id", queued.ExecutionID)
		}
		return nil, ctxerr.Wrap(ctx, err, "record script run")
	}
	id, _ := res.LastInsertId()
	customCoreLogInfo(ctx, "script queued", "host_id", job.Host.ID, "script", job.Script, "source", job.Source,
		"execution_id", queued.ExecutionID, "user_email", email)
	return &customScriptRun{
		ID: uint64(id), HostID: job.Host.ID, HostName: hostName, Script: job.Script, ScriptName: name, //nolint:gosec // auto-increment id
		Source: job.Source, PolicyID: job.PolicyID, PolicyName: job.PolicyName, UserEmail: email, ExecutionID: queued.ExecutionID,
		Nonce: job.Nonce,
	}, nil
}

// customRecordHostActionRun gives a restart or shutdown, which Fleet itself queues, a record like
// our other runs: without it the lists of runs have no name for it. The run goes ahead without
// the record; a result that arrives before it is picked up by the catch-up.
func customRecordHostActionRun(ctx context.Context, host *fleet.Host, action, executionID string) {
	if !customCoreReady.Load() {
		return
	}
	ctx = context.WithoutCancel(ctx) // the run is queued already, also when the browser is gone
	var email string
	if vc, ok := viewer.FromContext(ctx); ok && vc.User != nil {
		email = vc.User.Email
	}
	hostName := host.DisplayName()
	if label, ok := customHostLabelOf(ctx, host.ID); ok {
		hostName = label.Name
	}
	name := "Restart"
	if action == "shutdown" {
		name = "Shut down"
	}
	if _, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_script_runs (host_id, host_name, script, script_name, source, policy_name, user_email, execution_id, nonce)
VALUES (?, ?, ?, ?, ?, '', ?, ?, '')`,
		host.ID, customCleanText(hostName, 255), "builtin:"+action, name, customRunByUser, email, executionID); err != nil {
		customCoreLogError(ctx, "record a restart or shutdown", err, "host_id", host.ID, "execution_id", executionID)
	}
}

// customScriptRunPending returns the run of that script that is queued or running on the
// host, if there is one. Whoever wants the script run then (a second policy, a policy
// after a button) takes that run as their own, so it runs once.
func customScriptRunPending(ctx context.Context, hostID uint, script string) (*customScriptRun, error) {
	var run customScriptRun
	err := sqlx.GetContext(ctx, customCore.db, &run, `
SELECT `+customScriptRunColumns+` FROM custom_script_runs
WHERE host_id = ? AND script = ? AND finished_at IS NULL
ORDER BY id DESC LIMIT 1`, hostID, script)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select pending script run")
	}
	return &run, nil
}

// customLatestScriptRun returns the newest run of that script on the device, if it was
// queued within that time.
func customLatestScriptRun(ctx context.Context, hostID uint, script string, within time.Duration) (*customScriptRun, error) {
	var run customScriptRun
	err := sqlx.GetContext(ctx, customCore.db, &run, `
SELECT `+customScriptRunColumns+` FROM custom_script_runs
WHERE host_id = ? AND script = ? AND queued_at > NOW(6) - INTERVAL ? SECOND
ORDER BY id DESC LIMIT 1`, hostID, script, int(within.Seconds()))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select latest script run")
	}
	return &run, nil
}

func customScriptRunByID(ctx context.Context, id uint64) (*customScriptRun, error) {
	var run customScriptRun
	err := sqlx.GetContext(ctx, customCore.db, &run, `SELECT `+customScriptRunColumns+` FROM custom_script_runs WHERE id = ?`, id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select script run")
	}
	return &run, nil
}

////////////////////////////////////////////////////////////////////////////////
// When a run ends
////////////////////////////////////////////////////////////////////////////////

// customScriptSummary picks the line of a script's output that says how it went.
func customScriptSummary(output string, exitCode int64) string {
	var last, failure string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		last = line
		if rest, ok := strings.CutPrefix(line, "ERROR:"); ok {
			failure = strings.TrimSpace(rest)
		}
	}
	switch {
	case exitCode != 0 && failure != "":
		last = failure
	case exitCode != 0 && last == "":
		last = fmt.Sprintf("The script ended with exit code %d and printed nothing.", exitCode)
	}
	return customCleanText(last, customScriptSummaryMaxLen)
}

// customScriptRunFinished is called for every script result a device reports (through
// customOnScriptResult), and by the catch-up below for results we were not told about.
// Only runs our server queued itself matter here; any other script run in Fleet is none
// of our business, whatever its output says: the device is only asked to report again.
// canceled: the run had been canceled in Fleet before the device answered. Such an answer
// is only looked at for an erase or a lock, where "the device ran it after all" must not go
// unnoticed; that run may already be closed.
func customScriptRunFinished(ctx context.Context, hostID uint, executionID string, exitCode int64, output string, canceled bool) {
	var run customScriptRun
	err := sqlx.GetContext(ctx, customCore.db, &run,
		`SELECT `+customScriptRunColumns+` FROM custom_script_runs WHERE execution_id = ?`, executionID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		customScriptAskForReport(ctx, hostID)
		return
	case err != nil:
		customCoreLogError(ctx, "look up script run", err, "execution_id", executionID)
		return
	}
	if run.HostID != hostID {
		return // not the device this run was queued for
	}
	if canceled && !customScriptAnswerAlwaysCounts(run.Script) {
		return
	}
	// Claim the run, so that the hook and the catch-up never both handle it.
	res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_script_runs SET finished_at = NOW(6), exit_code = ?, summary = ?, handled_at = NULL
WHERE id = ? AND (finished_at IS NULL OR (? AND exit_code IS NULL))`,
		exitCode, customScriptSummary(output, exitCode), run.ID, canceled)
	if err != nil {
		customCoreLogError(ctx, "record script result", err, "execution_id", executionID)
		return
	}
	if claimed, _ := res.RowsAffected(); claimed == 0 {
		return
	}
	run.ExitCode, run.Canceled = &exitCode, canceled
	if err := customScriptRunHandle(ctx, &run, output); err != nil {
		// Left unhandled: the catch-up tries again.
		customCoreLogError(ctx, "follow up on script result", err, "execution_id", executionID)
		return
	}
	customScriptRunMarkHandled(ctx, run.ID)
}

func customScriptRunMarkHandled(ctx context.Context, runID uint64) {
	if _, err := customCore.db.ExecContext(ctx,
		`UPDATE custom_script_runs SET handled_at = NOW(6) WHERE id = ?`, runID); err != nil {
		customCoreLogError(ctx, "mark script run as handled", err, "run_id", runID)
	}
}

// customScriptRunHandle does what follows from a finished run of ours. It can safely be
// done twice. An error means "try again later"; what can never work is logged and dropped.
func customScriptRunHandle(ctx context.Context, run *customScriptRun, output string) error {
	if run.ExitCode == nil {
		return nil
	}
	exitCode := *run.ExitCode
	if err := customRecoveryKeysOnScriptResult(ctx, run, output); err != nil {
		return err
	}
	if err := customPasswordsOnScriptResult(ctx, run, output); err != nil {
		return err
	}
	if err := customAccountNameOnScriptResult(ctx, run); err != nil {
		return err
	}
	if err := customEraseOnScriptResult(ctx, run, output); err != nil {
		return err
	}
	if err := customLockOnScriptResult(ctx, run, output); err != nil {
		return err
	}
	if err := customAppInstallsOnScriptResult(ctx, run, output); err != nil {
		return err
	}
	key := customScriptOpenKey(run.HostID, run.Script)
	switch {
	case customIsAppInstallScript(run.Script):
		// A failed install has its own entry ("App install failed").
	case exitCode == 0:
		if err := customNotifyResolved(ctx, key); err != nil {
			return err
		}
	case run.Source != customRunByUser && run.Source != customRunByDevice, run.Script == customScriptAskNewPassword:
		// Nobody is watching a run the server started by itself, nor one that goes with a hand-over.
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyScriptFailed, HostID: run.HostID, PolicyID: run.PolicyID, PolicyName: run.PolicyName,
			Script: run.Script, ScriptName: run.ScriptName, Detail: customScriptSummary(output, exitCode),
		}, key); err != nil {
			return err
		}
	}
	customScriptAskForReport(ctx, run.HostID)
	return nil
}

// customScriptAskForReport asks the device to report again now, so its page and policies
// show a script's effect in minutes and not at the next hourly check.
func customScriptAskForReport(ctx context.Context, hostID uint) {
	if err := customCore.ds.UpdateHostRefetchRequested(ctx, hostID, true); err != nil {
		customCoreLogError(ctx, "request host refetch", err, "host_id", hostID)
	}
}

// customScriptRunsCatchUp looks after runs that need it: a result that arrived without us
// being told (say, the server restarted at that moment), a result whose follow-up did not
// finish, and a run that was canceled in Fleet. Runs that are simply still waiting for
// their device are not touched.
func customScriptRunsCatchUp(ctx context.Context) error {
	var rows []struct {
		ID       uint64  `db:"id"`
		Claimed  bool    `db:"claimed"`
		GiveUp   bool    `db:"give_up"`
		ExitCode *int64  `db:"exit_code"`
		Output   *string `db:"output"`
		Canceled *bool   `db:"canceled"`
	}
	// host_script_results and upcoming_activities are Fleet's tables; they are only read.
	err := sqlx.SelectContext(ctx, customCore.db, &rows, `
SELECT r.id, (r.finished_at IS NOT NULL) AS claimed, hsr.exit_code, hsr.output, hsr.canceled,
  (r.finished_at IS NOT NULL AND r.finished_at < NOW(6) - INTERVAL ? SECOND) AS give_up
FROM custom_script_runs r
LEFT JOIN host_script_results hsr ON hsr.execution_id = r.execution_id
WHERE r.handled_at IS NULL AND (
  (r.finished_at IS NULL AND r.queued_at < NOW(6) - INTERVAL ? SECOND AND (
     hsr.exit_code IS NOT NULL OR hsr.canceled = 1
     OR (hsr.id IS NULL AND NOT EXISTS (SELECT 1 FROM upcoming_activities ua WHERE ua.execution_id = r.execution_id))))
  OR (r.finished_at IS NOT NULL AND r.finished_at < NOW(6) - INTERVAL ? SECOND))
ORDER BY r.id LIMIT 500`,
		int(customScriptGiveUpAfter.Seconds()), int(customScriptCatchUpAfter.Seconds()), int(customScriptCatchUpAfter.Seconds()))
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select script runs to look after")
	}
	for _, r := range rows {
		run, err := customScriptRunByID(ctx, r.ID)
		if err != nil {
			return err
		}
		if run == nil {
			continue
		}
		canceled := r.Canceled != nil && *r.Canceled
		output := ""
		if r.Output != nil {
			output = *r.Output
		}
		switch {
		case !r.Claimed && r.ExitCode != nil && (!canceled || customScriptAnswerAlwaysCounts(run.Script)):
			customScriptRunFinished(ctx, run.HostID, run.ExecutionID, *r.ExitCode, output, canceled)
		case !r.Claimed:
			// Canceled, or gone from Fleet's queue without a result (the device was deleted).
			if _, err := customCore.db.ExecContext(ctx, `
UPDATE custom_script_runs SET finished_at = NOW(6), handled_at = NOW(6), summary = 'Canceled before it ran.'
WHERE id = ? AND finished_at IS NULL`, r.ID); err != nil {
				return ctxerr.Wrap(ctx, err, "close canceled script run")
			}
		case r.ExitCode == nil || (r.GiveUp && !customScriptAnswerAlwaysCounts(run.Script)):
			// (Never given up on for an erase or a lock: what its answer means must reach
			// IT, however long that takes.)
			customCoreLogError(ctx, "give up on script result", errors.New("could not be followed up"), "execution_id", run.ExecutionID)
			customScriptRunMarkHandled(ctx, r.ID)
		default:
			run.Canceled = canceled
			if err := customScriptRunHandle(ctx, run, output); err != nil {
				customCoreLogError(ctx, "follow up on script result", err, "execution_id", run.ExecutionID)
				continue
			}
			customScriptRunMarkHandled(ctx, r.ID)
		}
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// Activity feed
////////////////////////////////////////////////////////////////////////////////

// customOverlayScriptRuns is chained into the activity overlay (see custom_host_names.go).
// Fleet's "ran script" entry for one of our runs has no script name (a built-in script is
// not a saved one) and no user (nobody clicked): it would read " ran a script on PC-7".
// This fills in the name, and shows "Fleet" as the one who ran it. Stored activities are
// not changed.
func customOverlayScriptRuns(ctx context.Context, activities []*activity_api.Activity) {
	if !customCoreReady.Load() {
		return
	}
	type details = map[string]json.RawMessage
	parsed := make(map[int]details)
	var executionIDs []string
	for i, a := range activities {
		if a == nil || a.Type != (fleet.ActivityTypeRanScript{}).ActivityName() || a.Details == nil ||
			!bytes.Contains(*a.Details, []byte(`"script_execution_id"`)) {
			continue
		}
		var fields details
		var executionID string
		if json.Unmarshal(*a.Details, &fields) != nil || json.Unmarshal(fields["script_execution_id"], &executionID) != nil || executionID == "" {
			continue
		}
		parsed[i] = fields
		executionIDs = append(executionIDs, executionID)
	}
	if len(executionIDs) == 0 {
		return
	}
	query, args, err := sqlx.In(`SELECT execution_id, script_name, source FROM custom_script_runs WHERE execution_id IN (?)`, executionIDs)
	if err != nil {
		return
	}
	var runs []struct {
		ExecutionID string `db:"execution_id"`
		ScriptName  string `db:"script_name"`
		Source      string `db:"source"`
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &runs, query, args...); err != nil {
		customCoreLogError(ctx, "overlay script runs on activities", err)
		return
	}
	byExecution := make(map[string]int, len(runs))
	for i, r := range runs {
		byExecution[r.ExecutionID] = i
	}
	for i, fields := range parsed {
		var executionID string
		_ = json.Unmarshal(fields["script_execution_id"], &executionID)
		at, ok := byExecution[executionID]
		if !ok {
			continue
		}
		run, a := runs[at], activities[i]
		if run.Source != customRunByUser {
			a.FleetInitiated = true
		}
		var current string
		if _ = json.Unmarshal(fields["script_name"], &current); current == "" && run.ScriptName != "" {
			if encoded, err := json.Marshal(run.ScriptName); err == nil {
				fields["script_name"] = encoded
				if updated, err := json.Marshal(fields); err == nil {
					raw := json.RawMessage(updated)
					a.Details = &raw
				}
			}
		}
	}
}

////////////////////////////////////////////////////////////////////////////////
// Endpoint: the list of runs (registered by attachCustomRoutes in custom.go)
////////////////////////////////////////////////////////////////////////////////

func attachCustomScriptRunRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/script_runs", customListScriptRunsEndpoint, customListScriptRunsRequest{})
}

type customListScriptRunsRequest struct {
	// PolicyID narrows the list to the runs a failing policy started (the policy's page).
	PolicyID uint `query:"policy_id,optional"`
	// BeforeID reads on from an earlier answer: only runs older than this one.
	BeforeID uint `query:"before_id,optional"`
}

type customListScriptRunsResponse struct {
	Runs []customScriptRun `json:"runs"`
	Err  error             `json:"error,omitempty"`
}

func (r customListScriptRunsResponse) Error() error { return r.Err }

func customListScriptRunsEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customListScriptRunsRequest)
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customListScriptRunsResponse{Err: err}, nil
	}
	where, args := ` WHERE 1 = 1`, []any{}
	if req.PolicyID != 0 {
		where, args = where+` AND policy_id = ?`, append(args, req.PolicyID)
	}
	if req.BeforeID != 0 {
		where, args = where+` AND id < ?`, append(args, req.BeforeID)
	}
	runs := []customScriptRun{}
	err := sqlx.SelectContext(ctx, customCore.db, &runs,
		`SELECT `+customScriptRunColumns+` FROM custom_script_runs`+where+` ORDER BY id DESC LIMIT ?`,
		append(args, customScriptRunsListMax)...)
	if err != nil {
		return customListScriptRunsResponse{Err: ctxerr.Wrap(ctx, err, "select script runs")}, nil
	}
	ids := make([]uint, 0, len(runs))
	seen := make(map[uint]struct{}, len(runs))
	for _, r := range runs {
		if _, ok := seen[r.HostID]; !ok {
			seen[r.HostID] = struct{}{}
			ids = append(ids, r.HostID)
		}
	}
	labels, err := customHostLabels(ctx, ids)
	if err != nil {
		return customListScriptRunsResponse{Err: err}, nil
	}
	for i := range runs {
		if label, ok := labels[runs[i].HostID]; ok {
			runs[i].HostExists, runs[i].HostName = true, label.Name
		}
	}
	return customListScriptRunsResponse{Runs: runs}, nil
}
