package service

// CUSTOM: core. Shared entry points for all custom features. Fleet's code calls exactly
// these: serve.go calls InitCustom at startup, handler.go calls attachCustomRoutes, and
// orbit.go calls customOnScriptResult when a device reports a script's result.
// A new feature is added here, not with another hook in those files.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync/atomic"
	"time"

	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	common_mysql "github.com/fleetdm/fleet/v4/server/platform/mysql"
	mysql_driver "github.com/go-sql-driver/mysql"
	"github.com/jmoiron/sqlx"
)

// InitCustom starts every custom feature. Called once from `fleet serve`.
func InitCustom(ctx context.Context, ds fleet.Datastore, dbConns *common_mysql.DBConnections, logger *slog.Logger) {
	InitCustomHostNames(ctx, ds, dbConns, logger)
	InitCustomRecoveryKeys(ctx, ds, dbConns, logger)
	InitCustomGroups(ctx, ds, dbConns, logger)
	InitCustomUsedBy(ctx, ds, logger)
	InitCustomHostActions(ctx, ds, logger)
	InitCustomCore(ctx, ds, dbConns, logger)
}

// attachCustomRoutes registers every custom API endpoint.
func attachCustomRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	attachCustomHostNameRoutes(ue)
	attachCustomRecoveryKeyRoutes(ue)
	attachCustomGroupRoutes(ue)
	attachCustomUsedByRoutes(ue)
	attachCustomHostActionRoutes(ue)
	attachCustomNotificationRoutes(ue)
	attachCustomScriptRunRoutes(ue)
	attachCustomAutomationRoutes(ue)
	attachCustomPasswordRoutes(ue)
	attachCustomEraseRoutes(ue)
	attachCustomLockRoutes(ue)
	attachCustomBuiltinPolicyRoutes(ue)
	attachCustomAppCatalogRoutes(ue)
	attachCustomAgentProtectionRoutes(ue)
	attachCustomOnboardingRoutes(ue)
	attachCustomAccountNameRoutes(ue)
	attachCustomAssistRoutes(ue)
}

////////////////////////////////////////////////////////////////////////////////
// Shared by notifications, script runs, the recovery key store and policy
// automation: one set of dependencies, one background loop.
////////////////////////////////////////////////////////////////////////////////

const customCoreLoopEvery = time.Minute

// customCore holds what those features share, captured at startup like customGroups.
var customCore struct {
	db     *sqlx.DB
	ds     fleet.Datastore
	authz  *authz.Authorizer
	logger *slog.Logger
}

// customCoreReady is true once all tables of those features exist. Until then their
// endpoints refuse and nothing runs by itself.
var customCoreReady atomic.Bool

// InitCustomCore is called once at startup by InitCustom, after the features it builds on.
func InitCustomCore(ctx context.Context, ds fleet.Datastore, dbConns *common_mysql.DBConnections, logger *slog.Logger) {
	authorizer, err := authz.NewAuthorizer()
	if err != nil {
		logger.ErrorContext(ctx, "custom core: create authorizer, notifications and automation disabled", "err", err)
		return
	}
	customCore.db = dbConns.Primary
	customCore.ds = ds
	customCore.authz = authorizer
	customCore.logger = logger

	activity_api.CustomActivityOverlay = customActivityOverlay
	InitCustomAppCatalog(ctx)
	InitCustomAssist(ctx)

	if err := customCoreEnsureTables(ctx); err != nil {
		logger.ErrorContext(ctx, "custom core: create tables", "err", err)
	} else {
		customCoreReady.Store(true)
	}
	go customCoreLoop(ctx)
}

func customCoreEnsureTables(ctx context.Context) error {
	stmts := []string{`
CREATE TABLE IF NOT EXISTS custom_settings (
  name       VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  value      VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}
	stmts = append(stmts, customNotificationTables...)
	stmts = append(stmts, customScriptRunTables...)
	stmts = append(stmts, customRecoveryKeyStoreTables...)
	stmts = append(stmts, customAutomationTables...)
	stmts = append(stmts, customPasswordTables...)
	stmts = append(stmts, customEraseTables...)
	stmts = append(stmts, customLockTables...)
	stmts = append(stmts, customBuiltinPolicyTables...)
	stmts = append(stmts, customAppCatalogTables...)
	stmts = append(stmts, customAppVersionTables...)
	stmts = append(stmts, customAgentProtectionTables...)
	stmts = append(stmts, customCanceledRunTables...)
	stmts = append(stmts, customOnboardingTables...)
	stmts = append(stmts, customAccountRenameTables...)
	stmts = append(stmts, customAssistTables...)
	for _, stmt := range stmts {
		if _, err := customCore.db.ExecContext(ctx, stmt); err != nil {
			return ctxerr.Wrap(ctx, err, "create custom core tables")
		}
	}
	if err := customCoreEnsureColumns(ctx, slices.Concat(customScriptRunAddedColumns, customPasswordColumns, customNotificationColumns, customAppAddedColumns, customAgentProtectionColumns)); err != nil {
		return err
	}
	return customOnboardingSetUp(ctx)
}

// customColumn is a column that was added to one of our tables after the table first
// went out to a server.
type customColumn struct {
	Table, Name, Definition string
}

// customCoreEnsureColumns adds the columns an existing table does not have yet. Our tables
// are not in Fleet's migrations, and CREATE TABLE IF NOT EXISTS leaves an existing table
// alone. Table, name and definition are constants of ours, never input.
func customCoreEnsureColumns(ctx context.Context, columns []customColumn) error {
	for _, c := range columns {
		var exists bool
		if err := sqlx.GetContext(ctx, customCore.db, &exists, `
SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?)`,
			c.Table, c.Name); err != nil {
			return ctxerr.Wrap(ctx, err, "look for column "+c.Table+"."+c.Name)
		}
		if exists {
			continue
		}
		_, err := customCore.db.ExecContext(ctx, "ALTER TABLE `"+c.Table+"` ADD COLUMN `"+c.Name+"` "+c.Definition)
		var mysqlErr *mysql_driver.MySQLError
		if errors.As(err, &mysqlErr) && mysqlErr.Number == 1060 {
			continue // "duplicate column": another server added it at the same moment
		}
		if err != nil {
			return ctxerr.Wrap(ctx, err, "add column "+c.Table+"."+c.Name)
		}
	}
	return nil
}

// customCoreLoop is the one background job of these features: once the tables exist it
// does the one-time work, then a pass every minute.
func customCoreLoop(ctx context.Context) {
	started := false
	startup := func() {
		if !customCoreReady.Load() {
			if err := customCoreEnsureTables(ctx); err != nil {
				customCoreLogError(ctx, "create tables", err)
				return
			}
			customCoreReady.Store(true)
		}
		// Not in InitCustomCore: it reads through Fleet's script results, which must not
		// hold up the server's start. Tried again at the next pass if it fails.
		if err := customCoreStep(ctx, customRecoveryKeysImport); err != nil {
			customCoreLogError(ctx, "import recovery keys from earlier script results", err)
			return
		}
		started = true
	}
	startup()
	ticker := time.NewTicker(customCoreLoopEvery)
	defer ticker.Stop()
	for tick := 1; ; tick++ {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !started {
			if startup(); !customCoreReady.Load() {
				continue
			}
		}
		customCoreTick(ctx, tick)
	}
}

// customCoreLockName is a MySQL lock held for the length of a pass, so that two Fleet
// servers on one database (a second container, a restart that overlaps) never both act
// on the same failing device.
const customCoreLockName = "custom_core_tick"

// customCoreTick is one pass. Every step is independent: a step that fails or panics is
// logged and the others still run.
func customCoreTick(ctx context.Context, tick int) {
	conn, err := customCore.db.Conn(ctx)
	if err != nil {
		customCoreLogError(ctx, "get a connection for the pass", err)
		return
	}
	defer conn.Close()
	var got sql.NullInt64
	if err := conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, 0)`, customCoreLockName).Scan(&got); err != nil || got.Int64 != 1 {
		return // another server is doing this pass
	}
	defer func() {
		// The lock belongs to the connection: release it even if ctx is already done.
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT RELEASE_LOCK(?)`, customCoreLockName)
	}()

	step := func(name string, fn func(context.Context) error) {
		if err := customCoreStep(ctx, fn); err != nil {
			customCoreLogError(ctx, name, err)
		}
	}
	step("check script runs that never reported", customScriptRunsCatchUp)
	step("refresh recovery key owners", customRecoveryKeysRefreshOwners)
	step("notify about new devices", customNotifyNewDevices)
	step("policy automation", customAutomationRun)
	step("onboarding", customOnboardingSweep)
	step("tidy up after password changes", customPasswordsSweep)
	step("what became of erased devices", customErasesSweep)
	step("locked devices", customLocksSweep)
	step("built-in policies as written", customBuiltinPoliciesSweep)
	step("app installs nobody answered", customAppInstallsSweep)
	step("app versions", customAppVersionsSweep)
	step("agent protection", customAgentProtectionSweep)
	step("remote assist sessions nobody closed", customAssistSweep)
	if tick%customNoAnswerEveryTicks == 0 {
		step("checks that are not answering", customAutomationNoAnswer)
	}
}

// customCoreStep runs fn and turns a panic into an error: a bug in one of our steps must
// not take the Fleet server down with it.
func customCoreStep(ctx context.Context, fn func(context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return fn(ctx)
}

// customActivityOverlay is what the activity list endpoints pass their result through
// (see server/activity/api/custom_overlay.go): current host names, our script runs, who
// had asked for the canceled ones, and what became of remote assist sessions.
func customActivityOverlay(ctx context.Context, activities []*activity_api.Activity) {
	customOverlayActivityNames(ctx, activities)
	customOverlayScriptRuns(ctx, activities)
	customOverlayCanceledRuns(ctx, activities)
	customOverlayAssist(ctx, activities)
}

// customCoreAuthorize is the first check of every endpoint of these features. It also
// makes sure they are running before anything touches the tables.
func customCoreAuthorize(ctx context.Context, object any, action string) error {
	if customCore.authz == nil || customCore.db == nil || customCore.ds == nil || !customCoreReady.Load() {
		return ctxerr.New(ctx, "custom notifications and automation are not initialized")
	}
	return customCore.authz.Authorize(ctx, object, action)
}

func customCoreLogError(ctx context.Context, msg string, err error, keyvals ...any) {
	if logger := customCore.logger; logger != nil {
		logger.ErrorContext(ctx, "custom core: "+msg, append(keyvals, "err", err)...)
	}
}

func customCoreLogInfo(ctx context.Context, msg string, keyvals ...any) {
	if logger := customCore.logger; logger != nil {
		logger.InfoContext(ctx, "custom core: "+msg, keyvals...)
	}
}

// customSetting returns a value from custom_settings, or "" if it was never set.
func customSetting(ctx context.Context, name string) (string, error) {
	var value string
	err := sqlx.GetContext(ctx, customCore.db, &value, `SELECT value FROM custom_settings WHERE name = ?`, name)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil
	case err != nil:
		return "", ctxerr.Wrap(ctx, err, "select custom setting")
	}
	return value, nil
}

func customSetSetting(ctx context.Context, name, value string) error {
	_, err := customCore.db.ExecContext(ctx,
		`INSERT INTO custom_settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)`, name, value)
	return ctxerr.Wrap(ctx, err, "save custom setting")
}

// customHostLabel is how our lists name a device: by the display name IT gave it.
type customHostLabel struct {
	ID            uint   `db:"id"`
	Name          string `db:"-"`
	Hostname      string `db:"hostname"`
	ComputerName  string `db:"computer_name"`
	HardwareModel string `db:"hardware_model"`
	Serial        string `db:"hardware_serial"`
	UUID          string `db:"uuid"`
	Platform      string `db:"platform"`
	CustomName    string `db:"custom_name"`
}

// customHostLabels returns the hosts among ids that still exist in Fleet.
func customHostLabels(ctx context.Context, ids []uint) (map[uint]customHostLabel, error) {
	labels := make(map[uint]customHostLabel, len(ids))
	if len(ids) == 0 {
		return labels, nil
	}
	customName, join := `''`, ``
	if fleet.CustomHostNamesReady.Load() {
		customName, join = `COALESCE(chn.name, '')`, ` LEFT JOIN custom_host_names chn ON chn.host_id = h.id`
	}
	query, args, err := sqlx.In(`
SELECT h.id, h.hostname, h.computer_name, h.hardware_model, h.hardware_serial, h.uuid, h.platform, `+customName+` AS custom_name
FROM hosts h`+join+` WHERE h.id IN (?)`, ids)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "build host label query")
	}
	var rows []customHostLabel
	if err := sqlx.SelectContext(ctx, customCore.db, &rows, query, args...); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select host labels")
	}
	for _, r := range rows {
		if r.Name = r.CustomName; r.Name == "" {
			r.Name = fleet.HostDisplayName(r.ComputerName, r.Hostname, r.HardwareModel, r.Serial)
		}
		labels[r.ID] = r
	}
	return labels, nil
}

func customHostLabelOf(ctx context.Context, id uint) (customHostLabel, bool) {
	labels, err := customHostLabels(ctx, []uint{id})
	if err != nil {
		customCoreLogError(ctx, "look up host name", err, "host_id", id)
		return customHostLabel{}, false
	}
	label, ok := labels[id]
	return label, ok
}

// customOnScriptResult is hooked into Fleet's handling of a script result reported by a
// device (SaveHostScriptResult in orbit.go). It only hands the result over: the work is
// done in the background, so the device's request and Fleet's own follow-up are never
// held up by ours, and can never fail because of ours. If the server stops before the
// work is done, the next pass of the loop picks the run up (customScriptRunsCatchUp).
func customOnScriptResult(ctx context.Context, result *fleet.HostScriptResult) {
	if result == nil || result.ExitCode == nil || !customCoreReady.Load() {
		return
	}
	hostID, executionID, exitCode, output := result.HostID, result.ExecutionID, *result.ExitCode, result.Output
	// An answer to a run that was canceled in Fleet: the device ran it all the same.
	canceled := result.Canceled
	// The device may hang up as soon as it has its answer; what follows must still finish.
	ctx = context.WithoutCancel(ctx)
	run := func() {
		ctx, cancel := context.WithTimeout(ctx, customScriptResultTimeout)
		defer cancel()
		err := customCoreStep(ctx, func(ctx context.Context) error {
			customScriptRunFinished(ctx, hostID, executionID, exitCode, output, canceled)
			return nil
		})
		if err != nil {
			customCoreLogError(ctx, "handle script result", err, "execution_id", executionID)
		}
	}
	if customScriptResultsInline {
		run()
		return
	}
	go run()
}

const customScriptResultTimeout = 30 * time.Second

// customOnScriptFetch is hooked into Fleet's hand-over of a script to a device
// (GetHostScript in orbit.go), right after the script was looked up: it gets what Fleet
// found and returns what Fleet goes on with. Fleet keeps no record of a device fetching a
// script; for an erase that is exactly what has to be known (see custom_erase.go), and a
// withdrawn erase must not be handed over. The same goes for a lock (custom_lock.go).
// Asking for a new password is only noted (custom_new_password.go). Every other script passes through untouched, without a database call. An erase or a
// lock is not handed out at all while our own code is not running (the device asks
// again): nothing could record the fetch.
func customOnScriptFetch(ctx context.Context, hostID uint, script *fleet.HostScriptResult, err error) (*fleet.HostScriptResult, error) {
	if err != nil || script == nil || script.HostID != hostID {
		return script, err
	}
	nonce, erase := customEraseRequestID(script.ScriptContents)
	lock := false
	if !erase {
		if nonce, lock = customLockRequestID(script.ScriptContents); !lock {
			customNewPasswordOnScriptFetch(ctx, script)
			return script, nil
		}
	}
	if script.ExitCode != nil {
		// Fleet hands a script out again after its result is in. Not an erase or a lock:
		// it is for one run, and that run was answered.
		if lock {
			return nil, customEraseNotHandedOut(ctx, "this lock was answered already")
		}
		return nil, customEraseNotHandedOut(ctx, "this erase was answered already")
	}
	if !customCoreReady.Load() || customCore.db == nil || customCore.ds == nil {
		if lock {
			return nil, ctxerr.New(ctx, "locks are not handed out while Fleet's custom features are not running")
		}
		return nil, ctxerr.New(ctx, "erases are not handed out while Fleet's custom features are not running")
	}
	onFetch := customEraseOnScriptFetch
	if lock {
		onFetch = customLockOnScriptFetch
	}
	if err := onFetch(ctx, hostID, script.ExecutionID, nonce); err != nil {
		return nil, err
	}
	return script, nil
}

// customScriptResultsInline makes customOnScriptResult do its work before returning.
// Only tests set it, to see the effect of a result right away.
var customScriptResultsInline bool
