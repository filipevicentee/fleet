package service

// CUSTOM: core. Shared set-up for the MySQL tests of notifications, script runs, the
// recovery key store and policy automation. These tests swap package-level state, so they
// must not call t.Parallel().

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/datastore/mysql/mysqltest"
	"github.com/fleetdm/fleet/v4/server/fleet"
	common_mysql "github.com/fleetdm/fleet/v4/server/platform/mysql"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"
)

// customCoreTest is one test's Fleet: a real database with our tables, and helpers that
// play the part of devices.
type customCoreTest struct {
	t   *testing.T
	ctx context.Context
	ds  fleet.Datastore
	db  *sqlx.DB
	key *customEscrowKey
	// admin is a user that exists in the database: Fleet records who queued a script.
	admin *fleet.User
}

// newCustomCoreTest does what InitCustomCore does, without the background loop: each test
// calls the loop's steps itself.
func newCustomCoreTest(t *testing.T) *customCoreTest {
	t.Helper()
	ds, dbConns := mysqltest.CreateNamedMySQLDSWithConns(t, t.Name())
	return newCustomCoreTestOn(t, ds, dbConns)
}

func newCustomCoreTestOn(t *testing.T, ds fleet.Datastore, dbConns *common_mysql.DBConnections) *customCoreTest {
	t.Helper()
	ctx := t.Context()
	oldCore, oldReady, oldKeys, oldOverlay := customCore, customCoreReady.Load(), customRecoveryKeys, activity_api.CustomActivityOverlay
	oldInline := customScriptResultsInline
	t.Cleanup(func() {
		customCore, customRecoveryKeys, activity_api.CustomActivityOverlay = oldCore, oldKeys, oldOverlay
		customCoreReady.Store(oldReady)
		customScriptResultsInline = oldInline
	})
	// A script result is followed up before the hook returns, so a test sees its effect at once.
	customScriptResultsInline = true
	az, err := authz.NewAuthorizer()
	require.NoError(t, err)
	customCore.db, customCore.ds, customCore.authz, customCore.logger = dbConns.Primary, ds, az, slog.New(slog.DiscardHandler)
	require.NoError(t, customCoreEnsureTables(ctx))
	require.NoError(t, customCoreEnsureTables(ctx), "creating the tables again must be a no-op")
	customCoreReady.Store(true)
	// The tests' devices are in use: those in onboarding are their own tests' matter.
	_, err = customCore.db.ExecContext(ctx, `UPDATE custom_settings SET value = '4294967295' WHERE name = ?`, customOnboardingAfter)
	require.NoError(t, err)

	key := newCustomTestEscrowKey(t)
	customRecoveryKeys.key = key
	return &customCoreTest{
		t: t, ctx: ctx, ds: ds, db: dbConns.Primary, key: key,
		admin: test.NewUser(t, ds, "Admin", "admin@example.com", true),
	}
}

func (c *customCoreTest) as(u *fleet.User) context.Context {
	return viewer.NewContext(c.ctx, viewer.Viewer{User: u})
}

// newHost adds a device that is online and has just reported. With an agent it can run scripts.
func (c *customCoreTest) newHost(name, platform string, withAgent bool) *fleet.Host {
	c.t.Helper()
	h, err := c.ds.NewHost(c.ctx, &fleet.Host{
		DetailUpdatedAt: time.Now(), LabelUpdatedAt: time.Now(), PolicyUpdatedAt: time.Now(), SeenTime: time.Now(),
		OsqueryHostID: new(name), NodeKey: new(name), UUID: uuid.New().String(), Hostname: name,
		HardwareSerial: "SN-" + strings.ToUpper(name), Platform: platform,
	})
	require.NoError(c.t, err)
	if withAgent {
		test.SetOrbitEnrollment(c.t, h, c.ds)
	}
	c.online(h, true)
	return h
}

// host reads the device's record afresh.
func (c *customCoreTest) host(h *fleet.Host) *fleet.Host {
	c.t.Helper()
	fresh, err := c.ds.Host(c.ctx, h.ID)
	require.NoError(c.t, err)
	return fresh
}

// enrollOsquery plays osquery enrolling on the device's hardware, through Fleet's own
// enrolment: Fleet takes it for the record it has of that hardware. Our enrolment hook is
// called as Fleet's service calls it.
func (c *customCoreTest) enrollOsquery(h *fleet.Host) {
	c.t.Helper()
	enrolled, err := c.ds.EnrollOsquery(c.ctx,
		fleet.WithEnrollOsqueryHostID(*h.OsqueryHostID), fleet.WithEnrollOsqueryHardwareUUID(h.UUID),
		fleet.WithEnrollOsqueryHardwareSerial(h.HardwareSerial), fleet.WithEnrollOsqueryNodeKey(uuid.New().String()))
	require.NoError(c.t, err)
	require.Equal(c.t, h.ID, enrolled.ID, "the same record as before")
	customGroupsOnEnroll(c.ctx, h.ID, "some-secret")
}

// enrollAfresh plays a device whose agent was installed anew (after Windows was set up
// again, say): the agent enrolls with a key of its own, then osquery does.
func (c *customCoreTest) enrollAfresh(h *fleet.Host) {
	c.t.Helper()
	test.SetOrbitEnrollment(c.t, h, c.ds)
	customGroupsOnEnroll(c.ctx, h.ID, "some-secret")
	c.enrollOsquery(h)
}

// online makes the device count as online or offline by Fleet's own rule (last seen).
func (c *customCoreTest) online(h *fleet.Host, online bool) {
	c.t.Helper()
	seen := time.Now()
	if !online {
		seen = seen.Add(-24 * time.Hour)
	}
	c.exec(`INSERT INTO host_seen_times (host_id, seen_time) VALUES (?, ?) ON DUPLICATE KEY UPDATE seen_time = VALUES(seen_time)`, h.ID, seen)
}

func (c *customCoreTest) exec(stmt string, args ...any) {
	c.t.Helper()
	_, err := c.db.ExecContext(c.ctx, stmt, args...)
	require.NoError(c.t, err)
}

func (c *customCoreTest) count(query string, args ...any) int {
	c.t.Helper()
	var n int
	require.NoError(c.t, c.db.GetContext(c.ctx, &n, query, args...))
	return n
}

// pending returns the scripts waiting to run on the device, oldest first.
func (c *customCoreTest) pending(h *fleet.Host) []*fleet.HostScriptResult {
	c.t.Helper()
	list, err := c.ds.ListPendingHostScriptExecutions(c.ctx, h.ID, false)
	require.NoError(c.t, err)
	out := make([]*fleet.HostScriptResult, 0, len(list))
	for _, p := range list {
		full, err := c.ds.GetHostScriptExecutionResult(c.ctx, p.ExecutionID)
		require.NoError(c.t, err)
		out = append(out, full)
	}
	return out
}

// onePending returns the only script waiting on the device.
func (c *customCoreTest) onePending(h *fleet.Host) *fleet.HostScriptResult {
	c.t.Helper()
	list := c.pending(h)
	require.Len(c.t, list, 1, "scripts waiting on %s", h.Hostname)
	return list[0]
}

// report plays the device reporting a script's result: Fleet saves it, then our hook is
// called with what Fleet saved, as in SaveHostScriptResult.
func (c *customCoreTest) report(h *fleet.Host, executionID, output string, exitCode int) {
	c.t.Helper()
	saved := c.save(h, executionID, output, exitCode)
	customOnScriptResult(c.ctx, saved)
}

// save stores a script result in Fleet without telling us (what a restart at the wrong
// moment would look like).
func (c *customCoreTest) save(h *fleet.Host, executionID, output string, exitCode int) *fleet.HostScriptResult {
	c.t.Helper()
	saved, _, err := c.ds.SetHostScriptExecutionResult(c.ctx,
		&fleet.HostScriptResultPayload{HostID: h.ID, ExecutionID: executionID, Output: output, ExitCode: exitCode}, nil)
	require.NoError(c.t, err)
	require.NotNil(c.t, saved)
	return saved
}

// notifications returns the entries of one kind, newest first, as "host|policy|detail".
func (c *customCoreTest) notifications(kind string, openOnly bool) []string {
	c.t.Helper()
	var rows []struct {
		HostName   string `db:"host_name"`
		PolicyName string `db:"policy_name"`
		Detail     string `db:"detail"`
	}
	query := `SELECT host_name, policy_name, detail FROM custom_notifications WHERE type = ?`
	if openOnly {
		query += ` AND open_key IS NOT NULL`
	}
	require.NoError(c.t, c.db.SelectContext(c.ctx, &rows, query+` ORDER BY id DESC`, kind))
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.HostName+"|"+r.PolicyName+"|"+r.Detail)
	}
	return out
}

func (c *customCoreTest) openCount() int {
	return c.count(`SELECT COUNT(*) FROM custom_notifications WHERE open_key IS NOT NULL`)
}

func customTestLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

var customTestNonceRE = regexp.MustCompile(`(?m)^\$Nonce = '([0-9a-f]{32})'$`)

// customTestNonce returns the one-time value our server put into an escrow script.
func customTestNonce(t *testing.T, script string) string {
	t.Helper()
	m := customTestNonceRE.FindStringSubmatch(script)
	require.NotNil(t, m, "the escrow script carries a one-time value")
	return m[1]
}

// sendKey plays the device answering the escrow script that is waiting on it: it sends
// the given key, made in that run.
func (c *customCoreTest) sendKey(h *fleet.Host, keyID, password string) {
	c.t.Helper()
	run := c.onePending(h)
	c.report(h, run.ExecutionID, customTestEscrowOutputFor(c.t, c.key, keyID, keyID, password, customTestNonce(c.t, run.ScriptContents)), 0)
}
