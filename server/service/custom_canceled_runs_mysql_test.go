package service

// CUSTOM: logs. Who had asked for a run that is canceled. Needs MYSQL_TEST=1 and
// `docker compose up -d mysql_test`.

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/acl/activityacl"
	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	activity_bootstrap "github.com/fleetdm/fleet/v4/server/activity/bootstrap"
	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/datastore/mysql/mysqltest"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// customCancelService cancels as Fleet's service does: through its datastore, then an entry
// in the feed that is linked to the device.
type customCancelService struct {
	fleet.Service
	c     *customCoreTest
	user  *fleet.User
	quiet bool // writes no entry, as Fleet does for some runs of its own
}

func (s customCancelService) CancelHostUpcomingActivity(ctx context.Context, hostID uint, executionID string) error {
	details, err := s.c.ds.CancelHostUpcomingActivity(ctx, hostID, executionID)
	if err != nil || s.quiet {
		return err
	}
	raw, err := json.Marshal(details)
	require.NoError(s.c.t, err)
	s.c.exec(`INSERT INTO activity_past (user_id, user_name, user_email, activity_type, details) VALUES (?, ?, ?, ?, ?)`,
		s.user.ID, s.user.Name, s.user.Email, details.ActivityName(), raw)
	s.c.exec(`INSERT INTO activity_host_past (host_id, activity_id) SELECT ?, MAX(id) FROM activity_past`, hostID)
	return nil
}

func TestCustomCanceledRunsMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	pc := c.newHost("pc-1", "windows", true)
	other := test.NewUser(t, c.ds, "Olga", "olga@example.com", true)
	svc := customCancelService{c: c, user: other}
	script, err := c.ds.NewScript(c.ctx, &fleet.Script{Name: "clean.ps1", ScriptContents: "Write-Host hi"})
	require.NoError(t, err)

	// newest is what the feed's reader gets about the newest entry.
	newest := func() (name string, started map[string]any) {
		var a activity_api.Activity
		require.NoError(t, c.db.GetContext(c.ctx, &a, `SELECT id, activity_type, details FROM activity_past ORDER BY id DESC LIMIT 1`))
		customActivityOverlay(c.ctx, []*activity_api.Activity{nil, &a})
		var details struct {
			HostID     uint           `json:"host_id"`
			ScriptName string         `json:"script_name"`
			Started    map[string]any `json:"started"`
		}
		require.NoError(t, json.Unmarshal(*a.Details, &details))
		assert.Equal(t, pc.ID, details.HostID, "the rest of the entry stays")
		return details.ScriptName, details.Started
	}
	ask := func(userID *uint) string {
		run, err := c.ds.NewHostScriptExecutionRequest(c.ctx, &fleet.HostScriptRequestPayload{
			HostID: pc.ID, ScriptID: &script.ID, ScriptContents: "Write-Host hi", UserID: userID,
		})
		require.NoError(t, err)
		return run.ExecutionID
	}
	cancel := func(executionID string) {
		require.NoError(t, customCancelHostActivity(c.as(other), svc, pc.ID, executionID))
	}

	// Two runs of the same script: one the device could have by now, one behind it.
	first, second := ask(&c.admin.ID), ask(&c.admin.ID)
	before := time.Now()
	cancel(second)
	name, started := newest()
	assert.Equal(t, "clean.ps1", name)
	assert.Equal(t, second, started["execution_id"])
	assert.Equal(t, "Admin", started["name"], "who asked, not who canceled")
	assert.Equal(t, c.admin.Email, started["email"])
	assert.Equal(t, false, started["by_fleet"])
	assert.Equal(t, false, started["logged"])
	at, err := time.Parse(time.RFC3339, started["at"].(string))
	require.NoError(t, err)
	assert.WithinDuration(t, before, at, time.Minute)
	cancel(first)
	_, started = newest()
	assert.Equal(t, first, started["execution_id"])

	// A run on several devices: the feed says who asked for it already.
	batch, err := c.ds.BatchExecuteScript(c.ctx, &c.admin.ID, script.ID, []uint{pc.ID})
	require.NoError(t, err)
	var inBatch string
	require.NoError(t, c.db.GetContext(c.ctx, &inBatch, `SELECT host_execution_id FROM batch_activity_host_results WHERE batch_execution_id = ?`, batch))
	cancel(inBatch)
	_, started = newest()
	assert.Equal(t, "Admin", started["name"])
	assert.Equal(t, true, started["logged"])

	// Our own runs: a button, a failing policy, the person at the device.
	ours := func(source, email, policy string) (string, map[string]any) {
		run := ask(&c.admin.ID)
		c.exec(`INSERT INTO custom_script_runs (host_id, script, script_name, source, policy_name, user_email, execution_id) VALUES (?, 'builtin:x', 'Restart', ?, ?, ?, ?)`,
			pc.ID, source, policy, email, run)
		c.exec(`UPDATE script_upcoming_activities sua JOIN upcoming_activities ua ON ua.id = sua.upcoming_activity_id SET sua.script_id = NULL WHERE ua.execution_id = ?`, run)
		cancel(run)
		return newest()
	}
	name, started = ours(customRunByUser, c.admin.Email, "")
	assert.Equal(t, "Restart", name, "Fleet does not know a built-in script's name")
	assert.Equal(t, []any{"Admin", false, true}, []any{started["name"], started["by_fleet"], started["logged"]})
	_, started = ours(customRunByPolicy, "", "Disk is encrypted")
	assert.Equal(t, []any{"", true, false, "Disk is encrypted"}, []any{started["name"], started["by_fleet"], started["logged"], started["policy_name"]})
	_, started = ours(customRunByDevice, "rita@example.com", "")
	assert.Equal(t, []any{"", "rita@example.com", false, false}, []any{started["name"], started["email"], started["by_fleet"], started["logged"]})

	// A cancel Fleet writes nothing about must not be tied to an older entry.
	kept := c.count(`SELECT COUNT(*) FROM custom_canceled_runs`)
	assert.Equal(t, 6, kept)
	require.NoError(t, customCancelHostActivity(c.as(other), customCancelService{c: c, user: other, quiet: true}, pc.ID, ask(&c.admin.ID)))
	assert.Equal(t, kept, c.count(`SELECT COUNT(*) FROM custom_canceled_runs`))

	// Fleet's own answer comes through, and an entry from before we kept this stays as it is.
	require.True(t, fleet.IsNotFound(customCancelHostActivity(c.as(other), svc, pc.ID, "no-such-run")))
	require.NoError(t, svc.CancelHostUpcomingActivity(c.ctx, pc.ID, ask(&c.admin.ID)))
	name, started = newest()
	assert.Equal(t, "clean.ps1", name)
	assert.Nil(t, started)

	// Somebody else's cancel of a run of the same name, at the same moment, is not taken for this one.
	run := ask(&c.admin.ID)
	require.NoError(t, customCancelHostActivity(c.as(c.admin), svc, pc.ID, run))
	_, started = newest()
	assert.Nil(t, started)

	// Fleet's clean-up of old entries takes our notes about them along.
	c.exec(`DELETE FROM activity_past WHERE id = (SELECT MIN(activity_id) FROM custom_canceled_runs)`)
	cancel(ask(&c.admin.ID))
	assert.Equal(t, kept, c.count(`SELECT COUNT(*) FROM custom_canceled_runs`), "one gone, one new")

	// Without our tables the cancel still works.
	run = ask(&c.admin.ID)
	customCoreReady.Store(false)
	cancel(run)
	customCoreReady.Store(true)
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM upcoming_activities`))
	assert.Equal(t, kept, c.count(`SELECT COUNT(*) FROM custom_canceled_runs`))
}

func TestCustomCanceledRunsHookPresent(t *testing.T) {
	src, err := os.ReadFile("activities.go")
	require.NoError(t, err)
	assert.Contains(t, string(src), "	err := customCancelHostActivity(ctx, svc, req.HostID, req.ActivityID) // CUSTOM: logs\n")
}

// The same through Fleet's own cancel and activity services: fails if an update of Fleet
// writes its entry, or links it to the device, in another way. No Redis and no web server on
// purpose: Fleet's test server connects to 127.0.0.1:6379, which is the lab's Redis on the
// PC these tests run on.
func TestCustomCanceledRunsThroughFleetMySQL(t *testing.T) {
	ds, dbConns := mysqltest.CreateNamedMySQLDSWithConns(t, t.Name())
	c := newCustomCoreTestOn(t, ds, dbConns)
	svc, ctx := newTestService(t, ds, nil, nil)
	legacy, err := authz.NewAuthorizer()
	require.NoError(t, err)
	activities, _ := activity_bootstrap.New(dbConns, authz.NewAuthorizerAdapter(legacy), activityacl.NewFleetServiceAdapter(svc, ds), customTestLogger())
	svc.SetActivityService(activities)
	other := test.NewUser(t, ds, "Olga", "olga@example.com", true)
	ctx = viewer.NewContext(ctx, viewer.Viewer{User: other})

	pc := c.newHost("pc-1", "windows", true)
	script, err := ds.NewScript(c.ctx, &fleet.Script{Name: "clean.ps1", ScriptContents: "Write-Host hi"})
	require.NoError(t, err)
	run, err := ds.NewHostScriptExecutionRequest(c.ctx, &fleet.HostScriptRequestPayload{
		HostID: pc.ID, ScriptID: &script.ID, ScriptContents: "Write-Host hi", UserID: &c.admin.ID,
	})
	require.NoError(t, err)
	res, err := cancelHostUpcomingActivityEndpoint(ctx, &cancelHostUpcomingActivityRequest{HostID: pc.ID, ActivityID: run.ExecutionID}, svc)
	require.NoError(t, err)
	require.NoError(t, res.Error())

	list, _, err := activities.ListHostPastActivities(ctx, pc.ID, activity_api.ListOptions{PerPage: 10})
	require.NoError(t, err)
	require.Len(t, list, 1)
	customActivityOverlay(ctx, list)
	assert.Equal(t, "canceled_run_script", list[0].Type)
	require.NotNil(t, list[0].ActorEmail)
	assert.Equal(t, other.Email, *list[0].ActorEmail, "who canceled")
	var details struct {
		Started *customCanceledRun `json:"started"`
	}
	require.NoError(t, json.Unmarshal(*list[0].Details, &details))
	require.NotNil(t, details.Started)
	assert.Equal(t, c.admin.Email, details.Started.Email, "who had asked for it")
	assert.Equal(t, run.ExecutionID, details.Started.ExecutionID)
}
