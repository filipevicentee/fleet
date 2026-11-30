package service

// CUSTOM: hostactions. Restart and Shut down through Fleet's own RunHostScript against a
// real MySQL: the right script is queued for the host's platform, and Fleet's own refusals
// still apply. Needs MYSQL_TEST=1 and `docker compose up -d mysql_test`; not Redis.

import (
	"context"
	"database/sql"
	"log/slog"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/datastore/mysql/mysqltest"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomHostActionsMySQL(t *testing.T) {
	ds := mysqltest.CreateMySQLDS(t)
	svc, ctx := newTestService(t, ds, nil, nil)
	old := customHostActions
	t.Cleanup(func() { customHostActions = old })
	InitCustomHostActions(ctx, ds, slog.New(slog.DiscardHandler))

	// A real user: Fleet records who asked for each script run.
	admin := viewer.NewContext(ctx, viewer.Viewer{User: test.NewUser(t, ds, "Admin", "admin@example.com", true)})
	newHost := func(name, platform string, withAgent bool) *fleet.Host {
		h, err := ds.NewHost(ctx, &fleet.Host{
			DetailUpdatedAt: time.Now(), LabelUpdatedAt: time.Now(), PolicyUpdatedAt: time.Now(), SeenTime: time.Now(),
			OsqueryHostID: new(name), NodeKey: new(name), UUID: uuid.New().String(), Hostname: name, Platform: platform,
		})
		require.NoError(t, err)
		if withAgent {
			// Fleet's own test helper: the agent is enrolled and reports that it may run scripts.
			test.SetOrbitEnrollment(t, h, ds)
		}
		return h
	}
	run := func(c context.Context, h *fleet.Host, action string) customHostActionResponse {
		resp, err := customRunHostActionEndpoint(c, &customHostActionRequest{ID: h.ID, Action: action}, svc)
		require.NoError(t, err)
		return resp.(customHostActionResponse)
	}
	queued := func(h *fleet.Host) []string {
		pending, err := ds.ListPendingHostScriptExecutions(ctx, h.ID, false)
		require.NoError(t, err)
		var scripts []string
		for _, p := range pending {
			result, err := ds.GetHostScriptExecutionResult(ctx, p.ExecutionID)
			require.NoError(t, err)
			scripts = append(scripts, result.ScriptContents)
		}
		return scripts
	}

	pc, mac := newHost("pc", "windows", true), newHost("mac", "darwin", true)

	// Each platform gets its own script, queued like any script run from Fleet's UI.
	resp := run(admin, pc, "restart")
	require.NoError(t, resp.Err)
	assert.NotEmpty(t, resp.ExecutionID)
	assert.Equal(t, []string{customHostActionScripts["restart"]["windows"]}, queued(pc))
	assert.Empty(t, queued(mac), "nothing is queued for another host")

	require.NoError(t, run(admin, mac, "shutdown").Err)
	assert.Equal(t, []string{customHostActionScripts["shutdown"]["darwin"]}, queued(mac))

	// A second request is simply queued behind the first.
	require.NoError(t, run(admin, pc, "shutdown").Err)
	assert.Len(t, queued(pc), 2)

	// Fleet's own refusals come through unchanged.
	require.ErrorContains(t, run(admin, newHost("plain-osquery", "windows", false), "restart").Err, fleet.RunScriptDisabledErrMsg)

	noScripts := newHost("no-scripts", "windows", true)
	require.NoError(t, ds.SetOrUpdateHostOrbitInfo(ctx, noScripts.ID, "1.61.0", sql.NullString{}, sql.NullBool{Bool: false, Valid: true}))
	require.ErrorContains(t, run(admin, noScripts, "restart").Err, fleet.RunScriptsOrbitDisabledErrMsg)
	assert.Empty(t, queued(noScripts))

	cfg, err := ds.AppConfig(ctx)
	require.NoError(t, err)
	cfg.ServerSettings.ScriptsDisabled = true
	require.NoError(t, ds.SaveAppConfig(ctx, cfg))
	require.ErrorContains(t, run(admin, mac, "restart").Err, fleet.RunScriptScriptsDisabledGloballyErrMsg)
	assert.Len(t, queued(mac), 1)
}
