package service

// CUSTOM: accounts. A device is asked to report again after a script run by hand. Needs
// MYSQL_TEST=1 and `docker compose up -d mysql_test`.

import (
	"testing"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomScriptAsksForReportMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	pc, other := c.newHost("pc", "windows", true), c.newHost("other", "windows", true)
	script, err := c.ds.NewScript(c.ctx, &fleet.Script{Name: "standard-user.ps1", ScriptContents: "Write-Host hi"})
	require.NoError(t, err)
	refetch := func(h *fleet.Host) int { return c.count(`SELECT refetch_requested FROM hosts WHERE id = ?`, h.ID) }

	for name, exitCode := range map[string]int{"it worked": 0, "it failed, maybe half-way": 1} {
		c.exec(`UPDATE hosts SET refetch_requested = 0`)
		run, err := c.ds.NewHostScriptExecutionRequest(c.ctx, &fleet.HostScriptRequestPayload{
			HostID: pc.ID, ScriptID: &script.ID, ScriptContents: "Write-Host hi", UserID: &c.admin.ID,
		})
		require.NoError(t, err)
		assert.Zero(t, refetch(pc), "not before it ran")
		c.report(pc, run.ExecutionID, "hi", exitCode)
		assert.Equal(t, 1, refetch(pc), name)
		assert.Zero(t, refetch(other))
		assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_script_runs`), "still not one of our runs")
	}
}
