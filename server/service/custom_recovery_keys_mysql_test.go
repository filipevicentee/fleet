package service

// CUSTOM: recoverykeys. Checks the SQL against a real MySQL with Fleet's schema: reading
// escrow outputs from host_script_results and writing the view log. Needs MYSQL_TEST=1
// and `docker compose up -d mysql_test`; it does not need Redis.

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/datastore/mysql/mysqltest"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomRecoveryKeysMySQL(t *testing.T) {
	ds, dbConns := mysqltest.CreateNamedMySQLDSWithConns(t, t.Name())
	ctx := t.Context()

	old, oldReady := customRecoveryKeys, customRecoveryKeyViewsReady.Load()
	t.Cleanup(func() {
		customRecoveryKeys = old
		customRecoveryKeyViewsReady.Store(oldReady)
	})
	customRecoveryKeyViewsReady.Store(false)
	pfx, err := filepath.Abs(filepath.Join(customTestFixtureDir, "escrow-test.pfx"))
	require.NoError(t, err)
	t.Setenv(customEscrowPFXFileEnv, pfx)
	t.Setenv(customEscrowPFXPassphraseEnv, customTestFixturePassphrase)

	InitCustomRecoveryKeys(ctx, ds, dbConns, slog.New(slog.DiscardHandler))
	require.NotNil(t, customRecoveryKeys.key, "escrow key not loaded from the environment")
	require.True(t, customRecoveryKeyViewsReady.Load())
	store := customRecoveryKeys.store.(*customRecoveryKeyDB)
	require.NoError(t, store.ensureTable(ctx), "creating the table again must be a no-op")

	fixture, err := os.ReadFile(filepath.Join(customTestFixtureDir, "escrow-output.txt"))
	require.NoError(t, err)

	newHost := func(name string) *fleet.Host {
		h, err := ds.NewHost(ctx, &fleet.Host{
			DetailUpdatedAt: time.Now(), LabelUpdatedAt: time.Now(), PolicyUpdatedAt: time.Now(), SeenTime: time.Now(),
			OsqueryHostID: new(name), NodeKey: new(name), UUID: uuid.New().String(), Hostname: name, Platform: "windows",
		})
		require.NoError(t, err)
		return h
	}
	// queue creates a script run; finish stores its result the way the agent's report does.
	queue := func(h *fleet.Host) string {
		req, err := ds.NewHostScriptExecutionRequest(ctx, &fleet.HostScriptRequestPayload{HostID: h.ID, ScriptContents: "echo test"})
		require.NoError(t, err)
		return req.ExecutionID
	}
	finish := func(h *fleet.Host, execID, output string, exitCode int) {
		_, _, err := ds.SetHostScriptExecutionResult(ctx, &fleet.HostScriptResultPayload{HostID: h.ID, ExecutionID: execID, Output: output, ExitCode: exitCode}, nil)
		require.NoError(t, err)
	}
	as := func(u *fleet.User) context.Context { return viewer.NewContext(ctx, viewer.Viewer{User: u}) }
	status := func(c context.Context, h *fleet.Host) customRecoveryKeyStatusResponse {
		resp, err := customGetRecoveryKeyStatusEndpoint(c, &customRecoveryKeyRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		return resp.(customRecoveryKeyStatusResponse)
	}
	reveal := func(c context.Context, h *fleet.Host) customRevealRecoveryKeyResponse {
		resp, err := customRevealRecoveryKeyEndpoint(c, &customRecoveryKeyRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		return resp.(customRevealRecoveryKeyResponse)
	}
	views := func(h *fleet.Host) (n int) {
		require.NoError(t, dbConns.Primary.GetContext(ctx, &n, `SELECT COUNT(*) FROM custom_recovery_key_views WHERE host_id = ?`, h.ID))
		return n
	}

	pc, other := newHost("pc-with-key"), newHost("pc-without-key")

	// Nothing escrowed yet.
	st := status(as(test.UserObserver), pc)
	require.NoError(t, st.Err)
	assert.True(t, st.Configured)
	assert.False(t, st.Available)
	assert.True(t, fleet.IsNotFound(reveal(as(test.UserAdmin), pc).Err))

	// A run that escrowed a key.
	escrowRun := queue(pc)
	finish(pc, escrowRun, string(fixture), 0)
	st = status(as(test.UserObserver), pc)
	require.NoError(t, st.Err)
	assert.True(t, st.Available)
	assert.Equal(t, customTestFixtureKeyID, st.RecoveryKeyID)
	assert.Nil(t, st.LastViewedAt)
	assert.False(t, status(as(test.UserAdmin), other).Available, "another host's key must not leak")

	// A newer run that failed before escrowing, and one still pending: the key above stays valid.
	failed := queue(pc)
	finish(pc, failed, "ERROR: The TPM is present but not ready.", 1)
	_ = queue(pc)
	assert.Equal(t, customTestFixtureKeyID, status(as(test.UserObserver), pc).RecoveryKeyID)

	// Observers cannot reveal, and nothing is recorded for a refused request.
	r := reveal(as(test.UserObserver), pc)
	var forbidden *authz.Forbidden
	require.ErrorAs(t, r.Err, &forbidden)
	assert.Zero(t, views(pc))

	// Reveal: decrypted with the key loaded from the environment, and recorded.
	r = reveal(as(test.UserAdmin), pc)
	require.NoError(t, r.Err)
	assert.Equal(t, customTestRecoveryPassword, r.RecoveryPassword)
	assert.Equal(t, customTestFixtureKeyID, r.RecoveryKeyID)
	assert.Equal(t, 1, views(pc))

	st = status(as(test.UserObserver), pc)
	require.NotNil(t, st.LastViewedAt)
	assert.WithinDuration(t, time.Now(), *st.LastViewedAt, time.Minute)
	assert.Equal(t, test.UserAdmin.Email, st.LastViewedBy)
	assert.Zero(t, views(other))

	// A device that is deleted from Fleet and enrolls again gets a new record, and that
	// record must not be given the old record's key: the hardware UUID that would link the
	// two is whatever the device reports, so a fake device could ask for a stolen one's key.
	require.NoError(t, ds.DeleteHost(ctx, pc.ID))
	var kept int
	require.NoError(t, dbConns.Primary.GetContext(ctx, &kept,
		`SELECT COUNT(*) FROM host_script_results WHERE host_id = ? AND output LIKE ?`, pc.ID, "%"+customEscrowMarker+"%"))
	require.Positive(t, kept, "Fleet keeps a deleted host's script outputs, so the old key is still in the database")

	sameHardware, err := ds.NewHost(ctx, &fleet.Host{
		DetailUpdatedAt: time.Now(), LabelUpdatedAt: time.Now(), PolicyUpdatedAt: time.Now(), SeenTime: time.Now(),
		OsqueryHostID: new("pc-again"), NodeKey: new("pc-again"), UUID: pc.UUID, HardwareSerial: pc.HardwareSerial,
		Hostname: pc.Hostname, ComputerName: pc.ComputerName, Platform: "windows",
	})
	require.NoError(t, err)
	require.NotEqual(t, pc.ID, sameHardware.ID)
	st = status(as(test.UserAdmin), sameHardware)
	require.NoError(t, st.Err)
	assert.False(t, st.Available)
	assert.Empty(t, st.RecoveryKeyID)
	assert.True(t, fleet.IsNotFound(reveal(as(test.UserAdmin), sameHardware).Err))
	assert.Zero(t, views(sameHardware))

	// Running the script on the new record is what stores a key for it.
	rerun := queue(sameHardware)
	finish(sameHardware, rerun, string(fixture), 0)
	assert.True(t, status(as(test.UserObserver), sameHardware).Available)
}
