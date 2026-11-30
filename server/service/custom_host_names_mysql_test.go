package service

// CUSTOM: hostnames. Host search by custom display name, against a real MySQL with Fleet's
// schema and Fleet's real datastore queries. Needs MYSQL_TEST=1 and
// `docker compose up -d mysql_test`; it does not need Redis.

import (
	"context"
	"log/slog"
	"testing"
	"time"

	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	"github.com/fleetdm/fleet/v4/server/datastore/mysql/mysqltest"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomHostNamesSearchMySQL(t *testing.T) {
	ds, dbConns := mysqltest.CreateNamedMySQLDSWithConns(t, t.Name())
	ctx, cancel := context.WithCancel(t.Context())

	old, oldReady, oldOverlay := customHostNames, fleet.CustomHostNamesReady.Load(), activity_api.CustomActivityOverlay
	t.Cleanup(func() {
		cancel()
		customHostNames = old
		fleet.CustomHostNamesReady.Store(oldReady)
		activity_api.CustomActivityOverlay = oldOverlay
	})
	fleet.CustomHostNamesReady.Store(false)

	InitCustomHostNames(ctx, ds, dbConns, slog.New(slog.DiscardHandler))
	require.True(t, fleet.CustomHostNamesReady.Load(), "startup must switch custom-name search on once the table exists")
	require.NotNil(t, activity_api.CustomActivityOverlay, "startup must register the activity overlay")
	store := customHostNames.store

	newHost := func(key, computerName string) *fleet.Host {
		h, err := ds.NewHost(ctx, &fleet.Host{
			DetailUpdatedAt: time.Now(), LabelUpdatedAt: time.Now(), PolicyUpdatedAt: time.Now(), SeenTime: time.Now(),
			OsqueryHostID: new(key), NodeKey: new(key), UUID: uuid.New().String(),
			Hostname: key + ".local", ComputerName: computerName, Platform: "darwin",
		})
		require.NoError(t, err)
		return h
	}
	mac := newHost("m1", "Johns MacBook Pro")
	pc := newHost("p1", "DESKTOP-ABC123")
	plain := newHost("x1", "Unrenamed Machine")
	require.NoError(t, store.set(ctx, mac.ID, "LIS-MBP-042"))
	require.NoError(t, store.set(ctx, pc.ID, "PRT-WIN-007"))

	filter := fleet.TeamFilter{User: test.UserAdmin}
	opts := func(q string) fleet.HostListOptions {
		return fleet.HostListOptions{ListOptions: fleet.ListOptions{MatchQuery: q}}
	}
	ids := func(hosts []*fleet.Host) []uint {
		out := make([]uint, 0, len(hosts))
		for _, h := range hosts {
			out = append(out, h.ID)
		}
		return out
	}
	list := func(q string) []uint {
		hosts, err := ds.ListHosts(ctx, filter, opts(q))
		require.NoError(t, err, q)
		return ids(hosts)
	}

	// The hosts list finds hosts by custom name, and still by everything Fleet searched before.
	assert.ElementsMatch(t, []uint{mac.ID}, list("LIS-MBP-042"))
	assert.ElementsMatch(t, []uint{mac.ID}, list("lis-mbp"), "case-insensitive, partial")
	assert.ElementsMatch(t, []uint{pc.ID}, list("WIN-007"))
	assert.ElementsMatch(t, []uint{mac.ID}, list("Johns MacBook"), "the device's own name still matches")
	assert.ElementsMatch(t, []uint{plain.ID}, list("Unrenamed"))
	assert.Empty(t, list("no-such-host"))
	assert.Len(t, list(""), 3)
	assert.Empty(t, list("%"), "a typed % is a literal, not a wildcard")

	// The count shown above the table agrees with the list.
	n, err := ds.CountHosts(ctx, filter, opts("LIS-MBP"))
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	// The hosts list filtered by a label.
	label, err := ds.NewLabel(ctx, &fleet.Label{Name: t.Name(), Query: "select 1"})
	require.NoError(t, err)
	for _, h := range []*fleet.Host{mac, pc, plain} {
		require.NoError(t, ds.RecordLabelQueryExecutions(ctx, h, map[uint]*bool{label.ID: new(true)}, time.Now(), false))
	}
	inLabel, err := ds.ListHostsInLabel(ctx, filter, label.ID, opts("PRT-WIN"))
	require.NoError(t, err)
	assert.ElementsMatch(t, []uint{pc.ID}, ids(inLabel))

	// The host picker used when choosing targets.
	found, err := ds.SearchHosts(ctx, filter, "LIS-MBP", false)
	require.NoError(t, err)
	assert.ElementsMatch(t, []uint{mac.ID}, ids(found))

	// Switched off (Fleet's default), search behaves exactly as upstream.
	fleet.CustomHostNamesReady.Store(false)
	assert.Empty(t, list("LIS-MBP-042"))
	assert.ElementsMatch(t, []uint{mac.ID}, list("Johns MacBook"))
}
