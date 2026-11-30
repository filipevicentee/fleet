package service

// CUSTOM: hostnames. Integration test for custom host display names against MySQL,
// through the HTTP API (so Fleet's authz-check middleware is exercised too).

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/fleetdm/fleet/v4/server"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (s *integrationTestSuite) TestCustomHostNames() {
	t := s.T()
	ctx, cancel := context.WithCancel(t.Context())
	old := customHostNames
	t.Cleanup(func() {
		cancel()
		customHostNames = old
	})
	InitCustomHostNames(ctx, s.ds, s.dbConns, slog.New(slog.DiscardHandler))
	store := customHostNames.store.(*customHostNameDB)
	// Creating the table again must be a no-op.
	require.NoError(t, store.ensureTable(ctx))

	never, err := time.Parse(time.DateTime, server.NeverTimestamp)
	require.NoError(t, err)
	newHost := func(i int, computerName string, detailUpdatedAt time.Time) *fleet.Host {
		h, err := s.ds.NewHost(ctx, &fleet.Host{
			DetailUpdatedAt: detailUpdatedAt,
			LabelUpdatedAt:  time.Now(),
			PolicyUpdatedAt: time.Now(),
			SeenTime:        time.Now(),
			OsqueryHostID:   new(fmt.Sprintf("%s%d", t.Name(), i)),
			NodeKey:         new(fmt.Sprintf("%s%d", t.Name(), i)),
			UUID:            uuid.New().String(),
			Hostname:        fmt.Sprintf("host%d.local", i),
			ComputerName:    computerName,
			Platform:        "darwin",
		})
		require.NoError(t, err)
		return h
	}
	mac := newHost(1, "Johns MacBook Pro", time.Now())
	win := newHost(2, "DESKTOP-ABC123", time.Now())
	fresh := newHost(3, "", never) // enrolled, details not reported yet

	// Backfill snapshots the reported name; hosts without details yet are skipped.
	require.NoError(t, customHostNamesBackfill(ctx, store))
	names, err := store.all(ctx)
	require.NoError(t, err)
	assert.Equal(t, "Johns MacBook Pro", names[mac.ID])
	assert.Equal(t, "DESKTOP-ABC123", names[win.ID])
	assert.NotContains(t, names, fresh.ID)

	// The snapshot doesn't follow later renames on the device.
	mac.ComputerName = "Renamed by user"
	require.NoError(t, s.ds.UpdateHost(ctx, mac))
	require.NoError(t, customHostNamesBackfill(ctx, store))
	var nameResp customHostNameResponse
	s.DoJSON("GET", fmt.Sprintf("/api/latest/fleet/custom/hosts/%d/name", mac.ID), nil, http.StatusOK, &nameResp)
	assert.Equal(t, "Johns MacBook Pro", nameResp.DisplayName)
	assert.Equal(t, "Renamed by user", nameResp.OriginalName)

	// A host without a row yet shows its own name.
	s.DoJSON("GET", fmt.Sprintf("/api/latest/fleet/custom/hosts/%d/name", fresh.ID), nil, http.StatusOK, &nameResp)
	assert.Equal(t, "host3.local", nameResp.DisplayName)

	// Admin edits.
	s.DoJSON("PUT", fmt.Sprintf("/api/latest/fleet/custom/hosts/%d/name", mac.ID), map[string]string{"name": " LIS-MBP-042 "}, http.StatusOK, &nameResp)
	assert.Equal(t, "LIS-MBP-042", nameResp.DisplayName)
	s.DoJSON("PUT", fmt.Sprintf("/api/latest/fleet/custom/hosts/%d/name", fresh.ID), map[string]string{"name": "LIS-MBP-043"}, http.StatusOK, &nameResp)

	// The backfill never overwrites an edit.
	fresh.DetailUpdatedAt = time.Now()
	require.NoError(t, s.ds.UpdateHost(ctx, fresh))
	require.NoError(t, customHostNamesBackfill(ctx, store))

	// Validation and unknown hosts.
	s.Do("PUT", fmt.Sprintf("/api/latest/fleet/custom/hosts/%d/name", mac.ID), map[string]string{"name": "  "}, http.StatusUnprocessableEntity)
	s.Do("GET", "/api/latest/fleet/custom/hosts/999999/name", nil, http.StatusNotFound)
	// There is no delete.
	s.Do("DELETE", fmt.Sprintf("/api/latest/fleet/custom/hosts/%d/name", mac.ID), nil, http.StatusMethodNotAllowed)

	// Overlay: host details, host list, hosts in a label.
	var hostResp getHostResponse
	s.DoJSON("GET", fmt.Sprintf("/api/latest/fleet/hosts/%d", mac.ID), nil, http.StatusOK, &hostResp)
	assert.Equal(t, "LIS-MBP-042", hostResp.Host.DisplayName)
	assert.Equal(t, "Renamed by user", hostResp.Host.ComputerName)

	want := map[uint]string{mac.ID: "LIS-MBP-042", win.ID: "DESKTOP-ABC123", fresh.ID: "LIS-MBP-043"}
	var listResp listHostsResponse
	s.DoJSON("GET", "/api/latest/fleet/hosts", nil, http.StatusOK, &listResp)
	got := map[uint]string{}
	for _, h := range listResp.Hosts {
		got[h.ID] = h.DisplayName
	}
	assert.Equal(t, want, got)

	label, err := s.ds.NewLabel(ctx, &fleet.Label{Name: t.Name(), Query: "select 1"})
	require.NoError(t, err)
	for _, h := range []*fleet.Host{mac, win, fresh} {
		require.NoError(t, s.ds.RecordLabelQueryExecutions(ctx, h, map[uint]*bool{label.ID: new(true)}, time.Now(), false))
	}
	listResp = listHostsResponse{}
	s.DoJSON("GET", fmt.Sprintf("/api/latest/fleet/labels/%d/hosts", label.ID), nil, http.StatusOK, &listResp)
	got = map[uint]string{}
	for _, h := range listResp.Hosts {
		got[h.ID] = h.DisplayName
	}
	assert.Equal(t, want, got)

	// Observers can read but not edit; maintainers can edit.
	s.token = s.getCachedUserToken(TestObserverUserEmail, test.GoodPassword)
	s.DoJSON("GET", fmt.Sprintf("/api/latest/fleet/custom/hosts/%d/name", win.ID), nil, http.StatusOK, &nameResp)
	assert.Equal(t, "DESKTOP-ABC123", nameResp.DisplayName)
	s.Do("PUT", fmt.Sprintf("/api/latest/fleet/custom/hosts/%d/name", win.ID), map[string]string{"name": "nope"}, http.StatusForbidden)

	s.token = s.getCachedUserToken(TestMaintainerUserEmail, test.GoodPassword)
	s.DoJSON("PUT", fmt.Sprintf("/api/latest/fleet/custom/hosts/%d/name", win.ID), map[string]string{"name": "PRT-WIN-007"}, http.StatusOK, &nameResp)
	s.token = s.getTestAdminToken()

	names, err = store.all(ctx)
	require.NoError(t, err)
	assert.Equal(t, "PRT-WIN-007", names[win.ID])
	assert.Equal(t, "LIS-MBP-043", names[fresh.ID])
}
