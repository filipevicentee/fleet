package service

// CUSTOM: usedby. Removing the "Used by" email against a real MySQL, through Fleet's own
// datastore: the custom email goes, emails from other sources stay. Needs MYSQL_TEST=1 and
// `docker compose up -d mysql_test`; it does not need Redis.

import (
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

func TestCustomDeleteUsedByMySQL(t *testing.T) {
	ds := mysqltest.CreateMySQLDS(t)
	ctx := t.Context()
	old := customUsedBy
	t.Cleanup(func() { customUsedBy = old })
	InitCustomUsedBy(ctx, ds, slog.New(slog.DiscardHandler))

	newHost := func(name string) *fleet.Host {
		h, err := ds.NewHost(ctx, &fleet.Host{
			DetailUpdatedAt: time.Now(), LabelUpdatedAt: time.Now(), PolicyUpdatedAt: time.Now(), SeenTime: time.Now(),
			OsqueryHostID: new(name), NodeKey: new(name), UUID: uuid.New().String(), Hostname: name, Platform: "windows",
		})
		require.NoError(t, err)
		return h
	}
	emails := func(h *fleet.Host) map[string]string {
		mappings, err := ds.ListHostDeviceMapping(ctx, h.ID)
		require.NoError(t, err)
		out := make(map[string]string)
		for _, m := range mappings {
			out[m.Email] = m.Source
		}
		return out
	}
	admin := viewer.NewContext(ctx, viewer.Viewer{User: test.UserAdmin})
	remove := func(h *fleet.Host) customUsedByResponse {
		resp, err := customDeleteUsedByEndpoint(admin, &customUsedByRequest{ID: h.ID}, nil)
		require.NoError(t, err)
		return resp.(customUsedByResponse)
	}

	pc, other := newHost("pc"), newHost("other")
	const chrome = fleet.DeviceMappingGoogleChromeProfiles
	for _, h := range []*fleet.Host{pc, other} {
		// What the "Used by" card saves, plus an email the device itself reports.
		_, err := ds.SetOrUpdateCustomHostDeviceMapping(ctx, h.ID, h.Hostname+"@example.com", fleet.DeviceMappingCustomOverride)
		require.NoError(t, err)
		require.NoError(t, ds.ReplaceHostDeviceMapping(ctx, h.ID,
			[]*fleet.HostDeviceMapping{{HostID: h.ID, Email: "chrome-" + h.Hostname + "@example.com", Source: chrome}}, chrome))
	}
	require.Equal(t, map[string]string{"pc@example.com": "custom", "chrome-pc@example.com": chrome}, emails(pc))

	resp := remove(pc)
	require.NoError(t, resp.Err)
	require.Len(t, resp.DeviceMapping, 1)
	assert.Equal(t, map[string]string{"chrome-pc@example.com": chrome}, emails(pc))
	assert.Equal(t, map[string]string{"other@example.com": "custom", "chrome-other@example.com": chrome}, emails(other), "another host is untouched")

	// Nothing to remove is not an error, and the email can be set again afterwards.
	require.NoError(t, remove(pc).Err)
	_, err := ds.SetOrUpdateCustomHostDeviceMapping(ctx, pc.ID, "again@example.com", fleet.DeviceMappingCustomOverride)
	require.NoError(t, err)
	assert.Equal(t, "custom", emails(pc)["again@example.com"])

	// An email an installer reported (fleetctl package --end-user-email) shows as "custom" too.
	_, err = ds.SetOrUpdateCustomHostDeviceMapping(ctx, other.ID, "", fleet.DeviceMappingCustomOverride)
	require.NoError(t, err)
	require.NoError(t, remove(other).Err)
	_, err = ds.SetOrUpdateCustomHostDeviceMapping(ctx, other.ID, "installer@example.com", fleet.DeviceMappingCustomInstaller)
	require.NoError(t, err)
	require.Equal(t, "custom", emails(other)["installer@example.com"])
	require.NoError(t, remove(other).Err)
	assert.Equal(t, map[string]string{"chrome-other@example.com": chrome}, emails(other))

	require.True(t, fleet.IsNotFound(remove(&fleet.Host{ID: 9999}).Err))
}
