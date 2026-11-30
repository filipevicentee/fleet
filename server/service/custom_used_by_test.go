package service

// CUSTOM: usedby. The "Used by" email is set through Fleet's free device mapping API and
// removed through one endpoint of our own. This guards the upstream hooks, so a bad merge
// is caught, and that endpoint's permissions.

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/mock"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomDeleteUsedBy(t *testing.T) {
	old := customUsedBy
	t.Cleanup(func() { customUsedBy = old })
	ctx := t.Context()
	call := func(c context.Context) customUsedByResponse {
		resp, err := customDeleteUsedByEndpoint(c, &customUsedByRequest{ID: 7}, nil)
		require.NoError(t, err)
		return resp.(customUsedByResponse)
	}
	as := func(u *fleet.User) context.Context { return viewer.NewContext(ctx, viewer.Viewer{User: u}) }

	// Before startup wired it up, it refuses instead of crashing.
	customUsedBy.ds, customUsedBy.authz = nil, nil
	require.Error(t, call(as(test.UserAdmin)).Err)

	ds := new(mock.Store)
	InitCustomUsedBy(ctx, ds, slog.New(slog.DiscardHandler))
	ds.HostLiteFunc = func(_ context.Context, id uint) (*fleet.Host, error) { return &fleet.Host{ID: id}, nil }
	var cleared []string
	ds.ReplaceHostDeviceMappingFunc = func(_ context.Context, hostID uint, mappings []*fleet.HostDeviceMapping, source string) error {
		assert.EqualValues(t, 7, hostID)
		assert.Empty(t, mappings)
		cleared = append(cleared, source)
		return nil
	}
	ds.ListHostDeviceMappingFunc = func(_ context.Context, id uint) ([]*fleet.HostDeviceMapping, error) {
		return []*fleet.HostDeviceMapping{{HostID: id, Email: "chrome@example.com", Source: "google_chrome_profiles"}}, nil
	}

	// Whoever may not change a host may not remove its email either.
	var forbidden *authz.Forbidden
	for _, u := range []*fleet.User{test.UserObserver, test.UserObserverPlus, test.UserNoRoles} {
		require.ErrorAs(t, call(as(u)).Err, &forbidden)
	}
	require.Error(t, call(ctx).Err, "no user at all")
	assert.Empty(t, cleared)

	for _, u := range []*fleet.User{test.UserAdmin, test.UserMaintainer} {
		cleared = nil
		resp := call(as(u))
		require.NoError(t, resp.Err)
		// Only the two sources Fleet shows as "custom"; emails from other sources stay.
		assert.Equal(t, []string{fleet.DeviceMappingCustomOverride, fleet.DeviceMappingCustomInstaller}, cleared)
		assert.EqualValues(t, 7, resp.HostID)
		require.Len(t, resp.DeviceMapping, 1)
		assert.Equal(t, "chrome@example.com", resp.DeviceMapping[0].Email)
	}
}

func TestCustomUsedByHooksPresent(t *testing.T) {
	const importHook = "// CUSTOM: usedby\nimport UserCard from \"custom/UsedByCard\";"
	hooks := map[string][]string{
		"frontend/pages/hosts/details/HostDetailsPage/HostDetailsPage.tsx": {
			importHook,
			"hostId={host.id} // CUSTOM: usedby",
		},
		"frontend/pages/hosts/details/DeviceUserPage/DeviceUserPage.tsx": {importHook},
	}
	priorityHooks := map[string]string{
		"frontend/pages/hosts/ManageHostsPage/HostTableConfig.tsx":       `if (source === "custom") return 0.5; // CUSTOM: usedby`,
		"frontend/pages/hosts/ManageHostsPage/HostTableConfig.tests.tsx": `expect(primaryEmail).toBe("custom1@acmecorp.com"); // CUSTOM: usedby`,
	}
	custom, err := os.ReadFile("custom.go")
	require.NoError(t, err)
	for _, s := range []string{"InitCustomUsedBy(ctx, ds, logger)", "attachCustomUsedByRoutes(ue)"} {
		assert.Contains(t, string(custom), s)
	}
	for file, s := range priorityHooks {
		b, err := os.ReadFile(filepath.Join("..", "..", file))
		require.NoError(t, err)
		assert.True(t, strings.Contains(string(b), s), "hook missing in %s: %q", file, s)
	}
	for file, snippets := range hooks {
		b, err := os.ReadFile(filepath.Join("..", "..", file))
		require.NoError(t, err)
		for _, s := range snippets {
			assert.True(t, strings.Contains(string(b), s), "hook missing in %s: %q", file, s)
		}
		// Fleet's own User card (Premium IdP fields) must not come back after a merge.
		assert.False(t, strings.Contains(string(b), `import UserCard from "../cards/User";`), "upstream User card re-imported in %s", file)
	}
}
