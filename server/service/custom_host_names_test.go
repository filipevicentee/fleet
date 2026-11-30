package service

// CUSTOM: hostnames. Unit tests for custom host display names and their upstream hooks.
// These tests swap package-level state, so they must not call t.Parallel().

import (
	"context"
	"errors"
	"iter"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/config"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/mock"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/throttled/throttled/v2/store/memstore"
)

type fakeCustomHostNameStore struct {
	mu     sync.Mutex
	names  map[uint]string
	err    error
	allCnt int
}

func (f *fakeCustomHostNameStore) ensureTable(context.Context) error { return f.err }

func (f *fakeCustomHostNameStore) get(_ context.Context, id uint) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", false, f.err
	}
	n, ok := f.names[id]
	return n, ok, nil
}

func (f *fakeCustomHostNameStore) all(context.Context) (map[uint]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.allCnt++
	if f.err != nil {
		return nil, f.err
	}
	out := make(map[uint]string, len(f.names))
	for k, v := range f.names {
		out[k] = v
	}
	return out, nil
}

func (f *fakeCustomHostNameStore) set(_ context.Context, id uint, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.names[id] = name
	return nil
}

func (f *fakeCustomHostNameStore) backfill(context.Context, int) (int, error) { return 0, f.err }

func setupCustomHostNamesForTest(t *testing.T, ds fleet.Datastore, names map[uint]string) *fakeCustomHostNameStore {
	t.Helper()
	az, err := authz.NewAuthorizer()
	require.NoError(t, err)
	if names == nil {
		names = map[uint]string{}
	}
	store := &fakeCustomHostNameStore{names: names}
	old := customHostNames
	customHostNames.store = store
	customHostNames.ds = ds
	customHostNames.authz = az
	customHostNames.logger = slog.New(slog.DiscardHandler)
	t.Cleanup(func() { customHostNames = old })
	return store
}

func TestCustomValidateHostName(t *testing.T) {
	name, err := customValidateHostName("  Lisbon-MBP-042 ")
	require.NoError(t, err)
	assert.Equal(t, "Lisbon-MBP-042", name)

	name, err = customValidateHostName(strings.Repeat("é", 255))
	require.NoError(t, err)
	assert.Equal(t, strings.Repeat("é", 255), name)

	for _, bad := range []string{"", "   ", strings.Repeat("a", 256), "bad\nname", "tab\tname"} {
		_, err := customValidateHostName(bad)
		var invalid *fleet.InvalidArgumentError
		require.ErrorAs(t, err, &invalid, "input %q", bad)
	}
}

func TestCustomHostNamesNotInitialized(t *testing.T) {
	old := customHostNames
	customHostNames.store = nil
	t.Cleanup(func() { customHostNames = old })

	resp := &fleet.HostDetailResponse{HostDetail: fleet.HostDetail{Host: fleet.Host{ID: 1}}, DisplayName: "orig"}
	assert.Equal(t, "orig", customApplyHostDetailName(t.Context(), resp).DisplayName)
	hosts := []fleet.HostResponse{{Host: &fleet.Host{ID: 1}, DisplayName: "orig"}}
	assert.Equal(t, "orig", customApplyHostNames(t.Context(), hosts)[0].DisplayName)
	_, err := customAuthorizeHost(t.Context(), 1, fleet.ActionRead)
	require.Error(t, err)
}

// Hook in hostDetailResponseForHost (hosts.go).
func TestCustomHostNamesHookHostDetail(t *testing.T) {
	store := setupCustomHostNamesForTest(t, new(mock.Store), map[uint]string{1: "Custom-1"})
	svc := &Service{geoIP: &fleet.NoOpGeoIP{}}

	resp, err := hostDetailResponseForHost(t.Context(), svc, &fleet.HostDetail{Host: fleet.Host{ID: 1, ComputerName: "orig-1", Platform: "darwin"}})
	require.NoError(t, err)
	assert.Equal(t, "Custom-1", resp.DisplayName)
	assert.Equal(t, "orig-1", resp.ComputerName, "original name must not change")

	resp, err = hostDetailResponseForHost(t.Context(), svc, &fleet.HostDetail{Host: fleet.Host{ID: 2, ComputerName: "orig-2", Platform: "windows"}})
	require.NoError(t, err)
	assert.Equal(t, "orig-2", resp.DisplayName)

	store.err = errors.New("db down")
	resp, err = hostDetailResponseForHost(t.Context(), svc, &fleet.HostDetail{Host: fleet.Host{ID: 1, ComputerName: "orig-1", Platform: "darwin"}})
	require.NoError(t, err, "a lookup failure must not break host details")
	assert.Equal(t, "orig-1", resp.DisplayName)
}

func adminViewerCtx(ctx context.Context) context.Context {
	return viewer.NewContext(ctx, viewer.Viewer{User: test.UserAdmin})
}

// Hook in listHostsEndpoint (hosts.go).
func TestCustomHostNamesHookListHosts(t *testing.T) {
	ds := new(mock.Store)
	svc, ctx := newTestService(t, ds, nil, nil)
	store := setupCustomHostNamesForTest(t, ds, map[uint]string{1: "Custom-1"})
	ds.ListHostsFunc = func(ctx context.Context, filter fleet.TeamFilter, opt fleet.HostListOptions) ([]*fleet.Host, error) {
		return []*fleet.Host{{ID: 1, ComputerName: "orig-1"}, {ID: 2, ComputerName: "orig-2"}}, nil
	}

	collect := func(seq iter.Seq2[*fleet.HostResponse, error]) map[uint]string {
		got := map[uint]string{}
		for h, err := range seq {
			require.NoError(t, err)
			got[h.ID] = h.DisplayName
		}
		return got
	}

	resp, err := listHostsEndpoint(adminViewerCtx(ctx), &listHostsRequest{}, svc)
	require.NoError(t, err)
	require.NoError(t, resp.Error())
	stream, ok := resp.(streamHostsResponse)
	require.True(t, ok)
	assert.Equal(t, map[uint]string{1: "Custom-1", 2: "orig-2"}, collect(stream.HostResponseIterator))
	assert.Equal(t, 1, store.allCnt, "names are loaded once per request")

	store.err = errors.New("db down")
	resp, err = listHostsEndpoint(adminViewerCtx(ctx), &listHostsRequest{}, svc)
	require.NoError(t, err)
	assert.Equal(t, map[uint]string{1: "orig-1", 2: "orig-2"}, collect(resp.(streamHostsResponse).HostResponseIterator))
}

// Hook in listHostsInLabelEndpoint (labels.go).
func TestCustomHostNamesHookLabelHosts(t *testing.T) {
	ds := new(mock.Store)
	svc, ctx := newTestService(t, ds, nil, nil)
	setupCustomHostNamesForTest(t, ds, map[uint]string{2: "Custom-2"})
	ds.ListHostsInLabelFunc = func(ctx context.Context, filter fleet.TeamFilter, lid uint, opt fleet.HostListOptions) ([]*fleet.Host, error) {
		return []*fleet.Host{{ID: 1, ComputerName: "orig-1"}, {ID: 2, ComputerName: "orig-2"}}, nil
	}

	resp, err := listHostsInLabelEndpoint(adminViewerCtx(ctx), &fleet.ListHostsInLabelRequest{ID: 7}, svc)
	require.NoError(t, err)
	require.NoError(t, resp.Error())
	hosts := resp.(listHostsResponse).Hosts
	require.Len(t, hosts, 2)
	assert.Equal(t, "orig-1", hosts[0].DisplayName)
	assert.Equal(t, "Custom-2", hosts[1].DisplayName)
}

// Hook in handler.go.
func TestCustomHostNamesRoutesRegistered(t *testing.T) {
	ds := new(mock.Store)
	svc, _ := newTestService(t, ds, nil, nil)
	limitStore, _ := memstore.New(0)
	h, err := MakeHandler(svc, config.TestConfig(), slog.New(slog.DiscardHandler), limitStore, nil, nil, nil)
	require.NoError(t, err)
	router := h.(interface{ Router() *mux.Router }).Router()

	found := map[string]bool{}
	err = router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		tpl, err := route.GetPathTemplate()
		// Only the display name route: other features have routes under custom/hosts too.
		if err != nil || !strings.Contains(tpl, "/fleet/custom/hosts/") || !strings.HasSuffix(tpl, "/name") {
			return nil //nolint:nilerr // routes without a template are irrelevant here
		}
		meths, _ := route.GetMethods()
		for _, m := range meths {
			found[m] = true
		}
		return nil
	})
	require.NoError(t, err)
	assert.True(t, found["GET"], "GET custom host name route missing")
	assert.True(t, found["PUT"], "PUT custom host name route missing")
	assert.False(t, found["DELETE"], "display names cannot be deleted")
}

func TestCustomHostNameEndpoints(t *testing.T) {
	ds := new(mock.Store)
	store := setupCustomHostNamesForTest(t, ds, map[uint]string{1: "Custom-1"})
	ds.HostLiteFunc = func(ctx context.Context, id uint) (*fleet.Host, error) {
		switch id {
		case 1:
			return &fleet.Host{ID: 1, ComputerName: "orig-1"}, nil
		case 2:
			return &fleet.Host{ID: 2, Hostname: "orig-2.local"}, nil
		}
		return nil, newNotFoundError()
	}
	as := func(u *fleet.User) context.Context { return viewer.NewContext(t.Context(), viewer.Viewer{User: u}) }

	t.Run("get", func(t *testing.T) {
		resp, err := customGetHostNameEndpoint(as(test.UserObserver), &customGetHostNameRequest{ID: 1}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
		assert.Equal(t, customHostNameResponse{HostID: 1, DisplayName: "Custom-1", OriginalName: "orig-1"}, resp)

		// No row yet (before the backfill ran): the display name is the original name.
		resp, err = customGetHostNameEndpoint(as(test.UserObserver), &customGetHostNameRequest{ID: 2}, nil)
		require.NoError(t, err)
		assert.Equal(t, customHostNameResponse{HostID: 2, DisplayName: "orig-2.local", OriginalName: "orig-2.local"}, resp)
	})

	t.Run("set", func(t *testing.T) {
		resp, err := customSetHostNameEndpoint(as(test.UserMaintainer), &customSetHostNameRequest{ID: 2, Name: "  Porto-WIN-007 "}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
		assert.Equal(t, customHostNameResponse{HostID: 2, DisplayName: "Porto-WIN-007", OriginalName: "orig-2.local"}, resp)
		assert.Equal(t, "Porto-WIN-007", store.names[2])
	})

	t.Run("observer cannot set", func(t *testing.T) {
		resp, err := customSetHostNameEndpoint(as(test.UserObserver), &customSetHostNameRequest{ID: 1, Name: "nope"}, nil)
		require.NoError(t, err)
		var forbidden *authz.Forbidden
		require.ErrorAs(t, resp.Error(), &forbidden)
		assert.Equal(t, "Custom-1", store.names[1])
	})

	t.Run("invalid name", func(t *testing.T) {
		resp, err := customSetHostNameEndpoint(as(test.UserAdmin), &customSetHostNameRequest{ID: 1, Name: " "}, nil)
		require.NoError(t, err)
		var invalid *fleet.InvalidArgumentError
		require.ErrorAs(t, resp.Error(), &invalid)
		assert.Equal(t, "Custom-1", store.names[1])
	})

	t.Run("unknown host", func(t *testing.T) {
		resp, err := customGetHostNameEndpoint(as(test.UserAdmin), &customGetHostNameRequest{ID: 99}, nil)
		require.NoError(t, err)
		assert.True(t, fleet.IsNotFound(resp.Error()))
	})

	t.Run("no viewer", func(t *testing.T) {
		resp, err := customGetHostNameEndpoint(t.Context(), &customGetHostNameRequest{ID: 1}, nil)
		require.NoError(t, err)
		require.Error(t, resp.Error())
	})
}

type countingBackfillStore struct {
	fakeCustomHostNameStore
	results []int
	calls   int
}

func (c *countingBackfillStore) backfill(context.Context, int) (int, error) {
	n := c.results[c.calls]
	c.calls++
	return n, nil
}

func TestCustomHostNamesBackfillPages(t *testing.T) {
	store := &countingBackfillStore{results: []int{customHostNameBackfillBatch, customHostNameBackfillBatch, 3}}
	require.NoError(t, customHostNamesBackfill(t.Context(), store))
	assert.Equal(t, 3, store.calls)
}

// Every hook listed in CUSTOM.md must still be in its upstream file; catches hooks lost in a merge.
func TestCustomHostNamesHooksPresent(t *testing.T) {
	hooks := map[string][]string{
		"cmd/fleet/serve.go":        {"service.InitCustom(ctx, ds, dbConns, logger) // CUSTOM: core"},
		"server/service/handler.go": {"attachCustomRoutes(ue) // CUSTOM: core"},
		"server/service/hosts.go": {
			"return customApplyHostDetailName(ctx, &fleet.HostDetailResponse{ // CUSTOM: hostnames",
			"}), nil // CUSTOM: hostnames",
			"HostResponseIterator: customOverlayHostNames(ctx, hostResponseIterator()), // CUSTOM: hostnames",
		},
		"server/service/labels.go": {"Hosts: customApplyHostNames(ctx, hostResponses)"},
		"frontend/pages/hosts/details/cards/HostHeader/HostHeader.tsx": {
			"// CUSTOM: hostnames\nimport HostNameEditor from \"custom/HostNameEditor\";",
			"<HostNameEditor",
		},
	}
	for file, snippets := range hooks {
		b, err := os.ReadFile(filepath.Join("..", "..", file))
		require.NoError(t, err)
		for _, s := range snippets {
			assert.True(t, strings.Contains(string(b), s), "hook missing in %s: %q", file, s)
		}
	}
}
