package service

// CUSTOM: groups. Unit tests that need no database; the behavior is tested against MySQL
// in custom_groups_mysql_test.go.

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

func TestCustomValidateGroup(t *testing.T) {
	name, description, err := customValidateGroup("  Depot devices ", " Vans and depots\t")
	require.NoError(t, err)
	assert.Equal(t, "Depot devices", name)
	assert.Equal(t, "Vans and depots", description)

	for _, bad := range []struct{ name, description string }{
		{"", ""},
		{"   ", ""},
		{strings.Repeat("a", customGroupNameMaxLen+1), ""},
		{"two\nlines", ""},
		{"ok", strings.Repeat("d", customGroupDescriptionMaxLen+1)},
		{"ok", "two\nlines"},
	} {
		_, _, err := customValidateGroup(bad.name, bad.description)
		var invalid *fleet.InvalidArgumentError
		require.ErrorAs(t, err, &invalid, "%q / %q", bad.name, bad.description)
	}
	_, _, err = customValidateGroup(strings.Repeat("é", customGroupNameMaxLen), "")
	require.NoError(t, err, "the limit counts characters, not bytes")
}

// Without the feature running, every endpoint answers with an error instead of touching tables that may not exist.
func TestCustomGroupsNotInitialized(t *testing.T) {
	old, oldReady := customGroups, fleet.CustomGroupsReady.Load()
	t.Cleanup(func() {
		customGroups = old
		fleet.CustomGroupsReady.Store(oldReady)
	})
	customGroups.db, customGroups.ds, customGroups.authz = nil, nil, nil
	fleet.CustomGroupsReady.Store(false)
	ctx := viewer.NewContext(t.Context(), viewer.Viewer{User: test.UserAdmin})

	for name, call := range map[string]func() (fleet.Errorer, error){
		"list":        func() (fleet.Errorer, error) { return customListGroupsEndpoint(ctx, nil, nil) },
		"assignments": func() (fleet.Errorer, error) { return customGroupAssignmentsEndpoint(ctx, nil, nil) },
		"get":         func() (fleet.Errorer, error) { return customGetGroupEndpoint(ctx, &customGroupRequest{ID: 1}, nil) },
		"create": func() (fleet.Errorer, error) {
			return customCreateGroupEndpoint(ctx, &customCreateGroupRequest{Name: "x"}, nil)
		},
		"modify": func() (fleet.Errorer, error) {
			return customModifyGroupEndpoint(ctx, &customModifyGroupRequest{ID: 1}, nil)
		},
		"delete": func() (fleet.Errorer, error) { return customDeleteGroupEndpoint(ctx, &customGroupRequest{ID: 1}, nil) },
		"policies": func() (fleet.Errorer, error) {
			return customSetGroupPoliciesEndpoint(ctx, &customSetGroupPoliciesRequest{ID: 1}, nil)
		},
		"add hosts": func() (fleet.Errorer, error) {
			return customAddGroupHostsEndpoint(ctx, &customAddGroupHostsRequest{ID: 1}, nil)
		},
		"host group": func() (fleet.Errorer, error) { return customGetHostGroupEndpoint(ctx, &customGroupRequest{ID: 1}, nil) },
		"set group": func() (fleet.Errorer, error) {
			return customSetHostGroupEndpoint(ctx, &customSetHostGroupRequest{ID: 1}, nil)
		},
		"enroll secrets": func() (fleet.Errorer, error) { return customListGroupEnrollSecretsEndpoint(ctx, nil, nil) },
		"set enroll secret": func() (fleet.Errorer, error) {
			return customSetGroupEnrollSecretEndpoint(ctx, &customSetGroupEnrollSecretRequest{ID: 1}, nil)
		},
	} {
		resp, err := call()
		require.NoError(t, err, name)
		require.Error(t, resp.Error(), name)
	}
}

func TestCustomGroupRoutesRegistered(t *testing.T) {
	ds := new(mock.Store)
	svc, _ := newTestService(t, ds, nil, nil)
	limitStore, _ := memstore.New(0)
	h, err := MakeHandler(svc, config.TestConfig(), slog.New(slog.DiscardHandler), limitStore, nil, nil, nil)
	require.NoError(t, err)
	router := h.(interface{ Router() *mux.Router }).Router()

	found := map[string]bool{}
	err = router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		tpl, err := route.GetPathTemplate()
		if err != nil || !strings.Contains(tpl, "/fleet/custom/") {
			return nil //nolint:nilerr // routes without a template are irrelevant here
		}
		meths, _ := route.GetMethods()
		for _, m := range meths {
			found[m+" "+tpl[strings.Index(tpl, "/fleet/custom/"):]] = true
		}
		return nil
	})
	require.NoError(t, err)
	for _, route := range []string{
		"GET /fleet/custom/groups",
		"POST /fleet/custom/groups",
		"GET /fleet/custom/groups/assignments",
		"GET /fleet/custom/groups/{id:[0-9]+}",
		"PATCH /fleet/custom/groups/{id:[0-9]+}",
		"DELETE /fleet/custom/groups/{id:[0-9]+}",
		"PUT /fleet/custom/groups/{id:[0-9]+}/policies",
		"PUT /fleet/custom/policies/{id:[0-9]+}/groups",
		"POST /fleet/custom/groups/{id:[0-9]+}/hosts",
		"GET /fleet/custom/hosts/{id:[0-9]+}/group",
		"PUT /fleet/custom/hosts/{id:[0-9]+}/group",
		"GET /fleet/custom/groups/enroll_secrets",
		"PUT /fleet/custom/groups/{id:[0-9]+}/enroll_secret",
		"DELETE /fleet/custom/hosts/{id:[0-9]+}/used_by",
	} {
		assert.True(t, found[route], "route missing: %s", route)
	}
}

// Catches hooks lost in a merge.
func TestCustomGroupsHooksPresent(t *testing.T) {
	read := func(path string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", path))
		require.NoError(t, err, path)
		return string(b)
	}
	for file, hooks := range map[string][]string{
		"server/datastore/mysql/policies.go": {"\tstmt, args = customGroupPolicyScope(stmt, args, host.ID) // CUSTOM: groups\n"},
		"server/datastore/mysql/hosts.go":    {"\tquery, args = customGroupPolicyScope(query, args, host.ID) // CUSTOM: groups\n"},
		"server/datastore/mysql/mysql.go":    {"return customHostSearchLike(sql, params, base, args, match, len(columns)) // CUSTOM: hostnames, groups"},
		"server/service/custom.go":           {"InitCustomGroups(ctx, ds, dbConns, logger)", "attachCustomGroupRoutes(ue)"},
		// Both enrollment paths, right after the host exists.
		"server/service/orbit.go": {
			"\t\treturn \"\", fleet.OrbitError{Message: \"failed to enroll\"}\n\t}\n\tcustomGroupsOnEnroll(ctx, host.ID, enrollSecret) // CUSTOM: groups\n",
		},
		"server/service/osquery.go": {
			"\t\treturn \"\", newOsqueryErrorWithInvalidNode(\"save enroll failed\")\n\t}\n\tcustomGroupsOnEnroll(ctx, host.ID, enrollSecret) // CUSTOM: groups\n",
		},
		"frontend/router/index.tsx": {
			"// CUSTOM: groups\nconst LazyCustomGroupsPage = lazyPage(",
			"{/* CUSTOM: groups */}\n          <Route path=\"groups\" component={LazyCustomGroupsPage} />\n          <Route path=\"groups/:group_id\" component={LazyCustomGroupsPage} />",
		},
		"frontend/components/top_nav/SiteTopNav/navItems.ts": {"// CUSTOM: groups\n    {\n      name: \"Groups\","},
		"frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/HostActionsDropdown.tsx": {
			"// CUSTOM: groups\nimport { addHostGroupAction, withHostGroupAction } from \"custom/Groups\";",
			"addHostGroupAction(options, isGlobalAdmin || isGlobalMaintainer); // CUSTOM: groups",
			"onChange={withHostGroupAction(withHostQuickActions(onSelect))} // CUSTOM: groups, hostactions",
		},
		"frontend/test/default-handlers.ts": {
			"// CUSTOM: groups\nimport customGroupHandlers from \"custom/Groups/testHandlers\";",
			"...customGroupHandlers, // CUSTOM: groups",
		},
		"frontend/pages/hosts/details/cards/HostHeader/HostHeader.tsx": {
			"// CUSTOM: groups\nimport { HostGroupPicker } from \"custom/Groups\";",
			"{/* CUSTOM: groups */}\n          <HostGroupPicker host={summaryData} deviceUser={deviceUser} />",
		},
		"frontend/pages/hosts/ManageHostsPage/ManageHostsPage.tsx": {
			"// CUSTOM: groups\nimport { HostGroupFilter, useHostSearchFromUrl } from \"custom/Groups\";",
			"const customTableKey = useHostSearchFromUrl(",
			"  ); // CUSTOM: groups\n",
			"        key={customTableKey} // CUSTOM: groups\n",
			"{/* CUSTOM: groups */}\n          <HostGroupFilter\n            search={searchQuery}",
		},
		"frontend/pages/hosts/ManageHostsPage/HostTableConfig.tsx": {
			"// CUSTOM: groups\nimport { hostGroupColumn } from \"custom/Groups\";",
			"hostGroupColumn as IHostTableColumnConfig, // CUSTOM: groups",
		},
		"frontend/pages/policies/ManagePoliciesPage/components/PoliciesTable/PoliciesTableConfig.tsx": {
			"// CUSTOM: groups\nimport { policyGroupsColumn } from \"custom/Groups\";",
			"policyGroupsColumn as IDataColumn, // CUSTOM: groups",
		},
	} {
		content := read(file)
		for _, hook := range hooks {
			assert.True(t, strings.Contains(content, hook), "hook missing in %s: %q", file, hook)
		}
	}
	// The policy scope must be applied exactly twice: to what hosts are sent, and to what their page lists.
	assert.Equal(t, 1, strings.Count(read("server/datastore/mysql/policies.go"), "customGroupPolicyScope("))
	assert.Equal(t, 1, strings.Count(read("server/datastore/mysql/hosts.go"), "customGroupPolicyScope("))
}

func TestCustomGroupsOnEnrollNeverPanics(t *testing.T) {
	old, oldReady := customGroups, fleet.CustomGroupsReady.Load()
	t.Cleanup(func() {
		customGroups = old
		fleet.CustomGroupsReady.Store(oldReady)
	})
	// Enrollment calls this for every host, also when our feature never started.
	customGroups.db = nil
	for _, ready := range []bool{false, true} {
		fleet.CustomGroupsReady.Store(ready)
		require.NotPanics(t, func() { customGroupsOnEnroll(t.Context(), 1, "secret") })
	}
}

func TestCustomEnrollSecretID(t *testing.T) {
	// sha256("abc"), the value MySQL's SHA2('abc', 256) returns.
	assert.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", customEnrollSecretID("abc"))
	assert.NotEqual(t, customEnrollSecretID("abc"), customEnrollSecretID("abc "))
}
