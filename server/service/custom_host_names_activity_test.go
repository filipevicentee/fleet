package service

// CUSTOM: hostnames. Display names in the activity feed. Not parallel: swaps package state.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	"github.com/fleetdm/fleet/v4/server/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func customTestActivity(details string) *activity_api.Activity {
	raw := json.RawMessage(details)
	return &activity_api.Activity{Type: "test", Details: &raw}
}

func TestCustomOverlayActivityNames(t *testing.T) {
	store := setupCustomHostNamesForTest(t, new(mock.Store), map[uint]string{1: "LIS-WIN-001", 2: "LIS-MBP-002"})

	renamed := customTestActivity(`{"host_id":1,"host_display_name":"kO9VLDhTy.4T","host_serial":"6JH1NP200CTV","script_execution_id":"abc","async":true}`)
	noRow := customTestActivity(`{"host_id":3,"host_display_name":"untouched"}`)
	noHost := customTestActivity(`{"name":"some label"}`)
	many := customTestActivity(`{"host_ids":[2,3,1],"host_display_names":["mac","other","pc"],"team_id":null}`)
	mismatched := customTestActivity(`{"host_ids":[1],"host_display_names":["a","b"]}`)
	noDetails := &activity_api.Activity{Type: "test"}
	activities := []*activity_api.Activity{renamed, noRow, noHost, many, mismatched, noDetails, nil}

	customOverlayActivityNames(t.Context(), activities)

	// Only the name changes; every other field is kept as it was.
	assert.JSONEq(t, `{"host_id":1,"host_display_name":"LIS-WIN-001","host_serial":"6JH1NP200CTV","script_execution_id":"abc","async":true}`, string(*renamed.Details))
	assert.JSONEq(t, `{"host_id":3,"host_display_name":"untouched"}`, string(*noRow.Details))
	assert.Equal(t, `{"name":"some label"}`, string(*noHost.Details), "activities without a host are not even re-encoded")
	assert.JSONEq(t, `{"host_ids":[2,3,1],"host_display_names":["LIS-MBP-002","other","LIS-WIN-001"],"team_id":null}`, string(*many.Details))
	assert.JSONEq(t, `{"host_ids":[1],"host_display_names":["a","b"]}`, string(*mismatched.Details))
	assert.Nil(t, noDetails.Details)
	assert.Equal(t, 1, store.allCnt, "names are loaded once per list")

	// A page of activities that mention no host costs no query at all.
	store.allCnt = 0
	customOverlayActivityNames(t.Context(), []*activity_api.Activity{customTestActivity(`{"name":"x"}`)})
	assert.Zero(t, store.allCnt)

	// A failing lookup leaves the stored names in place instead of breaking the feed.
	store.err = errors.New("db down")
	failing := customTestActivity(`{"host_id":1,"host_display_name":"original"}`)
	customOverlayActivityNames(t.Context(), []*activity_api.Activity{failing})
	assert.JSONEq(t, `{"host_id":1,"host_display_name":"original"}`, string(*failing.Details))
}

func TestCustomOverlayActivityNamesNotInitialized(t *testing.T) {
	old := customHostNames
	customHostNames.store = nil
	t.Cleanup(func() { customHostNames = old })
	a := customTestActivity(`{"host_id":1,"host_display_name":"original"}`)
	customOverlayActivityNames(t.Context(), []*activity_api.Activity{a})
	assert.JSONEq(t, `{"host_id":1,"host_display_name":"original"}`, string(*a.Details))
}

// Hooks for search, the activity feed and the default hosts-table columns.
func TestCustomHostNamesSearchAndActivityHooksPresent(t *testing.T) {
	read := func(path string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", path))
		require.NoError(t, err, path)
		return string(b)
	}
	assert.Contains(t, read("server/datastore/mysql/mysql.go"),
		"return customHostSearchLike(sql, params, base, args, match, len(columns)) // CUSTOM: hostnames, groups")
	assert.Equal(t, 2, strings.Count(read("server/activity/internal/service/handler.go"),
		"Activities: api.ApplyCustomActivityOverlay(ctx, activities), // CUSTOM: hostnames"),
		"both activity list endpoints (global feed and host page) must apply the overlay")

	table := read("frontend/pages/hosts/ManageHostsPage/HostTableConfig.tsx")
	start := strings.Index(table, "// CUSTOM: hostcolumns")
	require.GreaterOrEqual(t, start, 0, "hostcolumns hook missing")
	list := table[start:]
	list = list[:strings.Index(list, "];")]
	assert.Contains(t, list, "const defaultHiddenColumns = [")
	assert.NotContains(t, list, `"device_mapping",`, "User email must not be hidden by default")
	assert.NotContains(t, list, `"hardware_serial",`, "Serial number must not be hidden by default")
}
