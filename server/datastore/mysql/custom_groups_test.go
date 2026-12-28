package mysql

// CUSTOM: groups. The SQL added to Fleet's queries for device groups. Not parallel: it
// flips package-level switches. The queries themselves are run against MySQL in
// server/service/custom_groups_mysql_test.go.

import (
	"strings"
	"testing"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomGroupPolicyScope(t *testing.T) {
	old := fleet.CustomGroupsReady.Load()
	t.Cleanup(func() { fleet.CustomGroupsReady.Store(old) })

	// Off (Fleet's default): the statement Fleet built, untouched.
	fleet.CustomGroupsReady.Store(false)
	sql, args := customGroupPolicyScope(policyQueriesForHostStmt, []any{1, 2}, 7)
	assert.Equal(t, policyQueriesForHostStmt, sql)
	assert.Equal(t, []any{1, 2}, args)

	// On: one condition at the end of the WHERE clause, its parameter last.
	fleet.CustomGroupsReady.Store(true)
	sql, args = customGroupPolicyScope(policyQueriesForHostStmt+" AND p.id IN (?, ?)", []any{1, 2}, 7)
	require.True(t, strings.HasPrefix(sql, policyQueriesForHostStmt+" AND p.id IN (?, ?) AND ("), sql)
	assert.True(t, strings.HasSuffix(sql, "cgh.host_id = ?), 0)))"), sql)
	assert.Equal(t, strings.Count(sql, "("), strings.Count(sql, ")"), "unbalanced parentheses:\n%s", sql)
	assert.Equal(t, []any{1, 2, uint(7)}, args)

	// A statement that ends with ORDER BY gets the condition in front of it.
	sql, args = customGroupPolicyScope("SELECT p.id FROM policies p WHERE p.x = ?\n\tORDER BY p.name", []any{"a"}, 7)
	assert.Less(t, strings.Index(sql, "custom_group_policies"), strings.Index(sql, "ORDER BY"), sql)
	assert.True(t, strings.HasSuffix(sql, "ORDER BY p.name"), sql)
	assert.Contains(t, sql, "WHERE p.x = ?\n\tAND (NOT EXISTS")
	assert.Equal(t, []any{"a", uint(7)}, args)
}

func TestCustomGroupSearch(t *testing.T) {
	oldGroups, oldNames := fleet.CustomGroupsReady.Load(), fleet.CustomHostNamesReady.Load()
	t.Cleanup(func() {
		fleet.CustomGroupsReady.Store(oldGroups)
		fleet.CustomHostNamesReady.Store(oldNames)
	})
	fleet.CustomHostNamesReady.Store(false)
	const base = "SELECT h.id FROM hosts h WHERE TRUE"

	// Off: "group:" is searched as plain text, exactly as Fleet would.
	fleet.CustomGroupsReady.Store(false)
	sql, args := hostSearchLike(base, []any{"x"}, "group:Depot", "h.hostname")
	assert.NotContains(t, sql, "custom_group")
	assert.Equal(t, []any{"x", "%group:Depot%", "%group:Depot%"}, args)

	// On: the text search is replaced by an exact filter on the group's name.
	fleet.CustomGroupsReady.Store(true)
	params := make([]any, 1, 8) // spare capacity, as Fleet's own appends leave behind
	params[0] = "x"
	sql, args = hostSearchLike(base, params, "  GROUP: Depot devices ", "h.hostname", "h.uuid")
	assert.Equal(t, base+" AND EXISTS (SELECT 1 FROM custom_group_hosts cgh JOIN custom_groups cg ON cg.id = cgh.group_id WHERE cgh.host_id = h.id AND cg.name = ?)", sql)
	assert.Equal(t, []any{"x", "Depot devices"}, args)
	assert.NotContains(t, sql, "LIKE")

	// No name: the hosts that are in no group. Nothing is searched as text, no parameter is added.
	sql, args = hostSearchLike(base, []any{"x"}, " group: ", "h.hostname")
	assert.Equal(t, base+" AND NOT EXISTS (SELECT 1 FROM custom_group_hosts cgh JOIN custom_groups cg ON cg.id = cgh.group_id WHERE cgh.host_id = h.id)", sql)
	assert.Equal(t, []any{"x"}, args)

	// Any other search is untouched by the group filter.
	sql, args = hostSearchLike(base, []any{"x"}, "depot", "h.hostname")
	assert.NotContains(t, sql, "custom_group")
	assert.Len(t, args, 3)

	// No search columns (the caller doesn't search): nothing is added.
	sql, args = hostSearchLike(base, nil, "group:Depot")
	assert.Equal(t, base, sql)
	assert.Empty(t, args)
}
