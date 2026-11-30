package mysql

// CUSTOM: hostnames. The SQL added to host search for custom display names. Not parallel:
// it flips a package-level switch. The query itself is run against MySQL in
// server/service/custom_host_names_mysql_test.go.

import (
	"strings"
	"testing"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomHostNameSearchLike(t *testing.T) {
	old := fleet.CustomHostNamesReady.Load()
	t.Cleanup(func() { fleet.CustomHostNamesReady.Store(old) })
	const base = "SELECT h.id FROM hosts h WHERE TRUE"

	// Off (Fleet's default): exactly Fleet's own SQL and parameters.
	fleet.CustomHostNamesReady.Store(false)
	offSQL, offArgs := hostSearchLike(base, []any{"x"}, "lis", "h.hostname", "h.uuid")
	assert.NotContains(t, offSQL, "custom_host_names")
	assert.Len(t, offArgs, 4) // existing param, two columns, host_emails

	// On: one more alternative inside the same search group, one more parameter, at the end.
	fleet.CustomHostNamesReady.Store(true)
	onSQL, onArgs := hostSearchLike(base, []any{"x"}, "lis", "h.hostname", "h.uuid")
	require.True(t, strings.HasPrefix(onSQL, strings.TrimSuffix(offSQL, ")")), "Fleet's part of the SQL must be unchanged:\n%s", onSQL)
	assert.True(t, strings.HasSuffix(onSQL, " OR EXISTS (SELECT 1 FROM custom_host_names chn WHERE chn.host_id = h.id AND chn.name LIKE ?))"), onSQL)
	assert.Equal(t, strings.Count(onSQL, "("), strings.Count(onSQL, ")"), "unbalanced parentheses:\n%s", onSQL)
	assert.Equal(t, strings.Count(onSQL, "?"), len(onArgs)-1, "one placeholder per parameter (the first parameter belongs to the base query)")
	assert.Equal(t, append(append([]any{}, offArgs...), "%lis%"), onArgs)

	// LIKE wildcards typed by the user are escaped, as in Fleet's own search.
	_, args := hostSearchLike(base, nil, "50%_", "h.hostname")
	assert.Equal(t, `%50\%\_%`, args[len(args)-1])

	// No search text, or no columns: nothing is added.
	for _, c := range []struct {
		match   string
		columns []string
	}{{"", []string{"h.hostname"}}, {"lis", nil}} {
		sql, args := hostSearchLike(base, nil, c.match, c.columns...)
		assert.Equal(t, base, sql)
		assert.Empty(t, args)
	}
}
