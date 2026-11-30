package mysql

// CUSTOM: hostnames. Makes host search also match our custom display names, and is where
// the host search hook lands (it also serves the group filter, see custom_groups.go).

import (
	"strings"

	"github.com/fleetdm/fleet/v4/server/fleet"
)

// customHostSearchLike is hooked into hostSearchLike. sql and params are the query before
// Fleet added its text search, base and args the query after. A search for "group:<name>"
// becomes a filter on the host's group (custom_groups.go); any other search also matches
// custom display names.
func customHostSearchLike(sql string, params []any, base string, args []any, match string, columns int) (string, []any) {
	if filtered, filteredParams, ok := customGroupSearch(sql, params, match, columns); ok {
		return filtered, filteredParams
	}
	return customHostNameSearchLike(base, args, match, columns)
}

// customHostNameSearchLike extends Fleet's host search, whose SQL ends with the
// search group's closing parenthesis: "... AND (col LIKE ? OR ... OR ( EXISTS (...)))".
// It reopens that group and adds one more alternative: the host has a custom display
// name matching the search. Like hostSearchLike, it needs the hosts table aliased to `h`.
//
// The clause is only added once custom_host_names exists (fleet.CustomHostNamesReady).
func customHostNameSearchLike(sql string, params []any, match string, columns int) (string, []any) {
	if !fleet.CustomHostNamesReady.Load() || len(match) == 0 || columns == 0 || !strings.HasSuffix(sql, ")") {
		return sql, params
	}
	sql = strings.TrimSuffix(sql, ")") +
		" OR EXISTS (SELECT 1 FROM custom_host_names chn WHERE chn.host_id = h.id AND chn.name LIKE ?))"
	return sql, append(params, likePattern(match))
}
