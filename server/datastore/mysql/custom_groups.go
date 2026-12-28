package mysql

// CUSTOM: groups. SQL added to Fleet's own queries for device groups
// (server/service/custom_groups.go): which policies are in scope for a host, and the
// "group:<name>" host search. Nothing here is used until fleet.CustomGroupsReady is set.

import (
	"strings"

	"github.com/fleetdm/fleet/v4/server/fleet"
)

// customGroupSearchPrefix starts a host search that filters by group instead of by text.
const customGroupSearchPrefix = "group:"

// customGroupPolicyScopeSQL keeps a policy in scope when nothing was picked for it (it then
// applies to every host), or when the host's group was. Group 0 stands for the hosts that
// are in no group. It needs the policies table aliased to `p`, and takes the host id as its
// one parameter. The same rule is in customGroupsPolicyAppliesSQL (server/service).
const customGroupPolicyScopeSQL = ` AND (NOT EXISTS (SELECT 1 FROM custom_group_policies cgp WHERE cgp.policy_id = p.id)` +
	` OR EXISTS (SELECT 1 FROM custom_group_policies cgp WHERE cgp.policy_id = p.id AND cgp.group_id = COALESCE((` +
	`SELECT cg.id FROM custom_group_hosts cgh JOIN custom_groups cg ON cg.id = cgh.group_id WHERE cgh.host_id = ?), 0)))`

// customGroupPolicyScope is hooked into the two queries that decide which policies apply
// to a host: policyQueriesForHostInScope (the policies a host is sent, and the results
// accepted from it) and ListPoliciesForHost (the policies listed on the host's page). The
// condition goes at the end of the WHERE clause, so its parameter is always the last one.
func customGroupPolicyScope(sql string, args []any, hostID uint) (string, []any) {
	if !fleet.CustomGroupsReady.Load() {
		return sql, args
	}
	if i := strings.LastIndex(sql, "ORDER BY"); i >= 0 {
		return sql[:i] + strings.TrimPrefix(customGroupPolicyScopeSQL, " ") + "\n\t" + sql[i:], append(args, hostID)
	}
	return sql + customGroupPolicyScopeSQL, append(args, hostID)
}

// customGroupSearch turns a host search for "group:<name>" into an exact filter on the
// host's group, and "group:" with no name into "hosts that are in no group" (a group's
// name is never empty). sql and params are the query before Fleet added its text search,
// which the filter replaces. Like hostSearchLike, it needs the hosts table aliased to `h`.
func customGroupSearch(sql string, params []any, match string, columns int) (string, []any, bool) {
	match = strings.TrimSpace(match)
	if !fleet.CustomGroupsReady.Load() || columns == 0 || len(match) < len(customGroupSearchPrefix) ||
		!strings.EqualFold(match[:len(customGroupSearchPrefix)], customGroupSearchPrefix) {
		return sql, params, false
	}
	name := strings.TrimSpace(match[len(customGroupSearchPrefix):])
	if name == "" {
		// Joined to the groups so that a row left behind by a deleted group does not count.
		return sql + " AND NOT EXISTS (SELECT 1 FROM custom_group_hosts cgh JOIN custom_groups cg ON cg.id = cgh.group_id" +
			" WHERE cgh.host_id = h.id)", params, true
	}
	sql += " AND EXISTS (SELECT 1 FROM custom_group_hosts cgh JOIN custom_groups cg ON cg.id = cgh.group_id" +
		" WHERE cgh.host_id = h.id AND cg.name = ?)"
	// A new slice: params may share its backing array with the arguments Fleet already appended.
	return sql, append(params[:len(params):len(params)], name), true
}
