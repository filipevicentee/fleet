package service

// CUSTOM: groups. Device groups against a real MySQL with Fleet's schema, through Fleet's
// own datastore queries: which policies a host is sent and shown, clean-up of stored
// results, and the "group:" host search. Needs MYSQL_TEST=1 and
// `docker compose up -d mysql_test`; it does not need Redis.

import (
	"context"
	"log/slog"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/datastore/mysql/mysqltest"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomGroupsMySQL(t *testing.T) {
	ds, dbConns := mysqltest.CreateNamedMySQLDSWithConns(t, t.Name())
	ctx := t.Context()

	old, oldReady, oldNamesReady := customGroups, fleet.CustomGroupsReady.Load(), fleet.CustomHostNamesReady.Load()
	t.Cleanup(func() {
		customGroups = old
		fleet.CustomGroupsReady.Store(oldReady)
		fleet.CustomHostNamesReady.Store(oldNamesReady)
	})
	fleet.CustomGroupsReady.Store(false)
	fleet.CustomHostNamesReady.Store(false)

	author := test.NewUser(t, ds, "Author", "author@example.com", true)
	newHost := func(name, platform string) *fleet.Host {
		h, err := ds.NewHost(ctx, &fleet.Host{
			DetailUpdatedAt: time.Now(), LabelUpdatedAt: time.Now(), PolicyUpdatedAt: time.Now(), SeenTime: time.Now(),
			OsqueryHostID: new(name), NodeKey: new(name), UUID: uuid.New().String(),
			Hostname: name, ComputerName: name, Platform: platform,
		})
		require.NoError(t, err)
		return h
	}
	newPolicy := func(name, platform string) uint {
		p, err := ds.NewGlobalPolicy(ctx, &author.ID, fleet.PolicyPayload{Name: name, Query: "SELECT 1 -- " + name, Platform: platform})
		require.NoError(t, err)
		return p.ID
	}
	officePC, officeMac := newHost("office-pc", "windows"), newHost("office-mac", "darwin")
	depotPC, loosePC := newHost("depot-pc", "windows"), newHost("loose-pc", "windows")
	everyone := newPolicy("Firewall is on", "")
	bitlocker, filevault := newPolicy("BitLocker is on", "windows"), newPolicy("FileVault is on", "darwin")
	noCards, usb := newPolicy("Chrome does not save cards", "windows"), newPolicy("USB storage is off", "")

	// What Fleet would send the host, and what it lists on the host's page.
	sent := func(h *fleet.Host) []uint {
		queries, err := ds.PolicyQueriesForHost(ctx, h)
		require.NoError(t, err)
		ids := make([]uint, 0, len(queries))
		for id := range queries {
			n, err := strconv.ParseUint(id, 10, 32)
			require.NoError(t, err)
			ids = append(ids, uint(n))
		}
		slices.Sort(ids)
		return ids
	}
	listed := func(h *fleet.Host) []uint {
		policies, err := ds.ListPoliciesForHost(ctx, h)
		require.NoError(t, err)
		ids := make([]uint, 0, len(policies))
		for _, p := range policies {
			ids = append(ids, p.ID)
		}
		slices.Sort(ids)
		return ids
	}
	scope := func(h *fleet.Host, want ...uint) {
		t.Helper()
		slices.Sort(want)
		assert.Equal(t, want, sent(h), "policies sent to %s", h.Hostname)
		assert.Equal(t, want, listed(h), "policies listed for %s", h.Hostname)
	}
	stored := func(h *fleet.Host, policyID uint) (n int) {
		require.NoError(t, dbConns.Primary.GetContext(ctx, &n, `SELECT COUNT(*) FROM policy_membership WHERE host_id = ? AND policy_id = ?`, h.ID, policyID))
		return n
	}
	report := func(h *fleet.Host, results map[uint]*bool) {
		_, err := ds.RecordPolicyQueryExecutions(ctx, h, results, time.Now(), false, nil)
		require.NoError(t, err)
	}

	// Before the feature runs, Fleet behaves as stock: platform is the only filter.
	scope(officePC, everyone, bitlocker, noCards, usb)
	scope(officeMac, everyone, filevault, usb)
	// Every PC reports on every Windows policy; the card policy fails everywhere.
	for _, pc := range []*fleet.Host{officePC, depotPC, loosePC} {
		report(pc, map[uint]*bool{everyone: new(true), bitlocker: new(true), noCards: new(false), usb: new(false)})
	}

	InitCustomGroups(ctx, ds, dbConns, slog.New(slog.DiscardHandler))
	require.True(t, fleet.CustomGroupsReady.Load(), "startup must switch the feature on once the tables exist")
	require.NoError(t, customGroupsEnsureTables(ctx, dbConns.Primary), "creating the tables again must be a no-op")
	// With no groups yet, nothing changes.
	scope(officePC, everyone, bitlocker, noCards, usb)

	as := func(u *fleet.User) context.Context { return viewer.NewContext(ctx, viewer.Viewer{User: u}) }
	admin, maintainer, observer := as(test.UserAdmin), as(test.UserMaintainer), as(test.UserObserver)
	var forbidden *authz.Forbidden
	var invalid *fleet.InvalidArgumentError
	var conflict *fleet.ConflictError

	create := func(c context.Context, name, description string) customGroupResponse {
		resp, err := customCreateGroupEndpoint(c, &customCreateGroupRequest{Name: name, Description: description}, nil)
		require.NoError(t, err)
		return resp.(customGroupResponse)
	}
	setPolicies := func(c context.Context, groupID uint, ids ...uint) customGroupResponse {
		resp, err := customSetGroupPoliciesEndpoint(c, &customSetGroupPoliciesRequest{ID: groupID, PolicyIDs: ids}, nil)
		require.NoError(t, err)
		return resp.(customGroupResponse)
	}
	setGroup := func(c context.Context, h *fleet.Host, groupID *uint) customHostGroupResponse {
		resp, err := customSetHostGroupEndpoint(c, &customSetHostGroupRequest{ID: h.ID, GroupID: groupID}, nil)
		require.NoError(t, err)
		return resp.(customHostGroupResponse)
	}

	// Groups: created by admins and maintainers, names are unique whatever the case.
	require.ErrorAs(t, create(observer, "Office devices", "").Err, &forbidden)
	require.ErrorAs(t, create(admin, "   ", "").Err, &invalid)
	created := create(admin, "  Office devices ", "Laptops in the offices")
	require.NoError(t, created.Err)
	office := created.Group.ID
	assert.Equal(t, "Office devices", created.Group.Name)
	require.ErrorAs(t, create(admin, "office DEVICES", "").Err, &conflict)
	created = create(maintainer, "Depot devices", "")
	require.NoError(t, created.Err)
	depot := created.Group.ID

	// Hosts: one group per host; observers cannot assign.
	require.ErrorAs(t, setGroup(observer, officePC, &office).Err, &forbidden)
	require.ErrorAs(t, setGroup(admin, officePC, new(uint(9999))).Err, &invalid)
	hostResp := setGroup(admin, officePC, &office)
	require.NoError(t, hostResp.Err)
	assert.Equal(t, "Office devices", hostResp.Group.Name)
	addResp, err := customAddGroupHostsEndpoint(admin, &customAddGroupHostsRequest{ID: office, HostIDs: []uint{officeMac.ID, depotPC.ID}}, nil)
	require.NoError(t, err)
	require.NoError(t, addResp.Error())
	require.NoError(t, setGroup(maintainer, depotPC, &depot).Err, "assigning again moves the host")
	unknownHost, err := customAddGroupHostsEndpoint(admin, &customAddGroupHostsRequest{ID: depot, HostIDs: []uint{loosePC.ID, 99999}}, nil)
	require.NoError(t, err)
	require.True(t, fleet.IsNotFound(unknownHost.Error()), "an unknown host refuses the whole request: %v", unknownHost.Error())

	getGroup := func(c context.Context, id uint) *customGroupDetail {
		resp, err := customGetGroupEndpoint(c, &customGroupRequest{ID: id}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
		return resp.(customGroupResponse).Group
	}
	officeDetail := getGroup(observer, office)
	require.Len(t, officeDetail.Hosts, 2)
	assert.Equal(t, []string{"office-mac", "office-pc"}, []string{officeDetail.Hosts[0].DisplayName, officeDetail.Hosts[1].DisplayName})
	assert.Len(t, getGroup(observer, depot).Hosts, 1, "the refused request must not have added loose-pc")

	// Policies: assigning the card policy to the depot takes it away from everyone else,
	// including the results they had already reported.
	require.ErrorAs(t, setPolicies(observer, depot, noCards).Err, &forbidden)
	require.ErrorAs(t, setPolicies(admin, depot, noCards, 99999).Err, &invalid)
	require.Equal(t, 1, stored(officePC, noCards))
	require.NoError(t, setPolicies(admin, depot, bitlocker, noCards, usb, noCards).Err)
	require.NoError(t, setPolicies(admin, office, bitlocker, filevault).Err)
	assert.Equal(t, []uint{bitlocker, noCards, usb}, getGroup(admin, depot).PolicyIDs)

	// One group holds Macs and PCs: the policy's platform still decides between them.
	scope(officePC, everyone, bitlocker)
	scope(officeMac, everyone, filevault)
	scope(depotPC, everyone, bitlocker, noCards, usb)
	scope(loosePC, everyone) // a host without a group gets only the policies without a group

	// Stored results are not touched while the assignments are still being arranged.
	sweepIfSettled := func(settle time.Duration) bool {
		swept, err := customGroupsSweepIfSettled(ctx, settle)
		require.NoError(t, err)
		return swept
	}
	require.False(t, sweepIfSettled(customGroupsSettleTime), "a change made just now has not settled")
	assert.Equal(t, 1, stored(officePC, noCards))
	assert.Equal(t, 1, stored(loosePC, bitlocker))
	// The case from the lab: the policies were ticked in the group first and the device was
	// added a moment later. It keeps the result it had already reported.
	require.NoError(t, setGroup(admin, loosePC, &depot).Err)
	scope(loosePC, everyone, bitlocker, noCards, usb)
	require.False(t, sweepIfSettled(customGroupsSettleTime))
	assert.Equal(t, 1, stored(loosePC, bitlocker))
	assert.Equal(t, 1, stored(loosePC, noCards))
	require.NoError(t, setGroup(admin, loosePC, nil).Err)
	scope(loosePC, everyone)

	// Once the assignments have settled, results of policies that no longer apply go away.
	require.True(t, sweepIfSettled(0))
	assert.Zero(t, stored(officePC, noCards), "result of a policy that left the host's scope")
	assert.Zero(t, stored(loosePC, usb))
	assert.Zero(t, stored(loosePC, bitlocker))
	assert.Equal(t, 1, stored(depotPC, noCards), "the depot host keeps its result")
	assert.Equal(t, 1, stored(officePC, bitlocker), "saving the depot first did not cost the office its result")
	assert.Equal(t, 1, stored(officePC, everyone), "results of policies without a group are never touched")
	failing, _, err := ds.FailingPoliciesCount(ctx, officePC)
	require.NoError(t, err)
	assert.Zero(t, failing, "office-pc only failed policies that no longer apply to it")
	require.False(t, sweepIfSettled(0), "nothing changed since the last clean-up")

	// A host cannot report on a policy outside its group (Fleet checks reports with this query).
	accepted, err := ds.PolicyQueriesForHostFiltered(ctx, officePC, []uint{bitlocker, noCards})
	require.NoError(t, err)
	assert.Len(t, accepted, 1)
	assert.Contains(t, accepted, strconv.Itoa(int(bitlocker))) //nolint:gosec // small test id

	// The lists the interface uses.
	assignResp, err := customGroupAssignmentsEndpoint(observer, nil, nil)
	require.NoError(t, err)
	assignments := assignResp.(customGroupAssignmentsResponse)
	require.NoError(t, assignments.Err)
	assert.Equal(t, map[uint]uint{officePC.ID: office, officeMac.ID: office, depotPC.ID: depot}, assignments.HostGroups)
	assert.Equal(t, map[uint][]uint{bitlocker: {office, depot}, filevault: {office}, noCards: {depot}, usb: {depot}}, assignments.PolicyGroups)
	listResp, err := customListGroupsEndpoint(observer, nil, nil)
	require.NoError(t, err)
	groups := listResp.(customGroupsResponse).Groups
	require.Len(t, groups, 2)
	assert.Equal(t, customGroup{ID: depot, Name: "Depot devices", HostCount: 1, PolicyCount: 3}, groups[0])
	assert.Equal(t, uint(2), groups[1].HostCount)

	// Host search: "group:<name>" is an exact filter, in every list Fleet builds with its search.
	filter := fleet.TeamFilter{User: test.UserAdmin}
	search := func(q string) []uint {
		hosts, err := ds.ListHosts(ctx, filter, fleet.HostListOptions{ListOptions: fleet.ListOptions{MatchQuery: q}})
		require.NoError(t, err, q)
		ids := make([]uint, 0, len(hosts))
		for _, h := range hosts {
			ids = append(ids, h.ID)
		}
		return ids
	}
	assert.ElementsMatch(t, []uint{officePC.ID, officeMac.ID}, search("group:Office devices"))
	assert.ElementsMatch(t, []uint{depotPC.ID}, search("GROUP: depot DEVICES "))
	assert.Empty(t, search("group:Office"), "the name has to match exactly")
	// No name: the devices that are in no group, to find the ones still to be sorted.
	assert.ElementsMatch(t, []uint{loosePC.ID}, search("group:"))
	assert.ElementsMatch(t, []uint{loosePC.ID}, search(" GROUP: "))
	noGroup, err := ds.CountHosts(ctx, filter, fleet.HostListOptions{ListOptions: fleet.ListOptions{MatchQuery: "group:"}})
	require.NoError(t, err)
	assert.Equal(t, 1, noGroup)
	assert.ElementsMatch(t, []uint{officePC.ID, officeMac.ID}, search("office-"), "text search is unchanged")
	count, err := ds.CountHosts(ctx, filter, fleet.HostListOptions{ListOptions: fleet.ListOptions{MatchQuery: "group:Office devices"}})
	require.NoError(t, err)
	assert.Equal(t, 2, count)
	picked, err := ds.SearchHosts(ctx, filter, "group:Depot devices", false)
	require.NoError(t, err)
	require.Len(t, picked, 1)
	assert.Equal(t, depotPC.ID, picked[0].ID)

	// Moving a host changes its policies at once and asks it to report again; what it had stored for
	// policies that no longer apply is removed after the assignments have settled.
	report(depotPC, map[uint]*bool{everyone: new(true), bitlocker: new(true), noCards: new(false), usb: new(false)})
	require.NoError(t, ds.UpdateHostRefetchRequested(ctx, depotPC.ID, false))
	require.NoError(t, setGroup(admin, depotPC, &office).Err)
	scope(depotPC, everyone, bitlocker)
	assert.Equal(t, 1, stored(depotPC, noCards))
	require.True(t, sweepIfSettled(0))
	assert.Zero(t, stored(depotPC, noCards))
	assert.Zero(t, stored(depotPC, usb))
	assert.Equal(t, 1, stored(depotPC, bitlocker))
	moved, err := ds.Host(ctx, depotPC.ID)
	require.NoError(t, err)
	assert.True(t, moved.RefetchRequested)
	// Out of any group: back to the policies everyone gets.
	require.NoError(t, setGroup(admin, depotPC, nil).Err)
	scope(depotPC, everyone)
	getHostResp, err := customGetHostGroupEndpoint(observer, &customGroupRequest{ID: depotPC.ID}, nil)
	require.NoError(t, err)
	assert.Nil(t, getHostResp.(customHostGroupResponse).Group)

	// A group that still has policies cannot be deleted: its policies would silently start applying to everyone.
	del := func(c context.Context, id uint) error {
		resp, err := customDeleteGroupEndpoint(c, &customGroupRequest{ID: id}, nil)
		require.NoError(t, err)
		return resp.Error()
	}
	require.ErrorAs(t, del(observer, office), &forbidden)
	require.ErrorAs(t, del(admin, office), &conflict)
	// Taking a policy out of its last group is the explicit step that makes it apply to everyone again.
	require.NoError(t, setPolicies(admin, office).Err)
	scope(officeMac, everyone, filevault)
	scope(officePC, everyone) // BitLocker is still a depot policy
	scope(loosePC, everyone)  // and so stays away from hosts outside the depot
	require.NoError(t, del(admin, office))
	require.True(t, fleet.IsNotFound(del(admin, office)))
	assignResp, err = customGroupAssignmentsEndpoint(admin, nil, nil)
	require.NoError(t, err)
	assert.Empty(t, assignResp.(customGroupAssignmentsResponse).HostGroups, "deleting a group releases its hosts")

	// Renaming keeps everything attached; hosts deleted from Fleet stop counting.
	modResp, err := customModifyGroupEndpoint(admin, &customModifyGroupRequest{ID: depot, Name: new("Depots")}, nil)
	require.NoError(t, err)
	require.NoError(t, modResp.Error())
	require.NoError(t, setGroup(admin, depotPC, &depot).Err)
	assert.ElementsMatch(t, []uint{depotPC.ID}, search("group:Depots"))
	scope(depotPC, everyone, bitlocker, noCards, usb)
	require.NoError(t, ds.DeleteHost(ctx, depotPC.ID))
	depots := getGroup(admin, depot)
	assert.Zero(t, depots.HostCount)
	assert.Empty(t, depots.Hosts)

	// Switched off (Fleet's default), policies and search behave exactly as upstream.
	fleet.CustomGroupsReady.Store(false)
	scope(loosePC, everyone, bitlocker, noCards, usb)
	assert.Empty(t, search("group:Depots"))
}
