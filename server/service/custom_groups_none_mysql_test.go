package service

// CUSTOM: groups. "Devices with no group" as something a policy or an app can be for.

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/datastore/mysql/mysqltest"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomNoGroupPoliciesMySQL(t *testing.T) {
	ds, dbConns := mysqltest.CreateNamedMySQLDSWithConns(t, t.Name())
	c := newCustomCoreTestOn(t, ds, dbConns)
	old, ready := customGroups, fleet.CustomGroupsReady.Load()
	t.Cleanup(func() {
		customGroups = old
		fleet.CustomGroupsReady.Store(ready)
	})
	InitCustomGroups(c.ctx, ds, dbConns, slog.New(slog.DiscardHandler))
	admin := c.as(c.admin)

	pc, loose := c.newHost("office-pc", "windows", true), c.newHost("loose-pc", "windows", true)
	policy, err := ds.NewGlobalPolicy(c.ctx, &c.admin.ID, fleet.PolicyPayload{Name: "No other admins", Query: "SELECT 1"})
	require.NoError(t, err)
	newGroup := func(name string) uint {
		resp, err := customCreateGroupEndpoint(admin, &customCreateGroupRequest{Name: name}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
		return resp.(customGroupResponse).Group.ID
	}
	move := func(h *fleet.Host, group *uint) {
		t.Helper()
		resp, err := customSetHostGroupEndpoint(admin, &customSetHostGroupRequest{ID: h.ID, GroupID: group}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
	}
	svc := &customLogRecorder{}
	setGroups := func(ctx context.Context, policyID uint, groups ...uint) error {
		resp, err := customSetPolicyGroupsEndpoint(ctx, &customSetPolicyGroupsRequest{ID: policyID, GroupIDs: groups}, svc)
		require.NoError(t, err)
		return resp.Error()
	}
	// The devices the policy is for, asked in each of the places that decide it.
	appliesTo := func(want ...*fleet.Host) {
		t.Helper()
		for _, h := range []*fleet.Host{pc, loose} {
			wanted := false
			for _, w := range want {
				wanted = wanted || w.ID == h.ID
			}
			sent, err := ds.PolicyQueriesForHost(c.ctx, h)
			require.NoError(t, err)
			assert.Equal(t, wanted, len(sent) == 1, "sent to %s", h.Hostname)
			listed, err := ds.ListPoliciesForHost(c.ctx, h)
			require.NoError(t, err)
			assert.Equal(t, wanted, len(listed) == 1, "listed for %s", h.Hostname)
			assert.Equal(t, wanted, c.count(`SELECT COUNT(*) FROM policies p JOIN hosts h WHERE h.id = ? AND `+customGroupsPolicyAppliesSQL("p.id", "h.id"), h.ID) == 1, "applies to %s", h.Hostname)
		}
	}

	office, depot := newGroup("Office"), newGroup("Depot")
	move(pc, &office)

	// Nothing picked: every device, in a group or not.
	appliesTo(pc, loose)

	require.NoError(t, setGroups(admin, policy.ID, customNoGroupID))
	appliesTo(loose)
	require.Len(t, svc.entries, 1)
	assert.Equal(t, customLogPolicyGroups, svc.entries[0].kind)
	assert.Equal(t, []any{customNoGroupName}, svc.entries[0].details["groups"])
	resp, err := customGroupAssignmentsEndpoint(admin, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, map[uint][]uint{policy.ID: {customNoGroupID}}, resp.(customGroupAssignmentsResponse).PolicyGroups)

	require.NoError(t, setGroups(admin, policy.ID, customNoGroupID))
	assert.Len(t, svc.entries, 1, "nothing changed, nothing to log")

	// Together with a group, and with one only.
	require.NoError(t, setGroups(admin, policy.ID, office, customNoGroupID, office))
	appliesTo(pc, loose)
	assert.Equal(t, []any{customNoGroupName, "Office"}, svc.entries[1].details["groups"])
	require.NoError(t, setGroups(admin, policy.ID, depot, customNoGroupID))
	appliesTo(loose)
	require.NoError(t, setGroups(admin, policy.ID, depot))
	appliesTo()

	// Moving a device changes it at once, both ways.
	require.NoError(t, setGroups(admin, policy.ID, customNoGroupID))
	move(pc, nil)
	appliesTo(pc, loose)
	move(loose, &depot)
	appliesTo(pc)

	// A stored answer goes once the device is out of the policy's reach, and only then.
	c.exec(`INSERT INTO policy_membership (policy_id, host_id, passes) VALUES (?, ?, 0), (?, ?, 0)`, policy.ID, pc.ID, policy.ID, loose.ID)
	require.NoError(t, customGroupsSweep(c.ctx))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM policy_membership WHERE host_id = ?`, pc.ID))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM policy_membership WHERE host_id = ?`, loose.ID))

	// Saving the policies of a group leaves the other half of the choice alone.
	saved, err := customSetGroupPoliciesEndpoint(admin, &customSetGroupPoliciesRequest{ID: office, PolicyIDs: []uint{policy.ID}}, nil)
	require.NoError(t, err)
	require.NoError(t, saved.Error())
	saved, err = customSetGroupPoliciesEndpoint(admin, &customSetGroupPoliciesRequest{ID: office}, nil)
	require.NoError(t, err)
	require.NoError(t, saved.Error())
	appliesTo(pc)

	// "No group" is not a group: it has no page, and nothing can be put in it or taken away.
	saved, err = customSetGroupPoliciesEndpoint(admin, &customSetGroupPoliciesRequest{ID: customNoGroupID}, nil)
	require.NoError(t, err)
	require.True(t, fleet.IsNotFound(saved.Error()))
	deleted, err := customDeleteGroupEndpoint(admin, &customGroupRequest{ID: customNoGroupID}, nil)
	require.NoError(t, err)
	require.True(t, fleet.IsNotFound(deleted.Error()))
	appliesTo(pc)

	// A row left behind by a group that is gone leaves the device in no group.
	c.exec(`INSERT INTO custom_group_hosts (host_id, group_id) VALUES (?, 9999)`, pc.ID)
	appliesTo(pc)

	// Refused: people who may not, a group or a policy that is not there. Nothing is saved.
	var forbidden *authz.Forbidden
	require.ErrorAs(t, setGroups(c.as(test.UserObserver), policy.ID), &forbidden)
	require.ErrorContains(t, setGroups(admin, policy.ID, office, 9999), "no longer exists")
	require.Error(t, setGroups(admin, 9999, office))
	appliesTo(pc)

	// And back to every device.
	require.NoError(t, setGroups(admin, policy.ID))
	appliesTo(pc, loose)
	assert.Equal(t, []any{}, svc.entries[len(svc.entries)-1].details["groups"])
}

func TestCustomNoGroupAppsMySQL(t *testing.T) {
	c := newCustomAppTest(t)
	old, ready := customGroups, fleet.CustomGroupsReady.Load()
	t.Cleanup(func() {
		customGroups = old
		fleet.CustomGroupsReady.Store(ready)
	})
	customGroups.db, customGroups.ds, customGroups.authz, customGroups.logger = c.db, c.ds, customCore.authz, customTestLogger()
	fleet.CustomGroupsReady.Store(true)
	admin := c.as(c.admin)
	pc := func(name string) *fleet.Host {
		h := c.newHost(name, "windows", true)
		c.exec(`INSERT INTO host_updates (host_id, software_updated_at) VALUES (?, NOW())`, h.ID)
		return h
	}
	offered := func(h *fleet.Host) bool { t.Helper(); return len(c.deviceApps(h).Apps) == 1 }
	inOffice, loose := pc("office-pc"), pc("loose-pc")
	office := c.group("Office", inOffice)

	file := filepath.Join(t.TempDir(), "chat.msix")
	customTestMSIX(t, file, "com.example.chat", "4.41.105.0", "Example Chat", "Example Software Ltd")
	app, err := c.upload(admin, 0, file, map[string]any{"all_groups": false, "group_ids": []uint{customNoGroupID}})
	require.NoError(t, err)
	assert.Equal(t, []uint{customNoGroupID}, app.GroupIDs)
	assert.Equal(t, []uint{customNoGroupID}, c.app(app.ID).GroupIDs)
	assert.True(t, offered(loose))
	assert.False(t, offered(inOffice))
	require.Error(t, c.deviceInstall(inOffice, app.ID))

	// Required: installed by itself on the device in no group, and called off again when the
	// device is no longer one the app is for.
	_, err = c.edit(admin, app.ID, customAppSettings{Required: new(true)})
	require.NoError(t, err)
	require.NoError(t, customAppsRequiredSweep(c.ctx))
	assert.Equal(t, "pending", c.lastInstall(loose, app.ID).Status)
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE host_id = ?`, inOffice.ID))
	require.NoError(t, customAppsRequiredSweep(c.ctx))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE status = 'pending'`), "still wanted, so still waiting")
	c.exec(`INSERT INTO custom_group_hosts (host_id, group_id) VALUES (?, ?)`, loose.ID, office)
	require.NoError(t, customAppsRequiredSweep(c.ctx))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_app_installs WHERE status = 'pending'`))
	assert.False(t, offered(loose))

	// With a group beside it.
	both, err := c.edit(admin, app.ID, customAppSettings{AllGroups: new(false), GroupIDs: &[]uint{office, customNoGroupID}})
	require.NoError(t, err)
	assert.ElementsMatch(t, []uint{customNoGroupID, office}, both.GroupIDs)
	assert.Equal(t, []uint{customNoGroupID, office}, c.app(app.ID).GroupIDs, "no group comes first")
	assert.True(t, offered(inOffice))

	// The only group an app is offered to cannot go: the app would be for nobody.
	remove := func() error {
		resp, err := customDeleteGroupEndpoint(admin, &customGroupRequest{ID: office}, nil)
		require.NoError(t, err)
		return resp.Error()
	}
	_, err = c.edit(admin, app.ID, customAppSettings{AllGroups: new(false), GroupIDs: &[]uint{office}})
	require.NoError(t, err)
	var conflict *fleet.ConflictError
	require.ErrorAs(t, remove(), &conflict)
	assert.Contains(t, conflict.Error(), "Example Chat")
	_, err = c.edit(admin, app.ID, customAppSettings{AllGroups: new(false), GroupIDs: &[]uint{office, customNoGroupID}})
	require.NoError(t, err)
	require.NoError(t, remove())
	assert.Equal(t, []uint{customNoGroupID}, c.app(app.ID).GroupIDs)
	assert.True(t, offered(inOffice), "its group is gone, so it is in none")
}
