package service

// CUSTOM: groups. "The enroll secret decides the group", against a real MySQL and through
// Fleet's own enrollment code (the agent's and osquery's), so a hook lost in a merge or a
// changed enrollment flow shows up here. Needs MYSQL_TEST=1 and
// `docker compose up -d mysql_test`; it does not need Redis.

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/datastore/mysql/mysqltest"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomGroupEnrollSecretsMySQL(t *testing.T) {
	ds, dbConns := mysqltest.CreateNamedMySQLDSWithConns(t, t.Name())
	svc, ctx := newTestService(t, ds, nil, nil)

	old, oldReady := customGroups, fleet.CustomGroupsReady.Load()
	t.Cleanup(func() {
		customGroups = old
		fleet.CustomGroupsReady.Store(oldReady)
	})
	fleet.CustomGroupsReady.Store(false)

	const officeSecret, depotSecret, plainSecret = "office-secret-ключ-ß", "depot-secret", "plain-secret"
	setSecrets := func(secrets ...string) {
		list := make([]*fleet.EnrollSecret, 0, len(secrets))
		for _, s := range secrets {
			list = append(list, &fleet.EnrollSecret{Secret: s})
		}
		require.NoError(t, ds.ApplyEnrollSecrets(ctx, nil, list))
	}
	setSecrets(officeSecret, depotSecret, plainSecret)

	// What a device does when fleetd is installed: the agent enrolls, then osquery, with the same secret.
	enrollAgent := func(name, secret string) *fleet.Host {
		t.Helper()
		_, err := svc.EnrollOrbit(ctx, fleet.OrbitHostInfo{
			HardwareUUID: "uuid-" + name, HardwareSerial: "serial-" + name, Hostname: name, Platform: "windows",
		}, secret, "")
		require.NoError(t, err)
		host, err := ds.HostByIdentifier(ctx, "uuid-"+name)
		require.NoError(t, err)
		return host
	}
	enrollOsquery := func(name, secret string) *fleet.Host {
		t.Helper()
		_, err := svc.EnrollOsquery(ctx, secret, "uuid-"+name, map[string]map[string]string{
			"system_info": {"uuid": "uuid-" + name, "hardware_serial": "serial-" + name, "hostname": name},
			"os_version":  {"platform": "windows"},
		})
		require.NoError(t, err)
		host, err := ds.HostByIdentifier(ctx, "uuid-"+name)
		require.NoError(t, err)
		return host
	}
	groupOf := func(h *fleet.Host) string {
		t.Helper()
		ref, err := customGroupsOfHost(ctx, h.ID)
		require.NoError(t, err)
		if ref == nil {
			return ""
		}
		return ref.Name
	}

	// Before the feature runs, enrolling works as in stock Fleet.
	early := enrollAgent("early", officeSecret)

	// The feature's background loop ends with the test: left running, it would look at
	// the database a minute later, when this test's connection is gone.
	loopCtx, stopLoop := context.WithCancel(ctx)
	t.Cleanup(stopLoop)
	InitCustomGroups(loopCtx, ds, dbConns, slog.New(slog.DiscardHandler))
	require.True(t, fleet.CustomGroupsReady.Load())
	assert.Empty(t, groupOf(early))

	as := func(u *fleet.User) context.Context { return viewer.NewContext(ctx, viewer.Viewer{User: u}) }
	admin, maintainer, observer := as(test.UserAdmin), as(test.UserMaintainer), as(test.UserObserver)
	var forbidden *authz.Forbidden
	var invalid *fleet.InvalidArgumentError
	var conflict *fleet.ConflictError

	newGroup := func(name string) uint {
		resp, err := customCreateGroupEndpoint(admin, &customCreateGroupRequest{Name: name}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
		return resp.(customGroupResponse).Group.ID
	}
	office, depot := newGroup("Office devices"), newGroup("Depot devices")

	list := func(c context.Context) customGroupEnrollSecretsResponse {
		resp, err := customListGroupEnrollSecretsEndpoint(c, nil, nil)
		require.NoError(t, err)
		return resp.(customGroupEnrollSecretsResponse)
	}
	link := func(c context.Context, groupID uint, secretID *string) customGroupResponse {
		resp, err := customSetGroupEnrollSecretEndpoint(c, &customSetGroupEnrollSecretRequest{ID: groupID, SecretID: secretID}, nil)
		require.NoError(t, err)
		return resp.(customGroupResponse)
	}
	// The group each of Fleet's secrets leads to, by secret.
	links := func() map[string]uint {
		resp := list(admin)
		require.NoError(t, resp.Err)
		out := make(map[string]uint)
		for _, s := range resp.Secrets {
			// Our id is computed in Go when a device enrolls and by MySQL when listing: they must agree.
			assert.Equal(t, customEnrollSecretID(s.Secret), s.ID)
			if s.GroupID != nil {
				out[s.Secret] = *s.GroupID
			}
		}
		return out
	}

	// The list holds the secrets themselves: only for those who may read them in Fleet.
	require.ErrorAs(t, list(observer).Err, &forbidden)
	require.Len(t, list(maintainer).Secrets, 3)
	assert.Empty(t, links())

	officeID, depotID := customEnrollSecretID(officeSecret), customEnrollSecretID(depotSecret)
	require.ErrorAs(t, link(observer, office, &officeID).Err, &forbidden)
	require.ErrorAs(t, link(admin, office, new(customEnrollSecretID("no such secret"))).Err, &invalid)
	for _, bad := range []string{"x", officeSecret, strings.ToUpper(customEnrollSecretID(officeSecret)), strings.Repeat("a", 65)} {
		require.ErrorAs(t, link(admin, office, &bad).Err, &invalid, bad)
	}
	require.True(t, fleet.IsNotFound(link(admin, 9999, &officeID).Err))

	linked := link(maintainer, office, &officeID)
	require.NoError(t, linked.Err)
	assert.True(t, linked.Group.HasEnrollSecret)
	// One group per secret.
	require.ErrorAs(t, link(admin, depot, &officeID).Err, &conflict)
	require.NoError(t, link(admin, depot, &depotID).Err)
	assert.Equal(t, map[string]uint{officeSecret: office, depotSecret: depot}, links())

	// A new device lands in the group of the secret it enrolls with, and stays there when osquery enrolls too.
	officePC := enrollAgent("office-pc", officeSecret)
	assert.Equal(t, "Office devices", groupOf(officePC))
	assert.Equal(t, officePC.ID, enrollOsquery("office-pc", officeSecret).ID)
	assert.Equal(t, "Office devices", groupOf(officePC))
	// Plain osquery, without the agent.
	depotPC := enrollOsquery("depot-pc", depotSecret)
	assert.Equal(t, "Depot devices", groupOf(depotPC))
	// A secret that is linked to nothing behaves as before.
	assert.Empty(t, groupOf(enrollAgent("plain-pc", plainSecret)))
	// A device enrolled before the feature gets its group when it enrolls again.
	assert.Equal(t, "Office devices", groupOf(enrollAgent("early", officeSecret)))

	var hostCount uint
	groups, err := customGroupsList(ctx)
	require.NoError(t, err)
	for _, g := range groups {
		assert.True(t, g.HasEnrollSecret, g.Name)
		hostCount += g.HostCount
	}
	assert.EqualValues(t, 3, hostCount)

	// A group chosen by hand wins: enrolling again, even with another group's secret, does not move the device.
	setResp, err := customSetHostGroupEndpoint(admin, &customSetHostGroupRequest{ID: officePC.ID, GroupID: &depot}, nil)
	require.NoError(t, err)
	require.NoError(t, setResp.Error())
	enrollAgent("office-pc", officeSecret)
	assert.Equal(t, "Depot devices", groupOf(officePC))

	// Changing a group's secret replaces the old link; removing it leaves the group without one.
	plainID := customEnrollSecretID(plainSecret)
	require.NoError(t, link(admin, office, &plainID).Err)
	assert.Equal(t, map[string]uint{plainSecret: office, depotSecret: depot}, links())
	assert.Empty(t, groupOf(enrollAgent("after-change", officeSecret)))
	cleared := link(admin, office, nil)
	require.NoError(t, cleared.Err)
	assert.False(t, cleared.Group.HasEnrollSecret)
	assert.Equal(t, map[string]uint{depotSecret: depot}, links())

	// The link follows the secret's value: deleted in Fleet, it is gone; the same value back, it is back.
	setSecrets(officeSecret, plainSecret)
	assert.Empty(t, links())
	groups, err = customGroupsList(ctx)
	require.NoError(t, err)
	for _, g := range groups {
		assert.False(t, g.HasEnrollSecret, g.Name)
	}
	setSecrets(officeSecret, depotSecret, plainSecret)
	assert.Equal(t, map[string]uint{depotSecret: depot}, links())

	// Deleting a group removes its link, and its secret goes back to putting devices nowhere.
	for _, h := range []*fleet.Host{officePC, depotPC} {
		_, err := customSetHostGroupEndpoint(admin, &customSetHostGroupRequest{ID: h.ID}, nil)
		require.NoError(t, err)
	}
	delResp, err := customDeleteGroupEndpoint(admin, &customGroupRequest{ID: depot}, nil)
	require.NoError(t, err)
	require.NoError(t, delResp.Error())
	assert.Empty(t, links())
	var rows int
	require.NoError(t, dbConns.Primary.GetContext(ctx, &rows, `SELECT COUNT(*) FROM custom_group_enroll_secrets`))
	assert.Zero(t, rows)
	assert.Empty(t, groupOf(enrollAgent("after-delete", depotSecret)))

	// The enrolling client hanging up must not cost the device its group.
	require.NoError(t, link(admin, office, &officeID).Err)
	gone, cancel := context.WithCancel(ctx)
	cancel()
	hungUp := enrollAgent("hung-up", plainSecret)
	customGroupsOnEnroll(gone, hungUp.ID, officeSecret)
	assert.Equal(t, "Office devices", groupOf(hungUp))

	// Switched off, enrolling never touches our tables.
	fleet.CustomGroupsReady.Store(false)
	assert.Empty(t, groupOf(enrollAgent("switched-off", officeSecret)))
}
