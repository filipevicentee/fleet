package service

// CUSTOM: logs. Our own actions in Fleet's activity feed: what is written, by whom, and
// that no secret ever is. Needs MYSQL_TEST=1 and `docker compose up -d mysql_test`.

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	"github.com/fleetdm/fleet/v4/server/datastore/mysql/mysqltest"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// customLogRecorder is a service that only knows how to take log entries.
type customLogRecorder struct {
	fleet.Service
	entries []customLogRecorded
	fail    error
}

type customLogRecorded struct {
	by, kind string
	details  map[string]any
	raw      string
}

func (r *customLogRecorder) NewActivity(ctx context.Context, user *fleet.User, activity activity_api.ActivityDetails) error {
	if r.fail != nil {
		return r.fail
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(activity)
	if err != nil {
		return err
	}
	e := customLogRecorded{kind: activity.ActivityName(), raw: string(raw)}
	if user != nil {
		e.by = user.Email
	}
	if err := json.Unmarshal(raw, &e.details); err != nil {
		return err
	}
	r.entries = append(r.entries, e)
	return nil
}

func (r *customLogRecorder) SetHostDeviceMapping(context.Context, uint, string, string) ([]*fleet.HostDeviceMapping, error) {
	return nil, nil
}

// customLogKinds reads the kinds from the constants in custom_logs.go.
func customLogKinds(t *testing.T) []string {
	f, err := parser.ParseFile(token.NewFileSet(), "custom_logs.go", nil, 0)
	require.NoError(t, err)
	var kinds []string
	ast.Inspect(f, func(n ast.Node) bool {
		if spec, ok := n.(*ast.ValueSpec); ok && len(spec.Values) == 1 && strings.HasPrefix(spec.Names[0].Name, "customLog") {
			if lit, ok := spec.Values[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				kinds = append(kinds, strings.Trim(lit.Value, `"`))
			}
		}
		return true
	})
	return kinds
}

// Fleet may bring out a kind of the same name one day: its entries would then be shown as ours.
func TestCustomLogKindsAreOurs(t *testing.T) {
	kinds := customLogKinds(t)
	require.Greater(t, len(kinds), 30)
	theirs := map[string]bool{}
	names := regexp.MustCompile(`ActivityName\(\) string\s*\{\s*return "(\w+)"`)
	files, err := filepath.Glob("../fleet/*.go")
	require.NoError(t, err)
	for _, path := range files {
		src, err := os.ReadFile(path)
		require.NoError(t, err)
		for _, m := range names.FindAllStringSubmatch(string(src), -1) {
			theirs[m[1]] = true
		}
	}
	require.Greater(t, len(theirs), 150)
	seen := map[string]bool{}
	for _, kind := range kinds {
		assert.False(t, theirs[kind], "%s is one of Fleet's own kinds", kind)
		assert.False(t, seen[kind], "%s is there twice", kind)
		seen[kind] = true
	}
}

func TestCustomLogsMySQL(t *testing.T) {
	ds, dbConns := mysqltest.CreateNamedMySQLDSWithConns(t, t.Name())
	c := newCustomCoreTestOn(t, ds, dbConns)
	oldGroups, oldNames, oldUsedBy := customGroups, customHostNames, customUsedBy
	groupsReady, namesReady := fleet.CustomGroupsReady.Load(), fleet.CustomHostNamesReady.Load()
	t.Cleanup(func() {
		customGroups, customHostNames, customUsedBy = oldGroups, oldNames, oldUsedBy
		fleet.CustomGroupsReady.Store(groupsReady)
		fleet.CustomHostNamesReady.Store(namesReady)
	})
	quiet := slog.New(slog.DiscardHandler)
	InitCustomGroups(c.ctx, ds, dbConns, quiet)
	InitCustomHostNames(c.ctx, ds, dbConns, quiet)
	InitCustomUsedBy(c.ctx, ds, quiet)

	svc := &customLogRecorder{}
	admin := c.as(c.admin)
	// do calls an endpoint of ours and returns what it wrote to the log.
	do := func(endpoint func(context.Context, any, fleet.Service) (fleet.Errorer, error), request any) []customLogRecorded {
		t.Helper()
		svc.entries = nil
		resp, err := endpoint(admin, request, svc)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
		for _, e := range svc.entries {
			assert.Equal(t, c.admin.Email, e.by)
		}
		return svc.entries
	}
	one := func(entries []customLogRecorded, kind string, want map[string]any) {
		t.Helper()
		require.Len(t, entries, 1)
		assert.Equal(t, kind, entries[0].kind)
		for k, v := range want {
			assert.EqualValues(t, v, entries[0].details[k], "%s of %s", k, entries[0].raw)
		}
	}

	pc, other := c.newHost("office-pc", "windows", true), c.newHost("depot-pc", "windows", true)
	policy, err := ds.NewGlobalPolicy(c.ctx, &c.admin.ID, fleet.PolicyPayload{Name: "Firewall is on", Query: "SELECT 1"})
	require.NoError(t, err)

	// Names.
	one(do(customSetHostNameEndpoint, &customSetHostNameRequest{ID: pc.ID, Name: "Reception"}), customLogDeviceRenamed,
		map[string]any{"host_id": pc.ID, "host_display_name": "Reception", "old_name": "office-pc", "new_name": "Reception"})
	assert.Empty(t, do(customSetHostNameEndpoint, &customSetHostNameRequest{ID: pc.ID, Name: "Reception"}), "nothing changed")

	// Groups.
	one(do(customCreateGroupEndpoint, &customCreateGroupRequest{Name: "Lisbon"}), customLogGroupCreated, map[string]any{"group_name": "Lisbon"})
	var lisbon uint
	require.NoError(t, c.db.GetContext(c.ctx, &lisbon, `SELECT id FROM custom_groups`))
	assert.Empty(t, do(customModifyGroupEndpoint, &customModifyGroupRequest{ID: lisbon, Name: new("Lisbon")}), "nothing changed")
	one(do(customModifyGroupEndpoint, &customModifyGroupRequest{ID: lisbon, Name: new("Lisbon Office")}), customLogGroupEdited,
		map[string]any{"group_name": "Lisbon Office", "old_name": "Lisbon"})
	one(do(customSetGroupPoliciesEndpoint, &customSetGroupPoliciesRequest{ID: lisbon, PolicyIDs: []uint{policy.ID}}), customLogGroupPolicies,
		map[string]any{"group_name": "Lisbon Office", "added": []any{"Firewall is on"}, "removed": []any{}})
	assert.Empty(t, do(customSetGroupPoliciesEndpoint, &customSetGroupPoliciesRequest{ID: lisbon, PolicyIDs: []uint{policy.ID}}), "nothing changed")
	one(do(customSetGroupPoliciesEndpoint, &customSetGroupPoliciesRequest{ID: lisbon}), customLogGroupPolicies,
		map[string]any{"added": []any{}, "removed": []any{"Firewall is on"}})
	one(do(customSetHostGroupEndpoint, &customSetHostGroupRequest{ID: pc.ID, GroupID: &lisbon}), customLogGroupJoined,
		map[string]any{"host_id": pc.ID, "host_display_name": "Reception", "group_name": "Lisbon Office"})
	assert.Empty(t, do(customSetHostGroupEndpoint, &customSetHostGroupRequest{ID: pc.ID, GroupID: &lisbon}), "it was there already")
	one(do(customSetHostGroupEndpoint, &customSetHostGroupRequest{ID: pc.ID}), customLogGroupLeft, map[string]any{"group_name": "Lisbon Office"})
	assert.Empty(t, do(customSetHostGroupEndpoint, &customSetHostGroupRequest{ID: pc.ID}), "it was in none")
	one(do(customAddGroupHostsEndpoint, &customAddGroupHostsRequest{ID: lisbon, HostIDs: []uint{other.ID, pc.ID}}), customLogGroupJoined,
		map[string]any{"host_names": []any{"Reception", "depot-pc"}, "group_name": "Lisbon Office"})
	assert.Empty(t, do(customAddGroupHostsEndpoint, &customAddGroupHostsRequest{ID: lisbon, HostIDs: []uint{other.ID, pc.ID}}), "they were there already")
	third := c.newHost("third-pc", "windows", true)
	one(do(customAddGroupHostsEndpoint, &customAddGroupHostsRequest{ID: lisbon, HostIDs: []uint{pc.ID, third.ID}}), customLogGroupJoined,
		map[string]any{"host_names": []any{"third-pc"}, "host_ids": []any{float64(third.ID)}})

	// The enroll secret: neither it nor its hash.
	require.NoError(t, ds.ApplyEnrollSecrets(c.ctx, nil, []*fleet.EnrollSecret{{Secret: "very-secret-enroll-key"}}))
	secretID := customEnrollSecretID("very-secret-enroll-key")
	linked := do(customSetGroupEnrollSecretEndpoint, &customSetGroupEnrollSecretRequest{ID: lisbon, SecretID: &secretID})
	one(linked, customLogGroupSecretLinked, map[string]any{"group_name": "Lisbon Office"})
	assert.NotContains(t, linked[0].raw, secretID)
	assert.NotContains(t, linked[0].raw, "very-secret")
	assert.Empty(t, do(customSetGroupEnrollSecretEndpoint, &customSetGroupEnrollSecretRequest{ID: lisbon, SecretID: &secretID}), "it was linked already")
	one(do(customSetGroupEnrollSecretEndpoint, &customSetGroupEnrollSecretRequest{ID: lisbon}), customLogGroupSecretUnlinked, nil)
	assert.Empty(t, do(customSetGroupEnrollSecretEndpoint, &customSetGroupEnrollSecretRequest{ID: lisbon}), "none was linked")
	one(do(customDeleteGroupEndpoint, &customGroupRequest{ID: lisbon}), customLogGroupDeleted, map[string]any{"group_name": "Lisbon Office"})

	// "Used by": set through Fleet's own endpoint (our hook there), removed through ours.
	one(do(putHostDeviceMappingEndpoint, &putHostDeviceMappingRequest{ID: pc.ID, Email: "ana@example.com", Source: "custom"}), customLogUsedBySet,
		map[string]any{"host_display_name": "Reception", "email": "ana@example.com"})
	assert.Empty(t, do(putHostDeviceMappingEndpoint, &putHostDeviceMappingRequest{ID: pc.ID, Email: "ana@example.com", Source: "idp"}), "Fleet records these itself")
	one(do(customDeleteUsedByEndpoint, &customUsedByRequest{ID: pc.ID}), customLogUsedByRemoved, map[string]any{"host_display_name": "Reception"})

	// The recovery key: that it was shown, never the key.
	one(do(customRunRecoveryKeyScriptEndpoint, &customRunRecoveryKeyScriptRequest{ID: pc.ID}), customLogRecoveryKeyScript, map[string]any{"replace": false})
	c.sendKey(pc, customTestKey1, customTestPwd1)
	shown := do(customRevealRecoveryKeyEndpoint, &customRecoveryKeyRequest{ID: pc.ID})
	one(shown, customLogRecoveryKeyShown, map[string]any{"host_id": pc.ID, "host_display_name": "Reception"})
	assert.NotContains(t, shown[0].raw, customTestPwd1)

	// A password typed by IT: the account, never the password.
	_, err = c.db.ExecContext(c.ctx, `
INSERT INTO host_users (host_id, uid, username, groupname, user_type, shell) VALUES (?, 1001, 'ana', 'Users', 'local', '')`, other.ID)
	require.NoError(t, err)
	changed := do(customChangePasswordEndpoint, &customChangePasswordRequest{ID: other.ID, Username: "ana", Password: "Typed-by-IT-2026"})
	one(changed, customLogPasswordChange, map[string]any{"account": "ana", "host_display_name": "depot-pc"})
	assert.NotContains(t, changed[0].raw, "Typed-by-IT")

	// The switches.
	one(do(customSetAutomationEnabledEndpoint, &customSetAutomationEnabledRequest{}), customLogAutomationOff, nil)
	one(do(customSetAutomationEnabledEndpoint, &customSetAutomationEnabledRequest{Enabled: true}), customLogAutomationOn, nil)
	notify := &customSetPolicyAutomationRequest{ID: policy.ID, Action: customActionNotify, Attempts: 1, WaitMinutes: 60, WhenExhausted: "notify"}
	one(do(customSetPolicyAutomationEndpoint, notify), customLogPolicyAutomation, map[string]any{"policy_name": "Firewall is on", "action": "notify"})
	assert.Empty(t, do(customSetPolicyAutomationEndpoint, notify), "nothing changed")

	// An alert marked as done, once.
	_, err = customNotify(c.ctx, customNotification{Type: customNotifyPolicyFailed, HostID: pc.ID, PolicyID: &policy.ID, PolicyName: policy.Name}, "k")
	require.NoError(t, err)
	var alert uint64
	require.NoError(t, c.db.GetContext(c.ctx, &alert, `SELECT MAX(id) FROM custom_notifications`))
	one(do(customDoneNotificationEndpoint, &customDoneNotificationRequest{ID: alert}), customLogAlertDone,
		map[string]any{"alert_type": customNotifyPolicyFailed, "host_id": pc.ID, "host_display_name": "Reception"})
	assert.Empty(t, do(customDoneNotificationEndpoint, &customDoneNotificationRequest{ID: alert}), "it was done already")

	// Every kind that was written is one of the constants.
	known := map[string]bool{}
	for _, kind := range customLogKinds(t) {
		known[kind] = true
	}
	for _, kind := range []string{customLogDeviceRenamed, customLogGroupJoined, customLogRecoveryKeyShown} {
		assert.True(t, known[kind])
	}

	// What was asked for is done even when the log cannot be written, or the browser is gone.
	svc.fail = errors.New("no log today")
	assert.Empty(t, do(customSetHostNameEndpoint, &customSetHostNameRequest{ID: pc.ID, Name: "Front desk"}))
	svc.fail = nil
	gone, cancel := context.WithCancel(admin)
	cancel()
	svc.entries = nil
	customLog(gone, svc, customLogRestart, nil)
	require.Len(t, svc.entries, 1)
	assert.Equal(t, "{}", svc.entries[0].raw)
	customLogHost(gone, svc, customLogRestart, pc, nil)
	customLogUsedBySetting(gone, svc, pc.ID, "custom", "ana@example.com")
	require.Len(t, svc.entries, 3)
	for _, e := range svc.entries[1:] {
		assert.Equal(t, "Front desk", e.details["host_display_name"])
	}
}

func TestCustomLogsHookPresent(t *testing.T) {
	hosts, err := os.ReadFile("hosts.go")
	require.NoError(t, err)
	assert.Contains(t, string(hosts), "customLogUsedBySetting(ctx, svc, req.ID, req.Source, req.Email) // CUSTOM: logs")
}

func TestCustomLogAppChanges(t *testing.T) {
	app := customApp{Name: "Slack", AllGroups: true, GroupIDs: []uint{2, 1}, InstallArgs: "/S"}
	same := app
	same.GroupIDs = []uint{1, 2}
	assert.Empty(t, customLogAppChanges(&app, &same))
	other := app
	other.Required, other.InstallArgs, other.GroupIDs = true, "/S /KEY=abc", []uint{3}
	changed := customLogAppChanges(&app, &other)
	assert.Equal(t, []string{"install options", "groups", "required"}, changed)
	assert.NotContains(t, strings.Join(changed, " "), "abc")
}
