// CUSTOM: builtinpolicies
package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type customBuiltinTest struct {
	*customCoreTest
}

func newCustomBuiltinTest(t *testing.T) *customBuiltinTest {
	c := newCustomCoreTest(t)
	// The groups feature's tables, so that a deleted policy can be taken out of its groups.
	oldReady := fleet.CustomGroupsReady.Load()
	t.Cleanup(func() { fleet.CustomGroupsReady.Store(oldReady) })
	require.NoError(t, customGroupsEnsureTables(c.ctx, c.db))
	fleet.CustomGroupsReady.Store(true)
	return &customBuiltinTest{customCoreTest: c}
}

func (c *customBuiltinTest) overview(who context.Context) customBuiltinPoliciesResponse {
	c.t.Helper()
	resp, err := customGetBuiltinPoliciesEndpoint(who, nil, nil)
	require.NoError(c.t, err)
	return resp.(customBuiltinPoliciesResponse)
}

func (c *customBuiltinTest) turn(who context.Context, key string, on bool) customBuiltinPoliciesResponse {
	c.t.Helper()
	resp, err := customSetBuiltinPoliciesEndpoint(who, &customSetBuiltinPoliciesRequest{Key: key, Enabled: on}, nil)
	require.NoError(c.t, err)
	return resp.(customBuiltinPoliciesResponse)
}

// policies returns Fleet's global policies by name.
func (c *customBuiltinTest) policies() map[string]*fleet.Policy {
	c.t.Helper()
	all, err := c.ds.ListGlobalPolicies(c.ctx, fleet.ListOptions{}, "")
	require.NoError(c.t, err)
	byName := map[string]*fleet.Policy{}
	for _, p := range all {
		byName[p.Name] = p
	}
	return byName
}

func (c *customBuiltinTest) onFailure(policyID uint) (a customPolicyAutomation, found bool) {
	c.t.Helper()
	var rows []customPolicyAutomation
	require.NoError(c.t, c.db.SelectContext(c.ctx, &rows, `
SELECT policy_id, action, script_windows, script_macos, attempts, wait_minutes, when_exhausted, paused
FROM custom_policy_automations WHERE policy_id = ?`, policyID))
	if len(rows) == 0 {
		return a, false
	}
	return rows[0], true
}

func TestCustomBuiltinPoliciesMySQL(t *testing.T) {
	c := newCustomBuiltinTest(t)
	// A maintainer who is in the users table: a policy made by them names them as author.
	maint, err := c.ds.NewUser(c.ctx, &fleet.User{
		Password: []byte("garbage"), Salt: "garbage", Name: "Maintainer", Email: "maintainer@example.com", GlobalRole: new(fleet.RoleMaintainer),
	})
	require.NoError(t, err)
	admin, maintainer, observer := c.as(c.admin), c.as(maint), c.as(test.UserObserver)
	var forbidden *authz.Forbidden
	var conflict *fleet.ConflictError
	var invalid *fleet.InvalidArgumentError
	set := customBuiltinSetByKey("bitlocker")
	require.NotNil(t, set)
	onName, keyName := set.Policies[0].Name, set.Policies[1].Name

	// --- Nothing is on at first ---

	first := c.overview(observer)
	require.NoError(t, first.Err)
	require.Len(t, first.Sets, len(customBuiltinSets))
	assert.Equal(t, "bitlocker", first.Sets[0].Key)
	assert.False(t, first.Sets[0].Enabled)
	assert.Len(t, first.Sets[0].Policies, 2)
	assert.Nil(t, first.Sets[0].Policies[0].PolicyID)
	assert.Contains(t, first.Sets[0].Policies[0].OnFailure, "BitLocker: turn on and store the recovery key")
	assert.Empty(t, first.PolicyIDs)
	assert.False(t, first.CanEdit, "an observer sees them and cannot switch them")
	assert.True(t, c.overview(maintainer).CanEdit)
	assert.Empty(t, c.policies())
	require.NoError(t, customBuiltinPoliciesSweep(c.ctx))
	assert.Empty(t, c.policies(), "the pass makes nothing that is not switched on")

	// --- Who may switch, and what ---

	require.ErrorAs(t, c.turn(observer, "bitlocker", true).Err, &forbidden)
	require.ErrorAs(t, c.turn(admin, "no-such-set", true).Err, &invalid)
	assert.Empty(t, c.policies())

	// --- On: the policies are made as written, with their "On failure" ---

	on := c.turn(maintainer, "bitlocker", true)
	require.NoError(t, on.Err)
	assert.True(t, on.Sets[0].Enabled)
	assert.Equal(t, maint.Email, on.Sets[0].UpdatedBy)
	policies := c.policies()
	require.Len(t, policies, 2)
	for _, want := range set.Policies {
		got := policies[want.Name]
		require.NotNil(t, got, want.Name)
		assert.Equal(t, want.Query, got.Query)
		assert.Equal(t, want.Description, got.Description)
		require.NotNil(t, got.Resolution)
		assert.Equal(t, want.Resolution, *got.Resolution)
		assert.Equal(t, want.Platform, got.Platform)
		assert.Nil(t, got.TeamID)
		a, found := c.onFailure(got.ID)
		require.True(t, found, want.Name)
		assert.Equal(t, customActionScript, a.Action)
		assert.Equal(t, customScriptBitLocker, a.ScriptWindows)
		assert.Equal(t, want.OnFailure.WaitMinutes, a.WaitMinutes)
	}
	onID, keyID := policies[onName].ID, policies[keyName].ID
	assert.ElementsMatch(t, []uint{onID, keyID}, on.PolicyIDs)
	require.NotNil(t, on.Sets[0].Policies[0].PolicyID)
	assert.Equal(t, onID, *on.Sets[0].Policies[0].PolicyID)
	// What policy automation reads is what was set, and it is a setting the "On failure"
	// dialog could have saved.
	automations, err := customAutomationsLoad(c.ctx)
	require.NoError(t, err)
	assert.Len(t, automations, 2)
	for _, want := range set.Policies {
		a := *want.OnFailure
		require.NoError(t, customValidateAutomation(c.ctx, &a), want.Key)
		assert.Equal(t, *want.OnFailure, a, want.Key)
	}

	// On again changes nothing.
	require.NoError(t, c.turn(admin, "bitlocker", true).Err)
	require.NoError(t, customBuiltinPoliciesSweep(c.ctx))
	again := c.policies()
	require.Len(t, again, 2)
	assert.Equal(t, onID, again[onName].ID)
	assert.Equal(t, keyID, again[keyName].ID)

	// --- Fleet's own ways of changing or deleting a policy refuse them ---

	other, err := c.ds.NewGlobalPolicy(c.ctx, &c.admin.ID, fleet.PolicyPayload{Name: "Firewall is on", Query: "SELECT 1", Platform: "windows"})
	require.NoError(t, err)
	err = customBuiltinGuardModify(c.ctx, onID)
	require.ErrorAs(t, err, &conflict)
	assert.Contains(t, err.Error(), onName)
	assert.Contains(t, err.Error(), "Built-in policies")
	require.NoError(t, customBuiltinGuardModify(c.ctx, other.ID))

	_, err = customBuiltinGuardDelete(c.ctx, []uint{keyID})
	require.ErrorAs(t, err, &conflict)
	_, err = customBuiltinGuardDelete(c.ctx, []uint{onID, keyID})
	require.ErrorAs(t, err, &conflict)
	rest, err := customBuiltinGuardDelete(c.ctx, []uint{onID, other.ID, keyID})
	require.NoError(t, err, "\"select all\" deletes the others")
	assert.Equal(t, []uint{other.ID}, rest)
	rest, err = customBuiltinGuardDelete(c.ctx, []uint{other.ID})
	require.NoError(t, err)
	assert.Equal(t, []uint{other.ID}, rest)

	err = customBuiltinGuardSpecs(c.ctx, []*fleet.PolicySpec{{Name: "Something else", Query: "SELECT 1"}, {Name: strings.ToUpper(keyName), Query: "SELECT 1"}})
	require.ErrorAs(t, err, &conflict, "a policy file matches by name, whatever the case")
	// Fleet finds the policy to overwrite with MySQL's comparison of names, which takes
	// more for equal than the letters themselves: so does the guard.
	for _, variant := range []string{strings.ToLower(onName), onName + " ", strings.Replace(onName, "o", "ö", 1), strings.Replace(onName, "B", "Ｂ", 1)} {
		require.ErrorAs(t, customBuiltinGuardSpecs(c.ctx, []*fleet.PolicySpec{{Name: variant, Query: "SELECT 1"}}), &conflict, "%q", variant)
	}
	require.NoError(t, customBuiltinGuardSpecs(c.ctx, []*fleet.PolicySpec{{Name: "Something else", Query: "SELECT 1"}}))
	require.NoError(t, customBuiltinGuardSpecs(c.ctx, []*fleet.PolicySpec{{Name: onName, Team: "Some fleet", Query: "SELECT 1"}}))

	// --- Changed or deleted behind Fleet's back: the pass puts them back ---

	edited := again[onName]
	edited.Name, edited.Query, edited.Platform = "BitLocker, maybe", "SELECT 1;", "windows,darwin"
	require.NoError(t, c.ds.SavePolicy(c.ctx, edited, false, false))
	c.exec(`UPDATE custom_policy_automations SET action = ?, script_windows = '' WHERE policy_id = ?`, customActionNotify, keyID)
	require.NoError(t, customBuiltinPoliciesSweep(c.ctx))
	back := c.policies()
	require.Len(t, back, 3)
	require.NotNil(t, back[onName])
	assert.Equal(t, onID, back[onName].ID)
	assert.Equal(t, set.Policies[0].Query, back[onName].Query)
	assert.Equal(t, "windows", back[onName].Platform)
	a, _ := c.onFailure(keyID)
	assert.Equal(t, customActionNotify, a.Action, "what was chosen for \"On failure\" afterwards is left alone")

	_, err = c.ds.DeleteGlobalPolicies(c.ctx, []uint{keyID})
	require.NoError(t, err)
	require.NoError(t, customBuiltinPoliciesSweep(c.ctx))
	remade := c.policies()[keyName]
	require.NotNil(t, remade, "a built-in policy that was deleted comes back")
	assert.NotEqual(t, keyID, remade.ID)
	a, found := c.onFailure(remade.ID)
	require.True(t, found)
	assert.Equal(t, customActionScript, a.Action, "made anew, so as written")
	require.ErrorAs(t, customBuiltinGuardModify(c.ctx, remade.ID), &conflict)
	require.NoError(t, customBuiltinGuardModify(c.ctx, keyID), "the old one is nothing of ours any more")
	keyID = remade.ID

	// --- Off: the policies are deleted, with what we kept about them ---

	c.exec(`INSERT INTO custom_groups (name) VALUES ('Office')`)
	groupID := c.count(`SELECT id FROM custom_groups WHERE name = 'Office'`)
	c.exec(`INSERT INTO custom_group_policies (group_id, policy_id) VALUES (?, ?), (?, ?)`, groupID, onID, groupID, other.ID)
	ac, err := c.ds.AppConfig(c.ctx)
	require.NoError(t, err)
	ac.WebhookSettings.FailingPoliciesWebhook.PolicyIDs = []uint{onID, other.ID}
	require.NoError(t, c.ds.SaveAppConfig(c.ctx, ac))

	require.ErrorAs(t, c.turn(observer, "bitlocker", false).Err, &forbidden)
	off := c.turn(admin, "bitlocker", false)
	require.NoError(t, off.Err)
	assert.False(t, off.Sets[0].Enabled)
	assert.Empty(t, off.PolicyIDs)
	assert.Nil(t, off.Sets[0].Policies[0].PolicyID)
	left := c.policies()
	require.Len(t, left, 1)
	assert.NotNil(t, left["Firewall is on"], "other policies are not touched")
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_builtin_policies`))
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_group_policies`))
	assert.Equal(t, int(other.ID), c.count(`SELECT policy_id FROM custom_group_policies`))
	ac, err = c.ds.AppConfig(c.ctx)
	require.NoError(t, err)
	assert.Equal(t, []uint{other.ID}, ac.WebhookSettings.FailingPoliciesWebhook.PolicyIDs)
	require.NoError(t, customBuiltinPoliciesSweep(c.ctx))
	assert.Len(t, c.policies(), 1, "and they stay away")
	require.NoError(t, customBuiltinGuardSpecs(c.ctx, []*fleet.PolicySpec{{Name: keyName, Query: "SELECT 1"}}), "off: the name is anyone's")
}

// A policy of the same name that was added by hand (the lab, before this existed) is taken
// over, not doubled: same record, its results, its groups and its "On failure" setting.
func TestCustomBuiltinPoliciesTakeOverMySQL(t *testing.T) {
	c := newCustomBuiltinTest(t)
	admin := c.as(c.admin)
	set := customBuiltinSetByKey("bitlocker")
	onWant, keyWant := set.Policies[0], set.Policies[1]

	// The same check as written, on other lines (as a file applied with fleetctl leaves it).
	spread := strings.ReplaceAll(keyWant.Query, " AND ", "\n   AND ")
	require.NotEqual(t, keyWant.Query, spread)
	byHand, err := c.ds.NewGlobalPolicy(c.ctx, &c.admin.ID, fleet.PolicyPayload{Name: keyWant.Name, Query: spread, Platform: "windows"})
	require.NoError(t, err)
	// Another check under the name of the other policy.
	wrong, err := c.ds.NewGlobalPolicy(c.ctx, &c.admin.ID, fleet.PolicyPayload{Name: onWant.Name, Query: "SELECT 1;", Platform: "windows"})
	require.NoError(t, err)
	pc := c.newHost("pc-1", "windows", true)
	passes := true
	for _, p := range []*fleet.Policy{byHand, wrong} {
		_, err = c.ds.RecordPolicyQueryExecutions(c.ctx, pc, map[uint]*bool{p.ID: &passes}, time.Now(), false, nil)
		require.NoError(t, err)
	}
	c.exec(`INSERT INTO custom_policy_automations (policy_id, action, attempts, wait_minutes, when_exhausted) VALUES (?, ?, 1, 60, 'notify')`,
		byHand.ID, customActionNotify)
	c.exec(`INSERT INTO custom_groups (name) VALUES ('Office')`)
	c.exec(`INSERT INTO custom_group_policies (group_id, policy_id) SELECT id, ? FROM custom_groups`, byHand.ID)

	require.NoError(t, c.turn(admin, "bitlocker", true).Err)
	all, err := c.ds.ListGlobalPolicies(c.ctx, fleet.ListOptions{}, "")
	require.NoError(t, err)
	require.Len(t, all, 2, "taken over, not doubled")
	results := func(id uint) int { return c.count(`SELECT COUNT(*) FROM policy_membership WHERE policy_id = ?`, id) }

	got, err := c.ds.Policy(c.ctx, byHand.ID)
	require.NoError(t, err)
	assert.Equal(t, keyWant.Query, got.Query)
	assert.Equal(t, keyWant.Description, got.Description)
	assert.Equal(t, 1, results(byHand.ID), "the same check: its results stay")
	assert.Equal(t, customActionNotify, c.mustOnFailure(byHand.ID).Action, "what was chosen for it stays")
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_group_policies WHERE policy_id = ?`, byHand.ID))

	got, err = c.ds.Policy(c.ctx, wrong.ID)
	require.NoError(t, err)
	assert.Equal(t, onWant.Query, got.Query)
	assert.Zero(t, results(wrong.ID), "another check: what devices answered to the old one says nothing about this one")
	assert.Equal(t, customActionScript, c.mustOnFailure(wrong.ID).Action, "it had no setting: as written")

	var conflict *fleet.ConflictError
	require.ErrorAs(t, customBuiltinGuardModify(c.ctx, byHand.ID), &conflict)
}

func (c *customBuiltinTest) mustOnFailure(policyID uint) customPolicyAutomation {
	c.t.Helper()
	a, found := c.onFailure(policyID)
	require.True(c.t, found)
	return a
}

// A switch that was cut off half-way is finished by the pass, and a policy that a newer
// version no longer has in its catalog becomes an ordinary one.
func TestCustomBuiltinPoliciesCutOffMySQL(t *testing.T) {
	c := newCustomBuiltinTest(t)
	admin := c.as(c.admin)

	// Saved as on, and no policy was made.
	c.exec(`INSERT INTO custom_builtin_policy_sets (set_key, enabled, updated_by) VALUES ('bitlocker', 1, 'admin@example.com')`)
	require.NoError(t, customBuiltinPoliciesSweep(c.ctx))
	assert.Len(t, c.policies(), 2)
	assert.Len(t, c.overview(admin).PolicyIDs, 2)

	// Saved as off, and the policies are still there.
	c.exec(`UPDATE custom_builtin_policy_sets SET enabled = 0`)
	assert.Len(t, c.overview(admin).PolicyIDs, 2, "until they are gone they are still refused changes")
	require.NoError(t, customBuiltinPoliciesSweep(c.ctx))
	assert.Empty(t, c.policies())
	assert.Empty(t, c.overview(admin).PolicyIDs)

	// A policy this version does not know as a built-in one.
	old, err := c.ds.NewGlobalPolicy(c.ctx, &c.admin.ID, fleet.PolicyPayload{Name: "From an older version", Query: "SELECT 1", Platform: "windows"})
	require.NoError(t, err)
	c.exec(`INSERT INTO custom_builtin_policies (policy_key, set_key, policy_id) VALUES ('gone-from-the-catalog', 'bitlocker', ?)`, old.ID)
	var conflict *fleet.ConflictError
	require.ErrorAs(t, customBuiltinGuardModify(c.ctx, old.ID), &conflict)
	require.NoError(t, c.turn(admin, "bitlocker", true).Err)
	require.NoError(t, customBuiltinPoliciesSweep(c.ctx))
	assert.Len(t, c.policies(), 3, "it is kept")
	require.NoError(t, customBuiltinGuardModify(c.ctx, old.ID), "and can be changed and deleted like any other")
	assert.Len(t, c.overview(admin).PolicyIDs, 2)
}

// Turning off that was cut off after Fleet deleted the policies: what is left of them is
// still cleared away, by the pass every minute.
func TestCustomBuiltinPoliciesCutOffWhileRemovingMySQL(t *testing.T) {
	c := newCustomBuiltinTest(t)
	admin := c.as(c.admin)
	ids := c.turn(admin, "bitlocker", true).PolicyIDs
	require.Len(t, ids, 2)
	c.exec(`INSERT INTO custom_groups (name) VALUES ('Office')`)
	c.exec(`INSERT INTO custom_group_policies (group_id, policy_id) SELECT g.id, b.policy_id FROM custom_groups g, custom_builtin_policies b`)

	c.exec(`UPDATE custom_builtin_policy_sets SET enabled = 0`)
	_, err := c.ds.DeleteGlobalPolicies(c.ctx, ids)
	require.NoError(t, err)
	assert.Equal(t, 2, c.count(`SELECT COUNT(*) FROM custom_builtin_policies`))

	require.NoError(t, customBuiltinPoliciesSweep(c.ctx))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_builtin_policies`))
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_group_policies`))
	assert.Empty(t, c.overview(admin).PolicyIDs)

	// And on again makes them anew.
	assert.Len(t, c.turn(admin, "bitlocker", true).PolicyIDs, 2)
	assert.Len(t, c.policies(), 2)
}

// A policy whose name MySQL takes for the same (Fleet allows one policy per name, as MySQL
// compares them) is the one taken over. And putting a policy back as written leaves its
// labels alone.
func TestCustomBuiltinPoliciesNamesAndLabelsMySQL(t *testing.T) {
	c := newCustomBuiltinTest(t)
	admin := c.as(c.admin)
	want := customBuiltinSetByKey("bitlocker").Policies[0]

	byHand, err := c.ds.NewGlobalPolicy(c.ctx, &c.admin.ID, fleet.PolicyPayload{Name: strings.ToLower(want.Name) + " ", Query: want.Query, Platform: "windows"})
	require.NoError(t, err)
	label, err := c.ds.NewLabel(c.ctx, &fleet.Label{Name: "Laptops", Query: "SELECT 1", LabelType: fleet.LabelTypeRegular, LabelMembershipType: fleet.LabelMembershipTypeDynamic})
	require.NoError(t, err)
	c.exec(`INSERT INTO policy_labels (policy_id, label_id, exclude) VALUES (?, ?, 0)`, byHand.ID, label.ID)

	resp := c.turn(admin, "bitlocker", true)
	require.NoError(t, resp.Err)
	assert.Contains(t, resp.PolicyIDs, byHand.ID)
	assert.Len(t, c.policies(), 2, "taken over, not doubled")
	got, err := c.ds.Policy(c.ctx, byHand.ID)
	require.NoError(t, err)
	assert.Equal(t, want.Name, got.Name)
	assert.Equal(t, want.Description, got.Description)
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM policy_labels WHERE policy_id = ?`, byHand.ID))

	c.exec(`UPDATE policies SET description = 'Changed behind our back' WHERE id = ?`, byHand.ID)
	require.NoError(t, customBuiltinPoliciesSweep(c.ctx))
	got, err = c.ds.Policy(c.ctx, byHand.ID)
	require.NoError(t, err)
	assert.Equal(t, want.Description, got.Description)
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM policy_labels WHERE policy_id = ?`, byHand.ID), "its labels are left alone")
}

// The catalog is code: what must hold for every entry, now and for sets added later.
func TestCustomBuiltinPoliciesCatalog(t *testing.T) {
	keys, names, sets := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, set := range customBuiltinSets {
		assert.Regexp(t, `^[a-z0-9-]+$`, set.Key)
		assert.False(t, sets[set.Key], "set key used twice: %s", set.Key)
		sets[set.Key] = true
		assert.NotEmpty(t, set.Name)
		assert.NotEmpty(t, set.Description)
		require.NotEmpty(t, set.Policies)
		for _, p := range set.Policies {
			assert.Regexp(t, `^[a-z0-9-]+$`, p.Key)
			assert.False(t, keys[p.Key], "policy key used twice: %s", p.Key)
			assert.False(t, names[strings.ToLower(p.Name)], "policy name used twice: %s", p.Name)
			keys[p.Key], names[strings.ToLower(p.Name)] = true, true
			assert.NotEmpty(t, p.Query)
			assert.NotEmpty(t, p.Description)
			assert.Contains(t, []string{"windows", "darwin", "linux"}, p.Platform)
			if a := p.OnFailure; a != nil && a.Action == customActionScript {
				script, ok := customBuiltinScripts[a.ScriptWindows+a.ScriptMacOS]
				require.True(t, ok, "%s: a script that comes with the server, for one platform", p.Key)
				assert.True(t, script.Offered)
				assert.Equal(t, p.Platform, script.Platform)
			}
		}
	}
	// These two keys tie the lab's and every later server's policies to the catalog.
	assert.True(t, keys["bitlocker-on"])
	assert.True(t, keys["bitlocker-key-stored"])
}

// Without the tables (Fleet's own tests, a server whose start-up failed) the hooks let
// everything through and touch nothing.
func TestCustomBuiltinPoliciesGuardsOff(t *testing.T) {
	oldCore, oldReady := customCore, customCoreReady.Load()
	t.Cleanup(func() {
		customCore = oldCore
		customCoreReady.Store(oldReady)
	})
	customCore.db, customCore.ds = nil, nil
	customCoreReady.Store(false)
	require.NoError(t, customBuiltinGuardModify(t.Context(), 1))
	ids, err := customBuiltinGuardDelete(t.Context(), []uint{1, 2})
	require.NoError(t, err)
	assert.Equal(t, []uint{1, 2}, ids)
	require.NoError(t, customBuiltinGuardSpecs(t.Context(), []*fleet.PolicySpec{{Name: "BitLocker is on (C:)"}}))
}

// The hooks in Fleet's own files: a merge that drops one would let built-in policies be
// edited or deleted again, or leave the page unreachable.
func TestCustomBuiltinPoliciesHooks(t *testing.T) {
	for file, hooks := range map[string][]string{
		"global_policies.go": {
			"\tids, err := customBuiltinGuardDelete(ctx, ids) // CUSTOM: builtinpolicies\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tpoliciesByID, err := svc.ds.PoliciesByID(ctx, ids)",
			"\tif err := customBuiltinGuardSpecs(ctx, policies); err != nil { // CUSTOM: builtinpolicies\n\t\treturn err\n\t}\n",
		},
		"team_policies.go": {
			"\tif err := customBuiltinGuardModify(ctx, id); err != nil { // CUSTOM: builtinpolicies\n\t\treturn nil, err\n\t}\n\n\tpolicy, err := svc.ds.Policy(ctx, id)",
		},
		"custom.go": {
			"attachCustomBuiltinPolicyRoutes(ue)", "customBuiltinPolicyTables...", "customBuiltinPoliciesSweep",
		},
	} {
		b, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, hook := range hooks {
			assert.Contains(t, string(b), hook, "hook missing in %s", file)
		}
	}
	// The marks on Fleet's own screens.
	for file, hooks := range map[string][]string{
		"frontend/pages/policies/ManagePoliciesPage/ManagePoliciesPage.tsx": {
			"// CUSTOM: builtinpolicies\nimport { BuiltinPoliciesButton } from \"custom/BuiltinPolicies\";",
			"{/* CUSTOM: builtinpolicies */}\n                <BuiltinPoliciesButton />\n                {automationsButton}",
		},
		"frontend/pages/policies/ManagePoliciesPage/components/PoliciesTable/PoliciesTableConfig.tsx": {
			"// CUSTOM: builtinpolicies\nimport {\n  BuiltinPolicyTag,\n  useAllButBuiltin,\n  useIsBuiltinPolicy,\n} from \"custom/BuiltinPolicies\";",
			"const noBuiltin = useAllButBuiltin(headerProps, regularCheckboxProps); // CUSTOM: builtinpolicies",
			": noBuiltin; // CUSTOM: builtinpolicies",
			"{/* CUSTOM: builtinpolicies */}\n                <BuiltinPolicyTag policyId={id} />",
			"const isBuiltin = useIsBuiltinPolicy(cellProps.row.original.id); // CUSTOM: builtinpolicies",
			"if (isBuiltin) return <></>; // CUSTOM: builtinpolicies\n\n        return (\n          <GitOpsModeTooltipWrapper",
		},
		"frontend/pages/policies/details/PolicyDetailsPage/PolicyDetailsPage.tsx": {
			"// CUSTOM: builtinpolicies\nimport { BuiltinPolicyNote, useIsBuiltinPolicy } from \"custom/BuiltinPolicies\";",
			"const isBuiltinPolicy = useIsBuiltinPolicy(policyId); // CUSTOM: builtinpolicies",
			"{/* CUSTOM: builtinpolicies */}\n                <BuiltinPolicyNote policyId={policyId} />\n                {canEditPolicy && !isBuiltinPolicy && (",
		},
		"frontend/router/index.tsx": {
			"// CUSTOM: builtinpolicies\nconst LazyCustomBuiltinPoliciesPage = lazyPage(",
			// Before ":id", which would otherwise take "built-in" for a policy's number.
			"{/* CUSTOM: builtinpolicies */}\n            <Route path=\"built-in\" component={LazyCustomBuiltinPoliciesPage} />\n            <Route component={AuthAnyMaintainerAnyAdminRoutes}>",
		},
		"frontend/test/default-handlers.ts": {
			"// CUSTOM: builtinpolicies\nimport customBuiltinPolicyHandlers from \"custom/BuiltinPolicies/testHandlers\";",
			"...customBuiltinPolicyHandlers, // CUSTOM: builtinpolicies",
		},
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", file))
		require.NoError(t, err)
		for _, hook := range hooks {
			assert.Contains(t, string(b), hook, "hook missing in %s", file)
		}
	}
	router, err := os.ReadFile(filepath.Join("..", "..", "frontend/router/index.tsx"))
	require.NoError(t, err)
	assert.Less(t, strings.Index(string(router), `<Route path="built-in"`), strings.Index(string(router), "<Route path=\":id\">\n              <IndexRoute component={LazyPolicyDetailsPage} />"))

	// The guards come after Fleet's own authorization check, so that they tell nobody
	// anything who may not write policies.
	b, err := os.ReadFile("global_policies.go")
	require.NoError(t, err)
	src := string(b)
	deleteFn := strings.Index(src, "func (svc Service) DeleteGlobalPolicies(")
	require.Positive(t, deleteFn)
	assert.Less(t, strings.Index(src[deleteFn:], "svc.authz.Authorize("), strings.Index(src[deleteFn:], "customBuiltinGuardDelete("))
	applyFn := strings.Index(src, "func (svc *Service) ApplyPolicySpecs(")
	require.Positive(t, applyFn)
	assert.Less(t, strings.Index(src[applyFn:], "svc.checkPolicySpecAuthorization("), strings.Index(src[applyFn:], "customBuiltinGuardSpecs("))
}
