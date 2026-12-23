// CUSTOM: builtinpolicies. Policies that come with our server instead of being added by
// hand. They are written here, in code: a set is switched on or off as a whole (Policies →
// Built-in policies), and that is all anyone can do with them. Switched on, its policies
// are ordinary Fleet policies (the Policies page, a device's Policies tab, our groups and
// "On failure" all work on them), kept as written here: Fleet's own ways of changing or
// deleting a policy refuse them (three hooks, see CUSTOM.md), and a pass every minute puts
// back what differs. Switched off, they are deleted.
package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	"github.com/jmoiron/sqlx"
	"golang.org/x/text/unicode/norm"
)

// customBuiltinPolicy is one policy of a set, as it is kept in Fleet.
type customBuiltinPolicy struct {
	// Key names the policy for us, for good: the name shown can change with a version.
	Key         string
	Name        string
	Platform    string
	Query       string
	Description string
	Resolution  string
	// OnFailure is what "On failure" is set to when the policy is first made. It can be
	// changed afterwards like any policy's; nil is "check only".
	OnFailure *customPolicyAutomation
}

// customBuiltinSet is what one switch turns on and off.
type customBuiltinSet struct {
	Key         string
	Name        string
	Description string
	Policies    []customBuiltinPolicy
}

// customBuiltinSets is the whole catalog. A policy's Key must never be reused for
// something else: it is what ties a policy in Fleet's table to its entry here.
var customBuiltinSets = []customBuiltinSet{{
	Key:  "bitlocker",
	Name: "BitLocker",
	Description: "Windows devices: the drive is encrypted and Fleet holds its recovery key. " +
		"A device that fails gets the built-in BitLocker script, which turns BitLocker on and sends the key to Fleet.",
	Policies: []customBuiltinPolicy{{
		Key:      "bitlocker-on",
		Name:     "BitLocker is on (C:)",
		Platform: "windows",
		Query:    `SELECT 1 FROM bitlocker_info WHERE drive_letter = 'C:' AND protection_status = 1;`,
		Description: "The Windows drive is fully encrypted with BitLocker and protection is on. " +
			"Fails while the first encryption is still running (can take a few hours) and while BitLocker is suspended.",
		Resolution: "IT: on the device's page, the BitLocker recovery key card shows whether Fleet holds its key. " +
			"The built-in BitLocker script turns BitLocker on; it runs by itself when this policy is set to run it on failure.",
		// A first encryption takes hours: a device is judged again a day after the script.
		OnFailure: &customPolicyAutomation{
			Action: customActionScript, ScriptWindows: customScriptBitLocker, Attempts: 1,
			WaitMinutes: 24 * 60, WhenExhausted: customExhaustedNotify,
		},
	}, {
		Key:      "bitlocker-key-stored",
		Name:     "Recovery key is stored in Fleet (C:)",
		Platform: "windows",
		// Passes when (1) Fleet confirmed that it holds the device's recovery key for the
		// record the device is enrolled as now, and (2) that key is the only recovery
		// password on C:, next to a TPM-based protector.
		// (1): the confirm script leaves a note in the registry: the fingerprint (SHA-256)
		// of the agent's enrolment key at the time. The agent gets a new enrolment key
		// whenever the device is enrolled afresh, so an old note stops matching and the key
		// is sent to the new record.
		// (2): exactly one recovery password (type 3) and a TPM-based protector (1, 4, 5, 6).
		Query: `SELECT 1 WHERE ` +
			`EXISTS (SELECT 1 FROM registry ` +
			`WHERE path = 'HKEY_LOCAL_MACHINE\SOFTWARE\FleetCustom\RecoveryKey\Enrollment' ` +
			`AND data = (SELECT sha256 FROM hash WHERE path = 'C:\Program Files\Orbit\secret-orbit-node-key.txt')) ` +
			`AND (SELECT COUNT(*) FROM bitlocker_key_protectors WHERE drive_letter = 'C:' AND key_protector_type = 3) = 1 ` +
			`AND EXISTS (SELECT 1 FROM bitlocker_key_protectors WHERE drive_letter = 'C:' AND key_protector_type IN (1, 4, 5, 6));`,
		Description: "Fleet holds the recovery key of C: for this device, the device knows it, and no other recovery password exists. " +
			"Fails on a device whose key was never stored, on a device that was deleted from Fleet and added again, " +
			"while a key is being replaced, and if a recovery password was added outside Fleet.",
		Resolution: "IT: the built-in BitLocker script sends the key to Fleet; it runs by itself when this policy is set to run it on failure, " +
			"or from the BitLocker recovery key card on the device's page.",
		OnFailure: &customPolicyAutomation{
			Action: customActionScript, ScriptWindows: customScriptBitLocker, Attempts: 1,
			WaitMinutes: 60, WhenExhausted: customExhaustedNotify,
		},
	}},
}, {
	Key:  "windows-mdm",
	Name: "Windows MDM",
	Description: "Windows devices: the device is connected to this Fleet server's MDM. " +
		"Agent protection needs that connection to put a removed agent back.",
	Policies: []customBuiltinPolicy{{
		Key:      "windows-mdm-on",
		Name:     "MDM is on (Windows)",
		Platform: "windows",
		// Windows keeps one registry key per MDM enrolment; ours has Fleet as its provider.
		Query: `SELECT 1 FROM registry ` +
			`WHERE path LIKE 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Enrollments\%\ProviderID' AND data = 'Fleet' LIMIT 1;`,
		Description: "The device is connected to Fleet's MDM. Fails when someone disconnected it, " +
			"and on a device still managed by another MDM.",
		Resolution: "IT: the agent connects the device again by itself within the hour. If it stays off, " +
			"check Settings > Accounts > Access work or school on the device.",
		OnFailure: &customPolicyAutomation{
			Action: customActionNotify, Attempts: 1, WaitMinutes: 60, WhenExhausted: customExhaustedNotify,
		},
	}},
}}

var customBuiltinPolicyTables = []string{`
CREATE TABLE IF NOT EXISTS custom_builtin_policy_sets (
  set_key    VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  enabled    TINYINT(1) NOT NULL DEFAULT 0,
  updated_by VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (set_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_builtin_policies (
  policy_key VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  set_key    VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  policy_id  INT UNSIGNED NOT NULL,
  created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (policy_key),
  UNIQUE KEY idx_custom_builtin_policies_policy (policy_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
}

const (
	customBuiltinMutexName = "custom_builtin_policies"
	customBuiltinMutexWait = 10 * time.Second
)

func customBuiltinSetByKey(key string) *customBuiltinSet {
	for i := range customBuiltinSets {
		if customBuiltinSets[i].Key == key {
			return &customBuiltinSets[i]
		}
	}
	return nil
}

// customBuiltinMutex lets one change to the built-in policies through at a time: a switch
// and the pass that keeps them as written must not both make the same policy. It is
// MySQL's lock, so it also holds between two servers.
func customBuiltinMutex(ctx context.Context) (func(), error) {
	conn, err := customCore.db.Conn(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get a connection for the built-in policies")
	}
	var got sql.NullInt64
	err = conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, ?)`, customBuiltinMutexName, int(customBuiltinMutexWait.Seconds())).Scan(&got)
	if err != nil || got.Int64 != 1 {
		_ = conn.Close()
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "wait for another change to the built-in policies")
		}
		return nil, &fleet.ConflictError{Message: "The built-in policies are being changed right now. Try again in a moment."}
	}
	return func() {
		// It belongs to the connection: released even if ctx is already done.
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT RELEASE_LOCK(?)`, customBuiltinMutexName)
		_ = conn.Close()
	}, nil
}

type customBuiltinRow struct {
	PolicyKey string `db:"policy_key"`
	SetKey    string `db:"set_key"`
	PolicyID  uint   `db:"policy_id"`
}

// customBuiltinRows returns which of Fleet's policies are built-in ones, by our key.
func customBuiltinRows(ctx context.Context) (map[string]customBuiltinRow, error) {
	var rows []customBuiltinRow
	if err := sqlx.SelectContext(ctx, customCore.db, &rows,
		`SELECT policy_key, set_key, policy_id FROM custom_builtin_policies`); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "list built-in policies")
	}
	byKey := make(map[string]customBuiltinRow, len(rows))
	for _, r := range rows {
		byKey[r.PolicyKey] = r
	}
	return byKey, nil
}

type customBuiltinSetState struct {
	SetKey    string    `db:"set_key"`
	Enabled   bool      `db:"enabled"`
	UpdatedBy string    `db:"updated_by"`
	UpdatedAt time.Time `db:"updated_at"`
}

func customBuiltinStates(ctx context.Context) (map[string]customBuiltinSetState, error) {
	var rows []customBuiltinSetState
	if err := sqlx.SelectContext(ctx, customCore.db, &rows,
		`SELECT set_key, enabled, updated_by, updated_at FROM custom_builtin_policy_sets`); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "list built-in policy sets")
	}
	byKey := make(map[string]customBuiltinSetState, len(rows))
	for _, r := range rows {
		byKey[r.SetKey] = r
	}
	return byKey, nil
}

////////////////////////////////////////////////////////////////////////////////
// What Fleet's own code asks before it changes or deletes a policy (the hooks)
////////////////////////////////////////////////////////////////////////////////

func customBuiltinRefusal(name string) error {
	return &fleet.ConflictError{Message: fmt.Sprintf(
		`"%s" is a built-in policy and cannot be changed or deleted. It can be turned off under Policies > Built-in policies.`, name)}
}

// customBuiltinGuardsOn is false where our tables do not exist (Fleet's own tests, a
// server whose start-up failed): the guards then let everything through.
func customBuiltinGuardsOn() bool {
	return customCore.db != nil && customCore.ds != nil && customCoreReady.Load()
}

// customBuiltinGuardModify refuses a change to a built-in policy. Called by Fleet's
// modifyPolicy after its authorization check.
func customBuiltinGuardModify(ctx context.Context, policyID uint) error {
	if !customBuiltinGuardsOn() {
		return nil
	}
	var key string
	err := sqlx.GetContext(ctx, customCore.db, &key, `SELECT policy_key FROM custom_builtin_policies WHERE policy_id = ?`, policyID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ctxerr.Wrap(ctx, err, "look for a built-in policy")
	}
	return customBuiltinRefusal(customBuiltinNameOf(key))
}

// customBuiltinGuardDelete takes the built-in policies out of what is about to be deleted
// ("select all" on the Policies page includes them), and refuses when nothing else was
// asked for. Called by Fleet's DeleteGlobalPolicies after its authorization check.
func customBuiltinGuardDelete(ctx context.Context, ids []uint) ([]uint, error) {
	if !customBuiltinGuardsOn() || len(ids) == 0 {
		return ids, nil
	}
	rows, err := customBuiltinRows(ctx)
	if err != nil {
		return nil, err
	}
	builtin := make(map[uint]string, len(rows))
	for _, r := range rows {
		builtin[r.PolicyID] = r.PolicyKey
	}
	var rest []uint
	var first string
	for _, id := range ids {
		if key, ok := builtin[id]; ok {
			if first == "" {
				first = key
			}
			continue
		}
		rest = append(rest, id)
	}
	if len(rest) == 0 && first != "" {
		return nil, customBuiltinRefusal(customBuiltinNameOf(first))
	}
	return rest, nil
}

// customBuiltinGuardSpecs refuses a policy file (fleetctl apply, the API) that would
// overwrite a built-in policy: Fleet matches those by name. Called by Fleet's
// ApplyPolicySpecs after its authorization check.
func customBuiltinGuardSpecs(ctx context.Context, specs []*fleet.PolicySpec) error {
	if !customBuiltinGuardsOn() || len(specs) == 0 {
		return nil
	}
	for _, spec := range specs {
		if spec == nil || spec.Team != "" {
			continue
		}
		// Asked of MySQL, as Fleet's own lookup of the policy to overwrite is: its
		// comparison of names takes more for equal (accents, case, spaces at the end)
		// than a comparison here would.
		var names []string
		if err := sqlx.SelectContext(ctx, customCore.db, &names, `
SELECT p.name FROM custom_builtin_policies b JOIN policies p ON p.id = b.policy_id
WHERE p.team_id IS NULL AND p.name = ? LIMIT 1`, norm.NFC.String(spec.Name)); err != nil {
			return ctxerr.Wrap(ctx, err, "check a policy file against the built-in policies")
		}
		if len(names) > 0 {
			return customBuiltinRefusal(names[0])
		}
	}
	return nil
}

func customBuiltinNameOf(policyKey string) string {
	for _, set := range customBuiltinSets {
		for _, p := range set.Policies {
			if p.Key == policyKey {
				return p.Name
			}
		}
	}
	return policyKey
}

////////////////////////////////////////////////////////////////////////////////
// Keeping the policies as written
////////////////////////////////////////////////////////////////////////////////

// customBuiltinSameQuery ignores how a query is laid out: a policy that was added by hand
// with the same query on other lines is the same check, and its results are kept.
func customBuiltinSameQuery(a, b string) bool {
	return strings.Join(strings.Fields(a), " ") == strings.Join(strings.Fields(b), " ")
}

// customBuiltinEnsure makes sure every policy of a set that is switched on exists in
// Fleet as written here, and that we know which one it is. A policy of the same name that
// is already there (added by hand before this existed) is taken over, with its results,
// its groups and its "On failure" setting. Call with customBuiltinMutex held.
func customBuiltinEnsure(ctx context.Context, set *customBuiltinSet, authorID *uint) error {
	rows, err := customBuiltinRows(ctx)
	if err != nil {
		return err
	}
	for _, want := range set.Policies {
		var policy *fleet.Policy
		if row, ok := rows[want.Key]; ok {
			if policy, err = customBuiltinLoad(ctx, row.PolicyID); err != nil {
				return err
			}
		}
		made := false
		if policy == nil {
			// The policy of this name, as MySQL compares names: Fleet allows one per name,
			// so making another would be refused.
			var id uint
			err := sqlx.GetContext(ctx, customCore.db, &id,
				`SELECT id FROM policies WHERE team_id IS NULL AND name = ? LIMIT 1`, norm.NFC.String(want.Name))
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return ctxerr.Wrap(ctx, err, "look for a policy of a built-in policy's name")
			}
			if err == nil {
				if policy, err = customBuiltinLoad(ctx, id); err != nil {
					return err
				}
			}
		}
		if policy == nil {
			policy, err = customCore.ds.NewGlobalPolicy(ctx, authorID, fleet.PolicyPayload{
				Name: want.Name, Query: want.Query, Description: want.Description,
				Resolution: want.Resolution, Platform: want.Platform,
			})
			if err != nil {
				return ctxerr.Wrap(ctx, err, "create built-in policy "+want.Key)
			}
			made = true
		} else if err := customBuiltinRestore(ctx, policy, want); err != nil {
			return err
		}
		if row, ok := rows[want.Key]; !ok || row.PolicyID != policy.ID {
			if _, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_builtin_policies (policy_key, set_key, policy_id) VALUES (?, ?, ?)
ON DUPLICATE KEY UPDATE set_key = VALUES(set_key), policy_id = VALUES(policy_id)`, want.Key, set.Key, policy.ID); err != nil {
				return ctxerr.Wrap(ctx, err, "remember built-in policy "+want.Key)
			}
			if err := customBuiltinDefaultOnFailure(ctx, policy.ID, want, made); err != nil {
				return err
			}
		}
	}
	return nil
}

// customBuiltinLoad reads a global policy whole (with its labels: saving it without them
// would take them off), or nil when it is gone or is not a global one.
func customBuiltinLoad(ctx context.Context, id uint) (*fleet.Policy, error) {
	policy, err := customCore.ds.Policy(ctx, id)
	if err != nil {
		if fleet.IsNotFound(err) {
			return nil, nil
		}
		return nil, ctxerr.Wrap(ctx, err, "get built-in policy")
	}
	if policy.TeamID != nil {
		return nil, nil
	}
	return policy, nil
}

// customBuiltinRestore puts a policy back to what is written here, if it differs. Its
// results are only thrown away when the check itself changed.
func customBuiltinRestore(ctx context.Context, policy *fleet.Policy, want customBuiltinPolicy) error {
	resolution := ""
	if policy.Resolution != nil {
		resolution = *policy.Resolution
	}
	if policy.Name == want.Name && policy.Query == want.Query && policy.Description == want.Description &&
		resolution == want.Resolution && policy.Platform == want.Platform {
		return nil
	}
	sameCheck := customBuiltinSameQuery(policy.Query, want.Query)
	samePlatform := policy.Platform == want.Platform
	policy.Name, policy.Query, policy.Description, policy.Platform = want.Name, want.Query, want.Description, want.Platform
	policy.Resolution = new(want.Resolution)
	if err := customCore.ds.SavePolicy(ctx, policy, !sameCheck, !sameCheck || !samePlatform); err != nil {
		return ctxerr.Wrap(ctx, err, "put built-in policy "+want.Key+" back as written")
	}
	return nil
}

// customBuiltinDefaultOnFailure gives a policy that just became a built-in one its "On
// failure" setting, unless it has one already (a policy taken over keeps what was chosen
// for it).
func customBuiltinDefaultOnFailure(ctx context.Context, policyID uint, want customBuiltinPolicy, made bool) error {
	if want.OnFailure == nil {
		return nil
	}
	a := *want.OnFailure
	insert := `INSERT IGNORE INTO`
	if made {
		// A policy made just now has no setting of its own; whatever is there is a leftover.
		insert = `REPLACE INTO`
	}
	_, err := customCore.db.ExecContext(ctx, insert+`
 custom_policy_automations (policy_id, action, script_windows, script_macos, attempts, wait_minutes, when_exhausted, paused, updated_by)
VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'Fleet (built-in policy)')`,
		policyID, a.Action, a.ScriptWindows, a.ScriptMacOS, a.Attempts, a.WaitMinutes, a.WhenExhausted)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "set what happens when built-in policy "+want.Key+" fails")
	}
	return nil
}

// customBuiltinRemove deletes the policies of a set from Fleet, with what we keep about
// them. Call with customBuiltinMutex held.
func customBuiltinRemove(ctx context.Context, setKey string) error {
	var ids []uint
	if err := sqlx.SelectContext(ctx, customCore.db, &ids,
		`SELECT policy_id FROM custom_builtin_policies WHERE set_key = ?`, setKey); err != nil {
		return ctxerr.Wrap(ctx, err, "list the policies of a built-in set")
	}
	if len(ids) == 0 {
		return nil
	}
	// Our note goes last: until everything else is gone they stay built-in policies, and
	// the pass every minute tries again where this was cut off.
	if _, err := customCore.ds.DeleteGlobalPolicies(ctx, ids); err != nil {
		return ctxerr.Wrap(ctx, err, "delete the policies of a built-in set")
	}
	if err := customBuiltinDropFromWebhook(ctx, ids); err != nil {
		return err
	}
	if fleet.CustomGroupsReady.Load() {
		query, args, err := sqlx.In(`DELETE FROM custom_group_policies WHERE policy_id IN (?)`, ids)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "build group clean-up")
		}
		if _, err := customCore.db.ExecContext(ctx, query, args...); err != nil {
			return ctxerr.Wrap(ctx, err, "take deleted built-in policies out of their groups")
		}
	}
	query, args, err := sqlx.In(`DELETE FROM custom_builtin_policies WHERE set_key = ? AND policy_id IN (?)`, setKey, ids)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "build forgetting the policies of a built-in set")
	}
	if _, err := customCore.db.ExecContext(ctx, query, args...); err != nil {
		return ctxerr.Wrap(ctx, err, "forget the policies of a built-in set")
	}
	// Their "On failure" settings go with the next pass of policy automation.
	return nil
}

// customBuiltinDropFromWebhook does what Fleet does when a policy is deleted through its
// API: take it out of the failing-policies webhook's list.
func customBuiltinDropFromWebhook(ctx context.Context, ids []uint) error {
	ac, err := customCore.ds.AppConfig(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get app config")
	}
	current := ac.WebhookSettings.FailingPoliciesWebhook.PolicyIDs
	kept := slices.DeleteFunc(slices.Clone(current), func(id uint) bool { return slices.Contains(ids, id) })
	if len(kept) == len(current) {
		return nil
	}
	ac.WebhookSettings.FailingPoliciesWebhook.PolicyIDs = kept
	if err := customCore.ds.SaveAppConfig(ctx, ac); err != nil {
		return ctxerr.Wrap(ctx, err, "take deleted built-in policies out of the webhook settings")
	}
	return nil
}

// customBuiltinPoliciesSweep is the pass every minute: sets that are on have their
// policies as written (a policy deleted behind Fleet's back comes back, an edited one is
// put right), and what is no longer in the catalog stops being built-in.
func customBuiltinPoliciesSweep(ctx context.Context) error {
	states, err := customBuiltinStates(ctx)
	if err != nil {
		return err
	}
	rows, err := customBuiltinRows(ctx)
	if err != nil {
		return err
	}
	on := false
	for _, s := range states {
		on = on || s.Enabled
	}
	if !on && len(rows) == 0 {
		return nil
	}
	release, err := customBuiltinMutex(ctx)
	if err != nil {
		return err
	}
	defer release()
	// Read again, now that nobody else is changing them.
	if states, err = customBuiltinStates(ctx); err != nil {
		return err
	}
	if rows, err = customBuiltinRows(ctx); err != nil {
		return err
	}
	var first error
	keep := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	for i := range customBuiltinSets {
		set := &customBuiltinSets[i]
		if states[set.Key].Enabled {
			keep(customBuiltinEnsure(ctx, set, nil))
		} else {
			// Switched off, and a policy is still there: the switch was cut off half-way.
			keep(customBuiltinRemove(ctx, set.Key))
		}
	}
	for key, row := range rows {
		set := customBuiltinSetByKey(row.SetKey)
		known := set != nil && slices.ContainsFunc(set.Policies, func(p customBuiltinPolicy) bool { return p.Key == key })
		if known {
			continue
		}
		// Written out of the catalog by a newer version: from now on an ordinary policy.
		if _, err := customCore.db.ExecContext(ctx, `DELETE FROM custom_builtin_policies WHERE policy_key = ?`, key); err != nil {
			keep(ctxerr.Wrap(ctx, err, "forget a built-in policy that is no longer in the catalog"))
		}
	}
	return first
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints
////////////////////////////////////////////////////////////////////////////////

type customBuiltinPolicyInfo struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Platform    string `json:"platform"`
	Description string `json:"description"`
	Query       string `json:"query"`
	// OnFailure says in words what a failing device gets when the set is first turned on.
	OnFailure string `json:"on_failure"`
	// PolicyID is the policy in Fleet while the set is on.
	PolicyID *uint `json:"policy_id,omitempty"`
}

type customBuiltinSetInfo struct {
	Key         string                    `json:"key"`
	Name        string                    `json:"name"`
	Description string                    `json:"description"`
	Enabled     bool                      `json:"enabled"`
	UpdatedBy   string                    `json:"updated_by,omitempty"`
	UpdatedAt   *time.Time                `json:"updated_at,omitempty"`
	Policies    []customBuiltinPolicyInfo `json:"policies"`
}

type customBuiltinPoliciesResponse struct {
	Sets []customBuiltinSetInfo `json:"sets"`
	// PolicyIDs are Fleet's policies that are built-in ones right now: the Policies page
	// offers no editing or deleting for them.
	PolicyIDs []uint `json:"policy_ids"`
	// CanEdit is whether the one asking may turn sets on and off.
	CanEdit bool  `json:"can_edit"`
	Err     error `json:"error,omitempty"`
}

func (r customBuiltinPoliciesResponse) Error() error { return r.Err }

type customSetBuiltinPoliciesRequest struct {
	Key     string `url:"key"`
	Enabled bool   `json:"enabled"`
}

func attachCustomBuiltinPolicyRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/builtin_policies", customGetBuiltinPoliciesEndpoint, nil)
	ue.PUT("/api/_version_/fleet/custom/builtin_policies/{key:[a-z0-9-]+}", customSetBuiltinPoliciesEndpoint, customSetBuiltinPoliciesRequest{})
}

func customBuiltinOnFailureWords(p customBuiltinPolicy) string {
	a := p.OnFailure
	if a == nil || a.Action == customActionCheck {
		return "Check only"
	}
	if a.Action == customActionNotify {
		return "Notify"
	}
	name := a.ScriptWindows
	if a.ScriptWindows == "" {
		name = a.ScriptMacOS
	}
	if builtin, ok := customBuiltinScripts[name]; ok {
		name = builtin.Name
	}
	return "Run the script \"" + name + "\""
}

func customBuiltinOverview(ctx context.Context) (customBuiltinPoliciesResponse, error) {
	states, err := customBuiltinStates(ctx)
	if err != nil {
		return customBuiltinPoliciesResponse{}, err
	}
	rows, err := customBuiltinRows(ctx)
	if err != nil {
		return customBuiltinPoliciesResponse{}, err
	}
	resp := customBuiltinPoliciesResponse{Sets: []customBuiltinSetInfo{}, PolicyIDs: []uint{}}
	for _, set := range customBuiltinSets {
		state := states[set.Key]
		info := customBuiltinSetInfo{
			Key: set.Key, Name: set.Name, Description: set.Description, Enabled: state.Enabled,
			UpdatedBy: state.UpdatedBy, Policies: []customBuiltinPolicyInfo{},
		}
		if !state.UpdatedAt.IsZero() {
			info.UpdatedAt = new(state.UpdatedAt)
		}
		for _, p := range set.Policies {
			pi := customBuiltinPolicyInfo{
				Key: p.Key, Name: p.Name, Platform: p.Platform, Description: p.Description, Query: p.Query,
				OnFailure: customBuiltinOnFailureWords(p),
			}
			if row, ok := rows[p.Key]; ok {
				pi.PolicyID = new(row.PolicyID)
			}
			info.Policies = append(info.Policies, pi)
		}
		resp.Sets = append(resp.Sets, info)
	}
	// Every policy we refuse to change is in this list, also one whose set is being
	// switched off at this moment.
	for _, row := range rows {
		resp.PolicyIDs = append(resp.PolicyIDs, row.PolicyID)
	}
	slices.Sort(resp.PolicyIDs)
	return resp, nil
}

// customGetBuiltinPoliciesEndpoint is for everyone who can see policies.
func customGetBuiltinPoliciesEndpoint(ctx context.Context, _ interface{}, _ fleet.Service) (fleet.Errorer, error) {
	if err := customCoreAuthorize(ctx, &fleet.Policy{}, fleet.ActionRead); err != nil {
		return customBuiltinPoliciesResponse{Err: err}, nil
	}
	resp, err := customBuiltinOverview(ctx)
	if err != nil {
		return customBuiltinPoliciesResponse{Err: err}, nil
	}
	resp.CanEdit = customCore.authz.Authorize(ctx, &fleet.Policy{}, fleet.ActionWrite) == nil
	return resp, nil
}

// customSetBuiltinPoliciesEndpoint turns a set on or off, for those who may add and delete
// policies in Fleet. On makes its policies, off deletes them.
func customSetBuiltinPoliciesEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customSetBuiltinPoliciesRequest)
	fail := func(err error) (fleet.Errorer, error) { return customBuiltinPoliciesResponse{Err: err}, nil }
	if err := customCoreAuthorize(ctx, &fleet.Policy{}, fleet.ActionWrite); err != nil {
		return fail(err)
	}
	set := customBuiltinSetByKey(req.Key)
	if set == nil {
		return fail(fleet.NewInvalidArgumentError("key", "there is no built-in policy set of this name"))
	}
	var by string
	var authorID *uint
	if vc, ok := viewer.FromContext(ctx); ok && vc.User != nil {
		by, authorID = vc.User.Email, new(vc.User.ID)
	}
	release, err := customBuiltinMutex(ctx)
	if err != nil {
		return fail(err)
	}
	defer release()
	if _, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_builtin_policy_sets (set_key, enabled, updated_by) VALUES (?, ?, ?)
ON DUPLICATE KEY UPDATE enabled = VALUES(enabled), updated_by = VALUES(updated_by), updated_at = NOW(6)`,
		set.Key, req.Enabled, by); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "save the switch of a built-in policy set"))
	}
	// The switch is saved first: if making or deleting the policies is cut off, the pass
	// every minute finishes it. A closed browser tab does not cut it off.
	ctx = context.WithoutCancel(ctx)
	kind := customLogBuiltinPoliciesOn
	if !req.Enabled {
		kind = customLogBuiltinPoliciesOff
	}
	customLog(ctx, svc, kind, customLogDetails{"set_name": set.Name})
	if req.Enabled {
		err = customBuiltinEnsure(ctx, set, authorID)
	} else {
		err = customBuiltinRemove(ctx, set.Key)
	}
	if err != nil {
		return fail(err)
	}
	customCoreLogInfo(ctx, "built-in policy set switched", "set", set.Key, "enabled", req.Enabled, "by", by)
	resp, err := customBuiltinOverview(ctx)
	if err != nil {
		return fail(err)
	}
	resp.CanEdit = true
	return resp, nil
}
