// CUSTOM: notifications
package service

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The list of kinds the filter accepts is every kind there is: a kind added to the
// constants and forgotten here could not be filtered for.
func TestCustomNotificationTypesComplete(t *testing.T) {
	b, err := os.ReadFile("custom_notifications.go")
	require.NoError(t, err)
	src := string(b)
	block := src[strings.Index(src, "const (\n\tcustomNotifyPolicyFailed"):strings.Index(src, "customNotificationsListMax =")]
	var declared []string
	for _, m := range regexp.MustCompile(`(?m)^\tcustomNotify\w+\s*= "([a-z_]+)"`).FindAllStringSubmatch(block, -1) {
		declared = append(declared, m[1])
	}
	require.Greater(t, len(declared), 20)
	assert.ElementsMatch(t, declared, customNotificationTypes)
	for _, typ := range customAttentionTypes {
		assert.Contains(t, customNotificationTypes, typ)
	}

	// And the web interface has a name for each, which is what its dropdown lists.
	page, err := os.ReadFile("../../frontend/custom/Notifications/NotificationsPage.tsx")
	require.NoError(t, err)
	for _, typ := range customNotificationTypes {
		if slices.Contains([]string{customNotifyAppBehind, customNotifyAppLinkChanged, customNotifyAgentRemoved,
			customNotifyAgentNotBack, customNotifyAgentBack, customNotifyDeviceSilent}, typ) {
			continue // newer kinds have their screens in the console only
		}
		assert.Regexp(t, `(?m)^  `+typ+`: "`, string(page), "no name for %s in TYPE_LABELS", typ)
	}
}

func TestCustomNotificationsTypeFilterMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	observer := c.as(test.UserObserver)
	list := func(show, typ string) customListNotificationsResponse {
		resp, err := customListNotificationsEndpoint(observer, &customListNotificationsRequest{Show: show, Type: typ}, nil)
		require.NoError(t, err)
		return resp.(customListNotificationsResponse)
	}
	add := func(typ, host string, open bool, closed bool) {
		var key any
		if open {
			key = typ + "|" + host
		}
		c.exec(`INSERT INTO custom_notifications (type, host_id, host_name, open_key, closed_at) VALUES (?, 0, ?, ?, IF(?, NOW(6), NULL))`,
			typ, host, key, closed)
	}

	// Two old entries of one kind, then more of another kind than the list ever returns.
	add(customNotifyPasswordChanged, "old-1", false, false)
	add(customNotifyPasswordChanged, "old-2", false, false)
	c.exec(`
INSERT INTO custom_notifications (type, host_id, host_name)
SELECT ?, 0, CONCAT('pc-', a.n * 100 + b.n * 10 + c.n) FROM
 (SELECT 0 n UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5) a,
 (SELECT 0 n UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9) b,
 (SELECT 0 n UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9) c`,
		customNotifyNewDevice)
	add(customNotifyPolicyFailed, "open-pc", true, false)
	add(customNotifyPolicyFailed, "closed-pc", false, true)
	add(customNotifyScriptFailed, "other-open", true, false)

	everything := list("all", "")
	require.Len(t, everything.Notifications, customNotificationsListMax)
	for _, n := range everything.Notifications {
		assert.NotEqual(t, customNotifyPasswordChanged, n.Type, "too old for the unfiltered list")
	}

	// Narrowed to the kind, the old ones are found: the limit counts that kind only.
	old := list("all", customNotifyPasswordChanged)
	require.Len(t, old.Notifications, 2)
	assert.Equal(t, "old-2", old.Notifications[0].HostName, "newest first")
	assert.Len(t, list("info", customNotifyPasswordChanged).Notifications, 2)
	assert.Len(t, list("all", customNotifyNewDevice).Notifications, customNotificationsListMax)

	// Together with the status filter.
	got := list("", customNotifyPolicyFailed)
	require.Len(t, got.Notifications, 1)
	assert.Equal(t, "open-pc", got.Notifications[0].HostName)
	got = list("closed", customNotifyPolicyFailed)
	require.Len(t, got.Notifications, 1)
	assert.Equal(t, "closed-pc", got.Notifications[0].HostName)
	assert.Len(t, list("all", customNotifyPolicyFailed).Notifications, 2)
	assert.Empty(t, list("info", customNotifyPolicyFailed).Notifications, "it is not a kind that is only a record")
	assert.Empty(t, list("attention", customNotifyPasswordChanged).Notifications)
	assert.Empty(t, list("all", customNotifyLockDone).Notifications)
	assert.EqualValues(t, 2, got.OpenCount, "the count in the menu is of everything open, whatever is listed")

	// Only a kind there is; nothing typed reaches the query as text.
	for _, bad := range []string{"nope", "policy_failed' OR '1'='1", "POLICY_FAILED", " policy_failed"} {
		var invalid *fleet.InvalidArgumentError
		require.ErrorAs(t, list("all", bad).Err, &invalid, "%q", bad)
	}
}

// An export reads the whole list, 500 at a time.
func TestCustomListsReadOnMySQL(t *testing.T) {
	c := newCustomCoreTest(t)
	observer := c.as(test.UserObserver)
	numbers := `(SELECT 0 n UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9)`
	many := ` FROM ` + numbers + ` a, ` + numbers + ` b, ` + numbers + ` c, (SELECT 0 n UNION SELECT 1) d` // 2000 rows
	c.exec(`INSERT INTO custom_notifications (type, host_id, host_name) SELECT IF(c.n = 0, ?, ?), 0, 'pc'`+many, customNotifyAgentBack, customNotifyNewDevice)
	c.exec(`INSERT INTO custom_script_runs (host_id, host_name, script, script_name, source, policy_id, execution_id)
SELECT 0, 'pc', 'x', 'x', IF(c.n = 0, 'policy', 'user'), IF(c.n = 0, 7, NULL), CONCAT_WS('-', a.n, b.n, c.n, d.n)` + many)

	// readAll reads on until an answer is empty, and checks that every answer goes on where the last one ended.
	readAll := func(read func(before uint) []uint) (total, answers int) {
		var before uint
		for {
			ids := read(before)
			if len(ids) == 0 {
				return total, answers
			}
			for _, id := range ids {
				require.True(t, before == 0 || id < before, "newest first, nothing twice")
				before = id
			}
			total, answers = total+len(ids), answers+1
		}
	}
	notifications := func(show, typ string) (int, int) {
		return readAll(func(before uint) []uint {
			resp, err := customListNotificationsEndpoint(observer, &customListNotificationsRequest{Show: show, Type: typ, BeforeID: before}, nil)
			require.NoError(t, err)
			require.NoError(t, resp.Error())
			var ids []uint
			for _, n := range resp.(customListNotificationsResponse).Notifications {
				ids = append(ids, uint(n.ID)) //nolint:gosec // dismiss G115
			}
			return ids
		})
	}
	runs := func(policyID uint) (int, int) {
		return readAll(func(before uint) []uint {
			resp, err := customListScriptRunsEndpoint(observer, &customListScriptRunsRequest{PolicyID: policyID, BeforeID: before}, nil)
			require.NoError(t, err)
			require.NoError(t, resp.Error())
			var ids []uint
			for _, r := range resp.(customListScriptRunsResponse).Runs {
				ids = append(ids, uint(r.ID)) //nolint:gosec // dismiss G115
			}
			return ids
		})
	}
	check := func(wantTotal, wantAnswers int) func(total, answers int) {
		return func(total, answers int) {
			t.Helper()
			assert.Equal(t, wantTotal, total)
			assert.Equal(t, wantAnswers, answers)
		}
	}
	check(2000, 4)(notifications("all", ""))
	check(2000, 4)(notifications("info", "")) // "Agent is back" is a record too
	check(200, 1)(notifications("info", customNotifyAgentBack))
	check(0, 0)(notifications("attention", ""))
	check(2000, 4)(runs(0))
	check(200, 1)(runs(7))
}
