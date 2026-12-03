package service

// CUSTOM: notifications, automation. Catches hooks lost in a merge, and checks the small
// pure pieces. What needs a database is in custom_automation_mysql_test.go.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomNotificationsHooksPresent(t *testing.T) {
	for file, hooks := range map[string][]string{
		"frontend/components/top_nav/SiteTopNav/navItems.ts": {
			"    // CUSTOM: notifications\n    {\n      name: \"Notifications\",",
			"regex: new RegExp(`^${URL_PREFIX}/notifications`),",
		},
		"frontend/components/top_nav/SiteTopNav/SiteTopNav.tsx": {
			"// CUSTOM: notifications\nimport { customNavName } from \"custom/Notifications/NavBadge\";",
		},
		"frontend/router/index.tsx": {
			"// CUSTOM: notifications\nconst LazyCustomNotificationsPage = lazyPage(",
			"// CUSTOM: recoverykeys\nconst LazyCustomRecoveryKeyArchivePage = lazyPage(",
			"{/* CUSTOM: notifications */}\n          <Route path=\"notifications\" component={LazyCustomNotificationsPage} />",
			"path=\"notifications/runs\"",
			"{/* CUSTOM: recoverykeys */}\n          <Route\n            path=\"recovery-keys/archive\"",
		},
		"frontend/pages/policies/ManagePoliciesPage/components/PoliciesTable/PoliciesTableConfig.tsx": {
			"// CUSTOM: automation\nimport { policyAutomationColumn } from \"custom/PolicyAutomation\";",
			"    policyAutomationColumn as IDataColumn, // CUSTOM: automation\n",
		},
		// A policy's own page: our runs stand in for Fleet's list (the page's JSX is untouched,
		// the name it uses is ours), and "On failure" sits among the policy's properties.
		"frontend/pages/policies/details/PolicyDetailsPage/PolicyDetailsPage.tsx": {
			"// CUSTOM: automation (our runs stand in for \"../components/PolicyAutomationsActivitiesTable\")\nimport PolicyAutomationsActivitiesTable, {\n  PolicyOnFailure,\n} from \"custom/PolicyAutomation/PolicyPage\";",
			"                {/* CUSTOM: automation */}\n                <PolicyOnFailure policy={storedPolicy} />\n",
			"        <PolicyAutomationsActivitiesTable\n          policy={storedPolicy}",
		},
		"frontend/test/default-handlers.ts": {
			"// CUSTOM: notifications\nimport customNotificationHandlers from \"custom/Notifications/testHandlers\";",
			"  ...customNotificationHandlers, // CUSTOM: notifications\n",
		},
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", file))
		require.NoError(t, err)
		for _, hook := range hooks {
			assert.True(t, strings.Contains(string(b), hook), "hook missing in %s: %q", file, hook)
		}
	}

	// The open count is shown where the top menu prints an entry's name: in both places
	// that can print ours (while its page is open, and while another one is).
	b, err := os.ReadFile(filepath.Join("..", "..", "frontend/components/top_nav/SiteTopNav/SiteTopNav.tsx"))
	require.NoError(t, err)
	assert.Equal(t, 2, strings.Count(string(b), "{customNavName(name) /* CUSTOM: notifications */}"))
}

func TestCustomNotificationText(t *testing.T) {
	assert.Equal(t, "a b c", customCleanText(" a\r\n\tb \x00 c ", 100))
	assert.Equal(t, "abcd…", customCleanText("abcdefgh", 5))
	assert.Equal(t, "ключ", customCleanText("ключ", 4), "counted in characters, not bytes")
	assert.Empty(t, customCleanText("", 10))

	// One open entry per device and subject. A failing policy has one whatever its kind.
	assert.Equal(t, "policy:7:3", customPolicyOpenKey(7, 3))
	assert.NotEqual(t, customPolicyOpenKey(7, 3), customNoAnswerOpenKey(7, 3))
	assert.NotEqual(t, customPolicyOpenKey(7, 31), customPolicyOpenKey(73, 1))
	assert.Equal(t, "script:7:builtin:bitlocker", customScriptOpenKey(7, customScriptBitLocker))
	assert.LessOrEqual(t, len(customScriptOpenKey(4294967295, customScriptBitLockerConfirm)), 160, "fits custom_notifications.open_key")

	for _, kind := range customAttentionTypes {
		assert.True(t, customNotificationNeedsAttention(kind), kind)
	}
	assert.False(t, customNotificationNeedsAttention(customNotifyKeyShown))
	assert.False(t, customNotificationNeedsAttention(customNotifyNewDevice))
}

func TestCustomAutomationSmallPieces(t *testing.T) {
	a := customPolicyAutomation{ScriptWindows: "saved:5", ScriptMacOS: "saved:6"}
	assert.Equal(t, "saved:5", a.scriptFor("windows"))
	assert.Equal(t, "saved:6", a.scriptFor("darwin"))
	assert.Empty(t, a.scriptFor("ubuntu"), "scripts are only run on Windows and macOS")

	id, ok := customSavedScriptID(customSavedScriptRef(42))
	assert.True(t, ok)
	assert.Equal(t, uint(42), id)
	for _, bad := range []string{"", "saved:", "saved:0", "saved:-1", "saved:x", "builtin:bitlocker", "saved:1 OR 1=1"} {
		_, ok := customSavedScriptID(bad)
		assert.False(t, ok, bad)
	}

	assert.Equal(t, "windows", customScriptPlatform("Fix.PS1"))
	assert.Equal(t, "darwin", customScriptPlatform("fix.sh"))
	assert.Empty(t, customScriptPlatform("tool.py"))

	def := customDefaultAutomation(9)
	assert.Equal(t, customActionCheck, def.Action, "a policy nobody set up only checks, as in stock Fleet")
	assert.Equal(t, uint(1), def.Attempts)
	assert.Equal(t, customExhaustedNotify, def.WhenExhausted)

	// The scripts that can be offered exist, and only for platforms we run scripts on.
	for ref, s := range customBuiltinScripts {
		assert.True(t, strings.HasPrefix(ref, "builtin:"), ref)
		assert.Contains(t, []string{"windows", "darwin"}, s.Platform, ref)
		assert.NotEmpty(t, s.Name, ref)
	}
	assert.False(t, customBuiltinScripts[customScriptBitLockerConfirm].Offered)
}
