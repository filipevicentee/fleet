package service

// CUSTOM: notifications, automation. Checks the small pure pieces. What needs a database
// is in custom_automation_mysql_test.go.

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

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
