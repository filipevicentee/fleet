package service

// CUSTOM: hostactions. The built-in Restart and Shut down scripts, who may request them,
// and the hooks that put them in the Actions dropdown.

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/mock"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomHostActionScripts(t *testing.T) {
	require.ElementsMatch(t, []string{"restart", "shutdown"}, func() (names []string) {
		for name := range customHostActionScripts {
			names = append(names, name)
		}
		return names
	}())

	// What must be in each script: the real command with a one-minute delay, never an
	// immediate one (the agent has to report the result before the device goes down).
	want := map[string]map[string][]string{
		"restart": {
			"darwin":  {"/sbin/shutdown -r +1", "restarting this Mac"},
			"windows": {`shutdown.exe" /r /t 60`, "restarting this computer"},
		},
		"shutdown": {
			"darwin":  {"/sbin/shutdown -h +1", "shutting down this Mac"},
			"windows": {`shutdown.exe" /s /t 60`, "shutting down this computer"},
		},
	}
	for action, platforms := range customHostActionScripts {
		// Mac first, and Windows: an action that exists for one platform only is not done.
		require.Len(t, platforms, 2, action)
		for platform, script := range platforms {
			name := action + "/" + platform
			require.NoError(t, fleet.ValidateHostScriptContents(script, false), name)
			for _, s := range want[action][platform] {
				assert.Contains(t, script, s, name)
			}
			assert.NotContains(t, script, "shutdown -r now", name)
			assert.NotContains(t, script, "/t 0", name)

			if platform != "darwin" {
				continue
			}
			assert.True(t, strings.HasPrefix(script, "#!/bin/sh\n"), name)
			// Nothing may keep the script, and with it the agent, waiting.
			assert.Contains(t, script, "+1 >/dev/null 2>&1 &", name)
			file := filepath.Join(t.TempDir(), "script.sh")
			require.NoError(t, os.WriteFile(file, []byte(script), 0o600))
			out, err := exec.Command("/bin/sh", "-n", file).CombinedOutput()
			require.NoError(t, err, "%s does not parse: %s", name, out)
		}
	}
}

func TestCustomHostActionEndpointChecks(t *testing.T) {
	old := customHostActions
	t.Cleanup(func() { customHostActions = old })
	ctx := t.Context()
	as := func(u *fleet.User) context.Context { return viewer.NewContext(ctx, viewer.Viewer{User: u}) }
	call := func(c context.Context, hostID uint, action string) error {
		// A nil service: none of these cases may get as far as running a script.
		resp, err := customRunHostActionEndpoint(c, &customHostActionRequest{ID: hostID, Action: action}, nil)
		require.NoError(t, err)
		return resp.Error()
	}

	customHostActions.ds, customHostActions.authz = nil, nil
	require.Error(t, call(as(test.UserAdmin), 1, "restart"), "before startup wired it up")

	ds := new(mock.Store)
	InitCustomHostActions(ctx, ds, slog.New(slog.DiscardHandler))
	ds.HostLiteFunc = func(_ context.Context, id uint) (*fleet.Host, error) {
		if id == 404 {
			return nil, newNotFoundError()
		}
		return &fleet.Host{ID: id, Platform: "ubuntu"}, nil
	}

	// Whoever may not run scripts learns nothing, not even whether the host exists.
	var forbidden *authz.Forbidden
	for _, u := range []*fleet.User{test.UserObserver, test.UserObserverPlus, test.UserNoRoles} {
		require.ErrorAs(t, call(as(u), 1, "restart"), &forbidden)
		require.ErrorAs(t, call(as(u), 404, "restart"), &forbidden)
	}
	require.Error(t, call(ctx, 1, "restart"), "no user at all")
	assert.False(t, ds.HostLiteFuncInvoked)

	require.True(t, fleet.IsNotFound(call(as(test.UserAdmin), 1, "wipe")), "only the actions we built")
	require.True(t, fleet.IsNotFound(call(as(test.UserMaintainer), 404, "restart")))
	var invalid *fleet.InvalidArgumentError
	require.ErrorAs(t, call(as(test.UserAdmin), 1, "restart"), &invalid, "Linux has no script")
}

// Catches hooks lost in a merge.
func TestCustomHostActionsHooksPresent(t *testing.T) {
	read := func(path string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", path))
		require.NoError(t, err, path)
		return string(b)
	}
	for file, hooks := range map[string][]string{
		"server/service/custom.go": {"InitCustomHostActions(ctx, ds, logger)", "attachCustomHostActionRoutes(ue)"},
		"frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/HostActionsDropdown.tsx": {
			"// CUSTOM: hostactions\nimport { addHostQuickActions, withHostQuickActions } from \"custom/HostActions\";",
			// isGlobalAdmin: "Erase device" is offered to admins only (CUSTOM: erase).
			"addHostQuickActions(options, hostPlatform, isGlobalAdmin); // CUSTOM: hostactions",
			"onChange={withHostGroupAction(withHostQuickActions(onSelect))} // CUSTOM: groups, hostactions",
		},
		"frontend/pages/hosts/details/cards/HostHeader/HostHeader.tsx": {
			"// CUSTOM: hostactions\nimport { HostQuickActions } from \"custom/HostActions\";",
			"{/* CUSTOM: hostactions */}\n          <HostQuickActions host={summaryData} deviceUser={deviceUser} />",
		},
	} {
		content := read(file)
		for _, hook := range hooks {
			assert.True(t, strings.Contains(content, hook), "hook missing in %s: %q", file, hook)
		}
	}
}
