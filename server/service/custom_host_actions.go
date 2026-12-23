package service

// CUSTOM: hostactions. Quick actions on a host from the Actions dropdown: Restart and
// Shut down. Each is a short built-in script, one for macOS and one for Windows, handed to
// Fleet's own RunHostScript, so Fleet's checks apply unchanged (scripts switched off,
// agent without --enable-scripts, permissions) and the run shows in the host's activity
// like any other script.
//
// The scripts live here and not as saved scripts in Fleet, so that the right one is
// picked for the host's platform and nobody can edit or delete them by accident.

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
)

// Both platforms wait a minute before going down: whoever is at the device gets a warning,
// and the agent has time to report the script's result to Fleet first.

const customRestartWindows = `# Restart requested from Fleet (Actions > Restart).
$message = "IT is restarting this computer in 1 minute. Please save your work."
& "$env:SystemRoot\System32\shutdown.exe" /r /t 60 /c $message
if ($LASTEXITCODE -ne 0) {
  Write-Output "shutdown.exe failed with exit code $LASTEXITCODE"
  exit 1
}
Write-Output "Restart scheduled in 60 seconds."
`

const customShutdownWindows = `# Shutdown requested from Fleet (Actions > Shut down).
$message = "IT is shutting down this computer in 1 minute. Please save your work."
& "$env:SystemRoot\System32\shutdown.exe" /s /t 60 /c $message
if ($LASTEXITCODE -ne 0) {
  Write-Output "shutdown.exe failed with exit code $LASTEXITCODE"
  exit 1
}
Write-Output "Shutdown scheduled in 60 seconds."
`

// customMacOSScript builds the macOS script. shutdown(8) only warns terminal sessions, so
// the person at the screen gets a dialog. Both the dialog and shutdown run in the
// background with their output cut loose: the script must end at once, or the agent would
// still be waiting for it when the Mac goes down and Fleet would never get the result.
func customMacOSScript(flag, doing, done string) string {
	return `#!/bin/sh
# Requested from Fleet (Actions dropdown).
MESSAGE="IT is ` + doing + ` this Mac in 1 minute. Please save your work."

# Tell whoever is at the screen. A failure here must not stop the action.
CONSOLE_USER=$(/usr/bin/stat -f%Su /dev/console 2>/dev/null)
if [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_USER" != "root" ] && [ "$CONSOLE_USER" != "loginwindow" ]; then
  CONSOLE_UID=$(/usr/bin/id -u "$CONSOLE_USER" 2>/dev/null)
  if [ -n "$CONSOLE_UID" ]; then
    /bin/launchctl asuser "$CONSOLE_UID" /usr/bin/sudo -u "$CONSOLE_USER" /usr/bin/osascript \
      -e "display dialog \"$MESSAGE\" buttons {\"OK\"} default button 1 giving up after 50 with icon caution" \
      >/dev/null 2>&1 &
  fi
fi

/usr/bin/nohup /sbin/shutdown ` + flag + ` +1 >/dev/null 2>&1 &
echo "` + done + ` scheduled in 1 minute."
`
}

// customHostActionScripts maps an action to its script per host platform (hosts.platform).
var customHostActionScripts = map[string]map[string]string{
	"restart": {
		"darwin":  customMacOSScript("-r", "restarting", "Restart"),
		"windows": customRestartWindows,
	},
	"shutdown": {
		"darwin":  customMacOSScript("-h", "shutting down", "Shutdown"),
		"windows": customShutdownWindows,
	},
}

// customHostActions holds the feature's dependencies, captured at startup like customUsedBy.
var customHostActions struct {
	ds     fleet.Datastore
	authz  *authz.Authorizer
	logger *slog.Logger
}

// InitCustomHostActions is called once at startup by InitCustom.
func InitCustomHostActions(ctx context.Context, ds fleet.Datastore, logger *slog.Logger) {
	authorizer, err := authz.NewAuthorizer()
	if err != nil {
		logger.ErrorContext(ctx, "custom host actions: create authorizer, feature disabled", "err", err)
		return
	}
	customHostActions.ds = ds
	customHostActions.authz = authorizer
	customHostActions.logger = logger
}

func attachCustomHostActionRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/actions/{action:[a-z]+}", customRunHostActionEndpoint, customHostActionRequest{})
}

type customHostActionRequest struct {
	ID     uint   `url:"id"`
	Action string `url:"action"`
}

type customHostActionResponse struct {
	HostID uint   `json:"host_id"`
	Action string `json:"action"`
	// ExecutionID is the script run Fleet queued; its result shows in the host's activity.
	ExecutionID string `json:"execution_id"`
	Err         error  `json:"error,omitempty"`
}

func (r customHostActionResponse) Error() error { return r.Err }

type customHostActionNotFound struct{ action string }

func (e customHostActionNotFound) Error() string     { return fmt.Sprintf("Unknown action %q.", e.action) }
func (customHostActionNotFound) IsNotFound() bool    { return true }
func (customHostActionNotFound) IsClientError() bool { return true }

func customRunHostActionEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customHostActionRequest)
	ds, az := customHostActions.ds, customHostActions.authz
	if ds == nil || az == nil {
		return customHostActionResponse{Err: ctxerr.New(ctx, "custom host actions feature is not initialized")}, nil
	}
	// The host is read to learn its platform, so the right to run scripts is checked
	// before that: nothing about a host leaks to someone who could not run the action.
	// RunHostScript checks again, with the host's own fleet.
	if err := az.Authorize(ctx, &fleet.HostScriptResult{}, fleet.ActionWrite); err != nil {
		return customHostActionResponse{Err: err}, nil
	}
	scripts, ok := customHostActionScripts[req.Action]
	if !ok {
		return customHostActionResponse{Err: customHostActionNotFound{action: req.Action}}, nil
	}
	host, err := ds.HostLite(ctx, req.ID)
	if err != nil {
		return customHostActionResponse{Err: ctxerr.Wrap(ctx, err, "get host")}, nil
	}
	script, ok := scripts[host.Platform]
	if !ok {
		return customHostActionResponse{Err: fleet.NewInvalidArgumentError("action",
			"This action is only available for macOS and Windows hosts.")}, nil
	}

	// Not waited for: an offline host runs it when it next checks in.
	result, err := svc.RunHostScript(ctx, &fleet.HostScriptRequestPayload{HostID: host.ID, ScriptContents: script}, 0)
	if err != nil {
		return customHostActionResponse{Err: err}, nil
	}
	customHostActions.logger.InfoContext(ctx, "custom host actions: "+req.Action+" requested",
		"host_id", host.ID, "execution_id", result.ExecutionID)
	customRecordHostActionRun(ctx, host, req.Action, result.ExecutionID)
	kind := customLogRestart
	if req.Action == "shutdown" {
		kind = customLogShutdown
	}
	customLogHost(ctx, svc, kind, host, nil)
	return customHostActionResponse{HostID: host.ID, Action: req.Action, ExecutionID: result.ExecutionID}, nil
}
