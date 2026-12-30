package service

// CUSTOM: onboarding. "Change name": the two names of a local Windows account, as in
// Windows' own user settings (netplwiz): the username, and the full name, which Windows
// shows on the sign-in screen and in the Start menu. The account's files stay where they
// are, in the folder that has its first name.

import (
	"context"
	_ "embed" // the built-in script
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	"github.com/jmoiron/sqlx"
)

//go:embed custom_scripts/change-name.ps1
var customChangeNamePS1 string

const customScriptChangeName = "builtin:change-name"

// customAccountRenameTables keeps which account got which username. The agent reads the
// accounts of a Windows device only every 30 minutes, so for that long it still reports the
// old name; until it cannot any more, Fleet says the new one (customShowRenamedAccounts).
var customAccountRenameTables = []string{`
CREATE TABLE IF NOT EXISTS custom_account_renames (
  id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  host_id      INT UNSIGNED NOT NULL,
  uid          BIGINT UNSIGNED NOT NULL,
  old_name     VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  new_name     VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  execution_id VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  done_at      TIMESTAMP(6) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY idx_custom_account_renames_execution (execution_id),
  KEY idx_custom_account_renames_host (host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

// customAccountsReadEvery is the agent's 30 minutes, and some room.
const customAccountsReadEvery = 40 * time.Minute

func attachCustomAccountNameRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/account_name", customChangeNameEndpoint, customChangeNameRequest{})
}

// customRenderChangeName returns the script for one run. The names go in base64-encoded, so
// that none, whatever characters it has, can be read as PowerShell.
func customRenderChangeName(username, newUsername, name string) string {
	encode := func(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }
	return "$UserB64 = '" + encode(username) + "'\n$NewUserB64 = '" + encode(newUsername) + "'\n$NameB64 = '" + encode(name) + "'\n" +
		customChangeNamePS1
}

const (
	customPersonNameMaxLen  = 64
	customNewUsernameMaxLen = 20 // Windows' own limit for a local account
)

type customChangeNameRequest struct {
	ID uint `url:"id"`
	// Username is the account ("user"), NewUsername what it is to be called ("ana.silva",
	// empty to leave it), Name what Windows is to show for it ("Ana Silva").
	Username    string `json:"username"`
	NewUsername string `json:"new_username"`
	Name        string `json:"name"`
}

type customChangeNameResponse struct {
	// ExecutionID is the script run; its result says whether the device did it.
	ExecutionID string `json:"execution_id"`
	Err         error  `json:"error,omitempty"`
}

func (r customChangeNameResponse) Error() error { return r.Err }

// customPersonNameProblem says what is wrong with a name, or "" if it can be sent to a device.
func customPersonNameProblem(name string) string {
	switch {
	case name == "":
		return "Enter a name"
	case !utf8.ValidString(name) || utf8.RuneCountInString(name) > customPersonNameMaxLen:
		return fmt.Sprintf("At most %d characters", customPersonNameMaxLen)
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) {
			return "Enter a name without invisible characters"
		}
	}
	return ""
}

// customNewUsernameProblem says why Windows would not take a username, or "" if it can be
// sent to a device.
func customNewUsernameProblem(name string) string {
	switch {
	case !utf8.ValidString(name) || len(utf16.Encode([]rune(name))) > customNewUsernameMaxLen:
		return fmt.Sprintf("Windows allows at most %d characters in a username", customNewUsernameMaxLen)
	case !customPasswordUsernameOK(name) || strings.Contains(name, "@") || customPersonNameProblem(name) != "":
		return `Windows does not allow these characters in a username: " / \ [ ] : ; | = , + * ? < > @`
	case strings.HasSuffix(name, "."):
		return "Windows does not allow a username that ends with a dot"
	}
	return ""
}

// customChangeNameEndpoint has the device change the full name of one of its local
// accounts and, when asked to, its username.
func customChangeNameEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customChangeNameRequest)
	fail := func(err error) (fleet.Errorer, error) { return customChangeNameResponse{Err: err}, nil }
	host, user, err := customPasswordsAuthorize(ctx, req.ID)
	if err != nil {
		return fail(err)
	}
	if host.Platform != "windows" {
		return fail(fleet.NewInvalidArgumentError("id", "Changing a name from Fleet is only available for Windows devices for now."))
	}
	// Only an account the device itself reported, in the device's own spelling.
	var account string
	if accounts := customPasswordAccounts(host); accounts != nil {
		at := slices.IndexFunc(accounts, func(a string) bool { return strings.EqualFold(a, strings.TrimSpace(req.Username)) })
		if at >= 0 {
			account = accounts[at]
		}
	}
	if account == "" {
		return fail(fleet.NewInvalidArgumentError("username",
			"Choose one of the device's local accounts. A new account shows up after the device has reported to Fleet again (Refetch)."))
	}
	name := strings.TrimSpace(req.Name)
	if problem := customPersonNameProblem(name); problem != "" {
		return fail(fleet.NewInvalidArgumentError("name", problem))
	}
	newUsername := strings.TrimSpace(req.NewUsername)
	if newUsername == "" {
		newUsername = account
	}
	renamed := newUsername != account
	if problem := customNewUsernameProblem(newUsername); renamed && problem != "" {
		return fail(fleet.NewInvalidArgumentError("new_username", problem))
	}
	ctx = context.WithoutCancel(ctx)
	run, err := customQueueScript(ctx, customScriptJob{
		Host: host, Script: customScriptChangeName, Contents: customRenderChangeName(account, newUsername, name),
		Subject: name, Source: customRunByUser, User: user,
	})
	if err != nil {
		return fail(customScriptUserError(err))
	}
	details := customLogDetails{"account": account, "shown_as": name}
	if renamed {
		details["new_account"] = newUsername
		customRememberRename(ctx, host, account, newUsername, run.ExecutionID)
	}
	customLogHost(ctx, svc, customLogNameChange, host, details)
	return customChangeNameResponse{ExecutionID: run.ExecutionID}, nil
}

// customRememberRename writes down which account gets which username. Without it only
// Fleet's list of accounts is late, so a failure is logged and nothing more.
func customRememberRename(ctx context.Context, host *fleet.Host, account, newUsername, executionID string) {
	at := slices.IndexFunc(host.Users, func(u fleet.HostUser) bool { return u.Username == account })
	if at < 0 {
		return
	}
	if _, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_account_renames (host_id, uid, old_name, new_name, execution_id) VALUES (?, ?, ?, ?, ?)`,
		host.ID, host.Users[at].Uid, account, newUsername, executionID); err != nil {
		customCoreLogError(ctx, "remember an account's new username", err, "host_id", host.ID)
	}
}

// customAccountNameOnScriptResult is called for every finished run of a script our server
// queued.
func customAccountNameOnScriptResult(ctx context.Context, run *customScriptRun) error {
	if run.Script != customScriptChangeName || run.ExitCode == nil || *run.ExitCode != 0 {
		return nil
	}
	_, err := customCore.db.ExecContext(ctx, `
UPDATE custom_account_renames SET done_at = NOW(6) WHERE execution_id = ? AND done_at IS NULL`, run.ExecutionID)
	return ctxerr.Wrap(ctx, err, "note an account's new username")
}

// customShowRenamedAccounts puts the new usernames into what a device reported about its
// accounts, where that can still be from before they were changed.
func customShowRenamedAccounts(ctx context.Context, hostID uint, reportedAt time.Time, users []fleet.HostUser) {
	if customCore.db == nil || len(users) == 0 {
		return
	}
	var renames []struct {
		UID     uint   `db:"uid"`
		OldName string `db:"old_name"`
		NewName string `db:"new_name"`
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &renames, `
SELECT uid, old_name, new_name FROM custom_account_renames
WHERE host_id = ? AND done_at > ? ORDER BY done_at, id`, hostID, reportedAt.Add(-customAccountsReadEvery)); err != nil {
		customCoreLogError(ctx, "look up new usernames", err, "host_id", hostID)
		return
	}
	for i := range users {
		reported, late := users[i].Username, false
		for _, r := range renames {
			if r.UID != users[i].Uid {
				continue
			}
			late = late || strings.EqualFold(r.OldName, reported)
			if late {
				users[i].Username = r.NewName
			}
		}
	}
}
