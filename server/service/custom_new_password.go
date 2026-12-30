package service

// CUSTOM: onboarding. "Force password change on next sign-in": when a device is handed
// over, Windows can be told to ask the person's account for a new password at its next
// sign-in. The password itself is not touched and never passes through Fleet. What happens
// on the device, and how "Password never expires" comes back afterwards, is in
// custom_scripts/ask-new-password.ps1.

import (
	"context"
	_ "embed" // the built-in script
	"encoding/base64"
	"fmt"
	"slices"
	"strings"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/jmoiron/sqlx"
)

//go:embed custom_scripts/ask-new-password.ps1
var customAskNewPasswordPS1 string

const customScriptAskNewPassword = "builtin:ask-new-password"

// customRenderAskNewPassword returns the script for one account. The name goes in
// base64-encoded, so that none, whatever characters it has, can be read as PowerShell.
func customRenderAskNewPassword(account fleet.HostUser) string {
	return fmt.Sprintf("$Rid = %d\n$UserB64 = '%s'\n%s", account.Uid,
		base64.StdEncoding.EncodeToString([]byte(account.Username)), customAskNewPasswordPS1)
}

// customNewPasswordAccounts are the accounts of a device that can be asked for a new
// password: those a person signs in with.
func customNewPasswordAccounts(host *fleet.Host) []fleet.HostUser {
	var accounts []fleet.HostUser
	for _, name := range customPasswordAccounts(host) {
		at := slices.IndexFunc(host.Users, func(u fleet.HostUser) bool { return u.Username == name })
		// 500 is Windows' own Administrator; without a number the device could not find it.
		if at >= 0 && host.Users[at].Uid != 500 && host.Users[at].Uid != 0 {
			accounts = append(accounts, host.Users[at])
		}
	}
	return accounts
}

// customLikelyAccount is the account that is most likely the person's: the one named like
// their email address, else the only one that is no administrator, else the only one there
// is. "" when nobody can tell: then IT picks.
func customLikelyAccount(accounts []fleet.HostUser, email string) string {
	var standard []fleet.HostUser
	handle, _, _ := strings.Cut(email, "@")
	for _, a := range accounts {
		if handle != "" && strings.EqualFold(a.Username, handle) {
			return a.Username
		}
		if !strings.EqualFold(a.GroupName, "Administrators") {
			standard = append(standard, a)
		}
	}
	for _, few := range [][]fleet.HostUser{standard, accounts} {
		if len(few) == 1 {
			return few[0].Username
		}
	}
	return ""
}

// customOnboardingAccounts fills in the accounts of the Windows devices among those in
// onboarding. host_users is Fleet's table; it is only read.
func customOnboardingAccounts(ctx context.Context, devices []*customOnboardingDevice, ids []uint) error {
	query, args, err := sqlx.In(`
SELECT host_id, username, groupname, uid, user_type FROM host_users WHERE host_id IN (?) AND removed_at IS NULL`, ids)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "build onboarding accounts query")
	}
	var rows []struct {
		HostID uint `db:"host_id"`
		fleet.HostUser
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &rows, query, args...); err != nil {
		return ctxerr.Wrap(ctx, err, "select accounts of devices in onboarding")
	}
	users := map[uint][]fleet.HostUser{}
	for _, r := range rows {
		users[r.HostID] = append(users[r.HostID], r.HostUser)
	}
	for _, d := range devices {
		if d.Platform != "windows" || len(users[d.HostID]) == 0 {
			continue
		}
		customShowRenamedAccounts(ctx, d.HostID, d.ReportedAt, users[d.HostID])
		accounts := customNewPasswordAccounts(&fleet.Host{Users: users[d.HostID]})
		for _, a := range accounts {
			d.Accounts = append(d.Accounts, a.Username)
		}
		d.Account = customLikelyAccount(accounts, d.UsedBy)
	}
	return nil
}

// customAskNewPassword has the device ask one of its accounts for a new password at the
// next sign-in, and returns the account in the device's own spelling. An error that says
// why it cannot be done is a customScriptCannotRun.
func customAskNewPassword(ctx context.Context, host *fleet.Host, user *fleet.User, username string) (string, error) {
	if host.Platform != "windows" {
		return "", customScriptCannotRun{"Asking for a new password is only available for Windows devices for now."}
	}
	accounts := customNewPasswordAccounts(host)
	at := slices.IndexFunc(accounts, func(a fleet.HostUser) bool { return strings.EqualFold(a.Username, strings.TrimSpace(username)) })
	if at < 0 {
		return "", customScriptCannotRun{"The account chosen is not on this device any more."}
	}
	account := accounts[at]
	pending, err := customScriptRunPending(ctx, host.ID, customScriptAskNewPassword)
	if err != nil {
		return "", err
	}
	if pending != nil && pending.PickedUpAt == nil {
		// Asked for before and still on its way, perhaps for another account.
		if err := customCancelAskNewPassword(ctx, pending); err != nil {
			return "", err
		}
	}
	_, err = customQueueScript(ctx, customScriptJob{
		Host: host, Script: customScriptAskNewPassword, Contents: customRenderAskNewPassword(account),
		Subject: account.Username, Source: customRunByUser, User: user,
	})
	return account.Username, err
}

func customCancelAskNewPassword(ctx context.Context, run *customScriptRun) error {
	if _, err := customCore.ds.CancelHostUpcomingActivity(ctx, run.HostID, run.ExecutionID); err != nil && !fleet.IsNotFound(err) {
		return ctxerr.Wrap(ctx, err, "cancel asking for a new password")
	}
	return nil
}

// customNewPasswordOnScriptFetch notes that a device has fetched the script: from then on
// nothing can stop it. Called for every script a device fetches, so it does nothing, and
// asks the database nothing, for the others.
func customNewPasswordOnScriptFetch(ctx context.Context, script *fleet.HostScriptResult) {
	if !strings.HasSuffix(script.ScriptContents, customAskNewPasswordPS1) || !customCoreReady.Load() {
		return
	}
	if _, err := customCore.db.ExecContext(ctx, `
UPDATE custom_script_runs SET picked_up_at = COALESCE(picked_up_at, NOW(6)) WHERE execution_id = ?`, script.ExecutionID); err != nil {
		customCoreLogError(ctx, "note that a device fetched the request for a new password", err, "host_id", script.HostID)
	}
}

// customTakeBackNewPassword is for a hand-over that is taken back: a request the device has
// not fetched yet is canceled. It returns whether Windows asks for a new password all the
// same, because the device was faster.
func customTakeBackNewPassword(ctx context.Context, hostID uint) (bool, error) {
	latest := func() (*customScriptRun, error) {
		return customLatestScriptRun(ctx, hostID, customScriptAskNewPassword, customOnboardingUndoFor)
	}
	run, err := latest()
	if err != nil || run == nil {
		return false, err
	}
	if run.FinishedAt == nil && run.PickedUpAt == nil {
		if err := customCancelAskNewPassword(ctx, run); err != nil {
			return false, err
		}
		// Fetched in this very moment?
		if run, err = latest(); err != nil || run == nil {
			return false, err
		}
		return run.PickedUpAt != nil, nil
	}
	if run.FinishedAt == nil {
		return true, nil // the device is at it
	}
	// What it could not do is nobody's concern any more.
	return run.ExitCode != nil && *run.ExitCode == 0, customNotifyResolved(ctx, customScriptOpenKey(hostID, run.Script))
}
