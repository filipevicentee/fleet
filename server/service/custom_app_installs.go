package service

// CUSTOM: appcatalog. Installing an app of the catalog on a device, the device's own
// "App catalog" page (signed in by the device's token, like Fleet's "My device"), the
// download of an installer by the device's agent, and "Request an app".
//
// An install is a built-in script (custom_scripts/install-app.ps1, install-app.sh) that
// runs as SYSTEM / root: it downloads the file from this server with the agent's own key,
// checks its SHA-256 and the vendor's signature, and installs it without asking anything.
// The device answers in keywords only; the words IT and the user read are written here.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	hostctx "github.com/fleetdm/fleet/v4/server/contexts/host"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	mysql_driver "github.com/go-sql-driver/mysql"
	"github.com/jmoiron/sqlx"
)

//go:embed custom_scripts/install-app.ps1
var customInstallAppPS1 string

//go:embed custom_scripts/install-app.sh
var customInstallAppSH string

const (
	customScriptInstallApp    = "builtin:install-app"
	customScriptInstallAppMac = "builtin:install-app-mac"

	customAppInstallMarker = "FLEET-APP-INSTALL v1"

	customAppInstallPending   = "pending"
	customAppInstallInstalled = "installed"
	customAppInstallFailed    = "failed"
	customAppInstallCanceled  = "canceled"

	// Who asked: the person at the device, on its App catalog page, or IT.
	customAppInstallByDevice = "device"
	customAppInstallByAdmin  = "admin"
	// Fleet itself, for an app whose "Fleet updates it" is on.
	customAppInstallByUpdate = "update"
	// Fleet itself, for a required app that the device does not have.
	customAppInstallByRequired = "required"

	// customRunByDevice marks a script run that the device's own user started.
	customRunByDevice = "device"

	// Reasons the server gives by itself.
	customAppReasonNoAnswer  = "no_answer"
	customAppReasonCanceled  = "canceled"
	customAppReasonWithdrawn = "withdrawn"
	customAppReasonUnclear   = "unclear"

	// How long an install may stay unanswered before it counts as failed: the person at
	// the device is waiting for it; IT may have asked for a device that is switched off.
	customAppDeviceInstallWait = time.Hour
	customAppAdminInstallWait  = 7 * 24 * time.Hour
	// A device's user can have this many installs waiting, and this many open requests.
	customAppDevicePendingMax  = 10
	customAppDeviceRequestsMax = 5

	customAppRequestNameMaxLen   = 100
	customAppRequestReasonMaxLen = 500
	customAppRequestURLMaxLen    = 500
)

// customAppInstallReasons are the keywords an install can end with, and the words shown
// for each. A keyword the device sends that is not here is shown as "unclear".
var customAppInstallReasons = map[string]string{
	"no_agent_key":           "The Fleet agent's key could not be read on the device.",
	"cannot_prepare":         "The device could not make a folder for the download.",
	"download_failed":        "The device could not download the file from the Fleet server.",
	"download_refused":       "The Fleet server did not hand the file out (the app was changed or removed in the meantime).",
	"hash_mismatch":          "The downloaded file is not the one in the catalog (its SHA-256 differs). Nothing was installed.",
	"not_signed":             "The file has no vendor signature, and the catalog expects one. Nothing was installed.",
	"signature_invalid":      "The device does not accept the file's vendor signature. Nothing was installed.",
	"signer_mismatch":        "The file is signed by someone else than the catalog expects. Nothing was installed.",
	"url_download_failed":    "The device could not download the installer from the vendor's link.",
	"url_not_installer":      "The vendor's link did not give an installer of the expected kind.",
	"url_not_signed":         "What the vendor's link gave has no vendor signature. Nothing was installed.",
	"url_signature_invalid":  "The device does not accept the vendor signature of what the link gave. Nothing was installed.",
	"url_signer_mismatch":    "What the vendor's link gave is signed by someone else than when the link was checked. Nothing was installed.",
	"msix_unreadable":        "The .msix could not be read on the device (its list of contents is missing or damaged). Nothing was installed.",
	"installer_failed":       "The installer ended with an error.",
	"installer_not_run":      "The installer could not be started.",
	customAppReasonNoAnswer:  "The device did not answer in time.",
	customAppReasonCanceled:  "The install was canceled in Fleet.",
	customAppReasonWithdrawn: "The app was changed or removed in the catalog before the install started.",
	customAppReasonUnclear:   "The device gave no clear answer; the app may or may not be installed.",
}

func customAppReasonWords(reason string, installerExit *int64) string {
	words, ok := customAppInstallReasons[reason]
	if !ok {
		words = customAppInstallReasons[customAppReasonUnclear]
	}
	if reason == "installer_failed" && installerExit != nil {
		words = fmt.Sprintf("The installer ended with an error (exit code %d).", *installerExit)
	}
	return words
}

// customAppInstall is one request to install an app on a device.
type customAppInstall struct {
	ID          uint64     `db:"id"`
	AppID       uint       `db:"app_id"`
	AppName     string     `db:"app_name"`
	AppVersion  string     `db:"app_version"`
	SHA256      string     `db:"sha256"`
	HostID      uint       `db:"host_id"`
	Status      string     `db:"status"`
	Reason      string     `db:"reason"`
	Source      string     `db:"source"`
	RequestedBy string     `db:"requested_by"`
	RunID       *uint64    `db:"run_id"`
	CreatedAt   time.Time  `db:"created_at"`
	FinishedAt  *time.Time `db:"finished_at"`
	// TargetVersion is the app's current version when the install was asked for.
	TargetVersion string `db:"target_version"`
}

const customAppInstallColumns = `id, app_id, app_name, app_version, sha256, host_id, status, reason, source, requested_by, run_id, created_at, finished_at, target_version`

func customAppInstallOpenKey(hostID, appID uint) string {
	return fmt.Sprintf("appinstall:%d:%d", hostID, appID)
}

func customAppPendingKey(hostID, appID uint) string {
	return fmt.Sprintf("%d:%d", hostID, appID)
}

func customIsAppInstallScript(script string) bool {
	return script == customScriptInstallApp || script == customScriptInstallAppMac
}

var (
	customAppSHA256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// Plain ASCII only: PowerShell also takes some typographic quotes for quotes.
	customAppServerURLRE  = regexp.MustCompile(`^https?://[A-Za-z0-9:/._~%\[\]-]+$`)
	customAppThumbprintRE = regexp.MustCompile(`^[0-9A-F]{40}$`)
)

// customFillInstallScript puts the request's values where the script expects them. A
// script without that place (line endings changed by a merge, say) is refused, rather
// than run with nothing filled in.
func customFillInstallScript(script, text, header string) (string, string, error) {
	const place = "# __REQUEST__\n"
	if strings.Count(text, place) != 1 {
		return "", "", errors.New("the install script has no place for the request's values")
	}
	return script, strings.Replace(text, place, header, 1), nil
}

// customRenderInstallApp returns the script for one install. Free text (the install
// options, the signer's name) goes in base64-encoded; everything else is checked to be of
// a form that cannot break out of the script.
func customRenderInstallApp(app *customApp, installID uint64, serverURL string, hasFile bool) (script, contents string, err error) {
	u, err := url.Parse(serverURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || !customAppServerURLRE.MatchString(serverURL) {
		return "", "", errors.New("the Fleet server's address (Settings > Organization settings > Fleet web address) is not set or has an unexpected form")
	}
	sha, thumbprint, fileFlag := "", "", ""
	if hasFile {
		if !customAppSHA256RE.MatchString(app.SHA256) {
			return "", "", errors.New("the file's SHA-256 has an unexpected form")
		}
		if app.Thumbprint != "" && !customAppThumbprintRE.MatchString(app.Thumbprint) {
			return "", "", errors.New("the signer's thumbprint has an unexpected form")
		}
		sha, thumbprint, fileFlag = app.SHA256, app.Thumbprint, "1"
	}
	switch {
	case app.SourceURL == "" && !hasFile:
		return "", "", errors.New("the app has neither a download link nor a file")
	case app.SourceURL != "" && (customAppLinkProblem(app.SourceURL) != "" || app.URLSigner == "" || !customAppSHA256RE.MatchString(app.URLSignerID)):
		return "", "", errors.New("the app's download link has an unexpected form")
	}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	base := strings.TrimRight(serverURL, "/")
	id := strconv.FormatUint(installID, 10)
	switch app.Kind {
	case customAppKindMSI, customAppKindEXE, customAppKindMSIX:
		// What an .msix is called and its version, when the catalog knows them: the device
		// can then tell "the same or a newer one is there" before it downloads anything.
		pkgName, pkgVersion, removeOld := "", "", ""
		if app.Kind == customAppKindMSIX {
			if customMSIXNameRE.MatchString(app.PackageName) {
				pkgName = app.PackageName
			}
			if pkgName != "" && customMSIXVersionRE.MatchString(app.PackageVersion) {
				pkgVersion = app.PackageVersion
			}
			if app.RemoveOld {
				removeOld = "1"
			}
			if app.InstallArgs != "" {
				return "", "", errors.New("an .msix takes no install options")
			}
		}
		header := "$InstallId = '" + id + "'\n" +
			"$ServerUrl = '" + base + "'\n" +
			"$Sha256 = '" + sha + "'\n" +
			"$Kind = '" + app.Kind + "'\n" +
			"$ArgumentsB64 = '" + b64(app.InstallArgs) + "'\n" +
			"$SignerThumbprint = '" + thumbprint + "'\n" +
			"$HasFile = '" + fileFlag + "'\n" +
			"$SourceUrlB64 = '" + b64(app.SourceURL) + "'\n" +
			"$UrlSignerId = '" + app.URLSignerID + "'\n" +
			"$PackageName = '" + pkgName + "'\n" +
			"$PackageVersion = '" + pkgVersion + "'\n" +
			"$RemoveOld = '" + removeOld + "'\n"
		return customFillInstallScript(customScriptInstallApp, customInstallAppPS1, header)
	case customAppKindPKG:
		header := "INSTALL_ID='" + id + "'\n" +
			"SERVER_URL='" + base + "'\n" +
			"SHA256='" + sha + "'\n" +
			"SIGNER_B64='" + b64(app.Signer) + "'\n" +
			"HAS_FILE='" + fileFlag + "'\n" +
			"SOURCE_URL_B64='" + b64(app.SourceURL) + "'\n" +
			"URL_SIGNER_B64='" + b64(app.URLSigner) + "'\n"
		return customFillInstallScript(customScriptInstallAppMac, customInstallAppSH, header)
	}
	return "", "", errors.New("unknown kind of installer")
}

// customUsedByEmail returns the device's "Used by" email, or "".
func customUsedByEmail(ctx context.Context, hostID uint) string {
	mappings, err := customCore.ds.ListHostDeviceMapping(ctx, hostID)
	if err != nil {
		customCoreLogError(ctx, "read the device's used-by email", err, "host_id", hostID)
		return ""
	}
	for _, m := range mappings {
		if strings.HasPrefix(m.Source, fleet.DeviceMappingCustomReplacement) {
			return m.Email
		}
	}
	return ""
}

// customAppQueueInstall asks the device to install the app: one install of an app at a
// time per device.
func customAppQueueInstall(ctx context.Context, host *fleet.Host, app *customApp, source, email string, user *fleet.User) (*customAppInstall, error) {
	if host.Platform != app.Platform {
		return nil, fleet.NewInvalidArgumentError("id", "This app is for another platform than this device")
	}
	// The file on the Fleet server, if the app has one and it is there. An app with a
	// download link is installed from the link without it.
	hasFile := false
	if app.StoredName != "" && customAppCatalog.dir != "" {
		_, err := os.Stat(customAppPath(app.StoredName))
		if hasFile = err == nil; !hasFile {
			customCoreLogError(ctx, "app catalog: installer file is missing", err, "app_id", app.ID, "file", app.StoredName)
		}
	}
	switch {
	case hasFile || app.SourceURL != "":
	case customAppCatalog.dir == "":
		return nil, errCustomAppCatalogOff
	default:
		return nil, &fleet.ConflictError{Message: "The installer file of this app is missing on the Fleet server. Upload it again (App catalog > Replace file)."}
	}
	if err := customHostCanRunScripts(ctx, host); err != nil {
		return nil, customScriptUserError(err)
	}
	cfg, err := customCore.ds.AppConfig(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get app config")
	}

	// From here on nothing may stop half-way: a row without a script would show
	// "Installing…" until the sweep finds it.
	ctx = context.WithoutCancel(ctx)
	res, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_app_installs (app_id, app_name, app_version, sha256, host_id, status, source, requested_by, pending_key, target_version)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		app.ID, app.Name, app.Version, app.SHA256, host.ID, customAppInstallPending, source, customCleanText(email, 255),
		customAppPendingKey(host.ID, app.ID), app.CurrentVersion)
	var mysqlErr *mysql_driver.MySQLError
	switch {
	case errors.As(err, &mysqlErr) && mysqlErr.Number == 1062:
		return nil, &fleet.ConflictError{Message: "This app is already being installed on this device."}
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "record app install")
	}
	rawID, _ := res.LastInsertId()
	install := &customAppInstall{
		ID: uint64(rawID), AppID: app.ID, AppName: app.Name, AppVersion: app.Version, SHA256: app.SHA256, //nolint:gosec // auto-increment id
		HostID: host.ID, Status: customAppInstallPending, Source: source, RequestedBy: email, CreatedAt: time.Now(),
	}
	undo := func() {
		if _, err := customCore.db.ExecContext(ctx, `DELETE FROM custom_app_installs WHERE id = ?`, install.ID); err != nil {
			customCoreLogError(ctx, "app catalog: take back an install that was not queued", err, "install_id", install.ID)
		}
	}
	// The file may have been replaced, or the app removed, between our read and the row.
	var current struct {
		SHA256 string `db:"sha256"`
		Link   string `db:"source_url"`
	}
	if err := sqlx.GetContext(ctx, customCore.db, &current, `SELECT sha256, source_url FROM custom_apps WHERE id = ?`, app.ID); err != nil ||
		current.SHA256 != app.SHA256 || current.Link != app.SourceURL {
		undo()
		return nil, &fleet.ConflictError{Message: "This app was changed just now. Try again."}
	}
	script, contents, err := customRenderInstallApp(app, install.ID, cfg.ServerSettings.ServerURL, hasFile)
	if err != nil {
		undo()
		return nil, &fleet.BadRequestError{Message: "The install could not be prepared: " + err.Error() + "."}
	}
	runSource := customRunByUser
	switch source {
	case customAppInstallByDevice:
		runSource = customRunByDevice
	case customAppInstallByUpdate, customAppInstallByRequired:
		runSource = customRunBySystem
	}
	run, err := customQueueScript(ctx, customScriptJob{
		Host: host, Script: script, Contents: contents, Source: runSource, User: user, Email: email, Subject: app.Name,
	})
	if err != nil {
		undo()
		return nil, customScriptUserError(err)
	}
	for attempt := 1; ; attempt++ {
		_, err := customCore.db.ExecContext(ctx, `UPDATE custom_app_installs SET run_id = ? WHERE id = ?`, run.ID, install.ID)
		if err == nil {
			break
		}
		if attempt == 3 {
			// Without the tie the sweep drops the install after 10 minutes; the device is
			// then refused the download, and the person can ask again.
			customCoreLogError(ctx, "app catalog: note the install's script run", err, "install_id", install.ID, "run_id", run.ID)
			break
		}
		time.Sleep(time.Duration(attempt) * 200 * time.Millisecond)
	}
	install.RunID = &run.ID
	customCoreLogInfo(ctx, "app catalog: install queued", "install_id", install.ID, "app_id", app.ID, "app", app.Name,
		"host_id", host.ID, "source", source, "requested_by", email)
	return install, nil
}

// customParseAppInstall reads the device's answer: what became of the install, the
// keyword why, and the installer's own exit code if it ran.
func customParseAppInstall(output string) (status, reason string, installerExit *int64, restart bool) {
	at := strings.LastIndex(output, customAppInstallMarker)
	if at < 0 {
		return customAppInstallFailed, customAppReasonUnclear, nil, false
	}
	var result string
	for _, line := range strings.Split(output[at:], "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok {
			continue
		}
		switch key {
		case "result":
			result = value
		case "reason":
			reason = value
		case "installer_exit":
			if n, err := strconv.ParseInt(value, 10, 64); err == nil {
				installerExit = &n
			}
		case "restart":
			restart = value == "needed"
		}
	}
	switch result {
	case "installed":
		return customAppInstallInstalled, "", installerExit, restart
	case "failed":
		if _, known := customAppInstallReasons[reason]; !known {
			reason = customAppReasonUnclear
		}
		return customAppInstallFailed, reason, installerExit, false
	}
	return customAppInstallFailed, customAppReasonUnclear, nil, false
}

const customAppWordsAlready = "Nothing to do: the same or a newer version is already installed for every user."

// customParseAppInstallNotes reads what else the device said about an install that
// worked: that nothing had to be done (the same or a newer version of the package was
// there for every user), and what became of an older version it was to remove first.
func customParseAppInstallNotes(output string) (already bool, oldVersion string) {
	at := strings.LastIndex(output, customAppInstallMarker)
	if at < 0 {
		return false, ""
	}
	for _, line := range strings.Split(output[at:], "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok {
			continue
		}
		switch {
		case key == "already" && value == "present":
			already = true
		case key == "old_version" && (value == "removed" || value == "not_removed"):
			oldVersion = value
		}
	}
	return already, oldVersion
}

// customParseAppInstallLink reads from the device's answer where the installer came from
// ("url" or "file"), and the keyword of why the vendor's link was not used, if it failed.
func customParseAppInstallLink(output string) (source, linkProblem string) {
	at := strings.LastIndex(output, customAppInstallMarker)
	if at < 0 {
		return "", ""
	}
	for _, line := range strings.Split(output[at:], "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok {
			continue
		}
		switch key {
		case "source":
			if value == "url" || value == "file" {
				source = value
			}
		case "url_problem":
			if _, known := customAppInstallReasons[value]; known && strings.HasPrefix(value, "url_") {
				linkProblem = value
			}
		}
	}
	return source, linkProblem
}

// customAppInstallsOnScriptResult is called for every finished run of ours.
func customAppInstallsOnScriptResult(ctx context.Context, run *customScriptRun, output string) error {
	if !customIsAppInstallScript(run.Script) || run.ExitCode == nil {
		return nil
	}
	var install customAppInstall
	err := sqlx.GetContext(ctx, customCore.db, &install,
		`SELECT `+customAppInstallColumns+` FROM custom_app_installs WHERE run_id = ? AND host_id = ?`, run.ID, run.HostID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return ctxerr.Wrap(ctx, err, "select app install")
	}
	status, reason, installerExit, restart := customParseAppInstall(output)
	if status == customAppInstallInstalled && *run.ExitCode != 0 {
		status, reason = customAppInstallFailed, customAppReasonUnclear
	}
	// The line shown under Automatic runs is the server's wording too, not the device's.
	words := "Installed."
	if restart {
		words = "Installed. Windows asks for a restart to finish."
	}
	// How the vendor's link did, for the catalog's page: a link that stops working is
	// otherwise only noticed when the file behind it is long out of date.
	source, linkProblem := customParseAppInstallLink(output)
	switch {
	case linkProblem != "":
		customAppLinkNote(ctx, install.AppID, linkProblem)
		if status == customAppInstallInstalled {
			words = strings.TrimSuffix(words, ".") + ", from the file kept in Fleet. The vendor's link did not work: " + customAppReasonWords(linkProblem, nil)
		}
	case source == "url" && status == customAppInstallInstalled:
		customAppLinkNote(ctx, install.AppID, "")
	}
	if status == customAppInstallInstalled {
		switch already, old := customParseAppInstallNotes(output); {
		case already:
			words = customAppWordsAlready
		case old == "removed":
			words += " The older version was removed."
		case old == "not_removed":
			words += " The older version could not be removed; Windows replaces it by itself."
		}
	}
	if status != customAppInstallInstalled {
		words = customAppReasonWords(reason, installerExit)
	}
	if _, err := customCore.db.ExecContext(ctx, `UPDATE custom_script_runs SET summary = ? WHERE id = ?`,
		customCleanText(words, customScriptSummaryMaxLen), run.ID); err != nil {
		customCoreLogError(ctx, "app catalog: note how the install went on its run", err, "run_id", run.ID)
	}
	return customAppInstallFinish(ctx, &install, status, reason, installerExit)
}

// customAppInstallFinish closes an install and tells IT if it failed. An answer from the
// device also settles an install the server had given up waiting for, or one that was
// canceled in Fleet after the device had fetched it. Only an install of Fleet's own that
// was called off stays that when it fails: it was refused the file, and nobody waits for it.
func customAppInstallFinish(ctx context.Context, install *customAppInstall, status, reason string, installerExit *int64) error {
	fromDevice := reason != customAppReasonNoAnswer && reason != customAppReasonCanceled && reason != customAppReasonWithdrawn
	res, err := customCore.db.ExecContext(ctx, `
UPDATE custom_app_installs SET status = ?, reason = ?, finished_at = NOW(6), pending_key = NULL
WHERE id = ? AND (status = ? OR (? AND reason IN (?, ?, ?)))
  AND NOT (? AND reason = ? AND source IN (?, ?))`,
		status, reason, install.ID, customAppInstallPending, fromDevice, customAppReasonNoAnswer, customAppReasonCanceled, customAppReasonWithdrawn,
		status == customAppInstallFailed, customAppReasonWithdrawn, customAppInstallByRequired, customAppInstallByUpdate)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "close app install")
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	key := customAppInstallOpenKey(install.HostID, install.AppID)
	switch status {
	case customAppInstallInstalled:
		return customNotifyResolved(ctx, key)
	case customAppInstallFailed:
		words := customAppReasonWords(reason, installerExit)
		if install.Source == customAppInstallByRequired {
			tell, more, err := customAppRequiredFailed(ctx, install, reason)
			if err != nil || !tell {
				return err
			}
			words += more
		}
		subject := install.AppName
		if install.AppVersion != "" && !strings.Contains(install.AppName, install.AppVersion) {
			subject += " " + install.AppVersion
		}
		_, err := customNotify(ctx, customNotification{
			Type: customNotifyAppInstallFailed, HostID: install.HostID, Actor: install.RequestedBy,
			Subject: subject, Detail: words,
			Unasked: install.Source == customAppInstallByRequired || install.Source == customAppInstallByUpdate,
		}, key)
		return err
	}
	return nil
}

// customAppInstallsCallOff withdraws the app's installs that devices have not answered:
// the file they were made for is going away.
func customAppInstallsCallOff(ctx context.Context, appID uint) error {
	return customAppInstallsWithdraw(ctx, `i.app_id = ?`, appID)
}

// customAppInstallsWithdraw withdraws the unanswered installs (i) that meet the condition.
func customAppInstallsWithdraw(ctx context.Context, where string, args ...any) error {
	var rows []struct {
		customAppInstall
		ExecutionID sql.NullString `db:"execution_id"`
	}
	err := sqlx.SelectContext(ctx, customCore.db, &rows, `
SELECT i.id, i.app_id, i.app_name, i.app_version, i.sha256, i.host_id, i.status, i.reason, i.source, i.requested_by,
  i.run_id, i.created_at, i.finished_at, r.execution_id
FROM custom_app_installs i LEFT JOIN custom_script_runs r ON r.id = i.run_id
WHERE i.status = ? AND `+where, append([]any{customAppInstallPending}, args...)...)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select waiting installs to withdraw")
	}
	for i := range rows {
		row := &rows[i]
		if row.ExecutionID.Valid {
			// If the device has the script already, the server refuses the download.
			if _, err := customCore.ds.CancelHostUpcomingActivity(ctx, row.HostID, row.ExecutionID.String); err != nil && !fleet.IsNotFound(err) {
				customCoreLogError(ctx, "app catalog: cancel a waiting install", err, "install_id", row.ID)
			}
		}
		if err := customAppInstallFinish(ctx, &row.customAppInstall, customAppInstallCanceled, customAppReasonWithdrawn, nil); err != nil {
			return err
		}
	}
	return nil
}

// customAppInstallsSweep settles installs nobody answered: a script that was canceled in
// Fleet, a request the server never got to queue, and a device that stays silent.
func customAppInstallsSweep(ctx context.Context) error {
	// Never queued (the server stopped in between): as if never asked.
	if _, err := customCore.db.ExecContext(ctx, `
DELETE FROM custom_app_installs WHERE status = ? AND run_id IS NULL AND created_at < NOW(6) - INTERVAL 10 MINUTE`,
		customAppInstallPending); err != nil {
		return ctxerr.Wrap(ctx, err, "drop installs that were never queued")
	}
	var rows []struct {
		customAppInstall
		ExecutionID *string    `db:"execution_id"`
		RunFinished *time.Time `db:"run_finished_at"`
		RunExit     *int64     `db:"run_exit_code"`
		RunHandled  *time.Time `db:"run_handled_at"`
	}
	err := sqlx.SelectContext(ctx, customCore.db, &rows, `
SELECT i.id, i.app_id, i.app_name, i.app_version, i.sha256, i.host_id, i.status, i.reason, i.source, i.requested_by,
  i.run_id, i.created_at, i.finished_at, r.execution_id, r.finished_at AS run_finished_at, r.exit_code AS run_exit_code,
  r.handled_at AS run_handled_at
FROM custom_app_installs i LEFT JOIN custom_script_runs r ON r.id = i.run_id
WHERE i.status = ? AND i.run_id IS NOT NULL`, customAppInstallPending)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select waiting installs")
	}
	for i := range rows {
		row := &rows[i]
		wait := customAppAdminInstallWait
		if row.Source == customAppInstallByDevice {
			wait = customAppDeviceInstallWait
		}
		switch {
		case row.RunFinished != nil && row.RunExit == nil:
			// Canceled in Fleet's own activity list.
			if err := customAppInstallFinish(ctx, &row.customAppInstall, customAppInstallCanceled, customAppReasonCanceled, nil); err != nil {
				return err
			}
		case row.RunFinished != nil:
			// Answered: the answer is (being) dealt with by customAppInstallsOnScriptResult.
		case time.Since(row.CreatedAt) > wait:
			// (An install whose run is gone from our list has nothing to cancel.)
			if row.ExecutionID != nil {
				if _, err := customCore.ds.CancelHostUpcomingActivity(ctx, row.HostID, *row.ExecutionID); err != nil && !fleet.IsNotFound(err) {
					customCoreLogError(ctx, "app catalog: cancel an install nobody answered", err, "install_id", row.ID)
				}
			}
			if err := customAppInstallFinish(ctx, &row.customAppInstall, customAppInstallFailed, customAppReasonNoAnswer, nil); err != nil {
				return err
			}
		}
	}
	return customAppCatalogSweep(ctx)
}

////////////////////////////////////////////////////////////////////////////////
// IT installs an app on a device (from an "App requested" entry)
////////////////////////////////////////////////////////////////////////////////

type customInstallAppRequest struct {
	ID     uint `url:"id"`
	HostID uint `json:"host_id"`
}

type customInstallAppResponse struct {
	Err error `json:"error,omitempty"`
}

func (r customInstallAppResponse) Error() error { return r.Err }

// customInstallAppEndpoint installs any app of the catalog on a device, also one that is
// not offered to the device's group.
func customInstallAppEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customInstallAppRequest)
	user, err := customAppsAuthorize(ctx)
	if err != nil {
		return customInstallAppResponse{Err: err}, nil
	}
	host, err := customCore.ds.Host(ctx, req.HostID)
	if err != nil {
		return customInstallAppResponse{Err: ctxerr.Wrap(ctx, err, "get host")}, nil
	}
	if err := customCore.authz.Authorize(ctx, host, fleet.ActionWrite); err != nil {
		return customInstallAppResponse{Err: err}, nil
	}
	if err := customCore.authz.Authorize(ctx, &fleet.HostScriptResult{TeamID: host.TeamID}, fleet.ActionWrite); err != nil {
		return customInstallAppResponse{Err: err}, nil
	}
	app, err := customAppByID(ctx, req.ID)
	if err != nil {
		return customInstallAppResponse{Err: err}, nil
	}
	if _, err := customAppQueueInstall(ctx, host, app, customAppInstallByAdmin, user.Email, user); err != nil {
		return customInstallAppResponse{Err: err}, nil
	}
	customLogHost(ctx, svc, customLogAppInstall, host, customLogDetails{"app_id": app.ID, "app_name": app.Name})
	return customInstallAppResponse{}, nil
}

////////////////////////////////////////////////////////////////////////////////
// The device's own page
////////////////////////////////////////////////////////////////////////////////

// attachCustomDeviceRoutes registers the endpoints a device's user reaches with the
// device's token (the page opened from the tray). There is no Fleet user behind them: the
// device is who is signed in, and each endpoint only ever touches that device.
func attachCustomDeviceRoutes(de *eu.CommonEndpointer[handlerFunc]) {
	de.GET("/api/_version_/fleet/device/{token}/custom/apps", customDeviceAppsEndpoint, customDeviceRequest{})
	de.POST("/api/_version_/fleet/device/{token}/custom/apps/{id:[0-9]+}/install", customDeviceInstallAppEndpoint, customDeviceInstallRequest{})
	de.POST("/api/_version_/fleet/device/{token}/custom/app_requests", customDeviceRequestAppEndpoint, customDeviceAppRequestRequest{})
	attachCustomAssistDeviceRoutes(de)
}

type customDeviceRequest struct {
	Token string `url:"token"`
}

func (r *customDeviceRequest) deviceAuthToken() string { return r.Token }

type customDeviceInstallRequest struct {
	Token string `url:"token"`
	ID    uint   `url:"id"`
}

func (r *customDeviceInstallRequest) deviceAuthToken() string { return r.Token }

type customDeviceAppRequestRequest struct {
	Token  string `url:"token"`
	Name   string `json:"name"`
	Reason string `json:"reason"`
	URL    string `json:"url"`
}

func (r *customDeviceAppRequestRequest) deviceAuthToken() string { return r.Token }

// customDeviceApp is an app as the device's page shows it.
type customDeviceApp struct {
	ID      uint   `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Size    uint64 `json:"size"`
	// Status: available, installing, installed or failed.
	Status string `json:"status"`
	// Problem says why the last install failed: of an app that is not there, or of an
	// update of one that is.
	Problem     string `json:"problem,omitempty"`
	Description string `json:"description,omitempty"`
	// InstalledVersion is what the device reports; empty when it does not have the app or
	// Fleet's software list does not know it.
	InstalledVersion string `json:"installed_version,omitempty"`
	// CurrentVersion is what an install gives now; empty when Fleet cannot tell.
	CurrentVersion string `json:"current_version,omitempty"`
	// UpdateAvailable: the device has an older version than the current one. It stays set
	// while the update is being installed.
	UpdateAvailable bool `json:"update_available,omitempty"`
}

// customDeviceVersion says which version of the app a device that reports version have
// has, and whether it is offered the current one. An update that went through since the
// device last reported its software counts: have is then only what Fleet still remembers.
func customDeviceVersion(app *customApp, have string, last *customAppInstall, reportedAt time.Time) (version string, update bool) {
	if !customVersionBehind(have, app.CurrentVersion) {
		return have, false
	}
	if last != nil && last.Status == customAppInstallInstalled && last.TargetVersion == app.CurrentVersion &&
		last.FinishedAt != nil && last.FinishedAt.After(reportedAt) {
		return last.TargetVersion, false
	}
	return have, true
}

type customDeviceAppsResponse struct {
	DeviceName string            `json:"device_name"`
	Apps       []customDeviceApp `json:"apps"`
	// CannotInstall says why nothing can be installed on this device right now, if so.
	CannotInstall string `json:"cannot_install,omitempty"`
	OpenRequests  int    `json:"open_requests"`
	MaxRequests   int    `json:"max_requests"`
	Err           error  `json:"error,omitempty"`
}

func (r customDeviceAppsResponse) Error() error { return r.Err }

// customDeviceHost returns the device that is signed in, read afresh and in full.
func customDeviceHost(ctx context.Context) (*fleet.Host, error) {
	// skipauth: the device's token is the authentication; there is no user to authorize,
	// and everything below is limited to this one device.
	customCore.authz.SkipAuthorization(ctx)
	h, ok := hostctx.FromContext(ctx)
	if !ok || h == nil {
		return nil, ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
	}
	if !customCoreReady.Load() {
		return nil, &fleet.BadRequestError{Message: "The App catalog is not available right now."}
	}
	host, err := customCore.ds.Host(ctx, h.ID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get host")
	}
	return host, nil
}

func customHostGroupID(ctx context.Context, hostID uint) (uint, error) {
	var groupID uint
	err := sqlx.GetContext(ctx, customCore.db, &groupID, `
SELECT gh.group_id FROM custom_group_hosts gh JOIN custom_groups g ON g.id = gh.group_id WHERE gh.host_id = ?`, hostID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, ctxerr.Wrap(ctx, err, "select the device's group")
	}
	return groupID, nil
}

// customAppsOfferedTo returns the apps on the list people see on the device, which are
// also the only ones they can install from there: hidden apps are not among them.
func customAppsOfferedTo(ctx context.Context, host *fleet.Host) ([]*customApp, error) {
	groupID, err := customHostGroupID(ctx, host.ID)
	if err != nil {
		return nil, err
	}
	all, err := customAppsList(ctx)
	if err != nil {
		return nil, err
	}
	offered := make([]*customApp, 0, len(all))
	for _, app := range all {
		if !app.Hidden && app.offeredTo(host.Platform, groupID) {
			offered = append(offered, app)
		}
	}
	return offered, nil
}

func customDeviceAppsEndpoint(ctx context.Context, _ interface{}, _ fleet.Service) (fleet.Errorer, error) {
	host, err := customDeviceHost(ctx)
	if err != nil {
		return customDeviceAppsResponse{Err: err}, nil
	}
	resp := customDeviceAppsResponse{DeviceName: host.DisplayName(), Apps: []customDeviceApp{}, MaxRequests: customAppDeviceRequestsMax}
	if label, ok := customHostLabelOf(ctx, host.ID); ok {
		resp.DeviceName = label.Name
	}
	if err := customHostCanRunScripts(ctx, host); err != nil {
		resp.CannotInstall = "Apps cannot be installed on this device from here. Ask IT."
	}
	apps, err := customAppsOfferedTo(ctx, host)
	if err != nil {
		return customDeviceAppsResponse{Err: err}, nil
	}

	// The last install of each app on this device.
	var installs []customAppInstall
	if err := sqlx.SelectContext(ctx, customCore.db, &installs, `
SELECT `+customAppInstallColumns+` FROM custom_app_installs
WHERE id IN (SELECT MAX(id) FROM custom_app_installs WHERE host_id = ? GROUP BY app_id)`, host.ID); err != nil {
		return customDeviceAppsResponse{Err: ctxerr.Wrap(ctx, err, "select the device's installs")}, nil
	}
	last := make(map[uint]*customAppInstall, len(installs))
	for i := range installs {
		last[installs[i].AppID] = &installs[i]
	}
	// What the device itself reports as installed.
	var software []struct {
		Name     string `db:"name"`
		BundleID string `db:"bundle_id"`
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &software, `
SELECT s.name, COALESCE(s.bundle_identifier, '') AS bundle_id FROM host_software hs JOIN software s ON s.id = hs.software_id
WHERE hs.host_id = ?`, host.ID); err != nil {
		return customDeviceAppsResponse{Err: ctxerr.Wrap(ctx, err, "select the device's software")}, nil
	}
	names, bundles := make(map[string]struct{}, len(software)), make(map[string]struct{}, len(software))
	for _, s := range software {
		names[strings.ToLower(s.Name)] = struct{}{}
		if s.BundleID != "" {
			bundles[strings.ToLower(s.BundleID)] = struct{}{}
		}
	}
	versions, err := customAppsInstalled(ctx, apps, host.ID)
	if err != nil {
		return customDeviceAppsResponse{Err: err}, nil
	}
	for _, app := range apps {
		d := customDeviceApp{
			ID: app.ID, Name: app.Name, Version: app.Version, Size: app.Size, Status: "available",
			Description: app.Description, CurrentVersion: app.CurrentVersion,
		}
		_, byName := names[strings.ToLower(app.Inventory)]
		_, byBundle := bundles[strings.ToLower(app.BundleID)]
		reported := (app.Inventory != "" && byName) || (app.BundleID != "" && byBundle)
		install := last[app.ID]
		// The entry of the software list the app points to can have another name.
		if have, ok := versions[app.ID][host.ID]; ok {
			reported = true
			d.InstalledVersion, d.UpdateAvailable = customDeviceVersion(app, have, install, host.DetailUpdatedAt)
		}
		switch {
		case install != nil && install.Status == customAppInstallPending:
			d.Status = "installing"
		case reported || (install != nil && install.Status == customAppInstallInstalled):
			d.Status = "installed"
			if d.UpdateAvailable && install != nil && install.Status == customAppInstallFailed {
				d.Problem = customAppReasonWords(install.Reason, nil)
			}
		case install != nil && install.Status == customAppInstallFailed:
			d.Status, d.Problem = "failed", customAppReasonWords(install.Reason, nil)
		}
		resp.Apps = append(resp.Apps, d)
	}
	if err := sqlx.GetContext(ctx, customCore.db, &resp.OpenRequests,
		`SELECT COUNT(*) FROM custom_notifications WHERE type = ? AND host_id = ? AND open_key IS NOT NULL`,
		customNotifyAppRequested, host.ID); err != nil {
		return customDeviceAppsResponse{Err: ctxerr.Wrap(ctx, err, "count the device's requests")}, nil
	}
	return resp, nil
}

type customDeviceActionResponse struct {
	Err error `json:"error,omitempty"`
}

func (r customDeviceActionResponse) Error() error { return r.Err }

func customDeviceInstallAppEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customDeviceInstallRequest)
	host, err := customDeviceHost(ctx)
	if err != nil {
		return customDeviceActionResponse{Err: err}, nil
	}
	// A device that IT locked (or is locking) gets nothing queued in front of that.
	if locked, err := customLockLive(ctx, host.ID); err != nil {
		return customDeviceActionResponse{Err: err}, nil
	} else if locked {
		return customDeviceActionResponse{Err: &fleet.ConflictError{Message: "Apps cannot be installed on this device right now. Ask IT."}}, nil
	}
	// Only an app on this device's own list: its platform, and offered to its group.
	apps, err := customAppsOfferedTo(ctx, host)
	if err != nil {
		return customDeviceActionResponse{Err: err}, nil
	}
	var app *customApp
	for _, a := range apps {
		if a.ID == req.ID {
			app = a
		}
	}
	if app == nil {
		return customDeviceActionResponse{Err: customAppNotFound{}}, nil
	}
	var waiting int
	if err := sqlx.GetContext(ctx, customCore.db, &waiting,
		`SELECT COUNT(*) FROM custom_app_installs WHERE host_id = ? AND status = ? AND source = ?`,
		host.ID, customAppInstallPending, customAppInstallByDevice); err != nil {
		return customDeviceActionResponse{Err: ctxerr.Wrap(ctx, err, "count waiting installs")}, nil
	}
	if waiting >= customAppDevicePendingMax {
		return customDeviceActionResponse{Err: &fleet.ConflictError{Message: "Several apps are still being installed on this device. Wait for them to finish."}}, nil
	}
	if _, err := customAppQueueInstall(ctx, host, app, customAppInstallByDevice, customUsedByEmail(ctx, host.ID), nil); err != nil {
		return customDeviceActionResponse{Err: err}, nil
	}
	return customDeviceActionResponse{}, nil
}

// customAppRequestText checks one field of a request: the only free text a device can put
// on a page IT reads. It is stored as typed (trimmed), never as markup, and never longer
// than its limit.
func customAppRequestText(invalid *fleet.InvalidArgumentError, field, value, empty string, maxRunes int) string {
	value = strings.TrimSpace(value)
	switch problem := customAppTextProblem(value, maxRunes); {
	case value == "":
		invalid.Append(field, empty)
	case problem != "":
		invalid.Append(field, "This "+problem)
	}
	return value
}

func customDeviceRequestAppEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customDeviceAppRequestRequest)
	host, err := customDeviceHost(ctx)
	if err != nil {
		return customDeviceActionResponse{Err: err}, nil
	}
	invalid := &fleet.InvalidArgumentError{}
	name := customAppRequestText(invalid, "name", req.Name, "Enter the app's name", customAppRequestNameMaxLen)
	// A reason may have line breaks as typed; it is stored as one line.
	reason := customAppRequestText(invalid, "reason", strings.Join(strings.Fields(req.Reason), " "),
		"Say what you need the app for", customAppRequestReasonMaxLen)
	link := customAppRequestText(invalid, "url", req.URL, "Enter the web address of the app", customAppRequestURLMaxLen)
	if link != "" {
		u, err := url.Parse(link)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || strings.ContainsAny(link, " \t") {
			invalid.Append("url", "Enter a web address that starts with https://")
		}
	}
	if invalid.HasErrors() {
		return customDeviceActionResponse{Err: invalid}, nil
	}
	// One request at a time per device, so that the limit holds against many at once.
	unlock, err := customAppMutex(ctx, fmt.Sprintf("custom_apprequest_%d", host.ID), "Another request from this device is being sent. Try again in a moment.")
	if err != nil {
		return customDeviceActionResponse{Err: err}, nil
	}
	defer unlock()
	var open int
	if err := sqlx.GetContext(ctx, customCore.db, &open,
		`SELECT COUNT(*) FROM custom_notifications WHERE type = ? AND host_id = ? AND open_key IS NOT NULL`,
		customNotifyAppRequested, host.ID); err != nil {
		return customDeviceActionResponse{Err: ctxerr.Wrap(ctx, err, "count the device's requests")}, nil
	}
	if open >= customAppDeviceRequestsMax {
		return customDeviceActionResponse{Err: &fleet.ConflictError{
			Message: fmt.Sprintf("This device already has %d requests waiting for IT. Wait for an answer before asking for more.", open),
		}}, nil
	}
	sum := sha256.Sum256([]byte(strings.ToLower(name)))
	added, err := customNotify(ctx, customNotification{
		Type: customNotifyAppRequested, HostID: host.ID, Actor: customUsedByEmail(ctx, host.ID),
		Subject: name, Link: link, Detail: reason,
	}, fmt.Sprintf("apprequest:%d:%s", host.ID, hex.EncodeToString(sum[:8])))
	if err != nil {
		return customDeviceActionResponse{Err: err}, nil
	}
	if !added {
		return customDeviceActionResponse{Err: &fleet.ConflictError{Message: "This app was already requested from this device. IT has not answered yet."}}, nil
	}
	customCoreLogInfo(ctx, "app catalog: app requested", "host_id", host.ID)
	return customDeviceActionResponse{}, nil
}

////////////////////////////////////////////////////////////////////////////////
// The agent downloads an installer
////////////////////////////////////////////////////////////////////////////////

// attachCustomOrbitRoutes registers what a device's agent key gives access to.
func attachCustomOrbitRoutes(oe *eu.CommonEndpointer[handlerFunc]) {
	oe.POST("/api/fleet/orbit/custom/app_installer", customOrbitAppInstallerEndpoint, customOrbitAppInstallerRequest{})
}

type customOrbitAppInstallerRequest struct {
	OrbitNodeKey string `json:"orbit_node_key"`
	InstallID    uint64 `json:"install_id"`
}

func (r *customOrbitAppInstallerRequest) SetOrbitNodeKey(nodeKey string) { r.OrbitNodeKey = nodeKey }
func (r *customOrbitAppInstallerRequest) OrbitHostNodeKey() string       { return r.OrbitNodeKey }

type customOrbitAppInstallerResponse struct {
	Err  error `json:"error,omitempty"`
	file *os.File
	size int64
}

func (r customOrbitAppInstallerResponse) Error() error { return r.Err }

func (r customOrbitAppInstallerResponse) HijackRender(_ context.Context, w http.ResponseWriter) {
	if r.file == nil {
		return
	}
	defer r.file.Close()
	// Fleet's write timeout is meant for JSON answers, not for some hundred megabytes:
	// ten minutes, plus the time the file takes over a slow line (256 KB a second).
	allowed := 10*time.Minute + time.Duration(r.size/(256<<10))*time.Second
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(allowed))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(r.size, 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, r.file)
}

// customOrbitAppInstallerEndpoint hands an installer to the agent of the device it is
// being installed on, and to nobody else: the agent's key says which device is asking,
// and that device must have this very install waiting.
func customOrbitAppInstallerEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customOrbitAppInstallerRequest)
	// skipauth: the agent's key is the authentication (checked by the endpointer).
	customCore.authz.SkipAuthorization(ctx)
	host, ok := hostctx.FromContext(ctx)
	if !ok || host == nil {
		return customOrbitAppInstallerResponse{Err: ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))}, nil
	}
	if !customCoreReady.Load() || customAppCatalog.dir == "" {
		return customOrbitAppInstallerResponse{Err: customAppNotFound{}}, nil
	}
	var install customAppInstall
	err := sqlx.GetContext(ctx, customCore.db, &install,
		`SELECT `+customAppInstallColumns+` FROM custom_app_installs WHERE id = ? AND host_id = ? AND status = ?`,
		req.InstallID, host.ID, customAppInstallPending)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return customOrbitAppInstallerResponse{Err: customAppNotFound{}}, nil
	case err != nil:
		return customOrbitAppInstallerResponse{Err: ctxerr.Wrap(ctx, err, "select app install")}, nil
	}
	app, err := customAppByID(ctx, install.AppID)
	if err != nil {
		return customOrbitAppInstallerResponse{Err: err}, nil
	}
	if app.StoredName == "" || app.SHA256 != install.SHA256 {
		return customOrbitAppInstallerResponse{Err: customAppNotFound{}}, nil // no file, or replaced since
	}
	f, err := os.Open(customAppPath(app.StoredName))
	if err != nil {
		customCoreLogError(ctx, "app catalog: open installer file", err, "app_id", app.ID, "file", app.StoredName)
		return customOrbitAppInstallerResponse{Err: customAppNotFound{}}, nil
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return customOrbitAppInstallerResponse{Err: ctxerr.Wrap(ctx, err, "stat installer file")}, nil
	}
	return customOrbitAppInstallerResponse{file: f, size: info.Size()}, nil
}
