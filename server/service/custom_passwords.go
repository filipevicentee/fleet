package service

// CUSTOM: passwords. "Change password" in a host's Actions dropdown: IT picks one of the
// device's local accounts, and the device gives that account a new, random password.
// Windows only for now; macOS needs its own script (and a Mac to test it on).
//
// The password is a secret, and Fleet stores the text and the output of every script. So:
//   - the password is made on the device, by the built-in script
//     (custom_scripts/change-password.ps1), never by the server or the browser;
//   - the script prints it only encrypted to the escrow certificate, the same key pair
//     that protects recovery keys (see custom_recovery_keys.go);
//   - our own table keeps that ciphertext for a day, so that IT can read the password
//     from the dialog, and then drops it. Every reading is recorded (a row per reading,
//     and an entry on the Notifications page).
// A ciphertext is only accepted from the run that was queued for it: the run carries a
// one-time value which the device must send back inside the encrypted part.
//
// What the day's limit does not cover: Fleet keeps the script's output, so the ciphertext
// stays in Fleet's own script results. It opens only with the escrow private key, like
// the recovery keys there, but whoever holds that key can read it outside this dialog and
// its records.
//
// "The user must choose a new password at the next sign-in" is a tick box in the dialog,
// on by default. Without it the password IT read stays the account's password.
//
// "Sign the account out right after the change" is a second tick box, off by default: the
// device signs the account's sessions out once the password is set, so that the new
// password is needed at once (what the user had open is lost). The device says what came
// of it in a keyword of its own (customPasswordSignOut...).
//
// IT can also type the password (say, sitting next to the user). That one travels the
// other way, from Fleet to the device, and must not be readable on the way either:
//   - it is never in a stored script. The script names one of Fleet's own secret
//     variables, which Fleet fills in only when it hands the script to the device and
//     keeps encrypted with the server's private key meanwhile. The variable is made for
//     one run and deleted as soon as that run has ended;
//   - what the variable holds is the password sealed for that device: encrypted and
//     signed with keys made from the device's agent key (a file that on the device only
//     SYSTEM and administrators can read) and the run's one-time value. So the script
//     text as it arrives on the device, which Windows may write to its PowerShell log,
//     is of no use to a standard user there;
//   - nothing comes back and nothing is kept: IT knows the password.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	_ "embed" // the built-in script
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	common_mysql "github.com/fleetdm/fleet/v4/server/platform/mysql"
	"github.com/jmoiron/sqlx"
	"github.com/smallstep/pkcs7"
)

//go:embed custom_scripts/change-password.ps1
var customChangePasswordPS1 string

const (
	customScriptChangePassword = "builtin:change-password"

	// customTempPasswordMarker is the line the script prints before the encrypted password.
	customTempPasswordMarker = "FLEET-TEMP-PASSWORD v1"
	// customTypedPasswordMarker is the line it prints when it has set a typed password.
	customTypedPasswordMarker = "FLEET-PASSWORD-SET v1"
	// customTypedSecretPrefix starts the name of the Fleet secret variable that carries a
	// typed password to the device, for one run.
	customTypedSecretPrefix = "CUSTOM_PW_"
	// customTypedPasswordMaxLen is what Windows takes for a local account.
	customTypedPasswordMaxLen = 127
	// customTypedPasswordWithdrawAfter: a typed password the device has not fetched by
	// then is withdrawn. It was typed for a device that is at hand.
	customTypedPasswordWithdrawAfter = 24 * time.Hour
	// customPasswordKeepFor is how long a new password can be read in Fleet, counted from
	// the moment the device reported it.
	customPasswordKeepFor = 24 * time.Hour
	// customPasswordQueueGrace: a request whose script run is not on record after this
	// long never reached the device's queue.
	customPasswordQueueGrace = 2 * time.Minute

	customPasswordMaxLen         = 128
	customPasswordUsernameMaxLen = 64

	customPasswordPending = "pending"
	customPasswordReady   = "ready"
	// customPasswordDone: a typed password was set. There is nothing to read.
	customPasswordDone     = "done"
	customPasswordExpired  = "expired"
	customPasswordFailed   = "failed"
	customPasswordCanceled = "canceled"
)

// customPasswordLockWait is how long a request waits for another one on the same device
// (a variable for the tests).
var customPasswordLockWait = 5 * time.Second

var customPasswordTables = []string{`
CREATE TABLE IF NOT EXISTS custom_password_changes (
  id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  host_id        INT UNSIGNED NOT NULL,
  username       VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  force_change   TINYINT(1) NOT NULL DEFAULT 1,
  nonce          VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  user_id        INT UNSIGNED NOT NULL,
  user_email     VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  requested_at   TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  cms            BLOB NULL,
  note           VARCHAR(1000) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  stored_at      TIMESTAMP(6) NULL,
  expires_at     TIMESTAMP(6) NULL,
  removed_at     TIMESTAMP(6) NULL,
  views          INT UNSIGNED NOT NULL DEFAULT 0,
  last_viewed_at TIMESTAMP(6) NULL,
  last_viewed_by VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  notified_at    TIMESTAMP(6) NULL,
  typed          TINYINT(1) NOT NULL DEFAULT 0,
  secret_id      INT UNSIGNED NULL,
  sign_out       TINYINT(1) NOT NULL DEFAULT 0,
  sign_out_result VARCHAR(32) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  PRIMARY KEY (id),
  UNIQUE KEY idx_custom_password_changes_nonce (nonce),
  KEY idx_custom_password_changes_host (host_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_password_views (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  change_id  BIGINT UNSIGNED NOT NULL,
  host_id    INT UNSIGNED NOT NULL,
  username   VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  user_id    INT UNSIGNED NOT NULL,
  user_email VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  viewed_at  TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  KEY idx_custom_password_views_host (host_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

// customPasswordColumns are columns added after the table first went out: CREATE TABLE IF
// NOT EXISTS leaves an existing table as it is (see customCoreEnsureColumns).
var customPasswordColumns = []customColumn{
	{"custom_password_changes", "typed", "TINYINT(1) NOT NULL DEFAULT 0"},
	{"custom_password_changes", "secret_id", "INT UNSIGNED NULL"},
	{"custom_password_changes", "sign_out", "TINYINT(1) NOT NULL DEFAULT 0"},
	{"custom_password_changes", "sign_out_result", "VARCHAR(32) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT ''"},
}

// customPasswordRemarks are the remarks the script can make about a change that worked.
// The device only sends the keyword; the words that are stored and shown come from here,
// so that a device cannot put text of its own on a page that everyone sees.
var customPasswordRemarks = map[string]string{
	"never_expires_off": "'Password never expires' was on for this account. It is now off, because Windows only asks for a new " +
		"password when it is off. From now on the device's own password age rule applies to this account " +
		"(unless it was changed, Windows asks for a new password every 42 days).",
	"account_disabled":   "This account is disabled. The new password works once the account is enabled.",
	"may_not_change":     "This account is not allowed to change its own password, so Windows was not told to ask for a new one.",
	"must_change_failed": "The password was changed, but Windows could not be told to ask for a new one at the next sign-in.",
}

// customPasswordRemarkScriptError is added when the script ended with an error although
// it had changed the password.
const customPasswordRemarkScriptError = "The script reported an error after it had changed the password."

// What the device can say about signing the account out ("signout: <keyword>"). Anything
// else it prints there counts as nothing said.
const (
	customPasswordSignOutDone        = "done"          // the account's sessions are gone
	customPasswordSignOutNotSignedIn = "not_signed_in" // there were none
	customPasswordSignOutStarted     = "started"       // Windows was told, and had not finished
	customPasswordSignOutFailed      = "failed"
	// customPasswordSignOutUnknown is ours: sign-out was asked for and the device said nothing.
	customPasswordSignOutUnknown = "unknown"
)

// customPasswordSignOutRemarks: what is added to the remarks when signing out did not
// plainly work. (That it worked, or that nobody was signed in, is no remark.)
var customPasswordSignOutRemarks = map[string]string{
	customPasswordSignOutStarted: "Windows was told to sign the account out, and had not finished when the device answered.",
	customPasswordSignOutFailed: "The password was changed, but the account could not be signed out. " +
		"Sign it out on the device, or restart the device, for the new password to be needed.",
	customPasswordSignOutUnknown: "The password was changed, but the device did not say whether the account was signed out.",
}

// customParseSignOut reads what the device said about signing the account out from the
// script's output (from its marker line on).
func customParseSignOut(rest string) string {
	result := customPasswordSignOutUnknown
	for _, line := range strings.Split(rest, "\n") {
		keyword, ok := strings.CutPrefix(strings.TrimSpace(line), "signout:")
		if !ok {
			continue
		}
		switch keyword = strings.TrimSpace(keyword); keyword {
		case customPasswordSignOutDone, customPasswordSignOutNotSignedIn, customPasswordSignOutStarted, customPasswordSignOutFailed:
			result = keyword
		}
	}
	return result
}

////////////////////////////////////////////////////////////////////////////////
// Accounts and the script
////////////////////////////////////////////////////////////////////////////////

// customPasswordUsernameOK says whether a name can be a Windows local account name. The
// name is only ever passed to the device base64-encoded, so this is not what keeps a
// name from being read as PowerShell; it keeps nonsense out of the list and the records.
func customPasswordUsernameOK(name string) bool {
	if name == "" || utf8.RuneCountInString(name) > customPasswordUsernameMaxLen || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || strings.ContainsRune(`"/\[]:;|=,+*?<>`, r) {
			return false
		}
	}
	return true
}

// customPasswordAccounts lists the local accounts of a Windows host whose password can be
// changed from Fleet, from the inventory the device reported (Fleet's host_users).
func customPasswordAccounts(host *fleet.Host) []string {
	seen := make(map[string]struct{})
	var names []string
	for _, u := range host.Users {
		if !strings.EqualFold(u.Type, "local") || !customPasswordUsernameOK(u.Username) {
			continue
		}
		// Windows' own accounts, which nobody signs in with: Guest, DefaultAccount,
		// WDAGUtilityAccount (by their fixed IDs), and the leftovers of Windows setup.
		if u.Uid == 501 || u.Uid == 503 || u.Uid == 504 || strings.HasPrefix(strings.ToLower(u.Username), "defaultuser") {
			continue
		}
		key := strings.ToLower(u.Username)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		names = append(names, u.Username)
	}
	sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
	return names
}

// customEscrowCertificatePEM returns this server's escrow certificate as PEM text.
func customEscrowCertificatePEM() (string, error) {
	key := customRecoveryKeys.key
	if key == nil || key.cert == nil {
		return "", customScriptCannotRun{"This Fleet server has no escrow key, so it cannot keep a new password safe."}
	}
	return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: key.cert.Raw}))), nil
}

// customTypedPasswordProblem says what is wrong with a password IT typed, or "" if it can
// be sent to a device. Whether Windows accepts it is for the device to say.
func customTypedPasswordProblem(password string) string {
	switch {
	case password == "":
		return "Enter a password"
	case !utf8.ValidString(password) || utf8.RuneCountInString(password) > customTypedPasswordMaxLen:
		return fmt.Sprintf("Enter a password of at most %d characters", customTypedPasswordMaxLen)
	case strings.TrimSpace(password) != password:
		return "Remove the space at the beginning or end of the password"
	}
	for _, r := range password {
		switch {
		case unicode.IsControl(r):
			return "Enter a password without line breaks or tabs"
		case unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r):
			// Zero-width and other characters nobody could see, or type again.
			return "Enter a password without invisible characters"
		}
	}
	return ""
}

// customSealForDevice encrypts and signs a secret so that only the device holding that
// agent key can open it, and only in the run with that one-time value. Returns base64 of
// IV + AES-256-CBC ciphertext + HMAC-SHA256 tag (what Windows PowerShell 5.1 can open
// with nothing but .NET Framework).
func customSealForDevice(agentKey, nonce string, secret []byte) (string, error) {
	if agentKey == "" || !customNonceRE.MatchString(nonce) {
		return "", errors.New("nothing to seal with")
	}
	derive := func(purpose string) []byte {
		mac := hmac.New(sha256.New, []byte(agentKey))
		mac.Write([]byte("fleet-custom-seal-" + purpose + ":" + nonce))
		return mac.Sum(nil)
	}
	block, err := aes.NewCipher(derive("enc"))
	if err != nil {
		return "", err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	pad := aes.BlockSize - len(secret)%aes.BlockSize
	padded := append(append(make([]byte, 0, len(secret)+pad), secret...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	body := make([]byte, aes.BlockSize+len(padded))
	copy(body, iv)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(body[aes.BlockSize:], padded)
	mac := hmac.New(sha256.New, derive("mac"))
	mac.Write(body)
	return base64.StdEncoding.EncodeToString(mac.Sum(body)), nil
}

// customRenderChangePassword returns the script for one run. The account name is the only
// free text that goes in, and it goes in base64-encoded. For a typed password,
// typedSecret is the name of the Fleet secret variable that holds it, sealed: Fleet puts
// the value in when the device fetches the script, so the stored script only has the name.
func customRenderChangePassword(username string, forceChange, signOut bool, nonce, typedSecret string) (string, error) {
	certPEM, err := customEscrowCertificatePEM()
	if err != nil {
		return "", err
	}
	if !customNonceRE.MatchString(nonce) {
		return "", errors.New("one-time value has an unexpected form")
	}
	if !customPasswordUsernameOK(username) {
		return "", errors.New("account name has an unexpected form")
	}
	flag := func(on bool) string {
		if on {
			return "$true"
		}
		return "$false"
	}
	header := "$Nonce = '" + nonce + "'\n" +
		"$UserB64 = '" + base64.StdEncoding.EncodeToString([]byte(username)) + "'\n" +
		"$ForceChange = " + flag(forceChange) + "\n" +
		"$SignOut = " + flag(signOut) + "\n"
	if typedSecret != "" {
		if fleet.ValidateSecretVariableName(typedSecret) != nil {
			return "", errors.New("secret variable name has an unexpected form")
		}
		header += "$TypedSealed = '$" + fleet.ServerSecretPrefix + typedSecret + "'\n"
	}
	return header + strings.Replace(customChangePasswordPS1, customEscrowCertificatePlaceholder, certPEM, 1), nil
}

// decrypt opens something a device encrypted to the escrow certificate.
func (k *customEscrowKey) decrypt(cms []byte) ([]byte, error) {
	p7, err := pkcs7.Parse(cms)
	if err != nil {
		return nil, err
	}
	return p7.Decrypt(k.cert, k.key)
}

// customTempPasswordSecret is what the script encrypts.
type customTempPasswordSecret struct {
	Password string `json:"password"`
	Nonce    string `json:"nonce"`
}

func (k *customEscrowKey) openTempPassword(cms []byte) (*customTempPasswordSecret, error) {
	plain, err := k.decrypt(cms)
	if err != nil {
		return nil, err
	}
	var secret customTempPasswordSecret
	if err := json.Unmarshal(plain, &secret); err != nil {
		return nil, errors.New("encrypted content is not valid JSON")
	}
	if secret.Password == "" || len(secret.Password) > customPasswordMaxLen {
		return nil, errors.New("encrypted content has no usable password")
	}
	return &secret, nil
}

// customParseTempPassword takes the ciphertext and the script's remarks out of its output.
// It returns nil when the output holds no password (the script failed before changing it).
func customParseTempPassword(output string) (cms []byte, note string) {
	rest, note := customParseRemarks(output)
	if rest == "" {
		return nil, ""
	}
	m := customEscrowCMSRE.FindStringSubmatch(rest)
	if m == nil {
		return nil, ""
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(m[1]), ""))
	if err != nil || len(der) == 0 {
		return nil, ""
	}
	return der, note
}

// customParseRemarks returns the script's output from its marker line on, and the remarks
// in it put into words. Of the remarks only the known keywords count; anything else a
// device prints is ignored.
func customParseRemarks(output string) (rest, note string) {
	at := strings.Index(output, customTempPasswordMarker)
	if typed := strings.Index(output, customTypedPasswordMarker); at < 0 || (typed >= 0 && typed < at) {
		at = typed
	}
	if at < 0 {
		return "", ""
	}
	rest = output[at:]
	var notes []string
	seen := make(map[string]struct{})
	for _, line := range strings.Split(rest, "\n") {
		keyword, ok := strings.CutPrefix(strings.TrimSpace(line), "note:")
		if !ok {
			continue
		}
		keyword = strings.TrimSpace(keyword)
		if _, twice := seen[keyword]; twice {
			continue
		}
		if remark, known := customPasswordRemarks[keyword]; known {
			seen[keyword] = struct{}{}
			notes = append(notes, remark)
		}
	}
	return rest, strings.Join(notes, " ")
}

////////////////////////////////////////////////////////////////////////////////
// When the device reports
////////////////////////////////////////////////////////////////////////////////

// customPasswordsOnScriptResult is called for every finished run of a script our server
// queued. For a "change password" run it keeps the encrypted password the device made, or
// notes that the typed one was set. What is refused is logged and dropped (nil); an error
// is something worth retrying. Safe to do twice.
func customPasswordsOnScriptResult(ctx context.Context, run *customScriptRun, output string) error {
	if run.Script != customScriptChangePassword {
		return nil
	}
	refuse := func(why string, err error) error {
		customCoreLogError(ctx, "password change not recorded: "+why, err, "host_id", run.HostID, "execution_id", run.ExecutionID)
		return nil
	}
	var change customPasswordChangeRecord
	err := sqlx.GetContext(ctx, customCore.db, &change, `
SELECT id, username, force_change, sign_out, user_email, typed, secret_id,
  (stored_at IS NOT NULL) AS is_stored, (notified_at IS NOT NULL) AS is_notified
FROM custom_password_changes WHERE host_id = ? AND nonce = ?`, run.HostID, run.Nonce)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return refuse("there is no request on record for this run", errors.New("no request"))
	case err != nil:
		return ctxerr.Wrap(ctx, err, "select password change")
	}
	// Whatever became of the run, a typed password has no business in Fleet any more.
	if change.SecretID != nil {
		customPasswordDropSecret(ctx, change.ID, *change.SecretID, run.Nonce)
	}

	var cms []byte
	var note, rest string
	if change.Typed {
		// Nothing comes back for a typed password; the script says that it set it.
		if run.ExitCode == nil || *run.ExitCode != 0 || !strings.Contains(output, customTypedPasswordMarker) {
			return nil
		}
		rest, note = customParseRemarks(output)
	} else {
		cms, note = customParseTempPassword(output)
		if cms == nil {
			return nil
		}
		if len(cms) > customEscrowMaxCMSLen {
			return refuse("unexpected size", errors.New("ciphertext too large"))
		}
		key := customRecoveryKeys.key
		if key == nil {
			return refuse("this server has no escrow key", errors.New("no escrow key"))
		}
		secret, err := key.openTempPassword(cms)
		if err != nil {
			return refuse("it cannot be opened with this server's escrow key", err)
		}
		// The escrow certificate is public, so being able to open a ciphertext says nothing
		// about where it came from. The one-time value does: only this run's script had it.
		if run.Nonce == "" || subtle.ConstantTimeCompare([]byte(secret.Nonce), []byte(run.Nonce)) != 1 {
			return refuse("it was not made in this run", errors.New("one-time value does not match"))
		}
		if run.ExitCode != nil && *run.ExitCode != 0 {
			note = strings.TrimSpace(note + " " + customPasswordRemarkScriptError)
		}
		rest, _ = customParseRemarks(output)
	}
	// The password is changed. What became of signing the account out, if that was asked for.
	signOut := ""
	if change.SignOut {
		signOut = customParseSignOut(rest)
		if remark := customPasswordSignOutRemarks[signOut]; remark != "" {
			note = strings.TrimSpace(note + " " + remark)
		}
	}

	if !change.Stored {
		err = common_mysql.WithTxx(ctx, customCore.db, func(tx sqlx.ExtContext) error {
			// A result that was held up and arrives after a newer change of the same account
			// has been reported carries a password that is already out of date. It is noted,
			// not kept: only the newest password of an account can ever be read.
			var outdated bool
			if err := sqlx.GetContext(ctx, tx, &outdated, `
SELECT EXISTS (SELECT 1 FROM custom_password_changes WHERE host_id = ? AND username = ? AND id > ? AND stored_at IS NOT NULL)`,
				run.HostID, change.Username, change.ID); err != nil {
				return err
			}
			if outdated || change.Typed {
				// Also what a typed password comes to: done, and nothing to keep.
				_, err := tx.ExecContext(ctx, `
UPDATE custom_password_changes SET note = ?, sign_out_result = ?, stored_at = NOW(6), expires_at = NOW(6), removed_at = NOW(6)
WHERE id = ? AND stored_at IS NULL`, note, signOut, change.ID)
				if err != nil || outdated {
					return err
				}
			} else if _, err := tx.ExecContext(ctx, `
UPDATE custom_password_changes
SET cms = ?, note = ?, sign_out_result = ?, stored_at = NOW(6), expires_at = NOW(6) + INTERVAL ? SECOND
WHERE id = ? AND stored_at IS NULL`, cms, note, signOut, int(customPasswordKeepFor.Seconds()), change.ID); err != nil {
				return err
			}
			// An earlier password of the same account no longer opens anything.
			_, err := tx.ExecContext(ctx, `
UPDATE custom_password_changes SET cms = NULL, removed_at = NOW(6)
WHERE host_id = ? AND username = ? AND id < ? AND cms IS NOT NULL`, run.HostID, change.Username, change.ID)
			return err
		}, customCore.logger)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "record password change")
		}
		customCoreLogInfo(ctx, "password changed on device", "host_id", run.HostID, "account", change.Username,
			"typed", change.Typed, "force_change", change.ForceChange, "sign_out", signOut, "requested_by", change.UserEmail, "execution_id", run.ExecutionID)
	}
	if !change.Notified {
		detail := "Account " + change.Username
		if change.Typed {
			detail += " · typed in Fleet"
		}
		if change.ForceChange {
			detail += " · a new password must be chosen at the next sign-in"
		}
		switch signOut {
		case customPasswordSignOutDone:
			detail += " · signed out of the device"
		case customPasswordSignOutNotSignedIn:
			detail += " · was not signed in"
		}
		if note != "" {
			detail += " · " + note
		}
		if _, err := customNotify(ctx, customNotification{
			Type: customNotifyPasswordChanged, HostID: run.HostID, Actor: change.UserEmail, Detail: detail,
		}, ""); err != nil {
			return err
		}
		if _, err := customCore.db.ExecContext(ctx,
			`UPDATE custom_password_changes SET notified_at = NOW(6) WHERE id = ?`, change.ID); err != nil {
			customCoreLogError(ctx, "mark password change as notified", err, "host_id", run.HostID)
		}
	}
	return nil
}

// customPasswordChangeRecord is a request as the result handler needs it.
type customPasswordChangeRecord struct {
	ID          uint64 `db:"id"`
	Username    string `db:"username"`
	ForceChange bool   `db:"force_change"`
	SignOut     bool   `db:"sign_out"`
	UserEmail   string `db:"user_email"`
	Typed       bool   `db:"typed"`
	SecretID    *uint  `db:"secret_id"`
	Stored      bool   `db:"is_stored"`
	Notified    bool   `db:"is_notified"`
}

// customPasswordDropSecret deletes the Fleet secret variable that carried a typed password,
// and forgets it.
func customPasswordDropSecret(ctx context.Context, changeID uint64, secretID uint, nonce string) {
	if !customPasswordDeleteSecret(ctx, secretID, customTypedSecretPrefix+strings.ToUpper(nonce)) {
		return // left for the sweep to try again
	}
	if _, err := customCore.db.ExecContext(ctx,
		`UPDATE custom_password_changes SET secret_id = NULL WHERE id = ?`, changeID); err != nil {
		customCoreLogError(ctx, "forget the secret variable of a typed password", err, "change_id", changeID)
	}
}

// customPasswordDeleteSecret deletes one of our secret variables and says whether it is
// dealt with. Fleet refuses to delete a variable that a saved script or profile names (it
// only takes someone to save a script with that name in it): its value is then replaced
// by nothing of use, which is as good.
func customPasswordDeleteSecret(ctx context.Context, secretID uint, name string) bool {
	_, err := customCore.ds.DeleteSecretVariable(ctx, secretID)
	var used *fleet.SecretUsedError
	switch {
	case err == nil || fleet.IsNotFound(err):
		return true
	case errors.As(err, &used):
		if _, _, err := customCore.ds.UpsertSecretVariables(ctx, []fleet.SecretVariable{{Name: name, Value: "-"}}); err != nil {
			customCoreLogError(ctx, "blank a secret variable that is in use", err, "name", name)
			return false
		}
		customCoreLogError(ctx, "secret variable of a typed password could not be deleted, its value was removed instead", used, "name", name)
		return true
	default:
		customCoreLogError(ctx, "delete the secret variable of a typed password", err, "name", name)
		return false
	}
}

// customPasswordCancelStray takes a script that names that secret variable back out of
// Fleet's queue, should one be there without a run of ours on record. The variable must
// not go while such a script waits: Fleet could not fill it in, the device could never
// fetch the script, and every later script of that device would wait behind it.
// host_script_results, upcoming_activities and script_contents are Fleet's; only read.
func customPasswordCancelStray(ctx context.Context, name string) error {
	var stray []struct {
		HostID      uint   `db:"host_id"`
		ExecutionID string `db:"execution_id"`
	}
	needle := "%$" + fleet.ServerSecretPrefix + name + "%"
	if err := sqlx.SelectContext(ctx, customCore.db, &stray, `
SELECT hsr.host_id, hsr.execution_id FROM host_script_results hsr
JOIN script_contents sc ON sc.id = hsr.script_content_id
WHERE hsr.exit_code IS NULL AND hsr.canceled = 0 AND sc.contents LIKE ?
UNION
SELECT ua.host_id, ua.execution_id FROM upcoming_activities ua
JOIN script_upcoming_activities sua ON sua.upcoming_activity_id = ua.id
JOIN script_contents sc ON sc.id = sua.script_content_id
WHERE sc.contents LIKE ?`, needle, needle); err != nil {
		return ctxerr.Wrap(ctx, err, "select scripts waiting for a secret variable")
	}
	for _, st := range stray {
		if _, err := customCore.ds.CancelHostUpcomingActivity(ctx, st.HostID, st.ExecutionID); err != nil && !fleet.IsNotFound(err) {
			return ctxerr.Wrap(ctx, err, "cancel a script waiting for a secret variable")
		}
	}
	return nil
}

// customPasswordsSweep is the loop's step for this feature: it drops the passwords that
// were kept long enough, withdraws typed passwords no device came for, and deletes the
// secret variables that outlived their run (it was canceled, never queued, or the server
// stopped in the middle of a request).
func customPasswordsSweep(ctx context.Context) error {
	if err := customPasswordsExpire(ctx); err != nil {
		return err
	}
	var overdue []struct {
		HostID      uint   `db:"host_id"`
		ExecutionID string `db:"execution_id"`
	}
	// A typed password that is still waiting after a day, on a device that is not talking
	// to Fleet right now (one that is may be running the script at this very moment).
	// custom_script_runs is ours; host_seen_times is Fleet's and only read.
	if err := sqlx.SelectContext(ctx, customCore.db, &overdue, `
SELECT r.host_id, r.execution_id FROM custom_password_changes c
JOIN custom_script_runs r ON r.host_id = c.host_id AND r.script = ? AND r.nonce = c.nonce
LEFT JOIN host_seen_times hst ON hst.host_id = c.host_id
WHERE c.typed = 1 AND r.finished_at IS NULL AND c.requested_at < NOW(6) - INTERVAL ? SECOND
  AND (hst.seen_time IS NULL OR hst.seen_time < NOW() - INTERVAL 5 MINUTE) LIMIT 100`,
		customScriptChangePassword, int(customTypedPasswordWithdrawAfter.Seconds())); err != nil {
		return ctxerr.Wrap(ctx, err, "select typed passwords to withdraw")
	}
	for _, o := range overdue {
		// Canceled like in the device's activity; the catch-up then closes our record of it.
		if _, err := customCore.ds.CancelHostUpcomingActivity(ctx, o.HostID, o.ExecutionID); err != nil && !fleet.IsNotFound(err) {
			customCoreLogError(ctx, "withdraw a typed password nobody came for", err, "host_id", o.HostID, "execution_id", o.ExecutionID)
		}
	}

	// Secret variables of requests whose run has ended, or never came to be.
	var leftover []struct {
		ID       uint64 `db:"id"`
		SecretID uint   `db:"secret_id"`
		Nonce    string `db:"nonce"`
		HasRun   bool   `db:"has_run"`
	}
	if err := sqlx.SelectContext(ctx, customCore.db, &leftover, `
SELECT c.id, c.secret_id, c.nonce, (r.id IS NOT NULL) AS has_run FROM custom_password_changes c
LEFT JOIN custom_script_runs r ON r.host_id = c.host_id AND r.script = ? AND r.nonce = c.nonce
WHERE c.secret_id IS NOT NULL AND (r.finished_at IS NOT NULL
  OR (r.id IS NULL AND c.requested_at < NOW(6) - INTERVAL ? SECOND)) LIMIT 100`,
		customScriptChangePassword, int(customPasswordQueueGrace.Seconds())); err != nil {
		return ctxerr.Wrap(ctx, err, "select secret variables to delete")
	}
	for _, l := range leftover {
		if !l.HasRun {
			if err := customPasswordCancelStray(ctx, customTypedSecretPrefix+strings.ToUpper(l.Nonce)); err != nil {
				customCoreLogError(ctx, "tidy up after a typed password", err, "change_id", l.ID)
				continue
			}
		}
		customPasswordDropSecret(ctx, l.ID, l.SecretID, l.Nonce)
	}

	// Secret variables of ours that no request remembers: the server stopped between
	// making one and noting it, or a request could not be undone completely.
	variables, _, _, err := customCore.ds.ListSecretVariables(ctx, fleet.ListOptions{MatchQuery: customTypedSecretPrefix, PerPage: 100})
	if err != nil {
		return ctxerr.Wrap(ctx, err, "list secret variables")
	}
	for _, v := range variables {
		suffix, ours := strings.CutPrefix(v.Name, customTypedSecretPrefix)
		nonce := strings.ToLower(suffix)
		if !ours || !customNonceRE.MatchString(nonce) || strings.ToUpper(nonce) != suffix {
			continue // someone else's variable that happens to start like ours
		}
		var request struct {
			Linked bool `db:"linked"`
			Old    bool `db:"old"`
		}
		err := sqlx.GetContext(ctx, customCore.db, &request, `
SELECT (secret_id IS NOT NULL) AS linked, (requested_at < NOW(6) - INTERVAL ? SECOND) AS old
FROM custom_password_changes WHERE nonce = ?`, int(customPasswordQueueGrace.Seconds()), nonce)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			// No request at all: it was undone, the variable was not.
		case err != nil:
			return ctxerr.Wrap(ctx, err, "select request of a secret variable")
		case request.Linked || !request.Old:
			continue // dealt with above, or a request that is being made right now
		}
		if err := customPasswordCancelStray(ctx, v.Name); err != nil {
			customCoreLogError(ctx, "tidy up after a typed password", err, "name", v.Name)
			continue
		}
		customPasswordDeleteSecret(ctx, v.ID, v.Name)
	}
	return nil
}

// customPasswordsExpire drops the passwords that were kept long enough. Run by the loop.
func customPasswordsExpire(ctx context.Context) error {
	_, err := customCore.db.ExecContext(ctx, `
UPDATE custom_password_changes SET cms = NULL, removed_at = NOW(6) WHERE cms IS NOT NULL AND expires_at < NOW(6)`)
	return ctxerr.Wrap(ctx, err, "expire kept passwords")
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints (registered by attachCustomRoutes in custom.go)
////////////////////////////////////////////////////////////////////////////////

func attachCustomPasswordRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/password", customGetPasswordStatusEndpoint, customPasswordRequest{})
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/password", customChangePasswordEndpoint, customChangePasswordRequest{})
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/password/reveal", customRevealPasswordEndpoint, customRevealPasswordRequest{})
}

type customPasswordRequest struct {
	ID uint `url:"id"`
}

type customChangePasswordRequest struct {
	ID       uint   `url:"id"`
	Username string `json:"username"`
	// ForceChange: the user must choose a new password at the next sign-in. On when left out.
	ForceChange *bool `json:"force_change"`
	// Password is the password to set. Left out or empty, the device makes a random one.
	Password string `json:"password"`
	// SignOut: sign the account out of the device right after the change. Off when left out.
	SignOut bool `json:"sign_out"`
}

type customRevealPasswordRequest struct {
	ID       uint   `url:"id"`
	ChangeID uint64 `json:"change_id"`
}

// customPasswordChange is one request to change a password, as the dialog shows it.
type customPasswordChange struct {
	ID          uint64 `json:"id" db:"id"`
	Username    string `json:"username" db:"username"`
	ForceChange bool   `json:"force_change" db:"force_change"`
	// Typed: IT typed the password; else the device made it.
	Typed bool `json:"typed" db:"typed"`
	// SignOut: the account was to be signed out right after the change. SignOutResult is
	// what came of it once the device has answered: done, not_signed_in, started, failed,
	// unknown (the last three are also put into words in Note).
	SignOut       bool   `json:"sign_out" db:"sign_out"`
	SignOutResult string `json:"sign_out_result,omitempty" db:"sign_out_result"`
	// Status: pending (on its way to the device), ready (the password the device made can
	// be read), done (the typed password was set), expired (it could be read, and is no
	// longer kept), failed, canceled.
	Status string `json:"status" db:"-"`
	// Detail says why, for failed and canceled.
	Detail string `json:"detail,omitempty" db:"-"`
	// Note is what the script remarked about a change that worked.
	Note         string     `json:"note,omitempty" db:"note"`
	RequestedBy  string     `json:"requested_by" db:"user_email"`
	RequestedAt  time.Time  `json:"requested_at" db:"requested_at"`
	StoredAt     *time.Time `json:"changed_at,omitempty" db:"stored_at"`
	ExpiresAt    *time.Time `json:"readable_until,omitempty" db:"expires_at"`
	Views        uint       `json:"views" db:"views"`
	LastViewedAt *time.Time `json:"last_viewed_at,omitempty" db:"last_viewed_at"`
	LastViewedBy string     `json:"last_viewed_by,omitempty" db:"last_viewed_by"`

	HasSecret   bool       `json:"-" db:"has_secret"`
	HasRun      bool       `json:"-" db:"has_run"`
	RunFinished *time.Time `json:"-" db:"run_finished_at"`
	RunHandled  *time.Time `json:"-" db:"run_handled_at"`
	RunExitCode *int64     `json:"-" db:"run_exit_code"`
	RunSummary  string     `json:"-" db:"run_summary"`
}

// resolve works out the status from the request and its script run.
func (c *customPasswordChange) resolve(now time.Time) {
	switch {
	case c.Typed && c.StoredAt != nil:
		c.Status = customPasswordDone
	case c.HasSecret && c.ExpiresAt != nil && c.ExpiresAt.After(now):
		c.Status = customPasswordReady
	case c.StoredAt != nil:
		c.Status = customPasswordExpired
	case !c.HasRun && now.Sub(c.RequestedAt) < customPasswordQueueGrace:
		c.Status = customPasswordPending
	case !c.HasRun:
		c.Status, c.Detail = customPasswordFailed, "The request never reached the device's queue. Try again."
	case c.RunFinished == nil:
		c.Status = customPasswordPending
	case c.RunExitCode == nil:
		c.Status, c.Detail = customPasswordCanceled, "The run was canceled in Fleet before the device got it. The password was not changed."
	case c.RunHandled == nil:
		c.Status = customPasswordPending // the result just arrived and is being read
	case *c.RunExitCode != 0:
		c.Status, c.Detail = customPasswordFailed, c.RunSummary
	default:
		c.Status = customPasswordFailed
		c.Detail = "The device reported that the script ran, but sent no password that this server could read. Change the password again."
		if c.Typed {
			c.Detail = "The device reported that the script ran, but not that it set the password. Change the password again."
		}
	}
}

type customPasswordStatusResponse struct {
	HostID uint `json:"host_id"`
	// Supported is false for platforms this cannot be done on yet.
	Supported bool `json:"supported"`
	// Configured is false when the server has no escrow key to keep a password safe with.
	Configured bool `json:"configured"`
	// Accounts are the device's local accounts, from its inventory.
	Accounts []string `json:"accounts"`
	// Latest is the most recent request for this device, if any.
	Latest *customPasswordChange `json:"latest"`
	// KeepHours is how long a new password can be read in Fleet.
	KeepHours int   `json:"keep_hours"`
	Err       error `json:"error,omitempty"`
}

func (r customPasswordStatusResponse) Error() error { return r.Err }

type customRevealPasswordResponse struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Err      error  `json:"error,omitempty"`
}

func (r customRevealPasswordResponse) Error() error { return r.Err }

type customPasswordNotFound struct{}

func (customPasswordNotFound) Error() string {
	return "There is no such password change for this device."
}
func (customPasswordNotFound) IsNotFound() bool    { return true }
func (customPasswordNotFound) IsClientError() bool { return true }

// customPasswordsAuthorize lets through whoever may change the host AND may run scripts on
// it: admins and maintainers. Both checks, as for showing a recovery key, so that no role
// with only one of the two rights can set or read a password.
func customPasswordsAuthorize(ctx context.Context, hostID uint) (*fleet.Host, *fleet.User, error) {
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return nil, nil, err
	}
	// The full host: its accounts, and the agent details needed to run a script.
	host, err := customCore.ds.Host(ctx, hostID)
	if err != nil {
		return nil, nil, ctxerr.Wrap(ctx, err, "get host")
	}
	if err := customCore.authz.Authorize(ctx, host, fleet.ActionWrite); err != nil {
		return nil, nil, err
	}
	if err := customCore.authz.Authorize(ctx, &fleet.HostScriptResult{TeamID: host.TeamID}, fleet.ActionWrite); err != nil {
		return nil, nil, err
	}
	customShowRenamedAccounts(ctx, host.ID, host.DetailUpdatedAt, host.Users)
	vc, ok := viewer.FromContext(ctx)
	if !ok || vc.User == nil {
		return nil, nil, fleet.ErrNoContext
	}
	return host, vc.User, nil
}

// customPasswordLock takes the device's lock for password changes and returns what
// releases it. The lock is MySQL's, so it also holds between two servers.
func customPasswordLock(ctx context.Context, hostID uint) (func(), error) {
	conn, err := customCore.db.Conn(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get a connection for the password lock")
	}
	name := fmt.Sprintf("custom_password_%d", hostID)
	var got sql.NullInt64
	err = conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, ?)`, name, int(customPasswordLockWait.Seconds())).Scan(&got)
	if err != nil || got.Int64 != 1 {
		_ = conn.Close()
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "take the password lock")
		}
		return nil, &fleet.ConflictError{Message: "Someone else is changing a password on this device right now. Try again in a moment."}
	}
	return func() {
		// The lock belongs to the connection: release it even if ctx is already done.
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT RELEASE_LOCK(?)`, name)
		_ = conn.Close()
	}, nil
}

func customLatestPasswordChange(ctx context.Context, hostID uint) (*customPasswordChange, error) {
	var change customPasswordChange
	// custom_script_runs is ours; the run is found by the one-time value it shares with the request.
	err := sqlx.GetContext(ctx, customCore.db, &change, `
SELECT c.id, c.username, c.force_change, c.typed, c.sign_out, c.sign_out_result, c.note, c.user_email, c.requested_at, c.stored_at, c.expires_at,
  c.views, c.last_viewed_at, c.last_viewed_by, (c.cms IS NOT NULL) AS has_secret,
  (r.id IS NOT NULL) AS has_run, r.finished_at AS run_finished_at, r.handled_at AS run_handled_at,
  r.exit_code AS run_exit_code, COALESCE(r.summary, '') AS run_summary
FROM custom_password_changes c
LEFT JOIN custom_script_runs r ON r.host_id = c.host_id AND r.script = ? AND r.nonce = c.nonce
WHERE c.host_id = ? ORDER BY c.id DESC LIMIT 1`, customScriptChangePassword, hostID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select latest password change")
	}
	change.resolve(time.Now())
	return &change, nil
}

func customPasswordStatus(ctx context.Context, host *fleet.Host) customPasswordStatusResponse {
	resp := customPasswordStatusResponse{
		HostID:     host.ID,
		Supported:  host.Platform == "windows",
		Configured: customRecoveryKeys.key != nil,
		Accounts:   []string{},
		KeepHours:  int(customPasswordKeepFor.Hours()),
	}
	if resp.Supported {
		if accounts := customPasswordAccounts(host); accounts != nil {
			resp.Accounts = accounts
		}
	}
	resp.Latest, resp.Err = customLatestPasswordChange(ctx, host.ID)
	return resp
}

func customGetPasswordStatusEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customPasswordRequest)
	host, _, err := customPasswordsAuthorize(ctx, req.ID)
	if err != nil {
		return customPasswordStatusResponse{Err: err}, nil
	}
	return customPasswordStatus(ctx, host), nil
}

// customChangePasswordEndpoint queues the change. The device does it when it next talks
// to Fleet: within seconds when it is online.
func customChangePasswordEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customChangePasswordRequest)
	fail := func(err error) (fleet.Errorer, error) { return customPasswordStatusResponse{Err: err}, nil }
	host, user, err := customPasswordsAuthorize(ctx, req.ID)
	if err != nil {
		return fail(err)
	}
	if host.Platform != "windows" {
		return fail(fleet.NewInvalidArgumentError("id", "Changing a password from Fleet is only available for Windows devices for now."))
	}
	// Only an account the device itself reported, in the device's own spelling.
	var username string
	for _, name := range customPasswordAccounts(host) {
		if strings.EqualFold(name, strings.TrimSpace(req.Username)) {
			username = name
			break
		}
	}
	if username == "" {
		return fail(fleet.NewInvalidArgumentError("username",
			"Choose one of the device's local accounts. A new account shows up after the device has reported to Fleet again (Refetch)."))
	}
	forceChange := req.ForceChange == nil || *req.ForceChange
	typed := req.Password != ""
	if problem := customTypedPasswordProblem(req.Password); typed && problem != "" {
		return fail(fleet.NewInvalidArgumentError("password", problem))
	}

	// One at a time per device: two changes under way would leave it unclear which
	// password an account ended up with. The named lock makes "is one under way?" and
	// "queue one" a single step, also for two people clicking at the same moment. A run
	// whose result has arrived but is not dealt with yet still counts as under way.
	unlock, err := customPasswordLock(ctx, host.ID)
	if err != nil {
		return fail(err)
	}
	defer unlock()
	var underWay bool
	if err := sqlx.GetContext(ctx, customCore.db, &underWay, `
SELECT EXISTS (SELECT 1 FROM custom_script_runs WHERE host_id = ? AND script = ? AND (finished_at IS NULL OR handled_at IS NULL))`,
		host.ID, customScriptChangePassword); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "select password change under way"))
	}
	if underWay {
		return fail(&fleet.ConflictError{Message: "A password change is already on its way to this device. Wait for it to finish, or cancel it in the device's activity."})
	}

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "make one-time value"))
	}
	nonce := hex.EncodeToString(raw)
	// From here on nothing depends on the browser staying connected: a request that is cut
	// off half-way must not leave a secret variable or a queued script behind.
	bg := context.WithoutCancel(ctx)
	var secretName string
	var secretID *uint
	undo := func(why error) {
		if secretID != nil {
			customPasswordDeleteSecret(bg, *secretID, secretName)
		}
		if _, err := customCore.db.ExecContext(bg, `DELETE FROM custom_password_changes WHERE nonce = ?`, nonce); err != nil {
			customCoreLogError(bg, "remove password change that was not queued", err, "host_id", host.ID, "cause", why)
		}
	}
	// The request is on record before anything else exists: a password that a device set
	// and nobody could read, or a secret variable nobody remembers, would be worse than a
	// request that leads nowhere.
	if _, err := customCore.db.ExecContext(bg, `
INSERT INTO custom_password_changes (host_id, username, force_change, nonce, user_id, user_email, typed, sign_out)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, host.ID, username, forceChange, nonce, user.ID, user.Email, typed, req.SignOut); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "record password change"))
	}
	// A typed password: sealed for this device, and handed to Fleet as a secret variable
	// that lives for this one run (see the top of this file).
	if typed {
		if host.OrbitNodeKey == nil || *host.OrbitNodeKey == "" {
			undo(nil)
			return fail(customScriptUserError(customScriptCannotRun{fleet.RunScriptDisabledErrMsg}))
		}
		sealed, err := customSealForDevice(*host.OrbitNodeKey, nonce, []byte(req.Password))
		if err != nil {
			undo(err)
			return fail(ctxerr.Wrap(ctx, err, "seal typed password"))
		}
		secretName = customTypedSecretPrefix + strings.ToUpper(nonce)
		id, err := customCore.ds.CreateSecretVariable(bg, secretName, sealed)
		if err != nil {
			customCoreLogError(ctx, "create the secret variable for a typed password", err, "host_id", host.ID)
			undo(err)
			return fail(customScriptUserError(customScriptCannotRun{
				"This Fleet server cannot send a typed password to a device safely (it needs its private key, FLEET_SERVER_PRIVATE_KEY). " +
					"Leave the password empty and the device makes one.",
			}))
		}
		secretID = &id
		if _, err := customCore.db.ExecContext(bg,
			`UPDATE custom_password_changes SET secret_id = ? WHERE nonce = ?`, id, nonce); err != nil {
			undo(err)
			return fail(ctxerr.Wrap(ctx, err, "record secret variable of password change"))
		}
	}
	contents, err := customRenderChangePassword(username, forceChange, req.SignOut, nonce, secretName)
	if err != nil {
		undo(err)
		return fail(customScriptUserError(err))
	}
	if _, err := customQueueScript(bg, customScriptJob{
		Host: host, Script: customScriptChangePassword, Contents: contents, Nonce: nonce, Source: customRunByUser, User: user,
	}); err != nil {
		undo(err)
		return fail(customScriptUserError(err))
	}
	customCoreLogInfo(ctx, "password change requested", "host_id", host.ID, "account", username,
		"typed", typed, "force_change", forceChange, "sign_out", req.SignOut, "user_id", user.ID, "user_email", user.Email)
	customLogHost(bg, svc, customLogPasswordChange, host, customLogDetails{"account": username})
	return customPasswordStatus(ctx, host), nil
}

// customRevealPasswordEndpoint returns the new password, once the device has set it and
// while it is still kept. The reading is recorded first; no record, no password.
func customRevealPasswordEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customRevealPasswordRequest)
	fail := func(err error) (fleet.Errorer, error) { return customRevealPasswordResponse{Err: err}, nil }
	host, user, err := customPasswordsAuthorize(ctx, req.ID)
	if err != nil {
		return fail(err)
	}
	var kept struct {
		Username string `db:"username"`
		CMS      []byte `db:"cms"`
		Nonce    string `db:"nonce"`
		Reported bool   `db:"reported"`
		Live     *bool  `db:"live"`
		Typed    bool   `db:"typed"`
	}
	err = sqlx.GetContext(ctx, customCore.db, &kept, `
SELECT username, cms, nonce, (stored_at IS NOT NULL) AS reported, (expires_at > NOW(6)) AS live, typed
FROM custom_password_changes WHERE id = ? AND host_id = ?`, req.ChangeID, host.ID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fail(customPasswordNotFound{})
	case err != nil:
		return fail(ctxerr.Wrap(ctx, err, "select kept password"))
	case kept.Typed:
		return fail(&fleet.BadRequestError{Message: "This password was typed in Fleet, and a typed password is not kept."})
	case !kept.Reported:
		return fail(&fleet.BadRequestError{Message: "The device has not reported a new password for this request."})
	case len(kept.CMS) == 0 || kept.Live == nil || !*kept.Live:
		return fail(&fleet.BadRequestError{Message: "This password is no longer kept in Fleet. Change the password again to get a new one."})
	}
	key := customRecoveryKeys.key
	if key == nil {
		return fail(errCustomNoEscrowKey)
	}
	secret, err := key.openTempPassword(kept.CMS)
	if err != nil || subtle.ConstantTimeCompare([]byte(secret.Nonce), []byte(kept.Nonce)) != 1 {
		customCoreLogError(ctx, "open kept password", err, "host_id", host.ID, "change_id", req.ChangeID)
		return fail(&fleet.BadRequestError{Message: "The kept password could not be opened with this server's escrow key."})
	}
	err = common_mysql.WithTxx(ctx, customCore.db, func(tx sqlx.ExtContext) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO custom_password_views (change_id, host_id, username, user_id, user_email) VALUES (?, ?, ?, ?, ?)`,
			req.ChangeID, host.ID, kept.Username, user.ID, user.Email); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
UPDATE custom_password_changes SET views = views + 1, last_viewed_at = NOW(6), last_viewed_by = ? WHERE id = ?`,
			user.Email, req.ChangeID)
		return err
	}, customCore.logger)
	if err != nil {
		return fail(ctxerr.Wrap(ctx, err, "record password view"))
	}
	if _, err := customNotify(ctx, customNotification{
		Type: customNotifyPasswordShown, HostID: host.ID, Actor: user.Email, Detail: "Account " + kept.Username,
	}, ""); err != nil {
		customCoreLogError(ctx, "notify about shown password", err)
	}
	customCoreLogInfo(ctx, "new password shown", "host_id", host.ID, "account", kept.Username,
		"change_id", req.ChangeID, "user_id", user.ID, "user_email", user.Email)
	customLogHost(ctx, svc, customLogPasswordShown, host, customLogDetails{"account": kept.Username})
	return customRevealPasswordResponse{Username: kept.Username, Password: secret.Password}, nil
}
