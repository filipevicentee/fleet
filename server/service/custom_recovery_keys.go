package service

// CUSTOM: recoverykeys. Fleet's own store of disk recovery keys (BitLocker today; the
// same store is meant for FileVault later), and the host-page card that shows them.
//
// How a key gets here, and why in these steps:
//  1. The built-in BitLocker script (custom_scripts/bitlocker-escrow.ps1) prints the key,
//     encrypted to the escrow certificate. It removes nothing on the device yet.
//  2. When the script's result arrives, the key is taken out of it and stored here, still
//     encrypted, but only if this server can open it and it was made in that very run
//     (see customRecoveryKeyStore).
//  3. Fleet then runs a second small script on the device (bitlocker-confirm.ps1): "Fleet
//     holds key X". Only that script removes the device's other recovery passwords and
//     leaves a note on the device, which the "Recovery key is stored in Fleet" policy reads.
// So a device never drops a key before Fleet has its replacement, and the policy only
// passes when Fleet really holds the key for the record the device is enrolled as.
//
// The server holds the escrow private key (a .pfx file and its passphrase, given through
// environment variables; decision 2026-11-23), so whoever controls the server can read
// every recovery key. The database alone only ever holds ciphertext. Every reveal is
// recorded in custom_recovery_key_views, and a reveal that cannot be recorded is refused.
//
// A device that is deleted from Fleet and enrolls again gets a new host record, and its
// earlier key is deliberately not attached to it: the only way to tell "the same
// computer" is the hardware UUID or serial the device itself reports, so a fake device
// could claim a deleted (say, stolen) laptop's identity and be offered its key. Keys of
// deleted devices stay in the store as an archive that only an admin can search and open.

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	common_mysql "github.com/fleetdm/fleet/v4/server/platform/mysql"
	"github.com/jmoiron/sqlx"
	"github.com/smallstep/pkcs7"
	"software.sslmate.com/src/go-pkcs12"
)

const (
	// customEscrowPFXFileEnv is the path of the escrow key pair (PKCS #12) inside the server.
	customEscrowPFXFileEnv = "CUSTOM_ESCROW_PFX_FILE"
	// customEscrowPFXPassphraseEnv is the passphrase of that file.
	customEscrowPFXPassphraseEnv = "CUSTOM_ESCROW_PFX_PASSPHRASE"

	// customEscrowMarker is the first line the escrow script prints before an escrowed key.
	customEscrowMarker = "FLEET-BITLOCKER-ESCROW v1"
	// customEscrowConfirmedMarker is printed by the confirm script when it has done its part.
	customEscrowConfirmedMarker = "FLEET-BITLOCKER-CONFIRMED v1"
	// customEscrowMaxCMSLen bounds what a device can make us store; a real one is about 1 KB.
	customEscrowMaxCMSLen = 32 * 1024

	customRecoveryKeysImported = "recovery_keys_imported"
	customArchiveListMax       = 200
)

var (
	customEscrowBlockRE     = regexp.MustCompile(`(?s)` + regexp.QuoteMeta(customEscrowMarker) + `.*?-----END CMS-----`)
	customEscrowCMSRE       = regexp.MustCompile(`(?s)-----BEGIN CMS-----(.*?)-----END CMS-----`)
	customEscrowKeyIDRE     = regexp.MustCompile(`(?m)^recovery_key_id: (\S+)`)
	customEscrowVolumeRE    = regexp.MustCompile(`(?m)^volume: (\S+)`)
	customEscrowCreatedAtRE = regexp.MustCompile(`(?m)^created_at: (\S+)`)
	customEscrowComputerRE  = regexp.MustCompile(`(?m)^computer: (\S+)`)
)

var customRecoveryKeyStoreTables = []string{`
CREATE TABLE IF NOT EXISTS custom_recovery_key_views (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  host_id         INT UNSIGNED NOT NULL,
  recovery_key_id VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  user_id         INT UNSIGNED NOT NULL,
  user_email      VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  viewed_at       TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  KEY idx_custom_recovery_key_views_host (host_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_recovery_key_store (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  host_id         INT UNSIGNED NOT NULL,
  platform        VARCHAR(32) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'windows',
  recovery_key_id VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  volume          VARCHAR(32) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  cms             BLOB NOT NULL,
  escrowed_at     VARCHAR(32) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  execution_id    VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  stored_at       TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  confirm_run_id  BIGINT UNSIGNED NULL,
  confirmed_at    TIMESTAMP(6) NULL,
  superseded_at   TIMESTAMP(6) NULL,
  host_name       VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  host_hostname   VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  host_serial     VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  host_uuid       VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  computer        VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  PRIMARY KEY (id),
  UNIQUE KEY idx_custom_recovery_key_store_key (host_id, recovery_key_id),
  KEY idx_custom_recovery_key_store_serial (host_serial)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

// customEscrowKey is the escrow key pair, able to open escrowed keys.
type customEscrowKey struct {
	cert *x509.Certificate
	key  crypto.PrivateKey
}

// customRecoveryKeys holds the escrow key pair; nil when the server was not given one.
// Everything else the feature needs is in customCore.
var customRecoveryKeys struct {
	key *customEscrowKey
}

// InitCustomRecoveryKeys is called once at startup by InitCustom.
func InitCustomRecoveryKeys(ctx context.Context, _ fleet.Datastore, _ *common_mysql.DBConnections, logger *slog.Logger) {
	path := os.Getenv(customEscrowPFXFileEnv)
	if path == "" {
		logger.InfoContext(ctx, "custom recovery keys: "+customEscrowPFXFileEnv+" not set, recovery keys cannot be stored or shown")
		return
	}
	key, err := customLoadEscrowKey(path, os.Getenv(customEscrowPFXPassphraseEnv))
	if err != nil {
		logger.ErrorContext(ctx, "custom recovery keys: load escrow key, recovery keys cannot be stored or shown", "err", err)
		return
	}
	customRecoveryKeys.key = key
	logger.InfoContext(ctx, "custom recovery keys: escrow key loaded", "subject", key.cert.Subject.String())
}

func customLoadEscrowKey(path, passphrase string) (*customEscrowKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return customParseEscrowKey(data, passphrase)
}

func customParseEscrowKey(pfx []byte, passphrase string) (*customEscrowKey, error) {
	key, cert, err := pkcs12.Decode(pfx, passphrase)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(crypto.PrivateKey)
	if !ok {
		return nil, errors.New("escrow key is not a private key")
	}
	return &customEscrowKey{cert: cert, key: priv}, nil
}

////////////////////////////////////////////////////////////////////////////////
// Escrow format (written by the escrow script, also read by fleet-bitlocker-recovery)
////////////////////////////////////////////////////////////////////////////////

// customEscrow is an escrowed key as a device sent it: clear-text header plus ciphertext.
type customEscrow struct {
	KeyID      string
	Volume     string
	EscrowedAt string
	Computer   string
	cms        []byte // DER-encoded CMS EnvelopedData
}

// customEscrowSecret is the decrypted content of an escrowed key.
type customEscrowSecret struct {
	Computer         string `json:"computer"`
	Volume           string `json:"volume"`
	RecoveryKeyID    string `json:"recovery_key_id"`
	RecoveryPassword string `json:"recovery_password"`
	CreatedAt        string `json:"created_at"`
	// Nonce is the one-time value of the run that sent the key (see customRecoveryKeyStore).
	Nonce string `json:"nonce"`
}

// customParseEscrow extracts the escrowed key from a script output, or returns nil if the
// output holds none (for example a run that failed before escrowing).
func customParseEscrow(output string) *customEscrow {
	block := customEscrowBlockRE.FindString(output)
	if block == "" {
		return nil
	}
	cms := customEscrowCMSRE.FindStringSubmatch(block)
	keyID := customEscrowKeyIDRE.FindStringSubmatch(block)
	if cms == nil || keyID == nil {
		return nil
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(cms[1]), ""))
	if err != nil || len(der) == 0 {
		return nil
	}
	e := &customEscrow{KeyID: keyID[1], cms: der}
	if m := customEscrowVolumeRE.FindStringSubmatch(block); m != nil {
		e.Volume = m[1]
	}
	if m := customEscrowCreatedAtRE.FindStringSubmatch(block); m != nil {
		e.EscrowedAt = m[1]
	}
	if m := customEscrowComputerRE.FindStringSubmatch(block); m != nil {
		e.Computer = m[1]
	}
	return e
}

// open decrypts an escrowed key and checks that it is the key the header names.
func (k *customEscrowKey) open(keyID string, cms []byte) (*customEscrowSecret, error) {
	p7, err := pkcs7.Parse(cms)
	if err != nil {
		return nil, err
	}
	plain, err := p7.Decrypt(k.cert, k.key)
	if err != nil {
		return nil, err
	}
	var secret customEscrowSecret
	if err := json.Unmarshal(plain, &secret); err != nil {
		return nil, errors.New("escrowed content is not valid JSON")
	}
	if secret.RecoveryKeyID != keyID {
		return nil, errors.New("recovery key ID in the encrypted content does not match the script output")
	}
	if secret.RecoveryPassword == "" {
		return nil, errors.New("escrowed content has no recovery password")
	}
	return &secret, nil
}

////////////////////////////////////////////////////////////////////////////////
// The store
////////////////////////////////////////////////////////////////////////////////

// customStoredKey is one key in the store. The recovery password itself is only ever in cms.
type customStoredKey struct {
	ID           uint64     `db:"id"`
	HostID       uint       `db:"host_id"`
	KeyID        string     `db:"recovery_key_id"`
	Volume       string     `db:"volume"`
	CMS          []byte     `db:"cms"`
	EscrowedAt   string     `db:"escrowed_at"`
	ExecutionID  string     `db:"execution_id"`
	StoredAt     time.Time  `db:"stored_at"`
	ConfirmRunID *uint64    `db:"confirm_run_id"`
	ConfirmedAt  *time.Time `db:"confirmed_at"`
	HostName     string     `db:"host_name"`
	HostHostname string     `db:"host_hostname"`
	HostSerial   string     `db:"host_serial"`
	Computer     string     `db:"computer"`
}

const customStoredKeyColumns = `id, host_id, recovery_key_id, volume, cms, escrowed_at, execution_id, stored_at,
  confirm_run_id, confirmed_at, host_name, host_hostname, host_serial, computer`

// customRecoveryKeysOfHost returns the keys that may open the host's disk right now: the
// one the device confirmed, and any newer one it has not confirmed yet (while a key is
// being replaced the device accepts both). The confirmed key comes first.
func customRecoveryKeysOfHost(ctx context.Context, hostID uint) ([]customStoredKey, error) {
	var keys []customStoredKey
	err := sqlx.SelectContext(ctx, customCore.db, &keys, `
SELECT `+customStoredKeyColumns+` FROM custom_recovery_key_store
WHERE host_id = ? AND superseded_at IS NULL
ORDER BY (confirmed_at IS NULL), id DESC`, hostID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select stored recovery keys")
	}
	return keys, nil
}

// customEnrollmentFingerprint is what a device's note must hold for its policy to pass:
// the SHA-256 of the agent's enrolment key, which the agent keeps in a file and which
// changes whenever the device is enrolled afresh.
func customEnrollmentFingerprint(host *fleet.Host) string {
	if host == nil || host.OrbitNodeKey == nil || *host.OrbitNodeKey == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(*host.OrbitNodeKey))
	return hex.EncodeToString(sum[:])
}

// customRecoveryKeysOnScriptResult is called for every finished run of a script our
// server queued. An error means the work could not be done now and should be tried again.
func customRecoveryKeysOnScriptResult(ctx context.Context, run *customScriptRun, output string) error {
	switch run.Script {
	case customScriptBitLockerConfirm:
		if run.ExitCode != nil && *run.ExitCode == 0 && strings.Contains(output, customEscrowConfirmedMarker) {
			return customRecoveryKeyConfirmed(ctx, run.HostID, run.ID)
		}
	case customScriptBitLocker:
		// Whatever the exit code: a key that was printed exists on the device.
		if strings.Contains(output, customEscrowMarker) {
			return customRecoveryKeyStore(ctx, run, output)
		}
	}
	return nil
}

// customRecoveryKeyStore stores the key a device sent and, once it is safely here, tells
// the device so.
//
// Whose key is it? The escrow certificate is public (it is in every script), so "we can
// open it" proves nothing about where a ciphertext came from: anyone who can run a script
// could print a block copied from another device's script results, and so read a key
// they should not see (say, a deleted device's, which only admins may open). Therefore:
//   - only the output of our own escrow script counts, in a run our server queued;
//   - that run carries a one-time value, and the device must send it back inside the
//     encrypted part. An old or foreign ciphertext cannot contain it;
//   - a key ID never gets a different recovery password than the one stored for it.
//
// What is refused is logged and dropped (nil); an error is something worth retrying.
func customRecoveryKeyStore(ctx context.Context, run *customScriptRun, output string) error {
	hostID := run.HostID
	refuse := func(why string, err error) error {
		customCoreLogError(ctx, "recovery key not stored: "+why, err, "host_id", hostID, "execution_id", run.ExecutionID)
		return nil
	}
	escrow := customParseEscrow(output)
	if escrow == nil {
		return nil
	}
	// The ID goes into a script later on, and all of this comes from the device.
	if !customBitLockerKeyIDRE.MatchString(escrow.KeyID) || len(escrow.cms) > customEscrowMaxCMSLen {
		return refuse("unexpected form", errors.New("bad key ID or size"))
	}
	key := customRecoveryKeys.key
	if key == nil {
		return refuse("this server has no escrow key", errors.New("no escrow key"))
	}
	secret, err := key.open(escrow.KeyID, escrow.cms)
	if err != nil {
		// Not stored and not confirmed: the device keeps the key it had.
		return refuse("it cannot be opened with this server's escrow key", err)
	}
	if run.Nonce == "" || subtle.ConstantTimeCompare([]byte(secret.Nonce), []byte(run.Nonce)) != 1 {
		return refuse("it was not made in this run", errors.New("one-time value does not match"))
	}

	var existing struct {
		ID           uint64  `db:"id"`
		CMS          []byte  `db:"cms"`
		ConfirmRunID *uint64 `db:"confirm_run_id"`
	}
	err = sqlx.GetContext(ctx, customCore.db, &existing,
		`SELECT id, cms, confirm_run_id FROM custom_recovery_key_store WHERE host_id = ? AND recovery_key_id = ?`, hostID, escrow.KeyID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return ctxerr.Wrap(ctx, err, "select stored recovery key")
	default:
		if had, err := key.open(escrow.KeyID, existing.CMS); err == nil &&
			subtle.ConstantTimeCompare([]byte(had.RecoveryPassword), []byte(secret.RecoveryPassword)) != 1 {
			return refuse("Fleet holds another recovery password under this key ID", errors.New("recovery password changed"))
		}
	}

	host, err := customCore.ds.Host(ctx, hostID)
	if err != nil {
		if fleet.IsNotFound(err) {
			return refuse("the device was deleted", err)
		}
		return ctxerr.Wrap(ctx, err, "get host")
	}
	label, _ := customHostLabelOf(ctx, hostID)
	_, err = customCore.db.ExecContext(ctx, `
INSERT INTO custom_recovery_key_store
  (host_id, recovery_key_id, volume, cms, escrowed_at, execution_id, host_name, host_hostname, host_serial, host_uuid, computer)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE volume = VALUES(volume), cms = VALUES(cms), escrowed_at = VALUES(escrowed_at),
  execution_id = VALUES(execution_id), stored_at = NOW(6), superseded_at = NULL`,
		hostID, escrow.KeyID, customCleanText(escrow.Volume, 32), escrow.cms, customCleanText(escrow.EscrowedAt, 32), run.ExecutionID,
		customCleanText(label.Name, 255), host.Hostname, host.HardwareSerial, host.UUID, customCleanText(escrow.Computer, 255))
	if err != nil {
		return ctxerr.Wrap(ctx, err, "insert stored recovery key")
	}
	customCoreLogInfo(ctx, "recovery key stored", "host_id", hostID, "recovery_key_id", escrow.KeyID, "execution_id", run.ExecutionID)

	if existing.ConfirmRunID != nil {
		if confirm, err := customScriptRunByID(ctx, *existing.ConfirmRunID); err != nil {
			return err
		} else if confirm != nil && confirm.FinishedAt == nil {
			return nil // the confirmation is already on its way
		}
	}
	enrollment := customEnrollmentFingerprint(host)
	if enrollment == "" {
		return nil // not enrolled with our agent: there is nothing to confirm to
	}
	contents, err := customRenderBitLockerConfirm(escrow.KeyID, enrollment)
	if err != nil {
		return refuse("confirm script could not be built", err)
	}
	confirm, err := customQueueScript(ctx, customScriptJob{
		Host: host, Script: customScriptBitLockerConfirm, Contents: contents, Source: customRunBySystem,
	})
	var cannot customScriptCannotRun
	switch {
	case errors.As(err, &cannot):
		// Stored, but not confirmed: the device sends the key again the next time its script runs.
		customCoreLogError(ctx, "recovery key stored but not confirmed to the device", err, "host_id", hostID)
		return nil
	case err != nil:
		return ctxerr.Wrap(ctx, err, "queue confirm script")
	}
	_, err = customCore.db.ExecContext(ctx,
		`UPDATE custom_recovery_key_store SET confirm_run_id = ? WHERE host_id = ? AND recovery_key_id = ?`, confirm.ID, hostID, escrow.KeyID)
	return ctxerr.Wrap(ctx, err, "record confirm script run")
}

// customRecoveryKeyConfirmed records that the device confirmed the key that this confirm
// run was for. Its other keys no longer open the disk, with one exception: a newer key
// that is still on its way to being confirmed (the device keeps that one, see
// bitlocker-confirm.ps1).
func customRecoveryKeyConfirmed(ctx context.Context, hostID uint, confirmRunID uint64) error {
	var confirmed struct {
		ID    uint64 `db:"id"`
		KeyID string `db:"recovery_key_id"`
	}
	err := sqlx.GetContext(ctx, customCore.db, &confirmed,
		`SELECT id, recovery_key_id FROM custom_recovery_key_store WHERE host_id = ? AND confirm_run_id = ?`, hostID, confirmRunID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return ctxerr.Wrap(ctx, err, "select confirmed recovery key")
	}
	err = common_mysql.WithTxx(ctx, customCore.db, func(tx sqlx.ExtContext) error {
		if _, err := tx.ExecContext(ctx,
			`UPDATE custom_recovery_key_store SET confirmed_at = NOW(6), superseded_at = NULL WHERE id = ?`, confirmed.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
UPDATE custom_recovery_key_store s
LEFT JOIN custom_script_runs r ON r.id = s.confirm_run_id
SET s.superseded_at = NOW(6)
WHERE s.host_id = ? AND s.id <> ? AND s.superseded_at IS NULL
  AND NOT (s.id > ? AND (s.confirm_run_id IS NULL OR r.finished_at IS NULL))`,
			hostID, confirmed.ID, confirmed.ID)
		return err
	}, customCore.logger)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "record confirmed recovery key")
	}
	customCoreLogInfo(ctx, "recovery key confirmed by the device", "host_id", hostID, "recovery_key_id", confirmed.KeyID)
	return nil
}

// customRecoveryKeysRefreshOwners keeps each key's copy of its device's names up to date
// while the device exists, so that a key can still be found once the device was deleted.
func customRecoveryKeysRefreshOwners(ctx context.Context) error {
	name, join := `COALESCE(NULLIF(h.computer_name, ''), h.hostname)`, ``
	if fleet.CustomHostNamesReady.Load() {
		name = `COALESCE(NULLIF(chn.name, ''), NULLIF(h.computer_name, ''), h.hostname)`
		join = ` LEFT JOIN custom_host_names chn ON chn.host_id = h.id`
	}
	_, err := customCore.db.ExecContext(ctx, `
UPDATE custom_recovery_key_store s JOIN hosts h ON h.id = s.host_id`+join+`
SET s.host_name = `+name+`, s.host_hostname = h.hostname, s.host_serial = h.hardware_serial, s.host_uuid = h.uuid
WHERE s.host_name <> `+name+` OR s.host_hostname <> h.hostname OR s.host_serial <> h.hardware_serial OR s.host_uuid <> h.uuid`)
	return ctxerr.Wrap(ctx, err, "refresh recovery key owners")
}

// customRecoveryKeysImport runs once: it copies the newest key of every device out of the
// script results Fleet already holds (from the first version, which kept keys only
// there), including devices that were deleted since. That version's script removed a
// device's older keys by itself, so the newest one counts as confirmed. Only keys this
// server can open are taken; without the escrow key the import waits for a start with it.
func customRecoveryKeysImport(ctx context.Context) error {
	if done, err := customSetting(ctx, customRecoveryKeysImported); err != nil || done != "" {
		return err
	}
	key := customRecoveryKeys.key
	if key == nil {
		return nil
	}
	var rows []struct {
		HostID      uint      `db:"host_id"`
		ExecutionID string    `db:"execution_id"`
		Output      string    `db:"output"`
		CreatedAt   time.Time `db:"created_at"`
		HostName    string    `db:"host_name"`
	}
	hostName, join := `''`, ``
	if fleet.CustomHostNamesReady.Load() {
		hostName, join = `COALESCE(chn.name, '')`, ` LEFT JOIN custom_host_names chn ON chn.host_id = hsr.host_id`
	}
	// host_script_results is Fleet's table; it is only read.
	err := sqlx.SelectContext(ctx, customCore.db, &rows, `
SELECT hsr.host_id, hsr.execution_id, hsr.output, hsr.created_at, `+hostName+` AS host_name
FROM host_script_results hsr`+join+`
WHERE hsr.exit_code IS NOT NULL AND hsr.canceled = 0 AND hsr.output LIKE ?
ORDER BY hsr.id DESC`, "%"+customEscrowMarker+"%")
	if err != nil {
		return ctxerr.Wrap(ctx, err, "select earlier escrow outputs")
	}
	imported := make(map[uint]struct{})
	for _, r := range rows {
		if _, done := imported[r.HostID]; done {
			continue
		}
		escrow := customParseEscrow(r.Output)
		if escrow == nil || len(escrow.cms) > customEscrowMaxCMSLen || !customBitLockerKeyIDRE.MatchString(escrow.KeyID) {
			continue
		}
		if _, err := key.open(escrow.KeyID, escrow.cms); err != nil {
			continue
		}
		imported[r.HostID] = struct{}{}
		_, err := customCore.db.ExecContext(ctx, `
INSERT IGNORE INTO custom_recovery_key_store
  (host_id, recovery_key_id, volume, cms, escrowed_at, execution_id, stored_at, confirmed_at, host_name, computer)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.HostID, escrow.KeyID, customCleanText(escrow.Volume, 32), escrow.cms,
			customCleanText(escrow.EscrowedAt, 32), r.ExecutionID, r.CreatedAt, r.CreatedAt,
			customCleanText(r.HostName, 255), customCleanText(escrow.Computer, 255))
		if err != nil {
			return ctxerr.Wrap(ctx, err, "import recovery key")
		}
	}
	if len(imported) > 0 {
		customCoreLogInfo(ctx, "recovery keys imported from earlier script results", "devices", len(imported))
	}
	return customSetSetting(ctx, customRecoveryKeysImported, time.Now().UTC().Format(time.RFC3339))
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints (registered by attachCustomRoutes in custom.go)
////////////////////////////////////////////////////////////////////////////////

func attachCustomRecoveryKeyRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/recovery_key", customGetRecoveryKeyStatusEndpoint, customRecoveryKeyRequest{})
	// POST: revealing records a view, and the response must never be cached.
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/recovery_key/reveal", customRevealRecoveryKeyEndpoint, customRecoveryKeyRequest{})
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/recovery_key/run", customRunRecoveryKeyScriptEndpoint, customRunRecoveryKeyScriptRequest{})
	ue.GET("/api/_version_/fleet/custom/recovery_keys/archive", customListRecoveryKeyArchiveEndpoint, customListRecoveryKeyArchiveRequest{})
	ue.POST("/api/_version_/fleet/custom/recovery_keys/archive/{id:[0-9]+}/reveal", customRevealArchivedRecoveryKeyEndpoint, customArchivedRecoveryKeyRequest{})
}

type customRecoveryKeyRequest struct {
	ID uint `url:"id"`
}

type customRunRecoveryKeyScriptRequest struct {
	ID uint `url:"id"`
	// Replace asks for a new key even though Fleet holds the current one (after a key was used).
	Replace bool `json:"replace"`
}

type customListRecoveryKeyArchiveRequest struct {
	Query string `query:"query,optional"`
}

type customArchivedRecoveryKeyRequest struct {
	ID uint64 `url:"id"`
}

// customRecoveryKeyInfo describes a stored key without its recovery password.
type customRecoveryKeyInfo struct {
	RecoveryKeyID string    `json:"recovery_key_id"`
	Volume        string    `json:"volume,omitempty"`
	StoredAt      time.Time `json:"stored_at"`
	// Confirmed is false while the device has not yet answered that it keeps this key.
	Confirmed bool `json:"confirmed"`
}

// customRecoveryKeyStatusResponse never contains a recovery password.
type customRecoveryKeyStatusResponse struct {
	HostID uint `json:"host_id"`
	// Configured is false when the server has no escrow key and so cannot store or show keys.
	Configured bool `json:"configured"`
	// Keys are the keys that may open the disk now; empty when Fleet holds none.
	Keys []customRecoveryKeyInfo `json:"keys"`
	// Busy is true while one of our BitLocker scripts is on its way to the device or running.
	Busy         bool       `json:"busy"`
	LastViewedAt *time.Time `json:"last_viewed_at,omitempty"`
	LastViewedBy string     `json:"last_viewed_by,omitempty"`
	Err          error      `json:"error,omitempty"`
}

func (r customRecoveryKeyStatusResponse) Error() error { return r.Err }

type customRevealedKey struct {
	customRecoveryKeyInfo
	RecoveryPassword string `json:"recovery_password"`
}

type customRevealRecoveryKeyResponse struct {
	HostID uint                `json:"host_id"`
	Keys   []customRevealedKey `json:"keys"`
	Err    error               `json:"error,omitempty"`
}

func (r customRevealRecoveryKeyResponse) Error() error { return r.Err }

type customRunRecoveryKeyScriptResponse struct {
	ExecutionID string `json:"execution_id,omitempty"`
	Err         error  `json:"error,omitempty"`
}

func (r customRunRecoveryKeyScriptResponse) Error() error { return r.Err }

// customArchivedKey is a key of a device that no longer exists in Fleet.
type customArchivedKey struct {
	ID            uint64     `json:"id" db:"id"`
	HostID        uint       `json:"host_id" db:"host_id"`
	HostName      string     `json:"host_name" db:"host_name"`
	Hostname      string     `json:"hostname" db:"host_hostname"`
	Computer      string     `json:"computer" db:"computer"`
	Serial        string     `json:"hardware_serial" db:"host_serial"`
	RecoveryKeyID string     `json:"recovery_key_id" db:"recovery_key_id"`
	Volume        string     `json:"volume" db:"volume"`
	StoredAt      time.Time  `json:"stored_at" db:"stored_at"`
	Confirmed     bool       `json:"confirmed" db:"confirmed"`
	LastViewedAt  *time.Time `json:"last_viewed_at,omitempty" db:"last_viewed_at"`
}

type customListRecoveryKeyArchiveResponse struct {
	Keys []customArchivedKey `json:"keys"`
	Err  error               `json:"error,omitempty"`
}

func (r customListRecoveryKeyArchiveResponse) Error() error { return r.Err }

// customRecoveryKeyNotFound is returned when there is no key to show (HTTP 404).
type customRecoveryKeyNotFound struct{}

func (customRecoveryKeyNotFound) Error() string {
	return "Fleet holds no recovery key for this device."
}
func (customRecoveryKeyNotFound) IsNotFound() bool    { return true }
func (customRecoveryKeyNotFound) IsClientError() bool { return true }

var errCustomNoEscrowKey = &fleet.BadRequestError{
	Message: "This Fleet server has no escrow key configured, so it cannot show recovery keys.",
}

func customGetRecoveryKeyStatusEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customRecoveryKeyRequest)
	host, err := customRecoveryKeysAuthorizeHost(ctx, req.ID, fleet.ActionRead)
	if err != nil {
		return customRecoveryKeyStatusResponse{Err: err}, nil
	}
	keys, err := customRecoveryKeysOfHost(ctx, host.ID)
	if err != nil {
		return customRecoveryKeyStatusResponse{Err: err}, nil
	}
	resp := customRecoveryKeyStatusResponse{HostID: host.ID, Configured: customRecoveryKeys.key != nil, Keys: []customRecoveryKeyInfo{}}
	for _, k := range keys {
		resp.Keys = append(resp.Keys, k.info())
	}
	if busy, err := customBitLockerScriptPending(ctx, host.ID); err == nil {
		resp.Busy = busy
	}
	// Best effort: a problem with the view log must not hide the key's status.
	var view struct {
		UserEmail string    `db:"user_email"`
		ViewedAt  time.Time `db:"viewed_at"`
	}
	err = sqlx.GetContext(ctx, customCore.db, &view,
		`SELECT user_email, viewed_at FROM custom_recovery_key_views WHERE host_id = ? ORDER BY id DESC LIMIT 1`, host.ID)
	if err == nil {
		resp.LastViewedAt, resp.LastViewedBy = &view.ViewedAt, view.UserEmail
	}
	return resp, nil
}

func (k customStoredKey) info() customRecoveryKeyInfo {
	return customRecoveryKeyInfo{RecoveryKeyID: k.KeyID, Volume: k.Volume, StoredAt: k.StoredAt, Confirmed: k.ConfirmedAt != nil}
}

// customBitLockerScriptPending reports whether one of the two BitLocker scripts is queued
// or running on the host.
func customBitLockerScriptPending(ctx context.Context, hostID uint) (bool, error) {
	var pending bool
	err := sqlx.GetContext(ctx, customCore.db, &pending, `
SELECT EXISTS (SELECT 1 FROM custom_script_runs WHERE host_id = ? AND script IN (?, ?) AND finished_at IS NULL)`,
		hostID, customScriptBitLocker, customScriptBitLockerConfirm)
	return pending, ctxerr.Wrap(ctx, err, "select pending BitLocker script")
}

func customRevealRecoveryKeyEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customRecoveryKeyRequest)
	// Whoever may change the host AND may run scripts on it (which already gives access to
	// the key): admins and maintainers. Both checks, so that no role with only one of the
	// two rights ever gets to a key.
	host, err := customRecoveryKeysAuthorizeHost(ctx, req.ID, fleet.ActionWrite)
	if err != nil {
		return customRevealRecoveryKeyResponse{Err: err}, nil
	}
	if err := customCore.authz.Authorize(ctx, &fleet.HostScriptResult{TeamID: host.TeamID}, fleet.ActionWrite); err != nil {
		return customRevealRecoveryKeyResponse{Err: err}, nil
	}
	vc, ok := viewer.FromContext(ctx)
	if !ok || vc.User == nil {
		return customRevealRecoveryKeyResponse{Err: fleet.ErrNoContext}, nil
	}
	keys, err := customRecoveryKeysOfHost(ctx, host.ID)
	if err != nil {
		return customRevealRecoveryKeyResponse{Err: err}, nil
	}
	label, _ := customHostLabelOf(ctx, host.ID)
	revealed, err := customRevealKeys(ctx, vc.User, keys, label.Name, "")
	if err != nil {
		return customRevealRecoveryKeyResponse{Err: err}, nil
	}
	customLogHost(ctx, svc, customLogRecoveryKeyShown, host, nil)
	return customRevealRecoveryKeyResponse{HostID: host.ID, Keys: revealed}, nil
}

// customRevealKeys opens the keys, records the view of each, and only then returns them.
func customRevealKeys(ctx context.Context, user *fleet.User, keys []customStoredKey, hostName, note string) ([]customRevealedKey, error) {
	key := customRecoveryKeys.key
	if key == nil {
		return nil, errCustomNoEscrowKey
	}
	if len(keys) == 0 {
		return nil, customRecoveryKeyNotFound{}
	}
	revealed := make([]customRevealedKey, 0, len(keys))
	for _, k := range keys {
		secret, err := key.open(k.KeyID, k.CMS)
		if err != nil {
			customCoreLogError(ctx, "open stored recovery key", err, "host_id", k.HostID, "recovery_key_id", k.KeyID)
			continue
		}
		revealed = append(revealed, customRevealedKey{customRecoveryKeyInfo: k.info(), RecoveryPassword: secret.RecoveryPassword})
	}
	if len(revealed) == 0 {
		return nil, &fleet.BadRequestError{
			Message: "The stored recovery key could not be opened with this server's escrow key.",
		}
	}
	// Record the view before returning the key; no record, no key.
	hostID, ids := keys[0].HostID, make([]string, 0, len(revealed))
	for _, k := range revealed {
		_, err := customCore.db.ExecContext(ctx,
			`INSERT INTO custom_recovery_key_views (host_id, recovery_key_id, user_id, user_email) VALUES (?, ?, ?, ?)`,
			hostID, k.RecoveryKeyID, user.ID, user.Email)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "record recovery key view")
		}
		ids = append(ids, k.RecoveryKeyID)
	}
	customCoreLogInfo(ctx, "recovery key revealed", "host_id", hostID, "recovery_key_ids", strings.Join(ids, ","),
		"user_id", user.ID, "user_email", user.Email, "note", note)
	detail := "Key ID " + strings.Join(ids, ", ")
	if note != "" {
		detail += " · " + note
	}
	if _, err := customNotify(ctx, customNotification{
		Type: customNotifyKeyShown, HostID: hostID, HostName: hostName, Actor: user.Email, Detail: detail,
	}, ""); err != nil {
		customCoreLogError(ctx, "notify about shown recovery key", err)
	}
	return revealed, nil
}

// customRunRecoveryKeyScriptEndpoint runs the built-in BitLocker script on a host: to
// store its key ("Turn on BitLocker and store the key"), or to replace the key Fleet
// holds with a new one ("Replace key").
func customRunRecoveryKeyScriptEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customRunRecoveryKeyScriptRequest)
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customRunRecoveryKeyScriptResponse{Err: err}, nil
	}
	// The full host: running a script needs its agent details.
	host, err := customCore.ds.Host(ctx, req.ID)
	if err != nil {
		return customRunRecoveryKeyScriptResponse{Err: ctxerr.Wrap(ctx, err, "get host")}, nil
	}
	// The permission Fleet asks for to run a script on this host.
	if err := customCore.authz.Authorize(ctx, &fleet.HostScriptResult{TeamID: host.TeamID}, fleet.ActionWrite); err != nil {
		return customRunRecoveryKeyScriptResponse{Err: err}, nil
	}
	vc, ok := viewer.FromContext(ctx)
	if !ok || vc.User == nil {
		return customRunRecoveryKeyScriptResponse{Err: fleet.ErrNoContext}, nil
	}
	if host.Platform != "windows" {
		return customRunRecoveryKeyScriptResponse{Err: fleet.NewInvalidArgumentError("id", "BitLocker is only for Windows devices")}, nil
	}
	// Not while the device is being locked, or is locked: its key is what opens it, and
	// is replaced by itself once it is unlocked (custom_lock.go).
	if locked, err := customLockLive(ctx, host.ID); err != nil {
		return customRunRecoveryKeyScriptResponse{Err: err}, nil
	} else if locked {
		return customRunRecoveryKeyScriptResponse{Err: &fleet.ConflictError{Message: customLockedKeyMessage}}, nil
	}
	// One at a time: two key changes under way at once would trip over each other.
	if busy, err := customBitLockerScriptPending(ctx, host.ID); err != nil {
		return customRunRecoveryKeyScriptResponse{Err: err}, nil
	} else if busy {
		return customRunRecoveryKeyScriptResponse{Err: &fleet.ConflictError{
			Message: "The BitLocker script is already on its way to this device. Wait for it to finish.",
		}}, nil
	}
	job, err := customBitLockerEscrowJob(host, req.Replace)
	if err != nil {
		return customRunRecoveryKeyScriptResponse{Err: customScriptUserError(err)}, nil
	}
	job.Source, job.User = customRunByUser, vc.User
	run, locked, err := customQueueBitLockerUnlessLocked(ctx, job)
	if err != nil {
		return customRunRecoveryKeyScriptResponse{Err: customScriptUserError(err)}, nil
	}
	if locked {
		return customRunRecoveryKeyScriptResponse{Err: &fleet.ConflictError{Message: customLockedKeyMessage}}, nil
	}
	customLogHost(ctx, svc, customLogRecoveryKeyScript, host, customLogDetails{"replace": req.Replace})
	return customRunRecoveryKeyScriptResponse{ExecutionID: run.ExecutionID}, nil
}

// customRecoveryKeysAuthorizeHost follows Fleet's double-authorize pattern, like customAuthorizeHost.
func customRecoveryKeysAuthorizeHost(ctx context.Context, hostID uint, action string) (*fleet.Host, error) {
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return nil, err
	}
	host, err := customCore.ds.HostLite(ctx, hostID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get host")
	}
	if err := customCore.authz.Authorize(ctx, host, action); err != nil {
		return nil, err
	}
	return host, nil
}

////////////////////////////////////////////////////////////////////////////////
// The archive: keys of devices that were deleted from Fleet. Admins only.
////////////////////////////////////////////////////////////////////////////////

// customArchiveAdmin lets only global admins through. The keys here belong to no device
// that Fleet's own permissions could be checked against.
func customArchiveAdmin(ctx context.Context) (*fleet.User, error) {
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return nil, err
	}
	vc, ok := viewer.FromContext(ctx)
	if !ok || vc.User == nil {
		return nil, fleet.ErrNoContext
	}
	if vc.User.GlobalRole == nil || *vc.User.GlobalRole != fleet.RoleAdmin {
		return nil, fleet.NewPermissionError("Only admins can open the recovery key archive.")
	}
	return vc.User, nil
}

func customListRecoveryKeyArchiveEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customListRecoveryKeyArchiveRequest)
	if _, err := customArchiveAdmin(ctx); err != nil {
		return customListRecoveryKeyArchiveResponse{Err: err}, nil
	}
	search := strings.TrimSpace(req.Query)
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(search) + "%"
	keys := []customArchivedKey{}
	err := sqlx.SelectContext(ctx, customCore.db, &keys, `
SELECT s.id, s.host_id, s.host_name, s.host_hostname, s.computer, s.host_serial, s.recovery_key_id, s.volume, s.stored_at,
  (s.confirmed_at IS NOT NULL) AS confirmed,
  (SELECT MAX(v.viewed_at) FROM custom_recovery_key_views v WHERE v.host_id = s.host_id AND v.recovery_key_id = s.recovery_key_id) AS last_viewed_at
FROM custom_recovery_key_store s
WHERE s.superseded_at IS NULL AND NOT EXISTS (SELECT 1 FROM hosts h WHERE h.id = s.host_id)
  AND (? = '' OR s.host_serial LIKE ? OR s.host_name LIKE ? OR s.host_hostname LIKE ? OR s.computer LIKE ?
       OR s.recovery_key_id LIKE ? OR s.host_uuid LIKE ?)
ORDER BY s.id DESC LIMIT ?`, search, like, like, like, like, like, like, customArchiveListMax)
	if err != nil {
		return customListRecoveryKeyArchiveResponse{Err: ctxerr.Wrap(ctx, err, "select archived recovery keys")}, nil
	}
	return customListRecoveryKeyArchiveResponse{Keys: keys}, nil
}

func customRevealArchivedRecoveryKeyEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customArchivedRecoveryKeyRequest)
	user, err := customArchiveAdmin(ctx)
	if err != nil {
		return customRevealRecoveryKeyResponse{Err: err}, nil
	}
	var keys []customStoredKey
	// Only a key whose device is gone: a device that exists has its own card and permissions.
	err = sqlx.SelectContext(ctx, customCore.db, &keys, `
SELECT `+customStoredKeyColumns+` FROM custom_recovery_key_store s
WHERE s.id = ? AND s.superseded_at IS NULL AND NOT EXISTS (SELECT 1 FROM hosts h WHERE h.id = s.host_id)`, req.ID)
	if err != nil {
		return customRevealRecoveryKeyResponse{Err: ctxerr.Wrap(ctx, err, "select archived recovery key")}, nil
	}
	if len(keys) == 0 {
		return customRevealRecoveryKeyResponse{Err: customRecoveryKeyNotFound{}}, nil
	}
	name := keys[0].HostName
	if name == "" {
		name = keys[0].Computer
	}
	revealed, err := customRevealKeys(ctx, user, keys, name, "from the archive of deleted devices")
	if err != nil {
		return customRevealRecoveryKeyResponse{Err: err}, nil
	}
	customLog(ctx, svc, customLogArchivedKeyShown, customLogDetails{"host_id": keys[0].HostID, "host_display_name": name})
	return customRevealRecoveryKeyResponse{HostID: keys[0].HostID, Keys: revealed}, nil
}
