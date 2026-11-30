package service

// CUSTOM: recoverykeys. Shows a host's escrowed BitLocker recovery key in Fleet's UI.
//
// The key is escrowed by custom/bitlocker/bitlocker-escrow.ps1, whose output Fleet stores
// as ciphertext. To reveal it with one click, the server holds the escrow private key
// (a .pfx file and its passphrase, given through environment variables). That is a
// deliberate change from "the private key is never on the Fleet server": whoever controls
// the server can read every recovery key. Every reveal is recorded in
// custom_recovery_key_views, and a reveal that cannot be recorded is refused.
//
// A device that is deleted from Fleet and enrolls again gets a new host record with a new
// ID, and this feature deliberately does not look for a key under the old record: the only
// way to tell "the same computer" is the hardware UUID or serial the device itself reports,
// so a fake device could claim a deleted (say, stolen) laptop's identity and be offered its
// key. A returning device has to run the escrow script again.

import (
	"context"
	"crypto"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fleetdm/fleet/v4/server/authz"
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

	// customEscrowMarker is the first line bitlocker-escrow.ps1 prints before an escrowed key.
	customEscrowMarker = "FLEET-BITLOCKER-ESCROW v1"
	// customEscrowOutputsToCheck bounds how many of a host's script outputs are parsed.
	customEscrowOutputsToCheck = 20
)

var (
	customEscrowBlockRE     = regexp.MustCompile(`(?s)` + regexp.QuoteMeta(customEscrowMarker) + `.*?-----END CMS-----`)
	customEscrowCMSRE       = regexp.MustCompile(`(?s)-----BEGIN CMS-----(.*?)-----END CMS-----`)
	customEscrowKeyIDRE     = regexp.MustCompile(`(?m)^recovery_key_id: (\S+)`)
	customEscrowVolumeRE    = regexp.MustCompile(`(?m)^volume: (\S+)`)
	customEscrowCreatedAtRE = regexp.MustCompile(`(?m)^created_at: (\S+)`)
)

// customEscrowOutput is one stored script output that contains the escrow marker.
type customEscrowOutput struct {
	ExecutionID string `db:"execution_id"`
	Output      string `db:"output"`
}

// customRecoveryKeyView is one recorded reveal of a recovery key.
type customRecoveryKeyView struct {
	UserEmail string    `db:"user_email"`
	ViewedAt  time.Time `db:"viewed_at"`
}

// customRecoveryKeyStore is the storage behind the feature; tests swap in a fake.
type customRecoveryKeyStore interface {
	ensureTable(ctx context.Context) error
	// escrowOutputs returns a host's script outputs that contain the escrow marker, newest first.
	escrowOutputs(ctx context.Context, hostID uint, limit int) ([]customEscrowOutput, error)
	logView(ctx context.Context, hostID uint, keyID string, userID uint, userEmail string) error
	// lastView returns the most recent reveal of that key, or nil if it was never revealed.
	lastView(ctx context.Context, hostID uint, keyID string) (*customRecoveryKeyView, error)
}

// customEscrowKey is the escrow key pair, able to open escrowed keys.
type customEscrowKey struct {
	cert *x509.Certificate
	key  crypto.PrivateKey
}

// customRecoveryKeys holds the feature's dependencies, captured at startup like
// customHostNames. key is nil when the server was not given the escrow key pair.
var customRecoveryKeys struct {
	store  customRecoveryKeyStore
	ds     fleet.Datastore
	authz  *authz.Authorizer
	logger *slog.Logger
	key    *customEscrowKey
}

// customRecoveryKeyViewsReady is set once the view log table is known to exist.
var customRecoveryKeyViewsReady atomic.Bool

// InitCustomRecoveryKeys is called once at startup by InitCustom.
func InitCustomRecoveryKeys(ctx context.Context, ds fleet.Datastore, dbConns *common_mysql.DBConnections, logger *slog.Logger) {
	authorizer, err := authz.NewAuthorizer()
	if err != nil {
		logger.ErrorContext(ctx, "custom recovery keys: create authorizer, feature disabled", "err", err)
		return
	}
	store := &customRecoveryKeyDB{db: dbConns.Primary}
	customRecoveryKeys.store = store
	customRecoveryKeys.ds = ds
	customRecoveryKeys.authz = authorizer
	customRecoveryKeys.logger = logger

	if err := store.ensureTable(ctx); err != nil {
		// Retried on the next reveal; until it exists no key can be revealed.
		logger.ErrorContext(ctx, "custom recovery keys: create table", "err", err)
	} else {
		customRecoveryKeyViewsReady.Store(true)
	}

	path := os.Getenv(customEscrowPFXFileEnv)
	if path == "" {
		logger.InfoContext(ctx, "custom recovery keys: "+customEscrowPFXFileEnv+" not set, recovery keys cannot be shown")
		return
	}
	key, err := customLoadEscrowKey(path, os.Getenv(customEscrowPFXPassphraseEnv))
	if err != nil {
		logger.ErrorContext(ctx, "custom recovery keys: load escrow key, recovery keys cannot be shown", "err", err)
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
// Escrow format (written by bitlocker-escrow.ps1, also read by fleet-bitlocker-recovery)
////////////////////////////////////////////////////////////////////////////////

// customEscrow is an escrowed key as stored by Fleet: clear-text header plus ciphertext.
type customEscrow struct {
	ExecutionID string

	KeyID      string
	Volume     string
	EscrowedAt string
	cms        []byte // DER-encoded CMS EnvelopedData
}

// customEscrowSecret is the decrypted content of an escrowed key.
type customEscrowSecret struct {
	Computer         string `json:"computer"`
	Volume           string `json:"volume"`
	RecoveryKeyID    string `json:"recovery_key_id"`
	RecoveryPassword string `json:"recovery_password"`
	CreatedAt        string `json:"created_at"`
}

// customParseEscrow extracts the escrowed key from a script output, or returns nil if the
// output holds none (for example a run that failed before escrowing).
func customParseEscrow(out customEscrowOutput) *customEscrow {
	block := customEscrowBlockRE.FindString(out.Output)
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
	e := &customEscrow{ExecutionID: out.ExecutionID, KeyID: keyID[1], cms: der}
	if m := customEscrowVolumeRE.FindStringSubmatch(block); m != nil {
		e.Volume = m[1]
	}
	if m := customEscrowCreatedAtRE.FindStringSubmatch(block); m != nil {
		e.EscrowedAt = m[1]
	}
	return e
}

// customFindEscrow returns the host's newest escrowed key, or nil if it has none. A newer
// run without a key in its output is skipped: the script removes old recovery passwords
// only after printing the new one, so the previous key is then still the valid one.

func customFindEscrow(ctx context.Context, store customRecoveryKeyStore, hostID uint) (*customEscrow, error) {
	outputs, err := store.escrowOutputs(ctx, hostID, customEscrowOutputsToCheck)
	if err != nil {
		return nil, err
	}
	for _, out := range outputs {
		if e := customParseEscrow(out); e != nil {
			return e, nil
		}
	}
	return nil, nil
}

func (k *customEscrowKey) open(e *customEscrow) (*customEscrowSecret, error) {
	p7, err := pkcs7.Parse(e.cms)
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
	if secret.RecoveryKeyID != e.KeyID {
		return nil, errors.New("recovery key ID in the encrypted content does not match the script output")
	}
	if secret.RecoveryPassword == "" {
		return nil, errors.New("escrowed content has no recovery password")
	}
	return &secret, nil
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints (registered by attachCustomRoutes in custom.go)
////////////////////////////////////////////////////////////////////////////////

func attachCustomRecoveryKeyRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/recovery_key", customGetRecoveryKeyStatusEndpoint, customRecoveryKeyRequest{})
	// POST: revealing records a view, and the response must never be cached.
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/recovery_key/reveal", customRevealRecoveryKeyEndpoint, customRecoveryKeyRequest{})
}

type customRecoveryKeyRequest struct {
	ID uint `url:"id"`
}

// customRecoveryKeyStatusResponse never contains the recovery password.
type customRecoveryKeyStatusResponse struct {
	HostID uint `json:"host_id"`
	// Configured is false when the server has no escrow key and so cannot reveal keys.
	Configured bool `json:"configured"`
	// Available is false when no key has been escrowed for the host.
	Available     bool       `json:"available"`
	RecoveryKeyID string     `json:"recovery_key_id,omitempty"`
	Volume        string     `json:"volume,omitempty"`
	EscrowedAt    string     `json:"escrowed_at,omitempty"`
	LastViewedAt  *time.Time `json:"last_viewed_at,omitempty"`
	LastViewedBy  string     `json:"last_viewed_by,omitempty"`
	Err           error      `json:"error,omitempty"`
}

func (r customRecoveryKeyStatusResponse) Error() error { return r.Err }

type customRevealRecoveryKeyResponse struct {
	HostID           uint   `json:"host_id"`
	RecoveryKeyID    string `json:"recovery_key_id"`
	RecoveryPassword string `json:"recovery_password"`
	Volume           string `json:"volume"`
	EscrowedAt       string `json:"escrowed_at"`
	Err              error  `json:"error,omitempty"`
}

func (r customRevealRecoveryKeyResponse) Error() error { return r.Err }

// customRecoveryKeyNotFound is returned when a host has no escrowed key (HTTP 404).
type customRecoveryKeyNotFound struct{}

func (customRecoveryKeyNotFound) Error() string {
	return "No recovery key has been escrowed for this host."
}
func (customRecoveryKeyNotFound) IsNotFound() bool    { return true }
func (customRecoveryKeyNotFound) IsClientError() bool { return true }

func customGetRecoveryKeyStatusEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customRecoveryKeyRequest)
	host, err := customRecoveryKeysAuthorizeHost(ctx, req.ID, fleet.ActionRead)
	if err != nil {
		return customRecoveryKeyStatusResponse{Err: err}, nil
	}
	store := customRecoveryKeys.store
	resp := customRecoveryKeyStatusResponse{HostID: host.ID, Configured: customRecoveryKeys.key != nil}
	escrow, err := customFindEscrow(ctx, store, host.ID)
	if err != nil {
		return customRecoveryKeyStatusResponse{Err: ctxerr.Wrap(ctx, err, "find escrowed recovery key")}, nil
	}
	if escrow == nil {
		return resp, nil
	}
	resp.Available = true
	resp.RecoveryKeyID = escrow.KeyID
	resp.Volume = escrow.Volume
	resp.EscrowedAt = escrow.EscrowedAt

	// Best effort: the view log may not exist yet, which must not hide the key's status.
	if view, err := store.lastView(ctx, host.ID, escrow.KeyID); err == nil && view != nil {
		resp.LastViewedAt = &view.ViewedAt
		resp.LastViewedBy = view.UserEmail
	}
	return resp, nil
}

func customRevealRecoveryKeyEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customRecoveryKeyRequest)
	// Same permission as running a script on the host, which already gives access to the key.
	host, err := customRecoveryKeysAuthorizeHost(ctx, req.ID, fleet.ActionWrite)
	if err != nil {
		return customRevealRecoveryKeyResponse{Err: err}, nil
	}
	vc, ok := viewer.FromContext(ctx)
	if !ok || vc.User == nil {
		return customRevealRecoveryKeyResponse{Err: fleet.ErrNoContext}, nil
	}
	key, store := customRecoveryKeys.key, customRecoveryKeys.store
	if key == nil {
		return customRevealRecoveryKeyResponse{Err: &fleet.BadRequestError{
			Message: "This Fleet server has no escrow key configured, so it cannot show recovery keys.",
		}}, nil
	}
	escrow, err := customFindEscrow(ctx, store, host.ID)
	if err != nil {
		return customRevealRecoveryKeyResponse{Err: ctxerr.Wrap(ctx, err, "find escrowed recovery key")}, nil
	}
	if escrow == nil {
		return customRevealRecoveryKeyResponse{Err: customRecoveryKeyNotFound{}}, nil
	}
	secret, err := key.open(escrow)
	if err != nil {
		customRecoveryKeys.logger.ErrorContext(ctx, "custom recovery keys: open escrowed key", "host_id", host.ID, "execution_id", escrow.ExecutionID, "err", err)
		return customRevealRecoveryKeyResponse{Err: &fleet.BadRequestError{
			Message: "The escrowed recovery key could not be decrypted with this server's escrow key. Run bitlocker-escrow.ps1 on the host again.",
		}}, nil
	}

	// Record the view before returning the key; no record, no key.
	if !customRecoveryKeyViewsReady.Load() {
		if err := store.ensureTable(ctx); err != nil {
			return customRevealRecoveryKeyResponse{Err: ctxerr.Wrap(ctx, err, "create recovery key view log")}, nil
		}
		customRecoveryKeyViewsReady.Store(true)
	}
	if err := store.logView(ctx, host.ID, escrow.KeyID, vc.User.ID, vc.User.Email); err != nil {
		return customRevealRecoveryKeyResponse{Err: ctxerr.Wrap(ctx, err, "record recovery key view")}, nil
	}
	customRecoveryKeys.logger.InfoContext(ctx, "custom recovery keys: recovery key revealed",
		"host_id", host.ID, "recovery_key_id", escrow.KeyID, "user_id", vc.User.ID, "user_email", vc.User.Email)

	return customRevealRecoveryKeyResponse{
		HostID:           host.ID,
		RecoveryKeyID:    escrow.KeyID,
		RecoveryPassword: secret.RecoveryPassword,
		Volume:           escrow.Volume,
		EscrowedAt:       escrow.EscrowedAt,
	}, nil
}

// customRecoveryKeysAuthorizeHost follows Fleet's double-authorize pattern, like customAuthorizeHost.
func customRecoveryKeysAuthorizeHost(ctx context.Context, hostID uint, action string) (*fleet.Host, error) {
	az := customRecoveryKeys.authz
	if az == nil || customRecoveryKeys.ds == nil || customRecoveryKeys.store == nil {
		return nil, ctxerr.New(ctx, "custom recovery keys feature is not initialized")
	}
	if err := az.Authorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return nil, err
	}
	host, err := customRecoveryKeys.ds.HostLite(ctx, hostID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get host")
	}
	if err := az.Authorize(ctx, host, action); err != nil {
		return nil, err
	}
	return host, nil
}

////////////////////////////////////////////////////////////////////////////////
// MySQL store. The view log is our own table; script outputs are read from Fleet's
// host_script_results (read-only).
////////////////////////////////////////////////////////////////////////////////

type customRecoveryKeyDB struct {
	db *sqlx.DB
}

func (s *customRecoveryKeyDB) ensureTable(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS custom_recovery_key_views (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  host_id         INT UNSIGNED NOT NULL,
  recovery_key_id VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  user_id         INT UNSIGNED NOT NULL,
  user_email      VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  viewed_at       TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  KEY idx_custom_recovery_key_views_host (host_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`)
	return ctxerr.Wrap(ctx, err, "create custom_recovery_key_views table")
}

func (s *customRecoveryKeyDB) escrowOutputs(ctx context.Context, hostID uint, limit int) ([]customEscrowOutput, error) {
	var outputs []customEscrowOutput
	// Matched by the marker rather than the script's name, so the key is still found
	// after the saved script was renamed or deleted in Fleet. Only this host record's own
	// outputs: see the note on returning devices at the top of the file.
	err := sqlx.SelectContext(ctx, s.db, &outputs, `
SELECT execution_id, output
FROM host_script_results
WHERE host_id = ? AND exit_code IS NOT NULL AND canceled = 0 AND output LIKE ?
ORDER BY id DESC
LIMIT ?`, hostID, "%"+customEscrowMarker+"%", limit)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select escrow script outputs")
	}
	return outputs, nil
}

func (s *customRecoveryKeyDB) logView(ctx context.Context, hostID uint, keyID string, userID uint, userEmail string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO custom_recovery_key_views (host_id, recovery_key_id, user_id, user_email) VALUES (?, ?, ?, ?)`,
		hostID, keyID, userID, userEmail)
	return ctxerr.Wrap(ctx, err, "insert recovery key view")
}

func (s *customRecoveryKeyDB) lastView(ctx context.Context, hostID uint, keyID string) (*customRecoveryKeyView, error) {
	var view customRecoveryKeyView
	err := sqlx.GetContext(ctx, s.db, &view, `
SELECT user_email, viewed_at
FROM custom_recovery_key_views
WHERE host_id = ? AND recovery_key_id = ?
ORDER BY id DESC
LIMIT 1`, hostID, keyID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select last recovery key view")
	}
	return &view, nil
}
