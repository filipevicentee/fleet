package service

// CUSTOM: recoverykeys. Unit tests for showing escrowed recovery keys in the UI.
// These tests swap package-level state, so they must not call t.Parallel().

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/config"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/mock"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/gorilla/mux"
	"github.com/smallstep/pkcs7"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/throttled/throttled/v2/store/memstore"
)

const (
	customTestFixtureDir        = "testdata/custom_recovery_keys"
	customTestFixturePassphrase = "fixture-passphrase"
	customTestFixtureKeyID      = "{AAAAAAAA-1111-2222-3333-444444444444}"
	customTestRecoveryPassword  = "111111-222222-333333-444444-555555-666666-777777-888888"
)

type fakeCustomRecoveryKeyView struct {
	hostID uint
	keyID  string
	userID uint
	email  string
}

type fakeCustomRecoveryKeyStore struct {
	outputs map[uint][]customEscrowOutput // newest first
	views   []fakeCustomRecoveryKeyView
	logErr  error
}

func (f *fakeCustomRecoveryKeyStore) ensureTable(context.Context) error { return nil }

func (f *fakeCustomRecoveryKeyStore) escrowOutputs(_ context.Context, hostID uint, limit int) ([]customEscrowOutput, error) {
	out := f.outputs[hostID]
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeCustomRecoveryKeyStore) logView(_ context.Context, hostID uint, keyID string, userID uint, email string) error {
	if f.logErr != nil {
		return f.logErr
	}
	f.views = append(f.views, fakeCustomRecoveryKeyView{hostID, keyID, userID, email})
	return nil
}

func (f *fakeCustomRecoveryKeyStore) lastView(_ context.Context, hostID uint, keyID string) (*customRecoveryKeyView, error) {
	for i := len(f.views) - 1; i >= 0; i-- {
		if f.views[i].hostID == hostID && f.views[i].keyID == keyID {
			return &customRecoveryKeyView{UserEmail: f.views[i].email, ViewedAt: time.Now()}, nil
		}
	}
	return nil, nil
}

// newCustomTestEscrowKey makes a throwaway escrow key pair.
func newCustomTestEscrowKey(t *testing.T) *customEscrowKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "test escrow"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &customEscrowKey{cert: cert, key: key}
}

// customTestEscrowOutput builds script output like bitlocker-escrow.ps1 prints, with the
// secret encrypted to k. headerKeyID lets a test make the clear-text ID disagree.
func customTestEscrowOutput(t *testing.T, k *customEscrowKey, keyID, headerKeyID, password string) string {
	t.Helper()
	payload, err := json.Marshal(customEscrowSecret{
		Computer: "DESKTOP-TEST", Volume: "C:", RecoveryKeyID: keyID, RecoveryPassword: password, CreatedAt: "2026-11-23T12:00:00Z",
	})
	require.NoError(t, err)
	der, err := pkcs7.Encrypt(payload, []*x509.Certificate{k.cert})
	require.NoError(t, err)
	b64 := base64.StdEncoding.EncodeToString(der)
	var lines []string
	for len(b64) > 64 {
		lines, b64 = append(lines, b64[:64]), b64[64:]
	}
	lines = append(lines, b64)
	return "FLEET-BITLOCKER-ESCROW v1\r\ncomputer: DESKTOP-TEST\r\nvolume: C:\r\nrecovery_key_id: " + headerKeyID +
		"\r\ncreated_at: 2026-11-23T12:00:00Z\r\n-----BEGIN CMS-----\n" + strings.Join(lines, "\n") +
		"\n-----END CMS-----\r\nstatus: volume=FullyEncrypted protection=On\r\n"
}

func setupCustomRecoveryKeysForTest(t *testing.T, key *customEscrowKey) (*fakeCustomRecoveryKeyStore, *mock.Store) {
	t.Helper()
	az, err := authz.NewAuthorizer()
	require.NoError(t, err)
	ds := new(mock.Store)
	ds.HostLiteFunc = func(ctx context.Context, id uint) (*fleet.Host, error) {
		if id == 1 || id == 2 {
			return &fleet.Host{ID: id, Hostname: "DESKTOP-TEST", Platform: "windows"}, nil
		}
		return nil, newNotFoundError()
	}
	store := &fakeCustomRecoveryKeyStore{outputs: map[uint][]customEscrowOutput{}}
	old, oldReady := customRecoveryKeys, customRecoveryKeyViewsReady.Load()
	customRecoveryKeys.store = store
	customRecoveryKeys.ds = ds
	customRecoveryKeys.authz = az
	customRecoveryKeys.logger = slog.New(slog.DiscardHandler)
	customRecoveryKeys.key = key
	customRecoveryKeyViewsReady.Store(true)
	t.Cleanup(func() {
		customRecoveryKeys = old
		customRecoveryKeyViewsReady.Store(oldReady)
	})
	return store, ds
}

// The Go code must read what the real tools write: an OpenSSL-made .pfx and a CMS block
// produced by bitlocker-escrow.ps1's own function on Windows PowerShell 5.1.
func TestCustomRecoveryKeysRealFormats(t *testing.T) {
	key, err := customLoadEscrowKey(filepath.Join(customTestFixtureDir, "escrow-test.pfx"), customTestFixturePassphrase)
	require.NoError(t, err)
	out, err := os.ReadFile(filepath.Join(customTestFixtureDir, "escrow-output.txt"))
	require.NoError(t, err)

	escrow := customParseEscrow(customEscrowOutput{ExecutionID: "e1", Output: string(out)})
	require.NotNil(t, escrow)
	assert.Equal(t, customTestFixtureKeyID, escrow.KeyID)
	assert.Equal(t, "C:", escrow.Volume)
	assert.Equal(t, "2026-11-23T12:00:00Z", escrow.EscrowedAt)

	secret, err := key.open(escrow)
	require.NoError(t, err)
	assert.Equal(t, customTestRecoveryPassword, secret.RecoveryPassword)
	assert.Equal(t, "DESKTOP-FIXTURE", secret.Computer)

	_, err = customLoadEscrowKey(filepath.Join(customTestFixtureDir, "escrow-test.pfx"), "wrong")
	require.Error(t, err)
	_, err = customLoadEscrowKey(filepath.Join(customTestFixtureDir, "missing.pfx"), customTestFixturePassphrase)
	require.Error(t, err)
}

func TestCustomParseAndFindEscrow(t *testing.T) {
	key := newCustomTestEscrowKey(t)
	good := customTestEscrowOutput(t, key, "{NEW}", "{NEW}", customTestRecoveryPassword)
	older := customTestEscrowOutput(t, key, "{OLD}", "{OLD}", "000000-000000-000000-000000-000000-000000-000000-000000")

	for name, output := range map[string]string{
		"no marker":         "hello",
		"error before key":  "ERROR: No TPM found.",
		"marker but no cms": "FLEET-BITLOCKER-ESCROW v1\r\nrecovery_key_id: {X}\r\n",
		"cms not base64":    "FLEET-BITLOCKER-ESCROW v1\nrecovery_key_id: {X}\n-----BEGIN CMS-----\n!!!\n-----END CMS-----\n",
		"no key id":         strings.Replace(good, "recovery_key_id: {NEW}", "", 1),
	} {
		assert.Nil(t, customParseEscrow(customEscrowOutput{Output: output}), name)
	}

	store := &fakeCustomRecoveryKeyStore{outputs: map[uint][]customEscrowOutput{
		1: {{ExecutionID: "failed", Output: "FLEET-BITLOCKER-ESCROW v1\r\nERROR: something"}, {ExecutionID: "new", Output: good}, {ExecutionID: "old", Output: older}},
	}}
	// The newest run has the marker but no key: the newest run that escrowed a key is used.
	escrow, err := customFindEscrow(t.Context(), store, 1)
	require.NoError(t, err)
	require.NotNil(t, escrow)
	assert.Equal(t, "new", escrow.ExecutionID)
	assert.Equal(t, "{NEW}", escrow.KeyID)

	escrow, err = customFindEscrow(t.Context(), store, 2)
	require.NoError(t, err)
	assert.Nil(t, escrow)

	// A changed clear-text key ID is detected when the content is opened.
	tampered := customParseEscrow(customEscrowOutput{Output: customTestEscrowOutput(t, key, "{REAL}", "{FAKE}", customTestRecoveryPassword)})
	require.NotNil(t, tampered)
	_, err = key.open(tampered)
	require.ErrorContains(t, err, "does not match")

	// Content encrypted for another key pair cannot be opened.
	other := newCustomTestEscrowKey(t)
	_, err = other.open(mustParseCustomEscrow(t, good))
	require.Error(t, err)
}

func mustParseCustomEscrow(t *testing.T, output string) *customEscrow {
	t.Helper()
	e := customParseEscrow(customEscrowOutput{Output: output})
	require.NotNil(t, e)
	return e
}

func TestCustomRecoveryKeyEndpoints(t *testing.T) {
	key := newCustomTestEscrowKey(t)
	store, _ := setupCustomRecoveryKeysForTest(t, key)
	store.outputs[1] = []customEscrowOutput{
		{ExecutionID: "run2", Output: customTestEscrowOutput(t, key, "{KEY-2}", "{KEY-2}", customTestRecoveryPassword)},
		{ExecutionID: "run1", Output: customTestEscrowOutput(t, key, "{KEY-1}", "{KEY-1}", "000000-000000-000000-000000-000000-000000-000000-000000")},
	}
	as := func(u *fleet.User) context.Context { return viewer.NewContext(t.Context(), viewer.Viewer{User: u}) }
	status := func(t *testing.T, ctx context.Context, hostID uint) customRecoveryKeyStatusResponse {
		resp, err := customGetRecoveryKeyStatusEndpoint(ctx, &customRecoveryKeyRequest{ID: hostID}, nil)
		require.NoError(t, err)
		return resp.(customRecoveryKeyStatusResponse)
	}
	reveal := func(t *testing.T, ctx context.Context, hostID uint) customRevealRecoveryKeyResponse {
		resp, err := customRevealRecoveryKeyEndpoint(ctx, &customRecoveryKeyRequest{ID: hostID}, nil)
		require.NoError(t, err)
		return resp.(customRevealRecoveryKeyResponse)
	}

	t.Run("status never contains the password", func(t *testing.T) {
		resp := status(t, as(test.UserObserver), 1)
		require.NoError(t, resp.Err)
		assert.True(t, resp.Configured)
		assert.True(t, resp.Available)
		assert.Equal(t, "{KEY-2}", resp.RecoveryKeyID)
		assert.Equal(t, "C:", resp.Volume)
		assert.Nil(t, resp.LastViewedAt)
		b, err := json.Marshal(resp)
		require.NoError(t, err)
		assert.NotContains(t, string(b), "111111")
	})

	t.Run("host without an escrowed key", func(t *testing.T) {
		resp := status(t, as(test.UserAdmin), 2)
		require.NoError(t, resp.Err)
		assert.False(t, resp.Available)
		assert.Empty(t, resp.RecoveryKeyID)

		r := reveal(t, as(test.UserAdmin), 2)
		assert.True(t, fleet.IsNotFound(r.Err))
		assert.Empty(t, r.RecoveryPassword)
	})

	t.Run("observer cannot reveal", func(t *testing.T) {
		r := reveal(t, as(test.UserObserver), 1)
		var forbidden *authz.Forbidden
		require.ErrorAs(t, r.Err, &forbidden)
		assert.Empty(t, r.RecoveryPassword)
		assert.Empty(t, store.views)
	})

	t.Run("no login", func(t *testing.T) {
		r := reveal(t, t.Context(), 1)
		require.Error(t, r.Err)
		assert.Empty(t, r.RecoveryPassword)
		assert.Empty(t, store.views)
	})

	t.Run("a reveal that cannot be recorded is refused", func(t *testing.T) {
		store.logErr = errors.New("db down")
		t.Cleanup(func() { store.logErr = nil })
		r := reveal(t, as(test.UserAdmin), 1)
		require.Error(t, r.Err)
		assert.Empty(t, r.RecoveryPassword)
	})

	t.Run("maintainer reveals the newest key and the view is recorded", func(t *testing.T) {
		r := reveal(t, as(test.UserMaintainer), 1)
		require.NoError(t, r.Err)
		assert.Equal(t, customTestRecoveryPassword, r.RecoveryPassword)
		assert.Equal(t, "{KEY-2}", r.RecoveryKeyID)
		require.Len(t, store.views, 1)
		assert.Equal(t, fakeCustomRecoveryKeyView{hostID: 1, keyID: "{KEY-2}", userID: test.UserMaintainer.ID, email: test.UserMaintainer.Email}, store.views[0])

		r = reveal(t, as(test.UserAdmin), 1)
		require.NoError(t, r.Err)
		require.Len(t, store.views, 2)

		resp := status(t, as(test.UserObserver), 1)
		require.NotNil(t, resp.LastViewedAt)
		assert.Equal(t, test.UserAdmin.Email, resp.LastViewedBy)
	})

	t.Run("unknown host", func(t *testing.T) {
		assert.True(t, fleet.IsNotFound(status(t, as(test.UserAdmin), 99).Err))
		assert.True(t, fleet.IsNotFound(reveal(t, as(test.UserAdmin), 99).Err))
	})

	t.Run("key escrowed for another key pair", func(t *testing.T) {
		before := len(store.views)
		store.outputs[2] = []customEscrowOutput{{ExecutionID: "x", Output: customTestEscrowOutput(t, newCustomTestEscrowKey(t), "{K}", "{K}", customTestRecoveryPassword)}}
		t.Cleanup(func() { delete(store.outputs, 2) })
		r := reveal(t, as(test.UserAdmin), 2)
		var bad *fleet.BadRequestError
		require.ErrorAs(t, r.Err, &bad)
		assert.Empty(t, r.RecoveryPassword)
		assert.Len(t, store.views, before, "a failed reveal is not recorded as a view")
	})

	t.Run("server without the escrow key", func(t *testing.T) {
		customRecoveryKeys.key = nil
		t.Cleanup(func() { customRecoveryKeys.key = key })
		resp := status(t, as(test.UserAdmin), 1)
		require.NoError(t, resp.Err)
		assert.False(t, resp.Configured)
		assert.True(t, resp.Available)

		r := reveal(t, as(test.UserAdmin), 1)
		var bad *fleet.BadRequestError
		require.ErrorAs(t, r.Err, &bad)
		assert.Empty(t, r.RecoveryPassword)
	})
}

// The card shows the server's error text, so Fleet must turn our errors into the right
// HTTP status with our message as the reason.
func TestCustomRecoveryKeyErrorsOverHTTP(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
		reason string
	}{
		{customRecoveryKeyNotFound{}, 404, "No recovery key has been escrowed for this host."},
		{&fleet.BadRequestError{Message: "This Fleet server has no escrow key configured, so it cannot show recovery keys."}, 400, "no escrow key configured"},
	} {
		rr := httptest.NewRecorder()
		encodeError(t.Context(), c.err, rr)
		assert.Equal(t, c.status, rr.Code)
		assert.Contains(t, rr.Body.String(), c.reason)
	}
}

func TestCustomRecoveryKeysNotInitialized(t *testing.T) {
	old := customRecoveryKeys
	customRecoveryKeys.store, customRecoveryKeys.ds, customRecoveryKeys.authz, customRecoveryKeys.key = nil, nil, nil, nil
	t.Cleanup(func() { customRecoveryKeys = old })

	ctx := viewer.NewContext(t.Context(), viewer.Viewer{User: test.UserAdmin})
	resp, err := customRevealRecoveryKeyEndpoint(ctx, &customRecoveryKeyRequest{ID: 1}, nil)
	require.NoError(t, err)
	require.Error(t, resp.Error())
	resp, err = customGetRecoveryKeyStatusEndpoint(ctx, &customRecoveryKeyRequest{ID: 1}, nil)
	require.NoError(t, err)
	require.Error(t, resp.Error())
}

func TestCustomRecoveryKeyRoutesRegistered(t *testing.T) {
	ds := new(mock.Store)
	svc, _ := newTestService(t, ds, nil, nil)
	limitStore, _ := memstore.New(0)
	h, err := MakeHandler(svc, config.TestConfig(), slog.New(slog.DiscardHandler), limitStore, nil, nil, nil)
	require.NoError(t, err)
	router := h.(interface{ Router() *mux.Router }).Router()

	found := map[string]bool{}
	err = router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		tpl, err := route.GetPathTemplate()
		if err != nil || !strings.Contains(tpl, "/recovery_key") {
			return nil //nolint:nilerr // routes without a template are irrelevant here
		}
		meths, _ := route.GetMethods()
		for _, m := range meths {
			found[m+" "+tpl[strings.Index(tpl, "/fleet/custom/"):]] = true
		}
		return nil
	})
	require.NoError(t, err)
	assert.True(t, found["GET /fleet/custom/hosts/{id:[0-9]+}/recovery_key"], "status route missing: %v", found)
	assert.True(t, found["POST /fleet/custom/hosts/{id:[0-9]+}/recovery_key/reveal"], "reveal route missing: %v", found)
	// The password is only ever returned by POST.
	assert.False(t, found["GET /fleet/custom/hosts/{id:[0-9]+}/recovery_key/reveal"])
}

// Catches hooks lost in a merge. The startup and route hooks are shared ("core") and are
// checked in custom_host_names_test.go.
func TestCustomRecoveryKeysHooksPresent(t *testing.T) {
	file := "frontend/pages/hosts/details/HostDetailsPage/HostDetailsPage.tsx"
	b, err := os.ReadFile(filepath.Join("..", "..", file))
	require.NoError(t, err)
	for _, s := range []string{
		"// CUSTOM: recoverykeys\nimport RecoveryKeyCard from \"custom/RecoveryKeyCard\";",
		"{/* CUSTOM: recoverykeys */}\n",
		"<RecoveryKeyCard host={host} className={defaultCardClass} />",
	} {
		assert.True(t, strings.Contains(string(b), s), "hook missing in %s: %q", file, s)
	}

	b, err = os.ReadFile("custom.go")
	require.NoError(t, err)
	assert.Contains(t, string(b), "InitCustomRecoveryKeys(ctx, ds, dbConns, logger)")
	assert.Contains(t, string(b), "attachCustomRecoveryKeyRoutes(ue)")
}
