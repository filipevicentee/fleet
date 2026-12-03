package service

// CUSTOM: recoverykeys. Unit tests for the recovery key store: the formats the scripts
// write, the scripts the server builds, the routes and the hooks. What needs a database
// is in custom_recovery_keys_mysql_test.go; what needs a device is in
// custom_scripts_powershell_test.go.
// These tests swap package-level state, so they must not call t.Parallel().

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// customTestEscrowOutput builds script output like the first version of the escrow script
// printed (no one-time value), with the secret encrypted to k. headerKeyID lets a test
// make the clear-text ID disagree.
func customTestEscrowOutput(t *testing.T, k *customEscrowKey, keyID, headerKeyID, password string) string {
	return customTestEscrowOutputFor(t, k, keyID, headerKeyID, password, "")
}

// customTestEscrowOutputFor builds script output like the escrow script prints in a run
// that carries the given one-time value.
func customTestEscrowOutputFor(t *testing.T, k *customEscrowKey, keyID, headerKeyID, password, nonce string) string {
	t.Helper()
	payload, err := json.Marshal(customEscrowSecret{
		Computer: "DESKTOP-TEST", Volume: "C:", RecoveryKeyID: keyID, RecoveryPassword: password, CreatedAt: "2026-11-23T12:00:00Z",
		Nonce: nonce,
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

// The Go code must read what the real tools write: an OpenSSL-made .pfx and a CMS block
// produced by the escrow script's own function on Windows PowerShell 5.1.
func TestCustomRecoveryKeysRealFormats(t *testing.T) {
	key, err := customLoadEscrowKey(filepath.Join(customTestFixtureDir, "escrow-test.pfx"), customTestFixturePassphrase)
	require.NoError(t, err)
	out, err := os.ReadFile(filepath.Join(customTestFixtureDir, "escrow-output.txt"))
	require.NoError(t, err)

	escrow := customParseEscrow(string(out))
	require.NotNil(t, escrow)
	assert.Equal(t, customTestFixtureKeyID, escrow.KeyID)
	assert.Equal(t, "C:", escrow.Volume)
	assert.Equal(t, "2026-11-23T12:00:00Z", escrow.EscrowedAt)
	assert.Equal(t, "DESKTOP-FIXTURE", escrow.Computer)
	assert.Regexp(t, customBitLockerKeyIDRE, escrow.KeyID)

	secret, err := key.open(escrow.KeyID, escrow.cms)
	require.NoError(t, err)
	assert.Equal(t, customTestRecoveryPassword, secret.RecoveryPassword)
	assert.Equal(t, "DESKTOP-FIXTURE", secret.Computer)

	_, err = customLoadEscrowKey(filepath.Join(customTestFixtureDir, "escrow-test.pfx"), "wrong")
	require.Error(t, err)
	_, err = customLoadEscrowKey(filepath.Join(customTestFixtureDir, "missing.pfx"), customTestFixturePassphrase)
	require.Error(t, err)
}

func TestCustomParseEscrow(t *testing.T) {
	key := newCustomTestEscrowKey(t)
	good := customTestEscrowOutput(t, key, "{NEW}", "{NEW}", customTestRecoveryPassword)

	for name, output := range map[string]string{
		"no marker":         "hello",
		"error before key":  "ERROR: No TPM found.",
		"marker but no cms": "FLEET-BITLOCKER-ESCROW v1\r\nrecovery_key_id: {X}\r\n",
		"cms not base64":    "FLEET-BITLOCKER-ESCROW v1\nrecovery_key_id: {X}\n-----BEGIN CMS-----\n!!!\n-----END CMS-----\n",
		"no key id":         strings.Replace(good, "recovery_key_id: {NEW}", "", 1),
	} {
		assert.Nil(t, customParseEscrow(output), name)
	}

	// Lines before and after the block (what the script prints around it) do not matter.
	escrow := customParseEscrow("recovery_key: something\r\n" + good + "recovery_key: new key; waiting for Fleet to confirm\r\n")
	require.NotNil(t, escrow)
	assert.Equal(t, "{NEW}", escrow.KeyID)
	assert.Equal(t, "DESKTOP-TEST", escrow.Computer)
	secret, err := key.open(escrow.KeyID, escrow.cms)
	require.NoError(t, err)
	assert.Equal(t, customTestRecoveryPassword, secret.RecoveryPassword)

	// A changed clear-text key ID is detected when the content is opened.
	tampered := customParseEscrow(customTestEscrowOutput(t, key, "{REAL}", "{FAKE}", customTestRecoveryPassword))
	require.NotNil(t, tampered)
	_, err = key.open(tampered.KeyID, tampered.cms)
	require.ErrorContains(t, err, "does not match")

	// Content encrypted for another key pair cannot be opened.
	_, err = newCustomTestEscrowKey(t).open(escrow.KeyID, escrow.cms)
	require.Error(t, err)
}

// The scripts the server builds: the escrow script carries this server's certificate, and
// nothing a device sends can end up as PowerShell code in the confirm script.
func TestCustomBitLockerScriptRendering(t *testing.T) {
	old := customRecoveryKeys
	t.Cleanup(func() { customRecoveryKeys = old })

	nonce := strings.Repeat("0f", 16)
	customRecoveryKeys.key = nil
	_, err := customRenderBitLockerEscrow(false, nonce)
	var cannot customScriptCannotRun
	require.ErrorAs(t, err, &cannot, "without an escrow key there is nothing to encrypt to")

	key := newCustomTestEscrowKey(t)
	customRecoveryKeys.key = key
	script, err := customRenderBitLockerEscrow(false, nonce)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(script, "$Nonce = '"+nonce+"'\n"))
	assert.NotContains(t, script, customEscrowCertificatePlaceholder)
	assert.NotContains(t, script, "$ReplaceKey = $true")
	block, _ := pem.Decode([]byte(script[strings.Index(script, "-----BEGIN CERTIFICATE-----"):]))
	require.NotNil(t, block, "the certificate in the script must be readable")
	assert.Equal(t, key.cert.Raw, block.Bytes, "the script encrypts to this server's certificate")
	assert.Contains(t, script, customEscrowMarker, "the script prints the marker the server looks for")

	replace, err := customRenderBitLockerEscrow(true, nonce)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(replace, "$Nonce = '"+nonce+"'\n$ReplaceKey = $true\n"))
	assert.Equal(t, strings.TrimPrefix(script, "$Nonce = '"+nonce+"'\n"), strings.TrimPrefix(replace, "$Nonce = '"+nonce+"'\n$ReplaceKey = $true\n"))
	for _, bad := range []string{"", "abc", strings.Repeat("0F", 16), strings.Repeat("0f", 15) + "'x", strings.Repeat("0f", 17)} {
		_, err := customRenderBitLockerEscrow(false, bad)
		require.Error(t, err, bad)
	}

	// Every run gets its own value, and it is recorded with the run.
	jobA, err := customBitLockerEscrowJob(&fleet.Host{ID: 1, Platform: "windows"}, false)
	require.NoError(t, err)
	jobB, err := customBitLockerEscrowJob(&fleet.Host{ID: 1, Platform: "windows"}, true)
	require.NoError(t, err)
	assert.Regexp(t, customNonceRE, jobA.Nonce)
	assert.NotEqual(t, jobA.Nonce, jobB.Nonce)
	assert.Equal(t, customScriptBitLocker, jobA.Script)
	assert.True(t, strings.HasPrefix(jobA.Contents, "$Nonce = '"+jobA.Nonce+"'\n"))
	assert.Contains(t, jobB.Contents, "$ReplaceKey = $true\n")

	enrollment := strings.Repeat("ab", 32)
	confirm, err := customRenderBitLockerConfirm(customTestFixtureKeyID, enrollment)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(confirm, "$KeyId = '"+customTestFixtureKeyID+"'\n$Enrollment = '"+enrollment+"'\n"))
	assert.Contains(t, confirm, customEscrowConfirmedMarker)

	for _, keyID := range []string{
		"", "{NEW}", "AAAAAAAA-1111-2222-3333-444444444444",
		"{AAAAAAAA-1111-2222-3333-444444444444}'; Remove-Item C:\\ -Recurse; '",
		"{AAAAAAAA-1111-2222-3333-44444444444'}", customTestFixtureKeyID + "\n",
	} {
		_, err := customRenderBitLockerConfirm(keyID, enrollment)
		require.Error(t, err, keyID)
	}
	for _, bad := range []string{"", "abc", strings.Repeat("AB", 32), strings.Repeat("ab", 31) + "'x"} {
		_, err := customRenderBitLockerConfirm(customTestFixtureKeyID, bad)
		require.Error(t, err, bad)
	}

	// Both scripts stay well inside what Fleet stores for a script (script_contents.contents).
	assert.Less(t, len(replace), 60000)
	assert.Less(t, len(confirm), 60000)
}

func TestCustomEnrollmentFingerprint(t *testing.T) {
	assert.Empty(t, customEnrollmentFingerprint(nil))
	assert.Empty(t, customEnrollmentFingerprint(&fleet.Host{}))
	assert.Empty(t, customEnrollmentFingerprint(&fleet.Host{OrbitNodeKey: new("")}))
	// What the device computes over its key file (see custom_scripts_powershell_test.go):
	// the SHA-256 of exactly the key, in lower-case hex.
	assert.Equal(t, "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
		customEnrollmentFingerprint(&fleet.Host{OrbitNodeKey: new("foo")}))
	assert.Regexp(t, customSHA256HexRE, customEnrollmentFingerprint(&fleet.Host{OrbitNodeKey: new("any key")}))
}

func TestCustomScriptSummary(t *testing.T) {
	assert.Equal(t, "No TPM found.", customScriptSummary("status: x\r\nERROR: No TPM found.\r\nstatus: volume=FullyDecrypted\r\n", 1))
	assert.Equal(t, "last line", customScriptSummary("first\n\nlast line\n\n", 0))
	assert.Equal(t, "something went wrong", customScriptSummary("something went wrong\n", 2), "a failure without an ERROR line shows its last line")
	assert.Equal(t, "The script ended with exit code -1 and printed nothing.", customScriptSummary("", -1))
	assert.Empty(t, customScriptSummary("", 0))
	// An ERROR line of a run that ended well is not the summary.
	assert.Equal(t, "done", customScriptSummary("ERROR: ignored\ndone", 0))
	long := customScriptSummary("ERROR: "+strings.Repeat("x", 1000), 1)
	assert.LessOrEqual(t, len([]rune(long)), customScriptSummaryMaxLen)
	assert.Equal(t, "a b c", customScriptSummary("ERROR: a\tb\x00c", 1), "control characters never reach the page")
}

// The card shows the server's error text, so Fleet must turn our errors into the right
// HTTP status with our message as the reason.
func TestCustomRecoveryKeyErrorsOverHTTP(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
		reason string
	}{
		{customRecoveryKeyNotFound{}, 404, "Fleet holds no recovery key for this device."},
		{errCustomNoEscrowKey, 400, "no escrow key configured"},
		{customScriptUserError(customScriptCannotRun{"Scripts are turned off on this device's agent."}), 422, "Scripts are turned off"},
		{&fleet.ConflictError{Message: "The BitLocker script is already on its way to this device."}, 409, "already on its way"},
	} {
		rr := httptest.NewRecorder()
		encodeError(t.Context(), c.err, rr)
		assert.Equal(t, c.status, rr.Code)
		assert.Contains(t, rr.Body.String(), c.reason)
	}
}

func TestCustomCoreNotInitialized(t *testing.T) {
	old, oldReady := customCore, customCoreReady.Load()
	customCore.db, customCore.ds, customCore.authz = nil, nil, nil
	customCoreReady.Store(false)
	t.Cleanup(func() {
		customCore = old
		customCoreReady.Store(oldReady)
	})

	ctx := viewer.NewContext(t.Context(), viewer.Viewer{User: test.UserAdmin})
	for name, call := range map[string]func() (fleet.Errorer, error){
		"key status": func() (fleet.Errorer, error) {
			return customGetRecoveryKeyStatusEndpoint(ctx, &customRecoveryKeyRequest{ID: 1}, nil)
		},
		"key reveal": func() (fleet.Errorer, error) {
			return customRevealRecoveryKeyEndpoint(ctx, &customRecoveryKeyRequest{ID: 1}, nil)
		},
		"key script": func() (fleet.Errorer, error) {
			return customRunRecoveryKeyScriptEndpoint(ctx, &customRunRecoveryKeyScriptRequest{ID: 1}, nil)
		},
		"archive": func() (fleet.Errorer, error) {
			return customListRecoveryKeyArchiveEndpoint(ctx, &customListRecoveryKeyArchiveRequest{}, nil)
		},
		"archive reveal": func() (fleet.Errorer, error) {
			return customRevealArchivedRecoveryKeyEndpoint(ctx, &customArchivedRecoveryKeyRequest{ID: 1}, nil)
		},
		"notifications": func() (fleet.Errorer, error) {
			return customListNotificationsEndpoint(ctx, &customListNotificationsRequest{}, nil)
		},
		"notification count": func() (fleet.Errorer, error) { return customCountNotificationsEndpoint(ctx, nil, nil) },
		"notification done": func() (fleet.Errorer, error) {
			return customDoneNotificationEndpoint(ctx, &customDoneNotificationRequest{ID: 1}, nil)
		},
		"script runs": func() (fleet.Errorer, error) {
			return customListScriptRunsEndpoint(ctx, &customListScriptRunsRequest{}, nil)
		},
		"password status": func() (fleet.Errorer, error) {
			return customGetPasswordStatusEndpoint(ctx, &customPasswordRequest{ID: 1}, nil)
		},
		"password change": func() (fleet.Errorer, error) {
			return customChangePasswordEndpoint(ctx, &customChangePasswordRequest{ID: 1, Username: "maria"}, nil)
		},
		"password reveal": func() (fleet.Errorer, error) {
			return customRevealPasswordEndpoint(ctx, &customRevealPasswordRequest{ID: 1, ChangeID: 1}, nil)
		},
		"erase status": func() (fleet.Errorer, error) {
			return customGetEraseStatusEndpoint(ctx, &customEraseRequest{ID: 1}, nil)
		},
		"erase": func() (fleet.Errorer, error) {
			return customEraseHostEndpoint(ctx, &customEraseHostRequest{ID: 1, Confirm: "pc-1"}, nil)
		},
		"erase cancel": func() (fleet.Errorer, error) {
			return customCancelEraseEndpoint(ctx, &customEraseRequest{ID: 1}, nil)
		},
		"automation": func() (fleet.Errorer, error) { return customGetAutomationEndpoint(ctx, nil, nil) },
		"automation switch": func() (fleet.Errorer, error) {
			return customSetAutomationEnabledEndpoint(ctx, &customSetAutomationEnabledRequest{}, nil)
		},
		"policy automation": func() (fleet.Errorer, error) {
			return customSetPolicyAutomationEndpoint(ctx, &customSetPolicyAutomationRequest{ID: 1}, nil)
		},
	} {
		resp, err := call()
		require.NoError(t, err, name)
		require.Error(t, resp.Error(), name)
	}
	// A script result that arrives while the features are not running is simply ignored.
	customOnScriptResult(ctx, &fleet.HostScriptResult{HostID: 1, ExecutionID: "x", ExitCode: new(int64(0)), Output: customEscrowMarker})
	customOnScriptResult(ctx, nil)
	// A step of the background job that panics is an error, not the end of the server.
	err := customCoreStep(ctx, func(context.Context) error { panic("boom") })
	require.ErrorContains(t, err, "boom")
	require.NoError(t, customCoreStep(ctx, func(context.Context) error { return nil }))
}

func TestCustomCoreRoutesRegistered(t *testing.T) {
	ds := new(mock.Store)
	svc, _ := newTestService(t, ds, nil, nil)
	limitStore, _ := memstore.New(0)
	h, err := MakeHandler(svc, config.TestConfig(), slog.New(slog.DiscardHandler), limitStore, nil, nil, nil)
	require.NoError(t, err)
	router := h.(interface{ Router() *mux.Router }).Router()

	found := map[string]bool{}
	err = router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		tpl, err := route.GetPathTemplate()
		if err != nil || !strings.Contains(tpl, "/fleet/custom/") {
			return nil //nolint:nilerr // routes without a template are irrelevant here
		}
		meths, _ := route.GetMethods()
		for _, m := range meths {
			found[m+" "+tpl[strings.Index(tpl, "/fleet/custom/"):]] = true
		}
		return nil
	})
	require.NoError(t, err)
	for _, route := range []string{
		"GET /fleet/custom/hosts/{id:[0-9]+}/recovery_key",
		"POST /fleet/custom/hosts/{id:[0-9]+}/recovery_key/reveal",
		"POST /fleet/custom/hosts/{id:[0-9]+}/recovery_key/run",
		"GET /fleet/custom/recovery_keys/archive",
		"POST /fleet/custom/recovery_keys/archive/{id:[0-9]+}/reveal",
		"GET /fleet/custom/notifications",
		"GET /fleet/custom/notifications/count",
		"POST /fleet/custom/notifications/{id:[0-9]+}/done",
		"GET /fleet/custom/script_runs",
		"GET /fleet/custom/automation",
		"PUT /fleet/custom/automation",
		"PUT /fleet/custom/automation/policies/{id:[0-9]+}",
		"GET /fleet/custom/hosts/{id:[0-9]+}/password",
		"POST /fleet/custom/hosts/{id:[0-9]+}/password",
		"POST /fleet/custom/hosts/{id:[0-9]+}/password/reveal",
		"GET /fleet/custom/hosts/{id:[0-9]+}/erase",
		"POST /fleet/custom/hosts/{id:[0-9]+}/erase",
		"POST /fleet/custom/hosts/{id:[0-9]+}/erase/cancel",
	} {
		assert.True(t, found[route], "route missing: %s", route)
	}
	// A recovery password is only ever returned by POST.
	assert.False(t, found["GET /fleet/custom/hosts/{id:[0-9]+}/recovery_key/reveal"])
	assert.False(t, found["GET /fleet/custom/recovery_keys/archive/{id:[0-9]+}/reveal"])
	// A device is only ever erased by POST.
	assert.False(t, found["GET /fleet/custom/hosts/{id:[0-9]+}/erase/cancel"])
	// And so is a new password.
	assert.False(t, found["GET /fleet/custom/hosts/{id:[0-9]+}/password/reveal"])
}

// Catches hooks lost in a merge. The startup and route hooks are checked in
// custom_host_names_test.go.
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
	for _, s := range []string{
		"InitCustomRecoveryKeys(ctx, ds, dbConns, logger)", "attachCustomRecoveryKeyRoutes(ue)",
		"InitCustomCore(ctx, ds, dbConns, logger)", "attachCustomNotificationRoutes(ue)",
		"attachCustomScriptRunRoutes(ue)", "attachCustomAutomationRoutes(ue)",
	} {
		assert.Contains(t, string(b), s)
	}

	// Without this line no key is ever stored and no automatic run is ever followed up.
	b, err = os.ReadFile("orbit.go")
	require.NoError(t, err)
	assert.Contains(t, string(b), "\tcustomOnScriptResult(ctx, hsr) // CUSTOM: core\n")
	at := strings.Index(string(b), "customOnScriptResult(ctx, hsr)")
	save := strings.Index(string(b), "svc.ds.SetHostScriptExecutionResult(ctx, result, attemptNumber)")
	assert.Greater(t, at, save, "the hook must come after Fleet has saved the result")
	assert.Less(t, at-save, 300, "and right after it, before anything else can return early")

	// Without this line Fleet cannot tell whether a device has picked an erase up, and a
	// withdrawn erase could still be handed over.
	assert.Contains(t, string(b),
		"\tscript, err := svc.ds.GetHostScriptExecutionResult(ctx, execID)\n\tscript, err = customOnScriptFetch(ctx, host.ID, script, err) // CUSTOM: core\n\tif err != nil {\n")

	// The scripts: the key is only sent together with the run's one-time value, and the
	// recovery password is never handed to a PowerShell command (those can be logged).
	assert.Contains(t, customBitLockerEscrowPS1, `'","nonce":"' + $Nonce + '"}'`)
	assert.NotContains(t, customBitLockerEscrowPS1, "ConvertTo-Json")
	assert.NotContains(t, customBitLockerEscrowPS1, "Protect-ForEscrow")
}
