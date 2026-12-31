package service

// CUSTOM: remoteassist. IT sees and controls a person's screen. Fleet only introduces
// the two sides, the admin's browser and Indie Services on the device: it passes one
// connection description each way, says who asked, and ends what nobody answers. The
// picture, the mouse and the keyboard go between the two, encrypted end to end by WebRTC, or
// through a relay that cannot read them. They never pass through Fleet and are never stored.
//
// Global admins only. The admin picks one of two kinds: "ask" (the person must accept) or
// "direct" (it starts by itself). The device always shows a bar that says IT is connected,
// where the person can turn off IT's mouse and keyboard, or stop; that is Indie Services' part.

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // the relay's own scheme (TURN REST API), not our choice
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	hostctx "github.com/fleetdm/fleet/v4/server/contexts/host"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	mysql_driver "github.com/go-sql-driver/mysql"
	"github.com/jmoiron/sqlx"
)

const (
	customAssistAsk    = "ask"
	customAssistDirect = "direct"

	customAssistAsking = "asking"
	customAssistLive   = "live"
	customAssistEnded  = "ended"

	// Why a session ended.
	customAssistDeclined      = "declined"
	customAssistFailed        = "failed" // the device could not share its screen
	customAssistExpired       = "expired"
	customAssistWithdrawn     = "withdrawn"
	customAssistStoppedByIT   = "ended_by_it"
	customAssistStoppedByUser = "ended_by_device"
	customAssistViewerLost    = "viewer_lost"
	customAssistDeviceLost    = "device_lost"
	customAssistTooLong       = "too_long"
	// Only told to a copy of the app that is not the one that answered.
	customAssistElsewhere = "answered_elsewhere"

	// How long a request waits for the person.
	customAssistAnswerWithin = 60 * time.Second
	// How long a side may be silent before the session counts as over. A browser slows a
	// tab in the background down to one call a minute.
	customAssistViewerSilence = 75 * time.Second
	// The device's key changes every hour, and in between it has none for up to half a minute.
	customAssistDeviceSilence = 90 * time.Second
	// A session nobody closed does not stay open for days.
	customAssistMaxLength = 8 * time.Hour

	// The app's question "is there a request?" is held this long, so that a request reaches
	// it at once without asking every second. Below the server's write time limit (40 s).
	customAssistHoldFor = 25 * time.Second
	// While it is held, another Fleet server on this database could have taken the request.
	customAssistLookEvery = 5 * time.Second
	// The app counts as running this long after it last asked: one held question and room.
	customAssistAppSeenWithin = 40 * time.Second

	customAssistDescriptionMax = 64 << 10
	customAssistAppIDMax       = 64
	// Held questions per device: one per copy of the app, and room for one that was cut off.
	customAssistHeldMax = 4

	customAssistTurnURLsEnv   = "CUSTOM_ASSIST_TURN_URLS"
	customAssistTurnSecretEnv = "CUSTOM_ASSIST_TURN_SECRET" //nolint:gosec // the variable's name
)

// open_key is the host's ID while a session is open and NULL afterwards: the database itself
// allows one open session per device. The connection descriptions are deleted at the end.
var customAssistTables = []string{`
CREATE TABLE IF NOT EXISTS custom_assist_sessions (
  id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  host_id        INT UNSIGNED NOT NULL,
  open_key       INT UNSIGNED NULL,
  mode           VARCHAR(16) COLLATE utf8mb4_unicode_ci NOT NULL,
  status         VARCHAR(16) COLLATE utf8mb4_unicode_ci NOT NULL,
  end_reason     VARCHAR(32) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  user_id        INT UNSIGNED NOT NULL,
  user_name      VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  offer          MEDIUMTEXT COLLATE utf8mb4_unicode_ci NULL,
  answer         MEDIUMTEXT COLLATE utf8mb4_unicode_ci NULL,
  app_id         VARCHAR(64) COLLATE utf8mb4_bin NOT NULL DEFAULT '',
  requested_at   TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  answered_at    TIMESTAMP(6) NULL,
  ended_at       TIMESTAMP(6) NULL,
  viewer_seen_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  device_seen_at TIMESTAMP(6) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY idx_custom_assist_sessions_open (open_key),
  KEY idx_custom_assist_sessions_host (host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_assist_devices (
  host_id INT UNSIGNED NOT NULL,
  seen_at TIMESTAMP(6) NOT NULL,
  PRIMARY KEY (host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`}

func attachCustomAssistRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/assist", customGetAssistEndpoint, customAssistRequest{})
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/assist", customStartAssistEndpoint, customStartAssistRequest{})
	ue.GET("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/assist/{sid:[0-9]+}", customFollowAssistEndpoint, customAssistSessionRequest{})
	ue.POST("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/assist/{sid:[0-9]+}/end", customEndAssistEndpoint, customAssistSessionRequest{})
}

func attachCustomAssistDeviceRoutes(de *eu.CommonEndpointer[handlerFunc]) {
	de.GET("/api/_version_/fleet/device/{token}/custom/assist", customDeviceAssistEndpoint, customDeviceRequest{})
	de.GET("/api/_version_/fleet/device/{token}/custom/assist/{sid:[0-9]+}", customDeviceFollowAssistEndpoint, customDeviceAssistSessionRequest{})
	de.POST("/api/_version_/fleet/device/{token}/custom/assist/{sid:[0-9]+}/answer", customDeviceAnswerAssistEndpoint, customDeviceAnswerAssistRequest{})
	de.POST("/api/_version_/fleet/device/{token}/custom/assist/{sid:[0-9]+}/end", customDeviceEndAssistEndpoint, customDeviceEndAssistRequest{})
}

////////////////////////////////////////////////////////////////////////////////
// The relay, for two sides that a firewall keeps apart
////////////////////////////////////////////////////////////////////////////////

var customAssistTurn struct {
	urls   []string
	secret string
}

// customAssistICEServer is one entry of WebRTC's "iceServers", as browsers take it.
type customAssistICEServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username"`
	Credential string   `json:"credential"`
}

// InitCustomAssist reads where the relay is. Without one, sessions only work where the two
// sides can reach each other directly.
func InitCustomAssist(ctx context.Context) {
	customAssistTurn.urls, customAssistTurn.secret = nil, ""
	urls, err := customAssistParseTurn(os.Getenv(customAssistTurnURLsEnv), os.Getenv(customAssistTurnSecretEnv))
	switch {
	case err != nil:
		customCoreLogError(ctx, "remote assist: the relay's settings cannot be used, going on without it", err)
	case len(urls) == 0:
		customCoreLogInfo(ctx, "remote assist: "+customAssistTurnURLsEnv+" is not set, there is no relay")
	default:
		customAssistTurn.urls, customAssistTurn.secret = urls, os.Getenv(customAssistTurnSecretEnv)
		customCoreLogInfo(ctx, "remote assist: relay set", "urls", strings.Join(urls, ","))
	}
}

func customAssistParseTurn(list, secret string) ([]string, error) {
	var urls []string
	for u := range strings.SplitSeq(list, ",") {
		if u = strings.TrimSpace(u); u == "" {
			continue
		}
		if !strings.HasPrefix(u, "turn:") && !strings.HasPrefix(u, "turns:") {
			return nil, fmt.Errorf("%s: %q does not start with turn: or turns:", customAssistTurnURLsEnv, u)
		}
		urls = append(urls, u)
	}
	if len(urls) > 0 && len(secret) < 16 {
		return nil, fmt.Errorf("%s must have at least 16 characters", customAssistTurnSecretEnv)
	}
	return urls, nil
}

// customAssistICE makes a sign-in for the relay that stops working by itself. The secret
// it is made with never leaves the server.
func customAssistICE(now time.Time, who string) []customAssistICEServer {
	if len(customAssistTurn.urls) == 0 {
		return []customAssistICEServer{}
	}
	username := fmt.Sprintf("%d:%s", now.Add(customAssistMaxLength+customAssistAnswerWithin).Unix(), who)
	mac := hmac.New(sha1.New, []byte(customAssistTurn.secret))
	mac.Write([]byte(username))
	return []customAssistICEServer{{
		URLs: customAssistTurn.urls, Username: username, Credential: base64.StdEncoding.EncodeToString(mac.Sum(nil)),
	}}
}

////////////////////////////////////////////////////////////////////////////////
// Sessions
////////////////////////////////////////////////////////////////////////////////

type customAssistSession struct {
	ID        uint    `db:"id"`
	HostID    uint    `db:"host_id"`
	Mode      string  `db:"mode"`
	Status    string  `db:"status"`
	EndReason string  `db:"end_reason"`
	UserID    uint    `db:"user_id"`
	UserName  string  `db:"user_name"`
	Offer     *string `db:"offer"`
	Answer    *string `db:"answer"`
	// AppID is the copy of the app that answered: two people can be signed in to one device,
	// each with a copy, and only this one's words count from then on.
	AppID string `db:"app_id"`
	// ExpiresIn is how many seconds are left to answer a request.
	ExpiresIn int `db:"expires_in"`
}

const customAssistColumns = `id, host_id, mode, status, end_reason, user_id, user_name, offer, answer, app_id,
  GREATEST(0, CEIL(? - TIMESTAMPDIFF(MICROSECOND, requested_at, NOW(6)) / 1000000)) AS expires_in`

func customAssistSelect(ctx context.Context, where string, args ...any) (*customAssistSession, error) {
	var s customAssistSession
	err := sqlx.GetContext(ctx, customCore.db, &s, `SELECT `+customAssistColumns+` FROM custom_assist_sessions WHERE `+where,
		append([]any{customAssistAnswerWithin.Seconds()}, args...)...)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select remote assist session")
	}
	return &s, nil
}

// customAssistOpen returns the device's open session, if there is one.
func customAssistOpen(ctx context.Context, hostID uint) (*customAssistSession, error) {
	if err := customAssistSettle(ctx, hostID); err != nil {
		return nil, err
	}
	return customAssistSelect(ctx, `open_key = ?`, hostID)
}

// customAssistSettle ends the sessions whose time is up: of one device, or (0) of all. It
// runs before every look at a session, so nobody is ever shown one that is over.
func customAssistSettle(ctx context.Context, hostID uint) error {
	// MySQL assigns from left to right: the reason is worked out before the status changes.
	due := `open_key IS NOT NULL AND (
  (status = '` + customAssistAsking + `' AND requested_at < NOW(6) - INTERVAL ? SECOND)
  OR (status = '` + customAssistLive + `' AND (answered_at < NOW(6) - INTERVAL ? SECOND
    OR device_seen_at < NOW(6) - INTERVAL ? SECOND OR viewer_seen_at < NOW(6) - INTERVAL ? SECOND)))`
	tooLong, device := int(customAssistMaxLength.Seconds()), int(customAssistDeviceSilence.Seconds())
	args := []any{int(customAssistAnswerWithin.Seconds()), tooLong, device, int(customAssistViewerSilence.Seconds())}
	if hostID != 0 {
		due += ` AND open_key = ?`
		args = append(args, hostID)
	}
	// Both sides come by here every second and there is almost never anything to do: only
	// looking keeps them from locking the row against each other.
	var found bool
	if err := sqlx.GetContext(ctx, customCore.db, &found, `SELECT EXISTS (SELECT 1 FROM custom_assist_sessions WHERE `+due+`)`, args...); err != nil {
		return ctxerr.Wrap(ctx, err, "look for remote assist sessions whose time is up")
	}
	if !found {
		return nil
	}
	// MySQL assigns from left to right: the reason is worked out before the status changes.
	_, err := customAssistExec(ctx, `
UPDATE custom_assist_sessions SET
  end_reason = CASE
    WHEN status = '`+customAssistAsking+`' THEN '`+customAssistExpired+`'
    WHEN answered_at < NOW(6) - INTERVAL ? SECOND THEN '`+customAssistTooLong+`'
    WHEN device_seen_at < NOW(6) - INTERVAL ? SECOND THEN '`+customAssistDeviceLost+`'
    ELSE '`+customAssistViewerLost+`' END,
  status = '`+customAssistEnded+`', open_key = NULL, offer = NULL, answer = NULL, ended_at = NOW(6)
WHERE `+due, append([]any{tooLong, device}, args...)...)
	return ctxerr.Wrap(ctx, err, "end remote assist sessions whose time is up")
}

// customAssistExec runs a write and says how many rows it changed. MySQL may give one of two
// writes to the same row up (a deadlock): a Stop must not get lost that way.
func customAssistExec(ctx context.Context, query string, args ...any) (int64, error) {
	for attempt := 1; ; attempt++ {
		res, err := customCore.db.ExecContext(ctx, query, args...)
		var mysqlErr *mysql_driver.MySQLError
		if errors.As(err, &mysqlErr) && (mysqlErr.Number == 1213 || mysqlErr.Number == 1205) && attempt < 4 {
			time.Sleep(time.Duration(attempt) * 20 * time.Millisecond)
			continue
		}
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	}
}

func customAssistSweep(ctx context.Context) error { return customAssistSettle(ctx, 0) }

// customAssistEnd ends an open session. The reason depends on how far it had come. One that
// is over already keeps its first reason. fromApp is the copy of the app that asks: a live
// session can only be ended by the copy that answered. Nil: an admin asks.
func customAssistEnd(ctx context.Context, hostID, id uint, whileAsking, whileLive string, fromApp *string) error {
	query := `
UPDATE custom_assist_sessions SET end_reason = IF(status = '` + customAssistAsking + `', ?, ?),
  status = '` + customAssistEnded + `', open_key = NULL, offer = NULL, answer = NULL, ended_at = NOW(6)
WHERE id = ? AND open_key = ?`
	args := []any{whileAsking, whileLive, id, hostID}
	if fromApp != nil {
		query += ` AND (status = '` + customAssistAsking + `' OR app_id = ?)`
		args = append(args, *fromApp)
	}
	// Also when the browser or the app that asked is gone by now.
	_, err := customAssistExec(context.WithoutCancel(ctx), query, args...)
	return ctxerr.Wrap(ctx, err, "end remote assist session")
}

func customAssistDescriptionProblem(sdp string) string {
	switch {
	case len(sdp) > customAssistDescriptionMax:
		return "The connection description is too long"
	case !strings.HasPrefix(sdp, "v=0") || !utf8.ValidString(sdp):
		return "This is not a connection description"
	}
	return ""
}

////////////////////////////////////////////////////////////////////////////////
// The admin's side
////////////////////////////////////////////////////////////////////////////////

type customAssistRequest struct {
	ID uint `url:"id"`
}

type customStartAssistRequest struct {
	ID    uint   `url:"id"`
	Mode  string `json:"mode"`
	Offer string `json:"offer"`
}

type customAssistSessionRequest struct {
	ID  uint `url:"id"`
	SID uint `url:"sid"`
}

// customAssistAdmin lets only global admins through.
func customAssistAdmin(ctx context.Context, hostID uint) (*fleet.Host, *fleet.User, error) {
	if err := customCoreAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return nil, nil, err
	}
	user, admin := customIsGlobalAdmin(ctx)
	if user == nil {
		return nil, nil, fleet.ErrNoContext
	}
	if !admin {
		return nil, nil, fleet.NewPermissionError("Only admins can use remote assist.")
	}
	host, err := customCore.ds.HostLite(ctx, hostID)
	if err != nil {
		return nil, nil, ctxerr.Wrap(ctx, err, "get host")
	}
	if err := customCore.authz.Authorize(ctx, host, fleet.ActionWrite); err != nil {
		return nil, nil, err
	}
	return host, user, nil
}

type customAssistOpenSession struct {
	ID     uint   `json:"id"`
	Mode   string `json:"mode"`
	Status string `json:"status"`
	// By is the admin who asked; Mine: that is who is asking now.
	By   string `json:"by"`
	Mine bool   `json:"mine"`
}

type customGetAssistResponse struct {
	HostID    uint `json:"host_id"`
	Supported bool `json:"supported"`
	// AppReady: Indie Services is running on the device and can take a request.
	AppReady bool                     `json:"app_ready"`
	Open     *customAssistOpenSession `json:"open"`
	// ICEServers is what the browser makes its connection with, before it asks.
	ICEServers []customAssistICEServer `json:"ice_servers"`
	Err        error                   `json:"error,omitempty"`
}

func (r customGetAssistResponse) Error() error { return r.Err }

func customAssistAppReady(ctx context.Context, hostID uint) (bool, error) {
	var ready bool
	err := sqlx.GetContext(ctx, customCore.db, &ready, `
SELECT EXISTS (SELECT 1 FROM custom_assist_devices WHERE host_id = ? AND seen_at > NOW(6) - INTERVAL ? SECOND)`,
		hostID, int(customAssistAppSeenWithin.Seconds()))
	return ready, ctxerr.Wrap(ctx, err, "look whether the device's app is running")
}

// customGetAssistEndpoint is what the console asks before it offers a session.
func customGetAssistEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customAssistRequest)
	host, user, err := customAssistAdmin(ctx, req.ID)
	if err != nil {
		return customGetAssistResponse{Err: err}, nil
	}
	resp := customGetAssistResponse{HostID: host.ID, Supported: host.Platform == "windows", ICEServers: []customAssistICEServer{}}
	if !resp.Supported {
		return resp, nil
	}
	if resp.AppReady, err = customAssistAppReady(ctx, host.ID); err != nil {
		return customGetAssistResponse{Err: err}, nil
	}
	open, err := customAssistOpen(ctx, host.ID)
	if err != nil {
		return customGetAssistResponse{Err: err}, nil
	}
	if open != nil {
		resp.Open = &customAssistOpenSession{ID: open.ID, Mode: open.Mode, Status: open.Status, By: open.UserName, Mine: open.UserID == user.ID}
	}
	resp.ICEServers = customAssistICE(time.Now(), fmt.Sprintf("user-%d", user.ID))
	return resp, nil
}

type customStartAssistResponse struct {
	ID        uint  `json:"id"`
	ExpiresIn int   `json:"expires_in"`
	Err       error `json:"error,omitempty"`
}

func (r customStartAssistResponse) Error() error { return r.Err }

func customStartAssistEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customStartAssistRequest)
	fail := func(err error) (fleet.Errorer, error) { return customStartAssistResponse{Err: err}, nil }
	host, user, err := customAssistAdmin(ctx, req.ID)
	if err != nil {
		return fail(err)
	}
	if host.Platform != "windows" {
		return fail(fleet.NewInvalidArgumentError("id", "Remote assist is only available for Windows devices for now."))
	}
	if req.Mode != customAssistAsk && req.Mode != customAssistDirect {
		return fail(fleet.NewInvalidArgumentError("mode", `Must be "ask" or "direct"`))
	}
	if problem := customAssistDescriptionProblem(req.Offer); problem != "" {
		return fail(fleet.NewInvalidArgumentError("offer", problem))
	}
	open, err := customAssistOpen(ctx, host.ID)
	if err != nil {
		return fail(err)
	}
	if open != nil {
		return fail(&fleet.ConflictError{Message: customAssistBusy(open.UserName)})
	}
	ready, err := customAssistAppReady(ctx, host.ID)
	if err != nil {
		return fail(err)
	}
	if !ready {
		return fail(&fleet.ConflictError{Message: "Indie Services is not running on this device. It starts when someone signs in to it."})
	}
	// From here on also without the browser: a session that exists must be in the log.
	ctx = context.WithoutCancel(ctx)
	res, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_assist_sessions (host_id, open_key, mode, status, user_id, user_name, offer) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		host.ID, host.ID, req.Mode, customAssistAsking, user.ID, user.Name, req.Offer)
	var mysqlErr *mysql_driver.MySQLError
	if errors.As(err, &mysqlErr) && mysqlErr.Number == 1062 {
		return fail(&fleet.ConflictError{Message: customAssistBusy("someone else")}) // at the same moment
	}
	if err != nil {
		return fail(ctxerr.Wrap(ctx, err, "save remote assist request"))
	}
	id, err := res.LastInsertId()
	if err != nil {
		return fail(ctxerr.Wrap(ctx, err, "save remote assist request"))
	}
	customLogHost(ctx, svc, customLogAssist, host, customLogDetails{"mode": req.Mode, "assist_id": id})
	customAssistWake(host.ID)
	return customStartAssistResponse{ID: uint(id), ExpiresIn: int(customAssistAnswerWithin.Seconds())}, nil //nolint:gosec // an ID
}

func customAssistBusy(who string) string {
	return "A remote assist session with this device is already open, started by " + who + "."
}

type customFollowAssistResponse struct {
	Status    string `json:"status"`
	EndReason string `json:"end_reason,omitempty"`
	// Answer is the device's connection description, once the session is live.
	Answer    string `json:"answer,omitempty"`
	ExpiresIn int    `json:"expires_in,omitempty"`
	Err       error  `json:"error,omitempty"`
}

func (r customFollowAssistResponse) Error() error { return r.Err }

// customFollowAssistEndpoint is what the admin's page asks every second or so. Asking is
// also how Fleet knows that the page is still there. Only for the admin who started it.
func customFollowAssistEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customAssistSessionRequest)
	fail := func(err error) (fleet.Errorer, error) { return customFollowAssistResponse{Err: err}, nil }
	host, user, err := customAssistAdmin(ctx, req.ID)
	if err != nil {
		return fail(err)
	}
	if err := customAssistSettle(ctx, host.ID); err != nil {
		return fail(err)
	}
	if _, err := customAssistExec(ctx, `
UPDATE custom_assist_sessions SET viewer_seen_at = NOW(6) WHERE id = ? AND open_key = ? AND user_id = ?`, req.SID, host.ID, user.ID); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "note that the viewer is there"))
	}
	s, err := customAssistSelect(ctx, `id = ? AND host_id = ? AND user_id = ?`, req.SID, host.ID, user.ID)
	if err != nil {
		return fail(err)
	}
	if s == nil {
		return fail(customAssistNotFound(ctx))
	}
	resp := customFollowAssistResponse{Status: s.Status, EndReason: s.EndReason}
	switch {
	case s.Status == customAssistAsking:
		resp.ExpiresIn = s.ExpiresIn
	case s.Answer != nil:
		resp.Answer = *s.Answer
	}
	return resp, nil
}

func customAssistNotFound(ctx context.Context) error {
	return ctxerr.Wrap(ctx, newNotFoundError(), "remote assist session")
}

type customEndAssistResponse struct {
	Err error `json:"error,omitempty"`
}

func (r customEndAssistResponse) Error() error { return r.Err }

// customEndAssistEndpoint ends a session, or withdraws a request. Any admin can: whoever
// started it may have left. One that is over already is no error.
func customEndAssistEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customAssistSessionRequest)
	host, _, err := customAssistAdmin(ctx, req.ID)
	if err != nil {
		return customEndAssistResponse{Err: err}, nil
	}
	if err := customAssistSettle(ctx, host.ID); err != nil {
		return customEndAssistResponse{Err: err}, nil
	}
	err = customAssistEnd(ctx, host.ID, req.SID, customAssistWithdrawn, customAssistStoppedByIT, nil)
	return customEndAssistResponse{Err: err}, nil
}

////////////////////////////////////////////////////////////////////////////////
// The device's side: signed in with the device's token, and limited to that device
////////////////////////////////////////////////////////////////////////////////

// customAssistWaiting has one channel per device whose app is waiting for a request;
// closing it wakes the app's question up.
var customAssistWaiting = struct {
	sync.Mutex
	hosts map[uint]chan struct{}
	held  map[uint]int
}{hosts: map[uint]chan struct{}{}, held: map[uint]int{}}

// customAssistHold counts a device's held questions. False: it has enough of them.
func customAssistHold(hostID uint) bool {
	customAssistWaiting.Lock()
	defer customAssistWaiting.Unlock()
	if customAssistWaiting.held[hostID] >= customAssistHeldMax {
		return false
	}
	customAssistWaiting.held[hostID]++
	return true
}

func customAssistRelease(hostID uint) {
	customAssistWaiting.Lock()
	defer customAssistWaiting.Unlock()
	if customAssistWaiting.held[hostID]--; customAssistWaiting.held[hostID] <= 0 {
		delete(customAssistWaiting.held, hostID)
	}
}

func customAssistWaitOn(hostID uint) <-chan struct{} {
	customAssistWaiting.Lock()
	defer customAssistWaiting.Unlock()
	ch, ok := customAssistWaiting.hosts[hostID]
	if !ok {
		ch = make(chan struct{})
		customAssistWaiting.hosts[hostID] = ch
	}
	return ch
}

func customAssistWake(hostID uint) {
	customAssistWaiting.Lock()
	defer customAssistWaiting.Unlock()
	if ch, ok := customAssistWaiting.hosts[hostID]; ok {
		close(ch)
		delete(customAssistWaiting.hosts, hostID)
	}
}

// customAssistDevice returns the device that is signed in. Unlike customDeviceHost it does
// not read the device's whole record: every running app asks all the time.
func customAssistDevice(ctx context.Context) (*fleet.Host, error) {
	if customCore.authz == nil {
		return nil, ctxerr.New(ctx, "remote assist is not initialized")
	}
	// skipauth: the device's token is the authentication; there is no user to authorize,
	// and everything below is limited to this one device.
	customCore.authz.SkipAuthorization(ctx)
	host, ok := hostctx.FromContext(ctx)
	if !ok || host == nil {
		return nil, ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
	}
	if !customCoreReady.Load() {
		return nil, &fleet.BadRequestError{Message: "Remote assist is not available right now."}
	}
	if host.Platform != "windows" {
		return nil, &fleet.BadRequestError{Message: "Remote assist is only available for Windows devices for now."}
	}
	return host, nil
}

// customDeviceAssist is a request as the app gets it.
type customDeviceAssist struct {
	ID   uint   `json:"id"`
	Mode string `json:"mode"`
	// By is the admin's name, to show to the person.
	By         string                  `json:"by"`
	Offer      string                  `json:"offer"`
	ExpiresIn  int                     `json:"expires_in"`
	ICEServers []customAssistICEServer `json:"ice_servers"`
}

type customDeviceAssistResponse struct {
	// Request is null when there was none for as long as the question was held: ask again.
	Request *customDeviceAssist `json:"request"`
	Err     error               `json:"error,omitempty"`
}

func (r customDeviceAssistResponse) Error() error { return r.Err }

// customDeviceAssistEndpoint answers when there is a request for the device, or after
// customAssistHoldFor without one.
func customDeviceAssistEndpoint(ctx context.Context, _ interface{}, _ fleet.Service) (fleet.Errorer, error) {
	fail := func(err error) (fleet.Errorer, error) { return customDeviceAssistResponse{Err: err}, nil }
	host, err := customAssistDevice(ctx)
	if err != nil {
		return fail(err)
	}
	if !customAssistHold(host.ID) {
		return fail(&fleet.ConflictError{Message: "This device is asking too often. Wait a few seconds."})
	}
	defer customAssistRelease(host.ID)
	if _, err := customCore.db.ExecContext(ctx, `
INSERT INTO custom_assist_devices (host_id, seen_at) VALUES (?, NOW(6)) ON DUPLICATE KEY UPDATE seen_at = VALUES(seen_at)`, host.ID); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "note that the device's app is running"))
	}
	end := time.NewTimer(customAssistHoldFor)
	defer end.Stop()
	look := time.NewTicker(customAssistLookEvery)
	defer look.Stop()
	for {
		wake := customAssistWaitOn(host.ID) // before the look, so that nothing falls in between
		// Not customAssistOpen: hundreds of devices wait at the same time, and this only reads.
		s, err := customAssistSelect(ctx, `open_key = ? AND status = ? AND requested_at > NOW(6) - INTERVAL ? SECOND`,
			host.ID, customAssistAsking, int(customAssistAnswerWithin.Seconds()))
		if err != nil {
			return fail(err)
		}
		if s != nil && s.Offer != nil {
			return customDeviceAssistResponse{Request: &customDeviceAssist{
				ID: s.ID, Mode: s.Mode, By: s.UserName, Offer: *s.Offer, ExpiresIn: s.ExpiresIn,
				ICEServers: customAssistICE(time.Now(), fmt.Sprintf("host-%d", host.ID)),
			}}, nil
		}
		select {
		case <-ctx.Done():
			return customDeviceAssistResponse{}, nil // the app is gone
		case <-end.C:
			return customDeviceAssistResponse{}, nil
		case <-wake:
		case <-look.C:
		}
	}
}

type customDeviceAssistSessionRequest struct {
	Token string `url:"token"`
	SID   uint   `url:"sid"`
	AppID string `query:"app_id,optional"`
}

func (r *customDeviceAssistSessionRequest) deviceAuthToken() string { return r.Token }

type customDeviceFollowAssistResponse struct {
	Status    string `json:"status"`
	EndReason string `json:"end_reason,omitempty"`
	Err       error  `json:"error,omitempty"`
}

func (r customDeviceFollowAssistResponse) Error() error { return r.Err }

// customDeviceFollowAssistEndpoint is what the app asks every few seconds during a request
// and a session: is it still on? "ended" means: stop sharing, close the question.
func customDeviceFollowAssistEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customDeviceAssistSessionRequest)
	fail := func(err error) (fleet.Errorer, error) { return customDeviceFollowAssistResponse{Err: err}, nil }
	host, err := customAssistDevice(ctx)
	if err != nil {
		return fail(err)
	}
	if err := customAssistSettle(ctx, host.ID); err != nil {
		return fail(err)
	}
	s, err := customAssistSelect(ctx, `id = ? AND host_id = ?`, req.SID, host.ID)
	if err != nil {
		return fail(err)
	}
	if s == nil {
		return fail(customAssistNotFound(ctx))
	}
	if s.Status == customAssistLive {
		if s.AppID != req.AppID {
			return customDeviceFollowAssistResponse{Status: customAssistEnded, EndReason: customAssistElsewhere}, nil
		}
		if _, err := customAssistExec(ctx, `
UPDATE custom_assist_sessions SET device_seen_at = NOW(6) WHERE id = ? AND open_key = ?`, req.SID, host.ID); err != nil {
			return fail(ctxerr.Wrap(ctx, err, "note that the device is there"))
		}
	}
	// The app does not ask for requests meanwhile, but it is running all the same.
	if _, err := customAssistExec(ctx, `
UPDATE custom_assist_devices SET seen_at = NOW(6) WHERE host_id = ? AND seen_at < NOW(6) - INTERVAL 10 SECOND`, host.ID); err != nil {
		return fail(ctxerr.Wrap(ctx, err, "note that the device's app is running"))
	}
	return customDeviceFollowAssistResponse{Status: s.Status, EndReason: s.EndReason}, nil
}

type customDeviceAnswerAssistRequest struct {
	Token  string `url:"token"`
	SID    uint   `url:"sid"`
	Answer string `json:"answer"`
	// AppID is a random text each running copy of the app makes for itself.
	AppID string `json:"app_id"`
}

func (r *customDeviceAnswerAssistRequest) deviceAuthToken() string { return r.Token }

// customDeviceAnswerAssistEndpoint is the person's Accept, or the app starting a direct
// session. It is refused once the request is over, or answered by another copy of the app
// (two people signed in to one device): the app must then stop sharing.
func customDeviceAnswerAssistEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customDeviceAnswerAssistRequest)
	fail := func(err error) (fleet.Errorer, error) { return customEndAssistResponse{Err: err}, nil }
	host, err := customAssistDevice(ctx)
	if err != nil {
		return fail(err)
	}
	if problem := customAssistDescriptionProblem(req.Answer); problem != "" {
		return fail(fleet.NewInvalidArgumentError("answer", problem))
	}
	if len(req.AppID) < 16 || len(req.AppID) > customAssistAppIDMax || !utf8.ValidString(req.AppID) {
		return fail(fleet.NewInvalidArgumentError("app_id", "Must have 16 to 64 characters"))
	}
	if err := customAssistSettle(ctx, host.ID); err != nil {
		return fail(err)
	}
	n, err := customAssistExec(ctx, `
UPDATE custom_assist_sessions SET status = ?, answer = ?, app_id = ?, offer = NULL, answered_at = NOW(6), device_seen_at = NOW(6)
WHERE id = ? AND open_key = ? AND status = ?`, customAssistLive, req.Answer, req.AppID, req.SID, host.ID, customAssistAsking)
	if err != nil {
		return fail(ctxerr.Wrap(ctx, err, "save the device's answer"))
	}
	if n == 0 {
		return fail(&fleet.ConflictError{Message: "This request is over."})
	}
	return customEndAssistResponse{}, nil
}

type customDeviceEndAssistRequest struct {
	Token string `url:"token"`
	SID   uint   `url:"sid"`
	// Failed: nobody said no, the device could not share its screen.
	Failed bool `json:"failed"`
	// AppID as in the answer; not needed to decline.
	AppID string `json:"app_id"`
}

func (r *customDeviceEndAssistRequest) deviceAuthToken() string { return r.Token }

// customDeviceEndAssistEndpoint is the person's Decline or Stop. One that is over already is
// no error.
func customDeviceEndAssistEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customDeviceEndAssistRequest)
	host, err := customAssistDevice(ctx)
	if err != nil {
		return customEndAssistResponse{Err: err}, nil
	}
	if err := customAssistSettle(ctx, host.ID); err != nil {
		return customEndAssistResponse{Err: err}, nil
	}
	whileAsking, whileLive := customAssistDeclined, customAssistStoppedByUser
	if req.Failed {
		whileAsking, whileLive = customAssistFailed, customAssistFailed
	}
	err = customAssistEnd(ctx, host.ID, req.SID, whileAsking, whileLive, &req.AppID)
	return customEndAssistResponse{Err: err}, nil
}

////////////////////////////////////////////////////////////////////////////////
// Logs
////////////////////////////////////////////////////////////////////////////////

// customOverlayAssist is chained into the activity overlay (customActivityOverlay): it adds
// to the entry about a session what became of it, which was not known when it was written.
func customOverlayAssist(ctx context.Context, activities []*activity_api.Activity) {
	if !customCoreReady.Load() {
		return
	}
	type entry struct {
		activity *activity_api.Activity
		details  map[string]any
	}
	entries := make(map[uint]entry)
	var ids []uint
	for _, a := range activities {
		if a == nil || a.Details == nil || a.Type != customLogAssist {
			continue
		}
		details := map[string]any{}
		if json.Unmarshal(*a.Details, &details) != nil {
			continue
		}
		if id, _ := details["assist_id"].(float64); id > 0 {
			entries[uint(id)] = entry{a, details}
			ids = append(ids, uint(id))
		}
	}
	if len(ids) == 0 {
		return
	}
	var rows []struct {
		ID        uint   `db:"id"`
		Status    string `db:"status"`
		EndReason string `db:"end_reason"`
		Started   bool   `db:"started"`
		Seconds   int    `db:"seconds"`
	}
	query, args, err := sqlx.In(`
SELECT id, status, end_reason, answered_at IS NOT NULL AS started,
  COALESCE(TIMESTAMPDIFF(SECOND, answered_at, ended_at), 0) AS seconds
FROM custom_assist_sessions WHERE id IN (?)`, ids)
	if err == nil {
		err = sqlx.SelectContext(ctx, customCore.db, &rows, query, args...)
	}
	if err != nil {
		customCoreLogError(ctx, "overlay what became of remote assist sessions", err)
		return
	}
	for _, r := range rows {
		e := entries[r.ID]
		e.details["status"], e.details["end_reason"], e.details["started"], e.details["seconds"] = r.Status, r.EndReason, r.Started, r.Seconds
		if updated, err := json.Marshal(e.details); err == nil {
			raw := json.RawMessage(updated)
			e.activity.Details = &raw
		}
	}
}
