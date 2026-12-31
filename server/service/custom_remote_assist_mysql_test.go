package service

// CUSTOM: remoteassist. Who may ask, what the device is told, and how a session ends.
// Needs MYSQL_TEST=1 and `docker compose up -d mysql_test`.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	hostctx "github.com/fleetdm/fleet/v4/server/contexts/host"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	customTestOffer  = "v=0\r\noffer-secret\r\n"
	customTestAnswer = "v=0\r\nanswer-secret\r\n"
	customTestAppID  = "copy-of-the-app-1"
)

type customAssistTest struct {
	*customCoreTest
	log *customLogRecorder
}

func newCustomAssistTest(t *testing.T) *customAssistTest {
	old := customAssistTurn
	t.Cleanup(func() { customAssistTurn = old })
	customAssistTurn.urls, customAssistTurn.secret = []string{"turn:relay.example.com:3478"}, "a-secret-of-the-relay"
	return &customAssistTest{newCustomCoreTest(t), &customLogRecorder{}}
}

func (c *customAssistTest) device(h *fleet.Host) context.Context { return hostctx.NewContext(c.ctx, h) }

func (c *customAssistTest) appRuns(h *fleet.Host) {
	c.exec(`INSERT INTO custom_assist_devices (host_id, seen_at) VALUES (?, NOW(6)) ON DUPLICATE KEY UPDATE seen_at = NOW(6)`, h.ID)
}

func (c *customAssistTest) status(ctx context.Context, h *fleet.Host) customGetAssistResponse {
	c.t.Helper()
	resp, err := customGetAssistEndpoint(ctx, &customAssistRequest{ID: h.ID}, nil)
	require.NoError(c.t, err)
	return resp.(customGetAssistResponse)
}

func (c *customAssistTest) start(ctx context.Context, h *fleet.Host, mode string) (uint, error) {
	c.t.Helper()
	resp, err := customStartAssistEndpoint(ctx, &customStartAssistRequest{ID: h.ID, Mode: mode, Offer: customTestOffer}, c.log)
	require.NoError(c.t, err)
	return resp.(customStartAssistResponse).ID, resp.Error()
}

func (c *customAssistTest) mustStart(h *fleet.Host, mode string) uint {
	c.t.Helper()
	id, err := c.start(c.as(c.admin), h, mode)
	require.NoError(c.t, err)
	return id
}

func (c *customAssistTest) follow(ctx context.Context, h *fleet.Host, id uint) customFollowAssistResponse {
	c.t.Helper()
	resp, err := customFollowAssistEndpoint(ctx, &customAssistSessionRequest{ID: h.ID, SID: id}, nil)
	require.NoError(c.t, err)
	return resp.(customFollowAssistResponse)
}

func (c *customAssistTest) deviceFollow(h *fleet.Host, id uint) customDeviceFollowAssistResponse {
	c.t.Helper()
	resp, err := customDeviceFollowAssistEndpoint(c.device(h), &customDeviceAssistSessionRequest{SID: id, AppID: customTestAppID}, nil)
	require.NoError(c.t, err)
	return resp.(customDeviceFollowAssistResponse)
}

func (c *customAssistTest) answer(h *fleet.Host, id uint) error {
	c.t.Helper()
	resp, err := customDeviceAnswerAssistEndpoint(c.device(h), &customDeviceAnswerAssistRequest{SID: id, Answer: customTestAnswer, AppID: customTestAppID}, nil)
	require.NoError(c.t, err)
	return resp.Error()
}

func (c *customAssistTest) deviceEnd(h *fleet.Host, id uint, failed bool) {
	c.t.Helper()
	resp, err := customDeviceEndAssistEndpoint(c.device(h), &customDeviceEndAssistRequest{SID: id, Failed: failed, AppID: customTestAppID}, nil)
	require.NoError(c.t, err)
	require.NoError(c.t, resp.Error())
}

func (c *customAssistTest) adminEnd(ctx context.Context, h *fleet.Host, id uint) error {
	c.t.Helper()
	resp, err := customEndAssistEndpoint(ctx, &customAssistSessionRequest{ID: h.ID, SID: id}, nil)
	require.NoError(c.t, err)
	return resp.Error()
}

// ask plays the app's question for a request, cut off after wait.
func (c *customAssistTest) ask(h *fleet.Host, wait time.Duration) (*customDeviceAssist, time.Duration) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(c.device(h), wait)
	defer cancel()
	began := time.Now()
	resp, err := customDeviceAssistEndpoint(ctx, &customDeviceRequest{}, nil)
	require.NoError(c.t, err)
	require.NoError(c.t, resp.Error())
	return resp.(customDeviceAssistResponse).Request, time.Since(began)
}

func (c *customAssistTest) descriptionsKept(id uint) int {
	return c.count(`SELECT COUNT(*) FROM custom_assist_sessions WHERE id = ? AND (offer IS NOT NULL OR answer IS NOT NULL OR open_key IS NOT NULL)`, id)
}

func TestCustomAssistWhoMayAskMySQL(t *testing.T) {
	c := newCustomAssistTest(t)
	pc, mac := c.newHost("pc", "windows", true), c.newHost("mac", "darwin", true)
	c.appRuns(pc)
	c.appRuns(mac)
	id := c.mustStart(pc, customAssistAsk)

	var denied *fleet.PermissionError
	teamAdmin := &fleet.User{ID: 900, Teams: []fleet.UserTeam{{Team: fleet.Team{ID: 1}, Role: fleet.RoleAdmin}}}
	for name, u := range map[string]*fleet.User{"maintainer": test.UserMaintainer, "observer": test.UserObserver, "team admin": teamAdmin} {
		ctx := c.as(u)
		require.Error(t, c.status(ctx, pc).Err, name)
		_, err := c.start(ctx, pc, customAssistDirect)
		require.Error(t, err, name)
		require.Error(t, c.follow(ctx, pc, id).Err, name)
		require.Error(t, c.adminEnd(ctx, pc, id), name)
	}
	_, err := c.start(c.as(test.UserMaintainer), pc, customAssistDirect)
	require.ErrorAs(t, err, &denied)
	require.Error(t, c.status(c.ctx, pc).Err, "nobody signed in")
	assert.Equal(t, customAssistAsking, c.follow(c.as(c.admin), pc, id).Status, "none of them ended it")

	// A Mac, a kind that does not exist, no description, an app that is not running.
	assert.False(t, c.status(c.as(c.admin), mac).Supported)
	_, err = c.start(c.as(c.admin), mac, customAssistAsk)
	require.Error(t, err)
	other := c.newHost("other", "windows", true)
	_, err = c.start(c.as(c.admin), other, customAssistAsk)
	var conflict *fleet.ConflictError
	require.ErrorAs(t, err, &conflict)
	assert.Contains(t, conflict.Message, "not running")
	c.appRuns(other)
	_, err = c.start(c.as(c.admin), other, "")
	require.Error(t, err, "the kind is never guessed: one of them asks nobody")
	for _, offer := range []string{"", "hello", "v=0" + strings.Repeat("x", customAssistDescriptionMax)} {
		resp, err := customStartAssistEndpoint(c.as(c.admin), &customStartAssistRequest{ID: other.ID, Mode: customAssistAsk, Offer: offer}, nil)
		require.NoError(t, err)
		require.Error(t, resp.Error())
	}
	require.Error(t, c.follow(c.as(c.admin), other, id).Err, "a session is looked up with its own device")
	require.NoError(t, c.adminEnd(c.as(c.admin), other, id))
	assert.Equal(t, customAssistAsking, c.follow(c.as(c.admin), pc, id).Status, "and ended with its own device only")
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_assist_sessions WHERE host_id <> ?`, pc.ID))
}

func TestCustomAssistSessionMySQL(t *testing.T) {
	c := newCustomAssistTest(t)
	admin := c.as(c.admin)
	second := c.as(test.NewUser(t, c.ds, "Second", "second@example.com", true))
	pc, other := c.newHost("pc", "windows", true), c.newHost("other", "windows", true)

	assert.False(t, c.status(admin, pc).AppReady)
	req, _ := c.ask(pc, 300*time.Millisecond)
	require.Nil(t, req)
	st := c.status(admin, pc)
	assert.True(t, st.AppReady, "the app has just asked")
	assert.Nil(t, st.Open)

	// The request reaches an app that is waiting, at once, and only that device's.
	got := make(chan *customDeviceAssist, 1)
	go func() {
		ctx, cancel := context.WithTimeout(c.device(pc), 10*time.Second)
		defer cancel()
		resp, _ := customDeviceAssistEndpoint(ctx, &customDeviceRequest{}, nil)
		got <- resp.(customDeviceAssistResponse).Request
	}()
	time.Sleep(300 * time.Millisecond)
	began := time.Now()
	id := c.mustStart(pc, customAssistAsk)
	req = <-got
	assert.Less(t, time.Since(began), 2*time.Second, "not only at the next look")
	require.NotNil(t, req)
	assert.Equal(t, id, req.ID)
	assert.Equal(t, customAssistAsk, req.Mode)
	assert.Equal(t, "Admin", req.By)
	assert.Equal(t, customTestOffer, req.Offer)
	assert.InDelta(t, 60, req.ExpiresIn, 3)
	require.Len(t, req.ICEServers, 1)
	req, _ = c.ask(other, 200*time.Millisecond)
	assert.Nil(t, req)

	// One session at a time, and only the one who asked gets its answer.
	_, err := c.start(second, pc, customAssistDirect)
	var conflict *fleet.ConflictError
	require.ErrorAs(t, err, &conflict)
	assert.Contains(t, conflict.Message, "Admin")
	st = c.status(second, pc)
	require.NotNil(t, st.Open)
	assert.False(t, st.Open.Mine)
	assert.True(t, c.status(admin, pc).Open.Mine)
	require.Error(t, c.follow(second, pc, id).Err)

	// Another device can neither answer nor end nor see it.
	require.ErrorAs(t, c.answer(other, id), &conflict)
	c.deviceEnd(other, id, false)
	require.Error(t, c.deviceFollow(other, id).Err)
	f := c.follow(admin, pc, id)
	assert.Equal(t, customAssistAsking, f.Status)
	assert.Empty(t, f.Answer)

	require.NoError(t, c.answer(pc, id))
	require.ErrorAs(t, c.answer(pc, id), &conflict, "a second copy of the app is told that it is too late")
	f = c.follow(admin, pc, id)
	assert.Equal(t, customAssistLive, f.Status)
	assert.Equal(t, customTestAnswer, f.Answer)
	req, _ = c.ask(pc, 200*time.Millisecond)
	assert.Nil(t, req, "a session under way is not a new request")

	c.deviceEnd(pc, id, false)
	f = c.follow(admin, pc, id)
	assert.Equal(t, customAssistEnded, f.Status)
	assert.Equal(t, customAssistStoppedByUser, f.EndReason)
	assert.Empty(t, f.Answer)
	assert.Zero(t, c.descriptionsKept(id))
	require.NoError(t, c.adminEnd(admin, pc, id), "over already")
	assert.Equal(t, customAssistStoppedByUser, c.follow(admin, pc, id).EndReason, "the first reason stays")

	// Every other way it can go.
	for _, x := range []struct {
		reason string
		live   bool
		end    func(id uint)
	}{
		{customAssistDeclined, false, func(id uint) { c.deviceEnd(pc, id, false) }},
		{customAssistFailed, false, func(id uint) { c.deviceEnd(pc, id, true) }},
		{customAssistFailed, true, func(id uint) { c.deviceEnd(pc, id, true) }},
		{customAssistWithdrawn, false, func(id uint) { require.NoError(t, c.adminEnd(admin, pc, id)) }},
		{customAssistStoppedByIT, true, func(id uint) { require.NoError(t, c.adminEnd(second, pc, id)) }},
	} {
		id := c.mustStart(pc, customAssistDirect)
		if x.live {
			require.NoError(t, c.answer(pc, id))
		}
		x.end(id)
		df := c.deviceFollow(pc, id)
		assert.Equal(t, customAssistEnded+" "+x.reason, df.Status+" "+df.EndReason)
		assert.Zero(t, c.descriptionsKept(id))
		require.ErrorAs(t, c.answer(pc, id), &conflict, "%s: no picture after the end", x.reason)
	}
}

func TestCustomAssistTimesMySQL(t *testing.T) {
	c := newCustomAssistTest(t)
	admin := c.as(c.admin)
	pc := c.newHost("pc", "windows", true)
	c.appRuns(pc)
	var conflict *fleet.ConflictError
	reason := func(id uint) string {
		var r string
		require.NoError(t, c.db.GetContext(c.ctx, &r, `SELECT end_reason FROM custom_assist_sessions WHERE id = ?`, id))
		return r
	}

	// Nobody answered: too late to accept, also when nothing has looked at it since.
	id := c.mustStart(pc, customAssistAsk)
	c.exec(`UPDATE custom_assist_sessions SET requested_at = NOW(6) - INTERVAL 61 SECOND WHERE id = ?`, id)
	req, _ := c.ask(pc, 200*time.Millisecond)
	assert.Nil(t, req, "not shown to the person any more")
	require.ErrorAs(t, c.answer(pc, id), &conflict)
	assert.Equal(t, customAssistExpired, reason(id))

	for want, change := range map[string]string{
		customAssistDeviceLost: `device_seen_at = NOW(6) - INTERVAL 91 SECOND`,
		customAssistViewerLost: `viewer_seen_at = NOW(6) - INTERVAL 76 SECOND`,
		customAssistTooLong:    `answered_at = NOW(6) - INTERVAL 481 MINUTE`,
	} {
		id := c.mustStart(pc, customAssistDirect)
		require.NoError(t, c.answer(pc, id))
		require.NoError(t, customAssistSweep(c.ctx))
		require.Equal(t, customAssistLive, c.deviceFollow(pc, id).Status)
		c.exec(`UPDATE custom_assist_sessions SET `+change+` WHERE id = ?`, id)
		require.NoError(t, customAssistSweep(c.ctx))
		assert.Equal(t, want, reason(id))
		assert.Zero(t, c.descriptionsKept(id))
	}

	// A side that comes back too late does not bring its session back.
	id = c.mustStart(pc, customAssistDirect)
	require.NoError(t, c.answer(pc, id))
	c.exec(`UPDATE custom_assist_sessions SET viewer_seen_at = NOW(6) - INTERVAL 76 SECOND WHERE id = ?`, id)
	assert.Equal(t, customAssistEnded, c.follow(admin, pc, id).Status)

	// Asking is what keeps it going.
	id = c.mustStart(pc, customAssistDirect)
	require.NoError(t, c.answer(pc, id))
	c.exec(`UPDATE custom_assist_sessions SET viewer_seen_at = NOW(6) - INTERVAL 70 SECOND, device_seen_at = NOW(6) - INTERVAL 85 SECOND WHERE id = ?`, id)
	c.follow(admin, pc, id)
	c.deviceFollow(pc, id)
	assert.Zero(t, c.count(`SELECT COUNT(*) FROM custom_assist_sessions WHERE id = ? AND (viewer_seen_at < NOW(6) - INTERVAL 5 SECOND OR device_seen_at < NOW(6) - INTERVAL 5 SECOND)`, id))
	require.NoError(t, c.adminEnd(admin, pc, id))

	c.exec(`UPDATE custom_assist_devices SET seen_at = NOW(6) - INTERVAL 41 SECOND`)
	assert.False(t, c.status(admin, pc).AppReady)
}

func TestCustomAssistLogMySQL(t *testing.T) {
	c := newCustomAssistTest(t)
	pc := c.newHost("pc", "windows", true)
	c.appRuns(pc)
	id := c.mustStart(pc, customAssistDirect)
	require.Len(t, c.log.entries, 1)
	e := c.log.entries[0]
	assert.Equal(t, "requested_remote_assist", e.kind)
	assert.Equal(t, c.admin.Email, e.by)
	assert.Equal(t, "direct", e.details["mode"])
	assert.Equal(t, "pc", e.details["host_display_name"])
	assert.NotContains(t, e.raw, "secret")
	_, err := c.start(c.as(c.admin), pc, customAssistDirect)
	require.Error(t, err)
	assert.Len(t, c.log.entries, 1, "a refused request is no entry")

	require.NoError(t, c.answer(pc, id))
	c.exec(`UPDATE custom_assist_sessions SET answered_at = NOW(6) - INTERVAL 90 SECOND WHERE id = ?`, id)
	c.deviceEnd(pc, id, false)
	raw, broken := json.RawMessage(e.raw), json.RawMessage(`{"assist_id":"x"}`)
	entry := &activity_api.Activity{ID: 1, Type: e.kind, Details: &raw}
	customActivityOverlay(c.ctx, []*activity_api.Activity{nil, {ID: 2, Type: e.kind, Details: &broken}, {ID: 3, Type: e.kind}, entry})
	var d map[string]any
	require.NoError(t, json.Unmarshal(*entry.Details, &d))
	assert.Equal(t, customAssistStoppedByUser, d["end_reason"])
	assert.Equal(t, true, d["started"])
	assert.InDelta(t, 90, d["seconds"], 2)
	assert.Equal(t, "direct", d["mode"])
}

func TestCustomAssistRelay(t *testing.T) {
	old := customAssistTurn
	t.Cleanup(func() { customAssistTurn = old })
	customAssistTurn.urls, customAssistTurn.secret = []string{"turn:relay:3478"}, "north"
	ice := customAssistICE(time.Unix(1000, 0), "user-7")
	require.Len(t, ice, 1)
	assert.Equal(t, "29860:user-7", ice[0].Username)
	// printf '29860:user-7' | openssl dgst -sha1 -hmac north -binary | base64
	assert.Equal(t, "nPgSEzXXcCDDV+ZHAQTNNIdUufg=", ice[0].Credential)

	for list, want := range map[string]int{"": 0, " , ": 0, "turn:a:3478?transport=udp, turns:b:5349": 2} {
		urls, err := customAssistParseTurn(list, "0123456789abcdef")
		require.NoError(t, err)
		assert.Len(t, urls, want)
	}
	_, err := customAssistParseTurn("https://a", "0123456789abcdef")
	require.Error(t, err)
	_, err = customAssistParseTurn("turn:a:3478", "short")
	require.Error(t, err)

	t.Setenv(customAssistTurnURLsEnv, "")
	InitCustomAssist(t.Context())
	assert.NotNil(t, customAssistICE(time.Now(), "x"), "an empty list, not null, for the browser")
	assert.Empty(t, customAssistICE(time.Now(), "x"))
}

// Two people signed in to one device: each has a copy of the app, and both get the request.
func TestCustomAssistTwoCopiesMySQL(t *testing.T) {
	c := newCustomAssistTest(t)
	admin := c.as(c.admin)
	pc := c.newHost("pc", "windows", true)
	c.appRuns(pc)
	const otherCopy = "copy-of-the-app-2"
	otherEnds := func(id uint, failed bool) {
		resp, err := customDeviceEndAssistEndpoint(c.device(pc), &customDeviceEndAssistRequest{SID: id, Failed: failed, AppID: otherCopy}, nil)
		require.NoError(t, err)
		require.NoError(t, resp.Error())
	}
	id := c.mustStart(pc, customAssistAsk)
	resp, err := customDeviceAnswerAssistEndpoint(c.device(pc), &customDeviceAnswerAssistRequest{SID: id, Answer: customTestAnswer, AppID: "short"}, nil)
	require.NoError(t, err)
	require.Error(t, resp.Error())
	require.NoError(t, c.answer(pc, id))

	otherEnds(id, false)
	otherEnds(id, true)
	require.Equal(t, customAssistLive, c.follow(admin, pc, id).Status, "the other copy's Decline does not end this session")
	c.exec(`UPDATE custom_assist_sessions SET device_seen_at = NOW(6) - INTERVAL 85 SECOND WHERE id = ?`, id)
	c.exec(`UPDATE custom_assist_devices SET seen_at = NOW(6) - INTERVAL 45 SECOND`)
	resp, err = customDeviceFollowAssistEndpoint(c.device(pc), &customDeviceAssistSessionRequest{SID: id, AppID: otherCopy}, nil)
	require.NoError(t, err)
	assert.Equal(t, customDeviceFollowAssistResponse{Status: customAssistEnded, EndReason: customAssistElsewhere}, resp)
	assert.Equal(t, 1, c.count(`SELECT COUNT(*) FROM custom_assist_sessions WHERE id = ? AND device_seen_at < NOW(6) - INTERVAL 20 SECOND`, id), "nor does it keep it going")
	require.Equal(t, customAssistLive, c.deviceFollow(pc, id).Status)
	assert.True(t, c.status(admin, pc).AppReady, "an app that is sharing is running")
	c.deviceEnd(pc, id, false)
	assert.Equal(t, customAssistStoppedByUser, c.follow(admin, pc, id).EndReason)

	id = c.mustStart(pc, customAssistAsk)
	otherEnds(id, false)
	assert.Equal(t, customAssistDeclined, c.follow(admin, pc, id).EndReason, "but either may decline a request")
}

func TestCustomAssistHeldQuestionsMySQL(t *testing.T) {
	c := newCustomAssistTest(t)
	pc, other := c.newHost("pc", "windows", true), c.newHost("other", "windows", true)
	ctx, cancel := context.WithCancel(c.device(pc))
	defer cancel()
	done := make(chan error, customAssistHeldMax)
	for range customAssistHeldMax {
		go func() {
			resp, _ := customDeviceAssistEndpoint(ctx, &customDeviceRequest{}, nil)
			done <- resp.Error()
		}()
	}
	held := func() int {
		customAssistWaiting.Lock()
		defer customAssistWaiting.Unlock()
		return customAssistWaiting.held[pc.ID]
	}
	require.Eventually(t, func() bool { return held() == customAssistHeldMax }, 5*time.Second, 10*time.Millisecond)
	resp, err := customDeviceAssistEndpoint(c.device(pc), &customDeviceRequest{}, nil)
	require.NoError(t, err)
	var conflict *fleet.ConflictError
	require.ErrorAs(t, resp.Error(), &conflict)
	c.ask(other, 100*time.Millisecond) // another device is not held up by it
	cancel()
	for range customAssistHeldMax {
		require.NoError(t, <-done)
	}
	assert.Zero(t, held())
	c.ask(pc, 100*time.Millisecond)
}

// Both sides ask all the time while one of them stops: no Stop is lost, and nothing fails.
func TestCustomAssistStopWhileBothAskMySQL(t *testing.T) {
	c := newCustomAssistTest(t)
	admin := c.as(c.admin)
	pc := c.newHost("pc", "windows", true)
	c.appRuns(pc)
	for range 15 {
		id := c.mustStart(pc, customAssistDirect)
		require.NoError(t, c.answer(pc, id))
		stop := make(chan struct{})
		errs := make(chan error, 6)
		for i := range 6 {
			go func() {
				for {
					select {
					case <-stop:
						errs <- nil
						return
					default:
					}
					var resp fleet.Errorer
					if i%2 == 0 {
						resp, _ = customFollowAssistEndpoint(admin, &customAssistSessionRequest{ID: pc.ID, SID: id}, nil)
					} else {
						resp, _ = customDeviceFollowAssistEndpoint(c.device(pc), &customDeviceAssistSessionRequest{SID: id, AppID: customTestAppID}, nil)
					}
					if resp.Error() != nil {
						errs <- resp.Error()
						return
					}
				}
			}()
		}
		time.Sleep(20 * time.Millisecond)
		c.deviceEnd(pc, id, false)
		close(stop)
		for range 6 {
			require.NoError(t, <-errs)
		}
		require.Equal(t, customAssistStoppedByUser, c.follow(admin, pc, id).EndReason)
	}
}
