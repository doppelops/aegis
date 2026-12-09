package crowdsec_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/exporters/crowdsec"
	"github.com/doppelops/aegis/pkg/engine"
)

type stepClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *stepClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type pushedAlert struct {
	Scenario    string `json:"scenario"`
	Remediation bool   `json:"remediation"`
	Events      []struct {
		Timestamp string `json:"timestamp"`
		Meta      []struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"meta"`
	} `json:"events"`
	Source struct {
		Scope string `json:"scope"`
		Value string `json:"value"`
		IP    string `json:"ip"`
		Range string `json:"range"`
	} `json:"source"`
	Decisions []struct {
		Origin    string `json:"origin"`
		Type      string `json:"type"`
		Scope     string `json:"scope"`
		Value     string `json:"value"`
		Duration  string `json:"duration"`
		Simulated bool   `json:"simulated"`
	} `json:"decisions"`
}

func handleMockLogin(w http.ResponseWriter, r *http.Request, logins *atomic.Int32, expStr string) {
	if r.Header.Get("User-Agent") != "aegis/0.3" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var body struct {
		MachineID string `json:"machine_id"`
		Password  string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.MachineID != "aegis-node" || body.Password != "watcher-secret" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	n := logins.Add(1)
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"token":"jwt-`+string(rune('0'+n))+`","expire":"`+expStr+`"}`)
}

func handleMockAlerts(w http.ResponseWriter, r *http.Request, expireOnce *atomic.Bool, alertCh chan<- pushedAlert) {
	if r.Header.Get("User-Agent") != "aegis/0.3" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if expireOnce.Swap(false) || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer jwt-") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var items []pushedAlert
	if err := json.NewDecoder(r.Body).Decode(&items); err != nil || len(items) != 1 || len(items[0].Events) == 0 || !items[0].Remediation {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusCreated)
	alertCh <- items[0]
}

func newMockAlertLAPI(t *testing.T, expireOnce *atomic.Bool, alertCh chan<- pushedAlert) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	return newMockAlertLAPIWithExpire(t, expireOnce, alertCh, "2099-01-01T00:00:00Z")
}

func newMockAlertLAPIWithExpire(t *testing.T, expireOnce *atomic.Bool, alertCh chan<- pushedAlert, expStr string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var logins atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/watchers/login":
			handleMockLogin(w, r, &logins, expStr)
		case "/v1/alerts":
			handleMockAlerts(w, r, expireOnce, alertCh)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &logins
}

func waitAlert(t *testing.T, ch <-chan pushedAlert, label string) pushedAlert {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
		return pushedAlert{}
	}
}

func TestCrowdSecExporterThresholdCooldownReplayAndJWTReauth(t *testing.T) {
	clk := &stepClock{t: time.Unix(1750000000, 0)}
	var expireOnce atomic.Bool
	alertCh := make(chan pushedAlert, 8)
	lapi, logins := newMockAlertLAPI(t, &expireOnce, alertCh)

	pwFile := filepath.Join(t.TempDir(), "watcher.pw")
	if err := os.WriteFile(pwFile, []byte("watcher-secret\n"), 0o600); err != nil {
		t.Fatalf("WriteFile pw: %v", err)
	}
	pushedCh := make(chan string, 8)
	var errs atomic.Int32
	exp, err := crowdsec.New(config.CrowdSecConfig{
		LAPIURL:           lapi.URL,
		AllowInsecureHTTP: true,
		PushAlerts:        true,
		MachineID:         "aegis-node",
		PasswordFile:      pwFile,
		AlertThreshold:    3,
		AlertWindow:       config.Duration(time.Minute),
		AlertDecisionTTL:  config.Duration(30 * time.Minute),
	}, crowdsec.Options{
		Clock:    clk,
		OnPushed: func(sc string) { pushedCh <- sc },
		OnError:  func(error) { errs.Add(1) },
	})
	if err != nil {
		t.Fatalf("crowdsec.New: %v", err)
	}
	stop := exp.Start(context.Background())
	defer stop()

	ip1 := netip.MustParseAddr("203.0.113.10")
	// Shadow events, empty mode, and 5xx server faults never push; first 2 failures stay below threshold=3.
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeShadow, ClientIP: ip1})
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, ClientIP: ip1})
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeEnforce, ClientIP: ip1, Reason: "nonce-cache-full"})
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeEnforce, ClientIP: ip1, Reason: "issue-error"})
	for range 4 {
		_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeEnforce, ClientIP: ip1})
	}
	got := waitAlert(t, alertCh, "challenge-failed alert")
	assertAlert(t, got, crowdsec.ScenarioChallengeFailed, "Ip", "203.0.113.10")

	// Simulate expired JWT on next alert (token.replayed from ip2): must re-login and succeed!
	expireOnce.Store(true)
	ip2 := netip.MustParseAddr("198.51.100.20")
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: ip2})
	assertAlert(t, waitAlert(t, alertCh, "token-replayed alert after 401 reauth"), crowdsec.ScenarioTokenReplayed, "Ip", "198.51.100.20")

	// IPv6 spraying across /56 aggregates into one Range alert (never /128), and zoned IPv6 is ignored.
	pfx56 := netip.MustParsePrefix("2001:db8:abcd:1200::/56")
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("fe80::1%eth0")})
	for _, addr := range []string{"2001:db8:abcd:1201::1", "2001:db8:abcd:1202::2", "2001:db8:abcd:1203::3"} {
		_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr(addr), Prefix: pfx56})
	}
	assertAlert(t, waitAlert(t, alertCh, "IPv6 /56 Range alert"), crowdsec.ScenarioChallengeFailed, "Range", "2001:db8:abcd:1200::/56")

	// Advancing past cooldown/window allows ip1 to alert again.
	clk.Advance(2 * time.Minute)
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: ip1})
	assertAlert(t, waitAlert(t, alertCh, "post-cooldown alert"), crowdsec.ScenarioTokenReplayed, "Ip", "203.0.113.10")
	for range 4 {
		<-pushedCh
	}
	if logins.Load() != 2 || errs.Load() != 0 {
		t.Fatalf("logins=%d errs=%d, want (2, 0)", logins.Load(), errs.Load())
	}
}

func assertAlert(t *testing.T, got pushedAlert, scenario, scope, val string) {
	t.Helper()
	if got.Scenario != scenario || got.Source.Scope != scope || got.Source.Value != val || len(got.Events) != 1 || len(got.Decisions) != 1 || got.Decisions[0].Scope != scope || got.Decisions[0].Value != val || got.Decisions[0].Duration != "30m0s" {
		t.Fatalf("alert = %+v, want scenario=%s scope=%s val=%s", got, scenario, scope, val)
	}
}

func TestCrowdSecExporterRefusesRedirectAndStopCancelsInFlight(t *testing.T) {
	// 1. Redirects must be refused so watcher password / Bearer JWT never leaks to another host.
	var credLeaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		credLeaked.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/watchers/login", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()

	envVar := "AEGIS_TEST_CS_WATCHER_PW"
	t.Setenv(envVar, "pw-s3cr3t")
	errCh := make(chan error, 2)
	expRedir, err := crowdsec.New(config.CrowdSecConfig{
		LAPIURL: redir.URL, AllowInsecureHTTP: true, PushAlerts: true, MachineID: "node", PasswordEnv: envVar,
	}, crowdsec.Options{OnError: func(e error) { errCh <- e }})
	if err != nil {
		t.Fatalf("crowdsec.New redir: %v", err)
	}
	stopRedir := expRedir.Start(context.Background())
	_ = expRedir.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.54")})
	select {
	case gotErr := <-errCh:
		if strings.Contains(gotErr.Error(), "pw-s3cr3t") {
			t.Fatalf("error leaked password: %v", gotErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("expected redirect error")
	}
	stopRedir()
	if credLeaked.Load() {
		t.Fatal("watcher credentials leaked across redirect")
	}

	// 2. Stop() cancels an in-flight hanging HTTP push promptly.
	started, release := make(chan struct{}, 1), make(chan struct{})
	hanging := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer hanging.Close()
	defer close(release) // LIFO: unblock server handler before hanging.Close()

	exp, err := crowdsec.New(config.CrowdSecConfig{
		LAPIURL: hanging.URL, AllowInsecureHTTP: true, PushAlerts: true, MachineID: "node", PasswordEnv: envVar,
	}, crowdsec.Options{})
	if err != nil {
		t.Fatalf("crowdsec.New: %v", err)
	}
	stop := exp.Start(context.Background())
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.55")})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("outbound push never started")
	}
	done := make(chan struct{})
	go func() {
		stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stop() hung on in-flight CrowdSec alert push")
	}
}

func TestCrowdSecExporterAlertsRedirectAndFresh401NoDoubleLogin(t *testing.T) {
	envName := "AEGIS_TEST_CS_VAR2"
	t.Setenv(envName, "watcher-secret")

	// 1. /v1/alerts redirect must refuse without forwarding Bearer JWT.
	var jwtLeaked atomic.Bool
	leakTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		jwtLeaked.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer leakTarget.Close()
	alertsRedir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/watchers/login" {
			_, _ = io.WriteString(w, `{"token":"tok-redir","expire":"2099-01-01T00:00:00Z"}`)
			return
		}
		http.Redirect(w, r, leakTarget.URL+"/v1/alerts", http.StatusTemporaryRedirect)
	}))
	defer alertsRedir.Close()
	errCh := make(chan error, 4)
	expR, err := crowdsec.New(config.CrowdSecConfig{
		LAPIURL: alertsRedir.URL, AllowInsecureHTTP: true, PushAlerts: true, MachineID: "aegis-node", PasswordEnv: envName,
	}, crowdsec.Options{OnError: func(e error) { errCh <- e }})
	if err != nil {
		t.Fatalf("crowdsec.New: %v", err)
	}
	stopR := expR.Start(context.Background())
	_ = expR.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.60")})
	gotErr := <-errCh
	if strings.Contains(gotErr.Error(), "tok-redir") || strings.Contains(gotErr.Error(), "/v1/alerts") {
		t.Fatalf("alerts redirect error leaked secret/URL: %v", gotErr)
	}
	stopR()
	if jwtLeaked.Load() {
		t.Fatal("Bearer JWT leaked across /v1/alerts redirect")
	}

	// 2. Fresh-login 401 must NOT trigger a second redundant login.
	var freshLogins atomic.Int32
	always401 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/watchers/login" {
			freshLogins.Add(1)
			_, _ = io.WriteString(w, `{"token":"tok-401","expire":"2099-01-01T00:00:00Z"}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer always401.Close()
	err401Ch := make(chan error, 2)
	exp401, err := crowdsec.New(config.CrowdSecConfig{
		LAPIURL: always401.URL, AllowInsecureHTTP: true, PushAlerts: true, MachineID: "aegis-node", PasswordEnv: envName,
	}, crowdsec.Options{OnError: func(e error) { err401Ch <- e }})
	if err != nil {
		t.Fatalf("crowdsec.New 401: %v", err)
	}
	stop401 := exp401.Start(context.Background())
	_ = exp401.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.61")})
	if err := <-err401Ch; err == nil {
		t.Fatal("expected non-nil 401 error")
	}
	stop401()
	if freshLogins.Load() != 1 {
		t.Fatalf("fresh-login 401 triggered %d logins, want 1", freshLogins.Load())
	}
}

func TestCrowdSecExporterReloadAndProactiveRefresh(t *testing.T) {
	envName := "AEGIS_TEST_CS_VAR3"
	t.Setenv(envName, "watcher-secret")
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	clk := &stepClock{t: base}
	var expireOnce atomic.Bool
	alertCh := make(chan pushedAlert, 4)
	lapi, logins := newMockAlertLAPIWithExpire(t, &expireOnce, alertCh, base.Add(5*time.Minute).Format(time.RFC3339))
	pushedCh := make(chan string, 4)
	exp, err := crowdsec.New(config.CrowdSecConfig{}, crowdsec.Options{Clock: clk, OnPushed: func(sc string) { pushedCh <- sc }})
	if err != nil {
		t.Fatalf("crowdsec.New disabled: %v", err)
	}
	stop := exp.Start(context.Background())
	defer stop()
	cfgOn := config.CrowdSecConfig{LAPIURL: lapi.URL, AllowInsecureHTTP: true, PushAlerts: true, MachineID: "aegis-node", PasswordEnv: envName}
	commitOn, err := exp.PrepareReload(cfgOn)
	if err != nil {
		t.Fatalf("PrepareReload on: %v", err)
	}
	commitOn()
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.62")})
	<-alertCh
	<-pushedCh
	// Advance within 1m of expiry -> proactive refresh triggers login #2.
	clk.Advance(4*time.Minute + 30*time.Second)
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.63")})
	<-alertCh
	<-pushedCh
	if logins.Load() != 2 {
		t.Fatalf("proactive refresh logins = %d, want 2", logins.Load())
	}
	// Reload off -> subsequent events do not increment pushed.
	commitOff, err := exp.PrepareReload(config.CrowdSecConfig{})
	if err != nil {
		t.Fatalf("PrepareReload off: %v", err)
	}
	commitOff()
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.64")})
	if len(pushedCh) != 0 {
		t.Fatalf("unexpected OnPushed after push_alerts=false")
	}
}

func TestCrowdSecExporterQueueFullAndBoundedTracking(t *testing.T) {
	envName := "AEGIS_TEST_CS_VARQ"
	t.Setenv(envName, "watcher-secret")
	var qFull atomic.Int32
	exp, err := crowdsec.New(config.CrowdSecConfig{
		LAPIURL: "http://127.0.0.1:1", AllowInsecureHTTP: true, PushAlerts: true, MachineID: "node", PasswordEnv: envName,
	}, crowdsec.Options{OnError: func(err error) {
		if err == crowdsec.ErrQueueFull {
			qFull.Add(1)
		}
	}})
	if err != nil {
		t.Fatalf("crowdsec.New: %v", err)
	}
	// Without starting the worker, pushing >4096 distinct IPs exercises both bounded eviction and ErrQueueFull.
	for i := range 4200 {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: ip})
	}
	if qFull.Load() == 0 {
		t.Fatal("expected ErrQueueFull when alert queue is saturated")
	}
}

func FuzzParseLoginResponse(f *testing.F) {
	now := time.Unix(1750000000, 0)
	f.Add(`{"token":"abc.def.ghi","expire":"2099-01-01T00:00:00Z"}`)
	f.Add(`{"token":"bad\r\ninject"}`)
	f.Add(`{"token":"ok"}{"trailing":true}`)
	f.Add(`{}`)
	f.Add(`not-json`)
	f.Fuzz(func(t *testing.T, raw string) {
		tok, exp, err := crowdsec.ParseLoginResponse(strings.NewReader(raw), now)
		if err != nil {
			return
		}
		if tok == "" || exp.IsZero() {
			t.Fatalf("accepted empty token or zero expiry: %q %v", tok, exp)
		}
		if strings.ContainsFunc(tok, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) {
			t.Fatalf("accepted unsafe token bytes: %q", tok)
		}
	})
}
