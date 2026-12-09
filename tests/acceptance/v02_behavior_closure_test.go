package acceptance_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/behavior"
	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/internal/store/bbolt"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const v02BehaviorClosureYAML = `
version: 1
server:
  proxy:
    routes:
      - {name: web, hosts: ["*"], paths: ["/*"], upstream: ORIGIN}
identity:
  trusted_proxies: ["127.0.0.1/32"]
  client_ip_headers: ["X-Real-IP"]
  ja4_header: "X-JA4"
scoring:
  thresholds: {metarefresh: 20, pow: 40, deny: 90}
  pow_difficulty: {min: 4, max: 8}
challenge:
  token:
    signing_keys_file: KEYS
    bind_fields: ["ja4", "ua"]
feeds:
  - {name: safe, type: inline, kind: safelist, cidrs: ["192.0.2.200/32"]}
  - {name: chal, type: inline, kind: challengelist, cidrs: ["203.0.113.0/24"]}
store: {backend: bbolt, path: DB}
behavior:
  enabled: true
  max_entries: 1000
  replay_threshold: 3
  replay_window: 5m
  buckets:
    - {name: scrape_burst, scope: ip, window: 1m, limit: 3, score_delta: 45, bypass_pass: true}
    - {name: jti_replay, scope: ip, event: token.replayed, window: 30m, limit: 0, score_delta: 95}
    - {name: cgnat_abandon, scope: ip+ja4, event: challenge.abandoned, window: 5m, limit: 2, score_delta: 30}
    - {name: verify_flood, scope: ip, event: challenge.failed, window: 1m, limit: 2, score_delta: 50}
`

type closureStack struct {
	srv    *httptest.Server
	client *http.Client
	clock  *stepClock
	events chan engine.Event
}

func newClosureStack(t *testing.T) closureStack {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	t.Cleanup(origin.Close)
	yml := strings.NewReplacer(
		"ORIGIN", origin.URL,
		"KEYS", strconv.Quote(writeTestKeys(t)),
		"DB", strconv.Quote(filepath.Join(t.TempDir(), "aegis.db")),
	).Replace(v02BehaviorClosureYAML)
	cfg, err := config.Decode(strings.NewReader(yml))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	clk := newStepClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	st, err := bbolt.Open(cfg.Store.Path, clk, nil)
	if err != nil {
		t.Fatalf("bbolt.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	feedStore, err := feeds.New(cfg.Feeds)
	if err != nil {
		t.Fatalf("feeds.New: %v", err)
	}
	pol, err := policy.New(cfg.Policies)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	metrics := telemetry.NewMetrics()
	beh, err := behavior.New(clk, cfg.Behavior, behavior.Options{OnEvict: metrics.IncBehaviorEviction})
	if err != nil {
		t.Fatalf("behavior.New: %v", err)
	}
	ext := mustIdentity(t, cfg.Identity)
	t.Cleanup(func() { _ = ext.Close() })
	evCh := make(chan engine.Event, 128)
	bus := engine.NewEventBus(256, metrics.IncEventsDropped, &chanSink{events: evCh})
	t.Cleanup(bus.Start(context.Background()))
	eng := engine.New(clk, pol, store.NewDecisionProvider(st), feedStore, beh)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	codec := challenge.NewHS256Codec(clk)
	mustLoadCodec(t, codec, cfg.Challenge.Token.SigningKeysFile)
	chal := challenge.NewChallenger(codec, challenge.NewNonceCache(clk, 0, metrics.IncNonceCacheFull), metrics, cfg.Challenge)
	h, err := proxy.New(eng, ext, metrics, nil, proxy.Options{EventBus: bus, Challenger: chal, Recorder: beh})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return closureStack{srv: srv, client: client, clock: clk, events: evCh}
}

func (s closureStack) do(t *testing.T, method, path, ip, ja4, ua string, form url.Values, ck *http.Cookie) (int, http.Header, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, s.srv.URL+path, body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Real-IP", ip)
	if ja4 != "" {
		req.Header.Set("X-JA4", ja4)
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", acceptHTML)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if ck != nil {
		req.AddCookie(ck)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s): %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(raw)
}

func (s closureStack) solveCookie(t *testing.T, ip, ja4, ua string) *http.Cookie {
	t.Helper()
	code, _, body := s.do(t, http.MethodGet, "/start", ip, ja4, ua, nil, nil)
	if code != http.StatusForbidden || !strings.Contains(body, "data-nonce") {
		t.Fatalf("expected PoW challenge for %s, got %d", ip, code)
	}
	form := solvePoW(t, body)
	code, hdr, vbody := s.do(t, http.MethodPost, verifyPath, ip, ja4, ua, form, nil)
	if code != http.StatusSeeOther {
		t.Fatalf("verify = %d %q, want 303", code, vbody)
	}
	for _, c := range (&http.Response{Header: hdr}).Cookies() {
		if c.Name == "aegis_pass" && c.Value != "" {
			return c
		}
	}
	t.Fatalf("missing aegis_pass cookie in %v", hdr.Values("Set-Cookie"))
	return nil
}

func TestV02BehaviorPassBurstReplayCGNATAndVerifyFlood(t *testing.T) {
	s := newClosureStack(t)
	s.assertPassBurstOverridesCookie(t)
	s.assertMultiBindingReplayEscalatesAndRespectsSafelist(t)
	s.assertCGNATAbandonIsolation(t)
	s.assertVerifyFloodRateLimited(t)
}

func (s closureStack) assertPassBurstOverridesCookie(t *testing.T) {
	t.Helper()
	// Solve-Once, Scrape-Fast: valid pass cookie passes up to limit (3), then bypass_pass overrides it.
	cookie := s.solveCookie(t, "203.0.113.10", browserJA4, browserUA)
	for i := range 2 {
		if code, _, _ := s.do(t, http.MethodGet, "/ok", "203.0.113.10", browserJA4, browserUA, nil, cookie); code != http.StatusOK {
			t.Fatalf("pass request %d = %d, want 200", i+1, code)
		}
	}
	if code, _, body := s.do(t, http.MethodGet, "/burst", "203.0.113.10", browserJA4, browserUA, nil, cookie); code != http.StatusForbidden || !strings.Contains(body, "data-nonce") {
		t.Fatalf("scrape-fast burst with valid pass cookie = %d, want PoW re-challenge (bypass_pass)", code)
	}
}

func (s closureStack) assertMultiBindingReplayEscalatesAndRespectsSafelist(t *testing.T) {
	t.Helper()
	replayCookie := s.solveCookie(t, "203.0.113.20", browserJA4, browserUA)
	// Binding #1: original solver uses cookie once -> 200.
	if code, _, _ := s.do(t, http.MethodGet, "/ok", "203.0.113.20", browserJA4, browserUA, nil, replayCookie); code != http.StatusOK {
		t.Fatalf("original solver with replayCookie = %d, want 200", code)
	}
	// Binding #2: different JA4 -> single mismatch re-challenges, NOT denied.
	if code, _, body := s.do(t, http.MethodGet, "/ok", "203.0.113.21", otherJA4, browserUA, nil, replayCookie); code != http.StatusForbidden || !strings.Contains(body, "data-nonce") {
		t.Fatalf("2nd binding = %d, want PoW re-challenge (no deny)", code)
	}
	// Binding #3: third distinct binding hits replay_threshold=3 -> token.replayed -> hard 403 deny for 30m window.
	if code, _, body := s.do(t, http.MethodGet, "/ok", "203.0.113.22", otherJA4, browserUA+" Scraper/1", nil, replayCookie); code != http.StatusForbidden || strings.Contains(body, "data-nonce") {
		t.Fatalf("3rd distinct binding = %d (challenge=%v), want hard 403 deny", code, strings.Contains(body, "data-nonce"))
	}
	s.waitEventKind(t, engine.EventTokenReplayed)
	// Subsequent request from the denied replayer without the cookie stays denied inside the 30m window.
	if code, _, body := s.do(t, http.MethodGet, "/ok", "203.0.113.22", otherJA4, browserUA, nil, nil); code != http.StatusForbidden || strings.Contains(body, "data-nonce") {
		t.Fatalf("replayer follow-up inside window = %d (challenge=%v), want hard 403 deny", code, strings.Contains(body, "data-nonce"))
	}
	// Original binding reusing the confirmed-replayed cookie is also denied.
	if code, _, body := s.do(t, http.MethodGet, "/ok", "203.0.113.20", browserJA4, browserUA, nil, replayCookie); code != http.StatusForbidden || strings.Contains(body, "data-nonce") {
		t.Fatalf("original binding reusing confirmed-replayed cookie = %d (challenge=%v), want hard 403 deny", code, strings.Contains(body, "data-nonce"))
	}
	// Global safelist always overrides behavioral buckets even when presenting a replayed cookie.
	if code, _, _ := s.do(t, http.MethodGet, "/ok", "192.0.2.200", otherJA4, "VerifiedCrawler/1", nil, replayCookie); code != http.StatusOK {
		t.Fatalf("safelisted IP with replayed cookie = %d, want 200", code)
	}
}

func (s closureStack) assertCGNATAbandonIsolation(t *testing.T) {
	t.Helper()
	sharedIP := "203.0.113.30"
	for range 3 {
		code, _, body := s.do(t, http.MethodGet, "/p", sharedIP, otherJA4, "LinkBot/1.0", nil, nil)
		if code != http.StatusForbidden || !strings.Contains(body, "data-nonce") {
			t.Fatalf("sharedIP bot abandon = %d, want PoW", code)
		}
	}
	s.clock.Advance(2 * time.Minute)
	_, _, botBody := s.do(t, http.MethodGet, "/p", sharedIP, otherJA4, "LinkBot/1.0", nil, nil)
	_, _, humanBody := s.do(t, http.MethodGet, "/p", sharedIP, browserJA4, browserUA, nil, nil)
	if !strings.Contains(humanBody, `data-difficulty="4"`) {
		t.Fatalf("human on shared CGNAT IP got elevated difficulty:\n%s", humanBody)
	}
	if strings.Contains(botBody, `data-difficulty="4"`) {
		t.Fatalf("abandoning bot on shared CGNAT IP did not get elevated difficulty:\n%s", botBody)
	}
}

func (s closureStack) assertVerifyFloodRateLimited(t *testing.T) {
	t.Helper()
	floodIP := "198.51.100.55"
	badForm := url.Values{"token": {"bad.tok.sig"}, "solution": {"0"}}
	for range 3 {
		if code, _, _ := s.do(t, http.MethodPost, verifyPath, floodIP, browserJA4, browserUA, badForm, nil); code != http.StatusForbidden {
			t.Fatalf("initial invalid verify = %d, want 403", code)
		}
	}
	if code, hdr, _ := s.do(t, http.MethodPost, verifyPath, floodIP, browserJA4, browserUA, badForm, nil); code != http.StatusTooManyRequests || hdr.Get("Cache-Control") != "no-store, private" {
		t.Fatalf("flooded /verify = (%d, Cache-Control=%q), want (429, no-store, private)", code, hdr.Get("Cache-Control"))
	}
}

func (s closureStack) waitEventKind(t *testing.T, want engine.EventKind) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev := <-s.events:
			if ev.Kind == want {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for event %q", want)
		}
	}
}
