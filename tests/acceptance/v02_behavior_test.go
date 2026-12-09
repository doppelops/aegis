package acceptance_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/behavior"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/internal/store/bbolt"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const v02BehaviorYAML = `
version: 1
server:
  proxy:
    routes:
      - {name: web, hosts: ["*"], paths: ["/*"], upstream: ORIGIN}
identity:
  trusted_proxies: ["127.0.0.1/32"]
  client_ip_headers: ["X-Real-IP"]
scoring:
  thresholds: {metarefresh: 20, pow: 40, deny: 90}
  pow_difficulty: {min: 4, max: 8}
challenge:
  token:
    signing_keys_file: KEYS
store: {backend: bbolt, path: DB}
behavior:
  enabled: true
  max_entries: 1000
  buckets:
    - {name: request_burst, scope: ip, window: 1m, limit: 5, score_delta: 45}
    - {name: not_found_storm, scope: prefix, match_status: [404, 410], window: 2m, limit: 3, score_delta: 50}
`

type behaviorStack struct {
	srv    *httptest.Server
	client *http.Client
	clock  *stepClock
}

func newBehaviorStack(t *testing.T) behaviorStack {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/missing") {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "origin-ok")
	}))
	t.Cleanup(origin.Close)
	yml := strings.NewReplacer(
		"ORIGIN", origin.URL, "KEYS", strconv.Quote(writeTestKeys(t)), "DB", strconv.Quote(filepath.Join(t.TempDir(), "aegis.db")),
	).Replace(v02BehaviorYAML)
	cfg, err := config.Decode(strings.NewReader(yml))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	clk := newStepClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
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
	bus := engine.NewEventBus(256, metrics.IncEventsDropped)
	t.Cleanup(bus.Start(context.Background()))
	eng := engine.New(clk, pol, store.NewDecisionProvider(st), feedStore, beh)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	h, err := proxy.New(eng, ext, metrics, nil, proxy.Options{EventBus: bus, Challenger: newTestChallenger(t, cfg, metrics), Recorder: beh})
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
	return behaviorStack{srv: srv, client: client, clock: clk}
}

func (s behaviorStack) get(t *testing.T, ip, path, accept string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, s.srv.URL+path, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", accept)
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (s behaviorStack) assertStatus(t *testing.T, ip, path string, want int) {
	t.Helper()
	if got, body := s.get(t, ip, path, acceptHTML); got != want {
		t.Fatalf("GET %s from %s = %d (%.80q), want %d", path, ip, got, body, want)
	}
}

func (s behaviorStack) assertPoW(t *testing.T, ip, path string) {
	t.Helper()
	status, body := s.get(t, ip, path, acceptHTML)
	if status != http.StatusForbidden || !strings.Contains(body, `id="aegis-pow"`) {
		t.Fatalf("browser GET %s from %s = %d (%.120q), want 403 PoW challenge HTML", path, ip, status, body)
	}
	if status, _ := s.get(t, ip, path, "*/*"); status != http.StatusTooManyRequests {
		t.Fatalf("non-browser GET %s from %s = %d, want 429 JSON", path, ip, status)
	}
}

func TestV02_BehaviorRequestBurstChallengesAndRecoversAfterWindow(t *testing.T) {
	s := newBehaviorStack(t)
	const ipA, ipB = "192.0.2.10", "192.0.2.20"
	for i := range 5 {
		s.assertStatus(t, ipA, "/page?i="+strconv.Itoa(i), http.StatusOK)
	}
	// The 6th request in the window exceeds limit 5 -> behavior:request_burst (+45) -> PoW tier.
	s.assertPoW(t, ipA, "/page")
	s.assertStatus(t, ipB, "/page", http.StatusOK)

	s.clock.Advance(61 * time.Second)
	s.assertStatus(t, ipA, "/page", http.StatusOK)
}

func TestV02_BehaviorNotFoundStormEscalatesWholePrefix(t *testing.T) {
	s := newBehaviorStack(t)
	const scanner, neighbor, outsider = "198.51.100.10", "198.51.100.77", "203.0.113.5"
	for range 3 {
		s.assertStatus(t, scanner, "/missing", http.StatusNotFound)
	}
	s.assertStatus(t, neighbor, "/ok", http.StatusOK)
	// The 4th 404 from the /24 exceeds limit 3; every IP in that prefix now carries +50.
	s.assertStatus(t, scanner, "/missing", http.StatusNotFound)
	s.assertPoW(t, neighbor, "/ok")
	s.assertStatus(t, outsider, "/ok", http.StatusOK)

	s.clock.Advance(2*time.Minute + time.Second)
	s.assertStatus(t, neighbor, "/ok", http.StatusOK)
}
