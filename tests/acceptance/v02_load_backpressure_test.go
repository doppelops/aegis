package acceptance_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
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

const v02LoadBackpressureYAML = `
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
  pow_difficulty: {min: 4, max: 10}
  load_backpressure:
    enabled: true
    p95_latency_ms_trigger: 500
    max_score_offset: 25
    window: 30s
    min_samples: 5
challenge:
  token:
    signing_keys_file: KEYS
feeds:
  - {name: safe, type: inline, kind: safelist, cidrs: ["192.0.2.200/32"]}
  - {name: chal, type: inline, kind: challengelist, cidrs: ["203.0.113.0/24"]}
store: {backend: bbolt, path: DB}
`

type loadStack struct {
	srv     *httptest.Server
	client  *http.Client
	clock   *stepClock
	metrics *telemetry.Metrics
	tracker *behavior.LoadTracker
	delayNs *atomic.Int64
	sent    *int // slow-origin requests sent so far
}

func newLoadStack(t *testing.T) loadStack {
	t.Helper()
	clk := newStepClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	var delayNs atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if d := time.Duration(delayNs.Load()); d > 0 {
			clk.Advance(d)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "origin-ok")
	}))
	t.Cleanup(origin.Close)

	yml := strings.NewReplacer(
		"ORIGIN", origin.URL,
		"KEYS", strconv.Quote(writeTestKeys(t)),
		"DB", strconv.Quote(filepath.Join(t.TempDir(), "aegis.db")),
	).Replace(v02LoadBackpressureYAML)
	cfg, err := config.Decode(strings.NewReader(yml))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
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
	tracker, err := behavior.NewLoadTracker(clk, cfg.Scoring.LoadBackpressure, metrics.SetLoadBackpressure)
	if err != nil {
		t.Fatalf("NewLoadTracker: %v", err)
	}
	ext := mustIdentity(t, cfg.Identity)
	t.Cleanup(func() { _ = ext.Close() })
	eng := engine.New(clk, pol, store.NewDecisionProvider(st), feedStore, tracker)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	h, err := proxy.New(eng, ext, metrics, nil, proxy.Options{
		Clock:           clk,
		Challenger:      newTestChallenger(t, cfg, metrics),
		OnOriginLatency: tracker.RecordClientLatency,
	})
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
	return loadStack{srv: srv, client: client, clock: clk, metrics: metrics, tracker: tracker, delayNs: &delayNs, sent: new(int)}
}

func (s loadStack) get(t *testing.T, ip string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, s.srv.URL+"/", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return resp.StatusCode, string(body)
}

func (s loadStack) sendOrigin(t *testing.T, count int, delay time.Duration) {
	t.Helper()
	s.delayNs.Store(int64(delay))
	for range count {
		// A different network each time: one client's repeats count as a single slow sample.
		*s.sent++
		if code, _ := s.get(t, fmt.Sprintf("198.18.%d.10", *s.sent)); code != http.StatusOK {
			t.Fatalf("origin request got %d, want 200", code)
		}
	}
}

func (s loadStack) assertChallengeDifficulty(t *testing.T, label string, want int) {
	t.Helper()
	code, body := s.get(t, "203.0.113.5")
	needle := `data-difficulty="` + strconv.Itoa(want) + `"`
	if code != http.StatusForbidden || !strings.Contains(body, needle) {
		t.Fatalf("%s: expected 403 with %s, got code=%d body=%s", label, needle, code, body)
	}
}

func (s loadStack) assertMetric(t *testing.T, needle string) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), needle) {
		t.Fatalf("expected %q in metrics:\n%s", needle, rec.Body.String())
	}
}

func TestV02LoadBackpressureRampsAndRecovers(t *testing.T) {
	s := newLoadStack(t)

	// Baseline: fewer than min_samples (5) slow requests must not trigger backpressure.
	s.sendOrigin(t, 4, 1200*time.Millisecond)
	s.assertChallengeDifficulty(t, "below min_samples", 4)

	// 5th slow sample (1200ms >= 2*500ms trigger) activates full max_score_offset (+25):
	// challengelist (40) + load (+25) = 65 -> difficulty = 4 + (65-40)*(10-4)/(90-40) = 7.
	s.sendOrigin(t, 1, 1200*time.Millisecond)
	s.assertChallengeDifficulty(t, "max backpressure", 7)
	s.assertMetric(t, "aegis_load_score_offset 25")
	s.assertMetric(t, "aegis_origin_p95_latency_seconds 1.2")

	// Safelisted client still bypasses backpressure completely.
	if code, body := s.get(t, "192.0.2.200"); code != http.StatusOK || body != "origin-ok" {
		t.Fatalf("safelist client under backpressure got code=%d body=%q, want 200 origin-ok", code, body)
	}

	// Valid PoW pass-cookie holder is never penalized or denied by load_backpressure.
	res, err := s.tracker.Evaluate(t.Context(), &engine.EvalSnapshot{Meta: engine.RequestMeta{PassTier: engine.ActionPoW}})
	if err != nil || res.ScoreDelta != 0 {
		t.Fatalf("valid pass-cookie holder got load offset (%+v, %v), want 0", res, err)
	}

	// Recovery via window expiry (without hitting origin) avoids a challenge-starvation feedback loop.
	s.clock.Advance(31 * time.Second)
	s.assertChallengeDifficulty(t, "after window expiry", 4)
	s.assertMetric(t, "aegis_load_score_offset 0")

	// Partial ramp: 5 samples at 750ms (1.5x trigger) -> half offset (+13), difficulty 5.
	s.sendOrigin(t, 5, 750*time.Millisecond)
	s.assertChallengeDifficulty(t, "1.5x trigger", 5)

	// Hot reload disabling load_backpressure immediately clears offset & returns baseline difficulty.
	commit, err := s.tracker.PrepareReload(config.LoadBackpressureConfig{Enabled: false})
	if err != nil {
		t.Fatalf("PrepareReload disable: %v", err)
	}
	commit()
	s.assertChallengeDifficulty(t, "after reload disable", 4)
}
