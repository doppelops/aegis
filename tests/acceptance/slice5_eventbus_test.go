package acceptance_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const slice5YAMLTemplate = `
version: 1
server:
  proxy:
    routes:
      - {name: web, hosts: ["*"], paths: ["/*"], upstream: %s}
identity:
  trusted_proxies: ["127.0.0.1/32"]
  client_ip_headers: ["X-Real-IP"]
feeds:
  - {name: local-block, type: inline, kind: blocklist, cidrs: ["198.51.100.0/24"]}
`

// chanSink forwards events to a channel; when gate is non-nil, Handle blocks until it closes.
type chanSink struct {
	events  chan engine.Event
	entered chan struct{}
	gate    chan struct{}
}

func (s *chanSink) Name() string { return "chan" }

func (s *chanSink) Handle(ctx context.Context, ev engine.Event) error {
	if s.entered != nil {
		s.entered <- struct{}{}
	}
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.events <- ev
	return nil
}

func newEventStack(t *testing.T, bus *engine.EventBus, metrics *telemetry.Metrics) *httptest.Server {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	t.Cleanup(origin.Close)
	cfg, err := config.Decode(strings.NewReader(strings.ReplaceAll(slice5YAMLTemplate, "%s", origin.URL)))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	feedStore, err := feeds.New(cfg.Feeds)
	if err != nil {
		t.Fatalf("feeds.New: %v", err)
	}
	ext := mustIdentity(t, cfg.Identity)
	t.Cleanup(func() { _ = ext.Close() })
	eng := engine.New(nil, nil, feedStore)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	h, err := proxy.New(eng, ext, metrics, nil, proxy.Options{EventBus: bus})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	srv.Client().Timeout = 5 * time.Second // a blocking Publish would surface as a timeout, not a hang
	return srv
}

func waitEvent(t *testing.T, ch <-chan engine.Event) engine.Event {
	t.Helper()
	select {
	case ev := <-ch:
		return ev
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for event")
		return engine.Event{}
	}
}

func TestSlice5a2_ProxyPublishesDecisionEvents(t *testing.T) {
	metrics := telemetry.NewMetrics()
	sink := &chanSink{events: make(chan engine.Event, 4)}
	bus := engine.NewEventBus(16, metrics.IncEventsDropped, sink)
	stop := bus.Start(context.Background())
	defer stop()
	srv := newEventStack(t, bus, metrics)

	assertProxyStatus(t, srv, "203.0.113.10", http.StatusOK, false)
	allowed := waitEvent(t, sink.events)
	if allowed.Kind != engine.EventRequestAllowed || allowed.Action != engine.ActionAllow || allowed.Route != "web" ||
		allowed.ClientIP != netip.MustParseAddr("203.0.113.10") || allowed.Mode != engine.ModeEnforce || allowed.Timestamp.IsZero() {
		t.Fatalf("allowed event = %+v", allowed)
	}

	assertProxyStatus(t, srv, "198.51.100.9", http.StatusForbidden, true)
	denied := waitEvent(t, sink.events)
	if denied.Kind != engine.EventRequestDenied || denied.Action != engine.ActionDeny || denied.ClientIP != netip.MustParseAddr("198.51.100.9") || denied.Reason == "" {
		t.Fatalf("denied event = %+v", denied)
	}
}

func TestSlice5a2_SaturatedBusDropsWithoutStallingResponses(t *testing.T) {
	metrics := telemetry.NewMetrics()
	sink := &chanSink{events: make(chan engine.Event, 8), entered: make(chan struct{}, 8), gate: make(chan struct{})}
	bus := engine.NewEventBus(1, metrics.IncEventsDropped, sink)
	stop := bus.Start(context.Background())
	var once sync.Once
	release := func() { once.Do(func() { close(sink.gate) }); stop() }
	t.Cleanup(release) // never leak a worker parked in the gated sink if an assertion fails
	srv := newEventStack(t, bus, metrics)

	// First event parks the worker inside the stalled sink; second fills the 1-slot queue.
	assertProxyStatus(t, srv, "203.0.113.10", http.StatusOK, false)
	<-sink.entered
	for range 4 {
		assertProxyStatus(t, srv, "203.0.113.11", http.StatusOK, false)
	}
	assertMetricsContain(t, metrics, "aegis_events_dropped_total 3")

	release()
	if got := len(sink.events); got != 2 {
		t.Fatalf("delivered events = %d, want 2 (1 in-flight + 1 queued)", got)
	}
}

type stepClock struct{ ns atomic.Int64 }

func (c *stepClock) Now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *stepClock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

func newStepClock(start time.Time) *stepClock {
	c := &stepClock{}
	c.ns.Store(start.UnixNano())
	return c
}

func TestSlice5a2_NonceCacheSpendAtVerifyIsSingleUseAndFailsClosed(t *testing.T) {
	metrics := telemetry.NewMetrics()
	clock := newStepClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	nonces := challenge.NewNonceCache(clock, 2, metrics.IncNonceCacheFull)
	issued := clock.Now()
	const ttl = time.Minute

	// Two solved challenges spent at /verify; the second solution for "a" is a replay.
	if err := nonces.Spend("a", issued.Add(ttl)); err != nil {
		t.Fatalf("Spend(a): %v", err)
	}
	if err := nonces.Spend("a", issued.Add(ttl)); !errors.Is(err, challenge.ErrNonceReplayed) {
		t.Fatalf("replayed Spend(a) = %v, want ErrNonceReplayed", err)
	}
	clock.Advance(ttl / 2)
	if err := nonces.Spend("b", clock.Now().Add(ttl)); err != nil {
		t.Fatalf("Spend(b): %v", err)
	}

	// Saturated with live spent nonces: fail closed rather than evict and permit a replay.
	if err := nonces.Spend("c", clock.Now().Add(ttl)); !errors.Is(err, challenge.ErrNonceCacheFull) {
		t.Fatalf("Spend on full cache = %v, want ErrNonceCacheFull", err)
	}
	assertMetricsContain(t, metrics, "aegis_nonce_cache_full_total 1")
	if err := nonces.Spend("b", clock.Now().Add(ttl)); !errors.Is(err, challenge.ErrNonceReplayed) {
		t.Fatalf("replayed Spend(b) on full cache = %v, want ErrNonceReplayed", err)
	}

	// Once "a" expires its slot is reclaimed before the capacity check, and its token can no longer verify.
	clock.Advance(ttl / 2)
	if err := nonces.Spend("c", clock.Now().Add(ttl)); err != nil {
		t.Fatalf("Spend(c) after expired entry evicted: %v", err)
	}
	if err := nonces.Spend("a", issued.Add(ttl)); !errors.Is(err, challenge.ErrNonceInvalid) {
		t.Fatalf("Spend(a) with expired token = %v, want ErrNonceInvalid", err)
	}
	if err := nonces.Spend("", clock.Now().Add(ttl)); !errors.Is(err, challenge.ErrNonceInvalid) {
		t.Fatalf("Spend(\"\") = %v, want ErrNonceInvalid", err)
	}
	assertMetricsContain(t, metrics, "aegis_nonce_cache_full_total 1")
}
