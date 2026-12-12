package proxy_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type lockedSink struct {
	mu     sync.Mutex
	events []engine.Event
}

func (*lockedSink) Name() string { return "locked-capture" }
func (s *lockedSink) Handle(_ context.Context, ev engine.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
	return nil
}

func (s *lockedSink) kind(k engine.EventKind) []engine.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []engine.Event
	for _, ev := range s.events {
		if ev.Kind == k {
			out = append(out, ev)
		}
	}
	return out
}

// responseEnv is a proxy in front of the given origin handler whose events go to a sink.
func responseEnv(t *testing.T, record bool, proto string, action engine.Action, origin http.HandlerFunc) (*proxy.Handler, *lockedSink, func()) {
	t.Helper()
	srv := httptest.NewServer(origin)
	t.Cleanup(srv.Close)
	sink := &lockedSink{}
	bus := engine.NewEventBus(64, nil, sink).RecordRequests(record)
	stop := bus.Start(context.Background())
	t.Cleanup(stop)
	eng := engine.New(nil, scriptedPolicy{action: action})
	snap := engine.RuntimeSnapshot{Enforcement: engine.ModeEnforce, Routes: []engine.Route{{Name: "site", Upstream: srv.URL, Protocol: proto}}}
	if err := eng.Reload(snap); err != nil {
		t.Fatal(err)
	}
	h, err := proxy.New(eng, agentExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{EventBus: bus})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatal(err)
	}
	return h, sink, stop
}

func get(h http.Handler, path string) {
	req := httptest.NewRequest(http.MethodGet, "http://site.example"+path, nil)
	req.Header.Set("User-Agent", "probe/1")
	h.ServeHTTP(httptest.NewRecorder(), req)
}

func TestEventsRecordWhatWasSentBack(t *testing.T) {
	body := strings.Repeat("x", 5000)
	origin := func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(30 * time.Millisecond)
		w.Header().Set("Content-Type", "Text/HTML; charset=utf-8")
		_, _ = io.WriteString(w, body)
	}
	for _, tc := range []struct {
		name, proto, path string
		action            engine.Action
		kind              engine.EventKind
		status            int
		contentType       string
		bytes             int64 // -1: any size above zero
	}{
		{"allowed", "", "/page", engine.ActionAllow, engine.EventRequestAllowed, 200, "text/html", 5000},
		{"denied by a web route", "", "/", engine.ActionDeny, engine.EventRequestDenied, 403, "text/plain", int64(len("Forbidden\n"))},
		{"refused on an MCP route", "mcp", "/mcp", engine.ActionPoW, engine.EventRequestDenied, 429, "application/json", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, sink, stop := responseEnv(t, true, tc.proto, tc.action, origin)
			get(h, tc.path)
			stop()
			evs := sink.kind(tc.kind)
			if len(evs) != 1 {
				t.Fatalf("%d %s events, want 1", len(evs), tc.kind)
			}
			ev := evs[0]
			sizeOK := ev.ResponseBytes == tc.bytes || (tc.bytes < 0 && ev.ResponseBytes > 0)
			if ev.StatusCode != tc.status || ev.ContentType != tc.contentType || !sizeOK || ev.Path != tc.path || ev.UserAgent != "probe/1" {
				t.Errorf("event = %+v, want status %d, %s, %d bytes, with the path and User-Agent", ev, tc.status, tc.contentType, tc.bytes)
			}
			if tc.kind == engine.EventRequestAllowed && (ev.LatencyMs < 25 || ev.LatencyMs > 5000) {
				t.Errorf("latency = %dms, want about the upstream's 30ms", ev.LatencyMs)
			}
		})
	}
}

func TestEventsLeaveOutTheResponseUnlessAsked(t *testing.T) {
	for _, action := range []engine.Action{engine.ActionAllow, engine.ActionDeny} {
		h, sink, stop := responseEnv(t, false, "", action, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "hello")
		})
		get(h, "/page")
		stop()
		sink.mu.Lock()
		for _, ev := range sink.events {
			if ev.StatusCode != 0 || ev.LatencyMs != 0 || ev.ResponseBytes != 0 || ev.ContentType != "" || ev.Path != "" {
				t.Errorf("%s with request details off: %+v kept response or request details", action, ev)
			}
		}
		if len(sink.events) == 0 {
			t.Errorf("%s: no events at all", action)
		}
		sink.mu.Unlock()
	}
}

// A long-lived stream must not keep its event from the Events page until it ends.
func TestStreamEventIsPublishedWhenTheStreamStarts(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	h, sink, _ := responseEnv(t, true, "", engine.ActionAllow, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(started)
		<-release
		_, _ = io.WriteString(w, "data: late\n\n")
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/events", nil)
		req.Host = "site.example"
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}()
	<-started
	deadline := time.Now().Add(3 * time.Second)
	for len(sink.kind(engine.EventRequestAllowed)) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	evs := sink.kind(engine.EventRequestAllowed)
	close(release)
	<-done
	if len(evs) != 1 || evs[0].StatusCode != 200 || evs[0].ContentType != "text/event-stream" || evs[0].ResponseBytes != 0 {
		t.Fatalf("stream events while it was still open = %+v, want one 200 text/event-stream with no size", evs)
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(sink.kind(engine.EventRequestAllowed)); n != 1 {
		t.Errorf("%d allowed events after the stream ended, want exactly 1", n)
	}
}
