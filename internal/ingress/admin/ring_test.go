package admin_test

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

func ringScores(evs []engine.Event) []int {
	out := make([]int, len(evs))
	for i, ev := range evs {
		out[i] = ev.Score
	}
	return out
}

func TestEventRingWrapAroundAndLimit(t *testing.T) {
	r := admin.NewEventRing(3)
	if r.Name() != "admin-ring" {
		t.Fatalf("Name = %q", r.Name())
	}
	if got := r.Recent(0); len(got) != 0 {
		t.Fatalf("empty ring Recent = %v", got)
	}
	for i := 1; i <= 2; i++ {
		_ = r.Handle(context.Background(), engine.Event{Score: i})
	}
	if got := ringScores(r.Recent(0)); !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("partial ring = %v, want [1 2]", got)
	}
	for i := 3; i <= 7; i++ {
		_ = r.Handle(context.Background(), engine.Event{Score: i})
	}
	cases := []struct {
		limit int
		want  []int
	}{{0, []int{5, 6, 7}}, {2, []int{6, 7}}, {1, []int{7}}, {99, []int{5, 6, 7}}}
	for _, tc := range cases {
		if got := ringScores(r.Recent(tc.limit)); !slices.Equal(got, tc.want) {
			t.Fatalf("Recent(%d) = %v, want %v", tc.limit, got, tc.want)
		}
	}
	if got := len(admin.NewEventRing(0).Recent(0)); got != 0 {
		t.Fatalf("default-capacity ring not empty: %d", got)
	}
}

func TestEventRingSubscribeFanOutUnsubscribeAndClose(t *testing.T) {
	r := admin.NewEventRing(4)
	a, cancelA, err := r.Subscribe()
	if err != nil {
		t.Fatalf("Subscribe a: %v", err)
	}
	b, cancelB, err := r.Subscribe()
	if err != nil {
		t.Fatalf("Subscribe b: %v", err)
	}
	_ = r.Handle(context.Background(), engine.Event{Kind: engine.EventRequestDenied, Score: 9})
	if ev := <-a; ev.Score != 9 {
		t.Fatalf("subscriber a got %+v", ev)
	}
	if ev := <-b; ev.Score != 9 {
		t.Fatalf("subscriber b got %+v", ev)
	}

	cancelA()
	cancelA() // idempotent
	if _, ok := <-a; ok {
		t.Fatal("cancelled subscriber channel still open")
	}
	_ = r.Handle(context.Background(), engine.Event{Score: 10})
	if ev := <-b; ev.Score != 10 {
		t.Fatalf("remaining subscriber got %+v", ev)
	}

	// A stalled subscriber never blocks Handle; overflow events are dropped for that subscriber only.
	for i := range 200 {
		_ = r.Handle(context.Background(), engine.Event{Score: 100 + i})
	}
	if got := ringScores(r.Recent(0)); !slices.Equal(got, []int{296, 297, 298, 299}) {
		t.Fatalf("ring after overflow = %v", got)
	}

	r.Close()
	cancelB() // safe after Close
	for range b {
	}
	if _, _, err := r.Subscribe(); err == nil {
		t.Fatal("Subscribe after Close succeeded")
	}
}

func TestEventRingSubscriberCap(t *testing.T) {
	r := admin.NewEventRing(1)
	var cancels []func()
	for {
		_, cancel, err := r.Subscribe()
		if err != nil {
			break
		}
		cancels = append(cancels, cancel)
		if len(cancels) > 1000 {
			t.Fatal("subscriber count is unbounded")
		}
	}
	if len(cancels) == 0 {
		t.Fatal("no subscriber admitted")
	}
	cancels[0]()
	if _, _, err := r.Subscribe(); err != nil {
		t.Fatalf("slot not released after cancel: %v", err)
	}
}

func newEventsServer(t *testing.T) (*admin.EventRing, *httptest.Server) {
	t.Helper()
	ring := admin.NewEventRing(8)
	srv := httptest.NewServer(admin.New(telemetry.NewMetrics(), admin.Options{Config: config.Default(), Events: ring}))
	t.Cleanup(srv.Close)
	t.Cleanup(ring.Close)
	return ring, srv
}

func getStatusBody(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url) //nolint:gosec // G107: test-controlled loopback URL
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func TestEventsEndpointSnapshotAndLimitValidation(t *testing.T) {
	ring, srv := newEventsServer(t)
	_ = ring.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeIssued, Score: 41, Route: "web"})
	_ = ring.Handle(context.Background(), engine.Event{Kind: engine.EventRequestAllowed, Score: 2})

	code, body := getStatusBody(t, srv.URL+"/api/v1/events?limit=1")
	if code != http.StatusOK || !strings.Contains(body, `"kind":"request.allowed"`) || strings.Contains(body, "challenge.issued") {
		t.Fatalf("limit=1 snapshot = %d %s, want only the newest event", code, body)
	}
	if strings.Contains(body, `"client_ip"`) {
		t.Fatalf("zero client_ip should be omitted: %s", body)
	}
	for _, q := range []string{"limit=-1", "limit=x"} {
		if code, _ := getStatusBody(t, srv.URL+"/api/v1/events?"+q); code != http.StatusBadRequest {
			t.Fatalf("GET events?%s = %d, want 400", q, code)
		}
	}
}

func TestEventsEndpointStreamsSSEAndEndsOnClose(t *testing.T) {
	ring, srv := newEventsServer(t)
	stream, err := http.Get(srv.URL + "/api/v1/events?stream=1")
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer func() { _ = stream.Body.Close() }()
	if stream.Header.Get("Content-Type") != "text/event-stream" || stream.Header.Get("Cache-Control") != "no-store, private" {
		t.Fatalf("stream headers = %v", stream.Header)
	}
	sc := bufio.NewScanner(stream.Body)
	if !sc.Scan() || sc.Text() != ": connected" {
		t.Fatalf("initial SSE comment = %q (err=%v), want ': connected'", sc.Text(), sc.Err())
	}
	_ = ring.Handle(context.Background(), engine.Event{Kind: engine.EventRequestDenied, Score: 95})
	var lines []string
	for len(lines) < 2 && sc.Scan() {
		if sc.Text() != "" {
			lines = append(lines, sc.Text())
		}
	}
	if len(lines) != 2 || lines[0] != "event: request.denied" || !strings.Contains(lines[1], `"score":95`) {
		t.Fatalf("SSE frame = %q", lines)
	}
	ring.Close()
	_, _ = io.Copy(io.Discard, stream.Body) // returns only because Close ended the stream
	if code, _ := getStatusBody(t, srv.URL+"/api/v1/events?stream=1"); code != http.StatusServiceUnavailable {
		t.Fatalf("stream after Close = %d, want 503", code)
	}
}
