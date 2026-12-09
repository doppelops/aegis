package tui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/apiclient"
	"github.com/doppelops/aegis/internal/tui"
	"github.com/doppelops/aegis/pkg/engine"
)

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

func TestSanitizeStripsControlAndFormatRunes(t *testing.T) {
	raw := "ok\x1b[31mred\u009b2J\x9b\r\n\u202ebidi\u2028ls\u2029ps\x07"
	got := tui.Sanitize(raw)
	if got != "ok[31mred2Jbidilsps" {
		t.Fatalf("Sanitize(%q) = %q", raw, got)
	}
}

func TestRenderFramePreservesExactLengthMultiByteReason(t *testing.T) {
	exact40 := strings.Repeat("é", 40)
	snap := tui.Snapshot{
		UpdatedAt:     time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC),
		StatusOK:      true,
		TotalDecision: 1,
		Decisions:     []engine.StoredDecision{{Scope: engine.ScopeIP, Key: "198.51.100.1", Action: engine.ActionDeny, Reason: exact40}},
	}
	var out bytes.Buffer
	if err := tui.RenderFrame(&out, snap, false, false); err != nil {
		t.Fatalf("RenderFrame: %v", err)
	}
	if !strings.Contains(out.String(), exact40) || strings.Contains(out.String(), "…") {
		t.Fatalf("exact 40-rune multi-byte reason was unexpectedly truncated:\n%s", out.String())
	}
}

func TestRenderFramePlainAndANSI(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	snap := tui.Snapshot{
		UpdatedAt:     now,
		StatusOK:      true,
		Status:        apiclient.Status{Ready: true, Mode: "proxy", Enforcement: "enforce", Routes: 2, UptimeSeconds: 99},
		TotalDecision: 1,
		Decisions: []engine.StoredDecision{{
			Scope: engine.ScopeIP, Key: "203.0.113.5", Action: engine.ActionDeny, Reason: "bad\x1b[31mbot",
		}},
		Events: []engine.Event{{
			Kind: engine.EventRequestDenied, Timestamp: now, ClientIP: netip.MustParseAddr("203.0.113.5"),
			Action: engine.ActionDeny, Score: 100, Reason: "store:manual",
		}},
		Counts:     tui.EventCounts{Denied: 1},
		StreamNote: "connected",
	}

	var plain bytes.Buffer
	if err := tui.RenderFrame(&plain, snap, false, false); err != nil {
		t.Fatalf("RenderFrame plain: %v", err)
	}
	if strings.Contains(plain.String(), "\x1b") {
		t.Fatalf("plain frame leaked ANSI ESC: %q", plain.String())
	}
	for _, want := range []string{"AEGIS TOP", "READY", "mode=proxy", "203.0.113.5", "bad[31mbot", "request.denied", "denied=1"} {
		if !strings.Contains(plain.String(), want) {
			t.Fatalf("plain frame missing %q:\n%s", want, plain.String())
		}
	}

	var colored bytes.Buffer
	if err := tui.RenderFrame(&colored, snap, true, true); err != nil {
		t.Fatalf("RenderFrame ansi: %v", err)
	}
	if !strings.HasPrefix(colored.String(), "\x1b[H\x1b[2J") {
		t.Fatalf("ANSI frame missing screen clear prefix: %q", colored.String()[:20])
	}
}

type syncWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
	ch  chan struct{}
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	n, err := w.buf.Write(p)
	w.mu.Unlock()
	select {
	case w.ch <- struct{}{}:
	default:
	}
	return n, err
}

func (w *syncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func newTestTopServer(t *testing.T, sseReady chan struct{}, pushEv <-chan engine.Event) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/status":
			_ = json.NewEncoder(w).Encode(apiclient.Status{Ready: true, Mode: "proxy", Enforcement: "enforce", Routes: 1, UptimeSeconds: 12})
		case "/api/v1/decisions":
			_ = json.NewEncoder(w).Encode(map[string]any{"decisions": []engine.StoredDecision{}})
		case "/api/v1/events":
			serveTestEvents(w, r, sseReady, pushEv)
		default:
			http.NotFound(w, r)
		}
	}))
}

func serveTestEvents(w http.ResponseWriter, r *http.Request, sseReady chan struct{}, pushEv <-chan engine.Event) {
	if r.URL.Query().Get("stream") != "1" {
		_ = json.NewEncoder(w).Encode(map[string]any{"events": []engine.Event{}})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	fl, _ := w.(http.Flusher)
	close(sseReady)
	select {
	case ev := <-pushEv:
		b, _ := json.Marshal(ev)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		fl.Flush()
		<-r.Context().Done()
	case <-r.Context().Done():
	}
}

func TestRunTopLiveStreamsSSEAndRestoresCursor(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 30, 0, 0, time.UTC)
	sseReady := make(chan struct{})
	pushEv := make(chan engine.Event, 1)

	srv := newTestTopServer(t, sseReady, pushEv)
	defer srv.Close()

	client, err := apiclient.New(apiclient.Config{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := &syncWriter{ch: make(chan struct{}, 16)}
	tickCh := make(chan time.Time, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- tui.RunTop(ctx, client, out, tui.TopOptions{
			ANSI: true, Clock: fixedClock{now: now}, Tick: tickCh, MaxEvents: 5, MaxDecisions: 5,
		})
	}()

	<-sseReady
	pushEv <- engine.Event{
		Kind: engine.EventChallengeSolved, Timestamp: now, ClientIP: netip.MustParseAddr("198.51.100.42"),
		Action: engine.ActionPoW, Score: 45, Reason: "pow-ok",
	}

	deadline := time.After(3 * time.Second)
	for !strings.Contains(out.String(), "198.51.100.42") {
		select {
		case <-out.ch:
		case <-deadline:
			t.Fatalf("timed out waiting for live SSE frame; output:\n%s", out.String())
		}
	}
	// Exercise a periodic tick refresh before canceling.
	tickCh <- now.Add(2 * time.Second)
	select {
	case <-out.ch:
	case <-deadline:
		t.Fatal("timed out waiting for periodic tick refresh")
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("RunTop returned error: %v", err)
	}
	rendered := out.String()
	if !strings.Contains(rendered, "\x1b[?25l") || !strings.HasSuffix(rendered, "\x1b[?25h\x1b[0m\n") {
		t.Fatalf("RunTop did not hide/restore ANSI cursor cleanly: %q", rendered)
	}
	if strings.Contains(rendered, "context canceled") {
		t.Fatalf("RunTop flashed spurious context canceled error on clean exit:\n%s", rendered)
	}
}

func TestRunTopOnceReturnsErrorWhenUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"boom"}`, http.StatusInternalServerError)
	}))
	defer srv.Close()
	client, err := apiclient.New(apiclient.Config{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := tui.RunTop(t.Context(), client, &out, tui.TopOptions{Once: true}); err == nil {
		t.Fatal("RunTop(Once:true) expected error on HTTP 500")
	}
}
