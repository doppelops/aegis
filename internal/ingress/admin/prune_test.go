package admin

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

var pruneNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// storedHistory stands in for a database: it records the prune it was asked for.
type storedHistory struct {
	EventRing
	got *engine.PruneRequest
	err error
}

func (s *storedHistory) Prune(_ context.Context, req engine.PruneRequest) (engine.PruneResult, error) {
	s.got = &req
	return engine.PruneResult{Backend: "fake", DeletedEvents: 7}, s.err
}

// seededRing holds a web event and a router event, both 48h old, and a fresh router event.
func seededRing(size int) *EventRing {
	ring := NewEventRing(size)
	ring.Seed([]engine.Event{
		{Kind: engine.EventRequestDenied, Timestamp: pruneNow.Add(-48 * time.Hour)},
		{Kind: engine.EventFirewallDrop, Timestamp: pruneNow.Add(-48 * time.Hour)},
		{Kind: engine.EventFirewallDrop, Timestamp: pruneNow.Add(-time.Minute)},
	})
	return ring
}

func pruneHandler(writable bool, ring *EventRing, history engine.EventHistory) *Handler {
	cfg := config.Default()
	cfg.Server.Admin.Writable = writable
	return New(nil, Options{
		Config: cfg, BearerDigests: [][32]byte{sha256.Sum256([]byte(ingestTok))},
		Clock: fixedClock(pruneNow), Events: ring, History: history,
	})
}

func call(h *Handler, method, path, body, token string) (int, string) {
	req := httptest.NewRequest(method, "http://127.0.0.1:9090"+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func wantCall(t *testing.T, h *Handler, method, path, body string, code int, contains string) {
	t.Helper()
	got, out := call(h, method, path, body, ingestTok)
	if got != code || !strings.Contains(out, contains) {
		t.Fatalf("%s %s %s = %d %s, want %d containing %q", method, path, body, got, out, code, contains)
	}
}

func TestPruneMemoryHistory(t *testing.T) {
	for _, size := range []int{3, 32} { // a full (wrapped) ring and a part-filled one
		ring := seededRing(size)
		h := pruneHandler(true, ring, ring)
		wantCall(t, h, "GET", "/api/v1/events/stats", "", 200, `"web_events":1,"web_max_events"`)
		wantCall(t, h, "GET", "/api/v1/events/stats", "", 200, `"ingested_events":2`)
		wantCall(t, h, "POST", "/api/v1/events/prune", `{"scope":"ingested","older_than":"24h"}`, 200, `"deleted_events":1`)
		wantCall(t, h, "POST", "/api/v1/events/prune", `{"scope":"ingested"}`, 200, `"deleted_events":1`)
		if left := ring.Recent(0); len(left) != 1 || left[0].Kind != engine.EventRequestDenied {
			t.Fatalf("size %d: left %+v, want only the web event", size, left)
		}
		if err := ring.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeIssued}); err != nil {
			t.Fatal(err)
		}
		if left := ring.Recent(0); len(left) != 2 || left[1].Kind != engine.EventChallengeIssued {
			t.Fatalf("size %d: after a new event %+v", size, left)
		}
		wantCall(t, h, "POST", "/api/v1/events/prune", `{"scope":"all"}`, 200, `"deleted_events":2`)
		wantCall(t, h, "GET", "/api/v1/events/stats", "", 200, `"web_events":0`)
	}
}

func TestPruneStoredHistoryAlsoClearsTheRecentList(t *testing.T) {
	ring, stored := seededRing(8), &storedHistory{}
	h := pruneHandler(true, ring, stored)
	wantCall(t, h, "POST", "/api/v1/events/prune", `{"scope":"ingested","older_than":"1h","include_counts":true,"compact":true}`, 200, `"deleted_events":7`)
	want := engine.PruneRequest{IngestedOnly: true, Before: pruneNow.Add(-time.Hour), IncludeCounts: true, Compact: true}
	if stored.got == nil || *stored.got != want {
		t.Fatalf("history got %+v, want %+v", stored.got, want)
	}
	if n := len(ring.Recent(0)); n != 2 {
		t.Fatalf("recent list has %d events, want 2", n)
	}
	stored.err = engine.ErrPruneUnsupported
	wantCall(t, h, "POST", "/api/v1/events/prune", `{"scope":"all"}`, http.StatusConflict, "cannot delete on demand")
	if n := len(ring.Recent(0)); n != 2 {
		t.Fatalf("a refused prune changed the recent list (%d events)", n)
	}
}

func TestPruneIsRefused(t *testing.T) {
	ring := seededRing(8)
	h := pruneHandler(true, ring, ring)
	for _, body := range []string{``, `{}`, `{"scope":"web"}`, `{"scope":"all","older_than":"soon"}`, `{"scope":"all","older_than":"-1h"}`, `{"scope":"all","extra":1}`} {
		wantCall(t, h, "POST", "/api/v1/events/prune", body, http.StatusBadRequest, "error")
	}
	if code, _ := call(h, "POST", "/api/v1/events/prune", `{"scope":"all"}`, ""); code != http.StatusUnauthorized {
		t.Fatalf("without a token: %d", code)
	}
	wantCall(t, pruneHandler(false, ring, ring), "POST", "/api/v1/events/prune", `{"scope":"all"}`, http.StatusForbidden, "writes are disabled")
	if n := len(ring.Recent(0)); n != 3 {
		t.Fatalf("a refused request deleted events: %d left", n)
	}
}
