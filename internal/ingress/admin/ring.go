package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultRecentEvents = 1000
	// Bounds SSE fan-out memory: each subscriber owns one buffered channel.
	maxSubscribers  = 16
	subscriberQueue = 64
)

var sseKeepalive = 25 * time.Second

var errStreamUnavailable = errors.New("event stream unavailable: subscriber limit reached or shutting down")

var _ engine.ManagedHistory = (*EventRing)(nil)

// EventRing is a bounded EventSink retaining the most recent events for GET /api/v1/events.
// Live subscribers never block dispatch: a slow SSE client simply misses events.
type EventRing struct {
	mu     sync.Mutex
	buf    []engine.Event
	next   int
	full   bool
	closed bool
	subs   map[chan engine.Event]struct{}
}

// NewEventRing returns a ring retaining up to capacity events (server.admin.max_recent_events).
func NewEventRing(capacity int) *EventRing {
	if capacity <= 0 {
		capacity = defaultRecentEvents
	}
	return &EventRing{buf: make([]engine.Event, capacity), subs: make(map[chan engine.Event]struct{})}
}

// Name implements engine.EventSink.
func (*EventRing) Name() string { return "admin-ring" }

// Handle stores ev (overwriting the oldest once full) and fans it out to live subscribers.
func (r *EventRing) Handle(_ context.Context, ev engine.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf[r.next] = ev
	r.next = (r.next + 1) % len(r.buf)
	r.full = r.full || r.next == 0
	for ch := range r.subs {
		select {
		case ch <- ev:
		default:
		}
	}
	return nil
}

// Recent returns up to limit (all when limit <= 0) of the newest events in chronological order.
func (r *EventRing) Recent(limit int) []engine.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.next
	if r.full {
		n = len(r.buf)
	}
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]engine.Event, n)
	start := r.next - n + len(r.buf)
	for i := range out {
		out[i] = r.buf[(start+i)%len(r.buf)]
	}
	return out
}

// Seed appends past events (oldest first) without notifying live subscribers; used at startup to
// refill the console from events.history.
func (r *EventRing) Seed(events []engine.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ev := range events {
		r.buf[r.next] = ev
		r.next = (r.next + 1) % len(r.buf)
		r.full = r.full || r.next == 0
	}
}

// QueryEvents implements engine.EventHistory over the events still in memory.
func (r *EventRing) QueryEvents(_ context.Context, q engine.EventQuery) ([]engine.Event, error) {
	all := r.Recent(0)
	var out []engine.Event
	for i := len(all) - 1; i >= 0 && (q.Limit <= 0 || len(out) < q.Limit); i-- {
		if q.Matches(all[i]) {
			out = append(out, all[i])
		}
	}
	slices.Reverse(out)
	return out, nil
}

// QueryCounts implements engine.EventHistory over the events still in memory.
func (r *EventRing) QueryCounts(_ context.Context, since, until time.Time) ([]engine.EventCount, error) {
	return engine.CountEvents(r.Recent(0), since, until), nil
}

// Stats implements engine.ManagedHistory for events kept only in memory.
func (r *EventRing) Stats(context.Context) (engine.HistoryStats, error) {
	st := engine.HistoryStats{Backend: "memory", WebMaxEvents: len(r.buf), IngestedEnabled: true}
	for _, ev := range r.Recent(0) {
		count, oldest := &st.WebEvents, &st.OldestWeb
		if engine.IsIngestedEventKind(ev.Kind) {
			count, oldest = &st.IngestedEvents, &st.OldestIngested
		}
		*count++
		if at := ev.Timestamp.UTC(); *oldest == nil || at.Before(**oldest) {
			*oldest = &at
		}
	}
	return st, nil
}

// Prune implements engine.ManagedHistory for events kept only in memory.
func (r *EventRing) Prune(_ context.Context, req engine.PruneRequest) (engine.PruneResult, error) {
	return engine.PruneResult{Backend: "memory", DeletedEvents: r.Remove(req)}, nil
}

// Remove drops the events req covers and returns how many.
func (r *EventRing) Remove(req engine.PruneRequest) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.next
	if r.full {
		n = len(r.buf)
	}
	kept := make([]engine.Event, 0, n)
	for i := range n {
		ev := r.buf[(r.next-n+i+len(r.buf))%len(r.buf)]
		covered := (!req.IngestedOnly || engine.IsIngestedEventKind(ev.Kind)) && (req.Before.IsZero() || ev.Timestamp.Before(req.Before))
		if !covered {
			kept = append(kept, ev)
		}
	}
	clear(r.buf)
	copy(r.buf, kept)
	r.next, r.full = len(kept)%len(r.buf), len(kept) == len(r.buf)
	return n - len(kept)
}

// Subscribe registers a live event channel; the returned cancel func is idempotent and closes it.
func (r *EventRing) Subscribe() (<-chan engine.Event, func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || len(r.subs) >= maxSubscribers {
		return nil, nil, errStreamUnavailable
	}
	ch := make(chan engine.Event, subscriberQueue)
	r.subs[ch] = struct{}{}
	var once sync.Once
	return ch, func() { once.Do(func() { r.unsubscribe(ch) }) }, nil
}

func (r *EventRing) unsubscribe(ch chan engine.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.subs[ch]; ok {
		delete(r.subs, ch)
		close(ch)
	}
}

// Close ends every live stream and refuses new subscribers so graceful HTTP shutdown is not held
// open by long-lived SSE connections. Buffering continues for in-flight drain events.
func (r *EventRing) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	for ch := range r.subs {
		delete(r.subs, ch)
		close(ch)
	}
}

// historyQueryParams are the GET /api/v1/events parameters that make it a history query.
var historyQueryParams = []string{"since", "until", "kind", "host", "datacenter", "outcome", "tag", "ip", "header_fp", "entity", "path"}

func (h *Handler) handleEvents(w http.ResponseWriter, r *http.Request, _ apiState) {
	if r.URL.Query().Get("stream") == "1" || strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		h.streamEvents(w, r)
		return
	}
	if q := r.URL.Query(); slices.ContainsFunc(historyQueryParams, q.Has) {
		h.queryEvents(w, r)
		return
	}
	limit := 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = n
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": h.events.Recent(limit)})
}

func writeSSE(w http.ResponseWriter, rc *http.ResponseController, frame string) bool {
	_, err := fmt.Fprint(w, frame)
	return err == nil && rc.Flush() == nil
}

func writeSSEEvent(w http.ResponseWriter, rc *http.ResponseController, ev engine.Event) bool {
	data, err := json.Marshal(ev)
	if err != nil {
		return true
	}
	return writeSSE(w, rc, fmt.Sprintf("event: %s\ndata: %s\n\n", ev.Kind, data))
}

func (h *Handler) streamEvents(w http.ResponseWriter, r *http.Request) {
	ch, cancel, err := h.events.Subscribe()
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	defer cancel()
	checked := h.state.Load()
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if !writeSSE(w, rc, ": connected\n\n") {
		return
	}
	ticker := time.NewTicker(sseKeepalive)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C: // also notices a client certificate that has expired
			if !h.stillAllowed(r) || !writeSSE(w, rc, ": keepalive\n\n") {
				return
			}
		case ev, ok := <-ch:
			if !ok || !h.allowedAfterReload(r, &checked) || !writeSSEEvent(w, rc, ev) {
				return
			}
		}
	}
}
