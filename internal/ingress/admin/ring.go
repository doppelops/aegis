package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultRecentEvents = 1000
	// Bounds SSE fan-out memory: each subscriber owns one buffered channel.
	maxSubscribers  = 16
	subscriberQueue = 64
)

var errStreamUnavailable = errors.New("event stream unavailable: subscriber limit reached or shutting down")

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

func (h *Handler) handleEvents(w http.ResponseWriter, r *http.Request, _ apiState) {
	if r.URL.Query().Get("stream") == "1" || strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		h.streamEvents(w, r)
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

func (h *Handler) streamEvents(w http.ResponseWriter, r *http.Request) {
	ch, cancel, err := h.events.Subscribe()
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	defer cancel()
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if rc.Flush() != nil {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			data, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Kind, data); err != nil || rc.Flush() != nil {
				return
			}
		}
	}
}
