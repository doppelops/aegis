package events

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// holder records how the Sink drives a HoldingWriter.
type holder struct {
	mu    sync.Mutex
	calls []string
	held  int
	fail  bool
}

func (h *holder) note(s string) { h.mu.Lock(); h.calls = append(h.calls, s); h.mu.Unlock() }

func (h *holder) WriteBatch(context.Context, []engine.Event) error { h.note("write"); return nil }
func (h *holder) Hold(_ context.Context, b []engine.Event) (bool, error) {
	h.note("hold")
	h.mu.Lock()
	h.held += len(b)
	h.mu.Unlock()
	if h.fail {
		return false, errors.New("store down")
	}
	return false, nil
}
func (h *holder) Tick(context.Context) (bool, error) { h.note("tick"); return false, nil }
func (h *holder) Close() error                       { h.note("close"); return nil }

// A holding writer gets Hold instead of WriteBatch, Tick on each flush interval even with no events,
// and Close last; a failed Hold reaches OnError.
func TestSinkDrivesHoldingWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &holder{fail: true}
		var errs int
		s := NewSink(h, Options{FlushInterval: time.Second, OnError: func(error) { errs++ }})
		_ = s.Handle(t.Context(), engine.Event{Kind: engine.EventRequestAllowed})
		time.Sleep(1500 * time.Millisecond) // simulated time: one tick
		synctest.Wait()
		time.Sleep(time.Second) // a tick with nothing queued
		synctest.Wait()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		want := []string{"hold", "tick", "tick", "close"}
		if !slices.Equal(h.calls, want) || h.held != 1 || errs != 1 {
			t.Fatalf("calls %v held %d errors %d, want %v, 1 held, 1 error", h.calls, h.held, errs, want)
		}
	})
}
