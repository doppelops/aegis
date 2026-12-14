package aegiscmd

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
	"github.com/doppelops/aegis/pkg/plugin"
)

// recordingWriter is an event destination a plugin might register.
type recordingWriter struct {
	mu     sync.Mutex
	kinds  []engine.EventKind
	closed bool
}

func (w *recordingWriter) WriteBatch(_ context.Context, b []engine.Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, ev := range b {
		w.kinds = append(w.kinds, ev.Kind)
	}
	return nil
}

func (w *recordingWriter) Close() error { w.mu.Lock(); w.closed = true; w.mu.Unlock(); return nil }

var (
	registerTestWriters sync.Once
	testWritersOn       atomic.Bool // off for every other test, so their sink counts stay the same
	testWriter          atomic.Pointer[recordingWriter]
)

// A plugin's event writer gets every event on the bus, including the request events outcome
// recorders never see, through its own queue, and is closed at shutdown.
func TestPluginEventWritersGetEvents(t *testing.T) {
	registerTestWriters.Do(func() {
		plugin.RegisterEventWriters("test_writers", func(plugin.Env) ([]plugin.NamedEventWriter, error) {
			if !testWritersOn.Load() {
				return nil, nil
			}
			w := &recordingWriter{}
			testWriter.Store(w)
			return []plugin.NamedEventWriter{{Name: "recording", Writer: w}}, nil
		})
	})
	testWritersOn.Store(true)
	defer testWritersOn.Store(false)
	cfg, logger, metrics := config.Default(), slog.New(slog.NewTextHandler(io.Discard, nil)), telemetry.NewMetrics()
	es, err := newEventStores(cfg, io.Discard, metrics, logger)
	if err != nil {
		t.Fatal(err)
	}
	if names := sinkNames(es); !slices.Contains(names, "plugin-recording") {
		t.Fatalf("sinks %v, want plugin-recording", names)
	}
	_, bus, err := newBusSinks(cfg, metrics, logger, es)
	if err != nil {
		t.Fatal(err)
	}
	stop := bus.Start(t.Context())
	bus.Publish(engine.Event{Kind: engine.EventRequestDenied})
	bus.Publish(engine.Event{Kind: engine.EventFirewallDrop})
	stop()
	if err := es.close(); err != nil {
		t.Fatal(err)
	}
	w := testWriter.Load()
	if !slices.Equal(w.kinds, []engine.EventKind{engine.EventRequestDenied, engine.EventFirewallDrop}) || !w.closed {
		t.Fatalf("writer got %v, closed %v", w.kinds, w.closed)
	}
}

func sinkNames(es *eventStores) []string {
	var out []string
	for _, s := range es.busSinks() {
		out = append(out, s.Name())
	}
	return out
}
