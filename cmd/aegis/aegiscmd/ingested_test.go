package aegiscmd

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/events"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// Turning saving of router logs off and on again through a config reload, without a restart.
func TestIngestedSettingsReload(t *testing.T) {
	cfg, err := config.Decode(strings.NewReader("version: 1\nserver:\n  proxy:\n    routes:\n      - name: default\n        upstream: \"http://127.0.0.1:1\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Events.History.Backend = config.EventHistoryFile
	cfg.Events.History.Path = filepath.Join(t.TempDir(), "events.db")
	metrics, logger := telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard)
	stores, err := newEventStores(cfg, io.Discard, metrics, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stores.close() }()
	rt, err := buildProxy(t.Context(), cfg, metrics, logger, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rt.idExt.Close(); _ = rt.stateStore.Close() }()
	rt.setIngested = stores.setIngested

	saveOne := func(enabled bool, want int) {
		t.Helper()
		next := cfg
		next.Events.History.Ingested.Enabled = &enabled
		if err := rt.applyReload(next); err != nil {
			t.Fatal(err)
		}
		drop := []engine.Event{{Kind: engine.EventFirewallDrop, Timestamp: time.Now()}}
		if err := stores.history.(events.Writer).WriteBatch(context.Background(), drop); err != nil {
			t.Fatal(err)
		}
		st, err := stores.history.(engine.ManagedHistory).Stats(context.Background())
		if err != nil || st.IngestedEvents != want || st.IngestedEnabled != enabled {
			t.Fatalf("enabled=%v: %+v, %v; want %d stored", enabled, st, err, want)
		}
	}
	saveOne(true, 1)
	saveOne(false, 1)
	saveOne(true, 2)
}
