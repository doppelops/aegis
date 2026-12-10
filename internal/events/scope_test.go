package events_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/events"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestScoped(t *testing.T) {
	batch := []engine.Event{{Kind: engine.EventRequestDenied}, {Kind: engine.EventFirewallDrop}, {Kind: engine.EventFirewallDrop}}
	for scope, want := range map[string]int{"": 3, "all": 3, "web": 1, "ingested": 2} {
		var out bytes.Buffer
		w := events.Scoped(events.NewStreamWriter(&out), scope)
		if err := w.WriteBatch(context.Background(), batch); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(out.String(), "\n"); got != want {
			t.Errorf("scope %q wrote %d lines, want %d", scope, got, want)
		}
	}
}
