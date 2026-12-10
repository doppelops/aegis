package alerts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestDispatcherSpikeCooldownAndFormats(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		got = append(got, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	base := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	cfg := config.AlertsConfig{
		Enabled: true,
		Webhooks: []config.WebhookAlertConfig{
			{
				Name: "json-hook", URL: srv.URL, Format: "json", AllowInsecureHTTP: true,
				Triggers: config.StringList{"denial_spike"}, Threshold: 3,
				Window: config.Duration(time.Minute), Cooldown: config.Duration(10 * time.Minute),
			},
			{
				Name: "slack-hook", URL: srv.URL, Format: "slack", AllowInsecureHTTP: true,
				Triggers: config.StringList{"firewall_spike"}, Threshold: 2,
				Window: config.Duration(time.Minute), Cooldown: config.Duration(10 * time.Minute),
			},
			{
				Name: "discord-hook", URL: srv.URL, Format: "discord", AllowInsecureHTTP: true,
				Triggers: config.StringList{"replay_spike"}, Threshold: 1,
				Window: config.Duration(time.Minute), Cooldown: config.Duration(10 * time.Minute),
			},
		},
	}
	d, err := NewDispatcher(cfg, Options{Client: srv.Client()})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	if d.Name() != "alerts" {
		t.Fatalf("Name=%q", d.Name())
	}

	ip := netip.MustParseAddr("198.51.100.42")
	for i := range 5 {
		_ = d.Handle(context.Background(), engine.Event{
			Kind: engine.EventRequestDenied, Timestamp: base.Add(time.Duration(i) * time.Second),
			ClientIP: ip, Route: "web", Reason: "policy:block",
		})
	}
	for i := range 2 {
		_ = d.Handle(context.Background(), engine.Event{
			Kind: engine.EventFirewallDrop, Timestamp: base.Add(time.Duration(i) * time.Second),
			ClientIP: ip, Route: "router-wan", Reason: "firewall drop tcp/22",
		})
	}
	_ = d.Handle(context.Background(), engine.Event{
		Kind: engine.EventTokenReplayed, Timestamp: base, ClientIP: ip, Route: "web", Reason: "replayed",
	})
	// Non-alert event ignored.
	_ = d.Handle(context.Background(), engine.Event{Kind: engine.EventRequestAllowed, Timestamp: base, ClientIP: ip})

	// Cooldown suppresses a second denial spike 2 minutes later.
	for i := range 4 {
		_ = d.Handle(context.Background(), engine.Event{
			Kind: engine.EventRequestDenied, Timestamp: base.Add(2*time.Minute + time.Duration(i)*time.Second),
			ClientIP: ip, Route: "web",
		})
	}
	_ = d.Close()

	mu.Lock()
	defer mu.Unlock()
	assertReceivedAlertFormats(t, got)
}

func assertReceivedAlertFormats(t *testing.T, got []map[string]any) {
	t.Helper()
	if len(got) != 3 {
		t.Fatalf("received %d webhook calls, want 3 (1 json, 1 slack, 1 discord): %+v", len(got), got)
	}
	var seenJSON, seenSlack, seenDiscord bool
	for _, m := range got {
		if m["source"] == "aegis" && m["trigger"] == "denial_spike" && m["sample_ip"] == "198.51.100.42" {
			seenJSON = true
		}
		if s, ok := m["text"].(string); ok && strings.Contains(s, "firewall_spike") {
			seenSlack = true
		}
		if s, ok := m["content"].(string); ok && strings.Contains(s, "replay_spike") {
			seenDiscord = true
		}
	}
	if !seenJSON || !seenSlack || !seenDiscord {
		t.Fatalf("missing payload format: json=%v slack=%v discord=%v got=%+v", seenJSON, seenSlack, seenDiscord, got)
	}
}

func TestDispatcherResolvesEnvAndFileURLAndReloads(t *testing.T) {
	urlFile := filepath.Join(t.TempDir(), "webhook.url")
	if err := os.WriteFile(urlFile, []byte("https://hooks.example.test/from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AEGIS_TEST_WEBHOOK_URL", "https://hooks.example.test/from-env")

	d, err := NewDispatcher(config.AlertsConfig{
		Enabled: true,
		Webhooks: []config.WebhookAlertConfig{
			{Name: "env-hook", URLEnv: "AEGIS_TEST_WEBHOOK_URL"},
			{Name: "file-hook", URLFile: urlFile},
		},
	}, Options{})
	if err != nil {
		t.Fatalf("NewDispatcher(env+file): %v", err)
	}
	defer func() { _ = d.Close() }()

	if len(d.hooks) != 2 || d.hooks[0].url != "https://hooks.example.test/from-env" || d.hooks[1].url != "https://hooks.example.test/from-file" {
		t.Fatalf("unexpected resolved hooks: %+v", d.hooks)
	}

	// Reload turning alerts off leaves hooks empty cleanly.
	commit, err := d.PrepareReload(config.AlertsConfig{Enabled: false, Webhooks: []config.WebhookAlertConfig{{Name: "broken", URLEnv: "MISSING_ENV"}}})
	if err != nil {
		t.Fatalf("PrepareReload(disabled): %v", err)
	}
	commit()
	if len(d.hooks) != 0 {
		t.Fatalf("expected 0 active hooks when disabled")
	}
}

func TestDispatcherNonBlockingWhenQueueFull(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-block
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var dropped atomic.Int64
	base := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	d, err := NewDispatcher(config.AlertsConfig{
		Enabled: true,
		Webhooks: []config.WebhookAlertConfig{{
			Name: "slow-hook", URL: srv.URL, AllowInsecureHTTP: true,
			Triggers: config.StringList{"denial_spike"}, Threshold: 1,
			Window: config.Duration(time.Minute), Cooldown: config.Duration(10 * time.Second),
		}},
	}, Options{
		Client: srv.Client(),
		OnDrop: func() { dropped.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	ip := netip.MustParseAddr("198.51.100.55")
	// Fire far more spikes than queue size (64) while worker is blocked on the first HTTP call.
	for i := range 100 {
		_ = d.Handle(context.Background(), engine.Event{
			Kind: engine.EventRequestDenied, Timestamp: base.Add(time.Duration(i) * time.Minute),
			ClientIP: ip, Route: "web",
		})
	}
	close(block)
	_ = d.Close()

	if dropped.Load() == 0 {
		t.Fatalf("expected non-blocking drops when alert queue saturated, got 0")
	}
}
