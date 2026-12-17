package aegiscmd

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// A trap hit through the real proxy is noted by the reputation ledger, which a plugin reads through
// its Env; private addresses and ordinary visits are not, and reputation off gives plugins nil.
func TestReputationEndToEnd(t *testing.T) {
	registerDetector()
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer origin.Close()
	cfg, err := config.Decode(strings.NewReader(fmt.Sprintf("version: 1\nserver:\n  proxy:\n    routes:\n      - name: default\n        upstream: %q\nidentity:\n  trusted_proxies: [\"127.0.0.1/32\"]\ntraps:\n  enabled: true\n  presets: [dotfiles]\n", origin.URL)))
	if err != nil {
		t.Fatal(err)
	}
	logger, metrics := telemetry.NewLogger("json", io.Discard), telemetry.NewMetrics()
	es, err := newEventStores(cfg, io.Discard, metrics, logger)
	if err != nil {
		t.Fatal(err)
	}
	_, bus, err := newBusSinks(cfg, metrics, logger, es)
	if err != nil {
		t.Fatal(err)
	}
	stop := es.startBus(context.WithoutCancel(t.Context()), bus, logger)
	rt, err := buildProxy(t.Context(), cfg, metrics, logger, bus, es.reputationReader())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rt.idExt.Close(); _ = rt.stateStore.Close() }()
	srv := httptest.NewServer(rt.publicHandler)
	defer srv.Close()
	for _, hit := range [][2]string{{"/.env", "8.8.8.8"}, {"/", "8.8.8.8"}, {"/.env", "10.1.2.3"}, {"/", "8.8.4.4"}} {
		getFrom(t, srv, hit[0], hit[1])
	}
	stop() // delivers every event, then closes the sinks
	env := testDetectorRep.Load()
	if env == nil || env.Reputation == nil {
		t.Fatal("the plugin got no reputation reader")
	}
	s := env.Reputation.ReputationSnapshot()
	if len(s.IPs) != 1 || s.IPs[0].Prefix.String() != "8.8.8.8/32" || !slices.Equal(s.IPs[0].Evidence, []string{engine.EvidenceTrap}) ||
		!s.IPs[0].Shareable || s.IPs[0].Hits != 1 {
		t.Fatalf("noted %+v", s.IPs)
	}
}

// End-to-end Hub sender test: real proxy trap hit -> ledger -> Sender.Flush -> fake Hub POST,
// updating Push status visible through plugin.Env.Reputation.
func TestReputationSenderEndToEnd(t *testing.T) {
	var received []byte
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/reputation/sightings" || r.Method != http.MethodPost {
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		received, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer hub.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer origin.Close()
	cfg, err := config.Decode(strings.NewReader(fmt.Sprintf(`version: 1
server:
  proxy:
    routes:
      - name: default
        upstream: %q
identity:
  trusted_proxies: ["127.0.0.1/32"]
traps:
  enabled: true
  presets: [dotfiles]
reputation:
  hub_url: %q
  allow_insecure_http: true
  share_eu_ips: true
`, origin.URL, hub.URL)))
	if err != nil {
		t.Fatal(err)
	}
	logger, metrics := telemetry.NewLogger("json", io.Discard), telemetry.NewMetrics()
	es, err := newEventStores(cfg, io.Discard, metrics, logger)
	if err != nil {
		t.Fatal(err)
	}
	_, bus, err := newBusSinks(cfg, metrics, logger, es)
	if err != nil {
		t.Fatal(err)
	}
	stop := es.startBus(context.WithoutCancel(t.Context()), bus, logger)
	rt, err := buildProxy(t.Context(), cfg, metrics, logger, bus, es.reputationReader())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rt.idExt.Close(); _ = rt.stateStore.Close() }()
	srv := httptest.NewServer(rt.publicHandler)
	defer srv.Close()
	getFrom(t, srv, "/.env", "8.8.8.8")
	stop()
	if err := es.repSender.Flush(t.Context()); err != nil {
		t.Fatalf("hub flush failed: %v", err)
	}
	if !strings.Contains(string(received), `"8.8.8.8/32"`) || !strings.Contains(string(received), `"eu_ips_acknowledged":true`) {
		t.Fatalf("unexpected hub payload: %s", received)
	}
	if p := es.reputationReader().ReputationSnapshot().Push; p.Sent != 1 || p.LastError != "" || p.LastAt.IsZero() {
		t.Fatalf("unexpected push status: %+v", p)
	}
}

// Reputation off: no ledger, no sink, and plugins get nil.
func TestReputationOff(t *testing.T) {
	cfg := config.Default()
	cfg.Reputation.Enabled = false
	es, err := newEventStores(cfg, io.Discard, telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = es.close() }()
	if es.reputationReader() != nil || slices.Contains(sinkNames(es), "reputation") {
		t.Fatal("reputation off still has a ledger")
	}
}

func getFrom(t *testing.T, srv *httptest.Server, path, ip string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	req.Header.Set("X-Forwarded-For", ip)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}
