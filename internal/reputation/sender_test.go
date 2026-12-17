package reputation

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestEUJurisdictionList(t *testing.T) {
	eu := []string{
		"AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE",
		"IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
		"IS", "LI", "NO", "GB", "UK", "CH", "de", " gb ",
	}
	for _, cc := range eu {
		if !isEUCountry(cc) {
			t.Errorf("isEUCountry(%q) = false, want true", cc)
		}
	}
	nonEU := []string{"US", "CA", "JP", "AU", "BR", "SG", "IN", ""}
	for _, cc := range nonEU {
		if isEUCountry(cc) {
			t.Errorf("isEUCountry(%q) = true, want false", cc)
		}
	}
}

func TestAllowIPForHub(t *testing.T) {
	cases := []struct {
		name    string
		country string
		dc      bool
		optIn   bool
		want    bool
	}{
		{"non-EU residential default", "US", false, false, true},
		{"EU residential default withheld", "DE", false, false, false},
		{"EEA residential default withheld", "NO", false, false, false},
		{"UK residential default withheld", "GB", false, false, false},
		{"CH residential default withheld", "CH", false, false, false},
		{"unknown country residential default withheld", "", false, false, false},
		{"EU datacenter allowed by default", "DE", true, false, true},
		{"unknown country datacenter allowed by default", "", true, false, true},
		{"EU residential allowed with opt-in", "DE", false, true, true},
		{"unknown country residential allowed with opt-in", "", false, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := allowIPForHub(engine.ReputationIP{Country: tc.country, Datacenter: tc.dc}, tc.optIn)
			if got != tc.want {
				t.Fatalf("allowIPForHub(%q, dc=%v, optIn=%v) = %v, want %v", tc.country, tc.dc, tc.optIn, got, tc.want)
			}
		})
	}
}

func newFakeHub(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, body []byte)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		handler(w, r, b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func batchPrefixes(b sightingsBatch) []string {
	out := make([]string, 0, len(b.IPs))
	for _, ip := range b.IPs {
		out = append(out, ip.Prefix)
	}
	return out
}

func captureHub(t *testing.T) (*httptest.Server, *[]sightingsBatch, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var batches []sightingsBatch
	var raw []string
	srv := newFakeHub(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if r.URL.Path != sightingsPath || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var b sightingsBatch
		if err := json.Unmarshal(body, &b); err != nil {
			t.Errorf("bad json: %v", err)
		}
		mu.Lock()
		batches = append(batches, b)
		raw = append(raw, string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	})
	return srv, &batches, &raw
}

func TestSenderEUFilterDefault(t *testing.T) {
	hub, got, rawBodies := captureHub(t)
	l, clk := newLedger(t)
	deRes, deDC, unkRes := trap("8.8.8.2", t0), trap("8.8.8.3", t0), trap("8.8.8.4", t0)
	deRes.Country, deDC.Country, deDC.Datacenter, unkRes.Country = "DE", "DE", true, ""
	write(t, l, trap("8.8.8.1", t0), deRes, deDC, unkRes)

	cfg := config.Default().Reputation
	cfg.HubURL, cfg.AllowInsecureHTTP = hub.URL, true
	s := NewSender(cfg, l, "0.14.0", clk, nil)
	if err := s.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || (*got)[0].Schema != 1 || (*got)[0].EUIPsAcknowledged || !isValidHexID((*got)[0].InstallID) {
		t.Fatalf("unexpected header: %+v", *got)
	}
	if strings.Contains((*rawBodies)[0], "eu_ips_acknowledged") {
		t.Fatalf("eu_ips_acknowledged should be omitted when false: %s", (*rawBodies)[0])
	}
	if gotP, want := batchPrefixes((*got)[0]), []string{"8.8.8.1/32", "8.8.8.3/32"}; !slices.Equal(gotP, want) {
		t.Fatalf("sent IPs = %v, want %v", gotP, want)
	}
	if asns := (*got)[0].ASNs; len(asns) != 1 || asns[0].ASN != 64500 || asns[0].BadIPs != 4 {
		t.Fatalf("ASN summary should still include all shareable network counts: %+v", asns)
	}
	if push := l.ReputationSnapshot().Push; push.LastError != "" || push.Sent != 3 || !push.LastAt.Equal(t0) {
		t.Fatalf("unexpected push status: %+v", push)
	}
}

func TestSenderEUOptInLive(t *testing.T) {
	hub, got, _ := captureHub(t)
	l, clk := newLedger(t)
	cfg := config.Default().Reputation
	cfg.HubURL, cfg.AllowInsecureHTTP = hub.URL, true
	s := NewSender(cfg, l, "0.14.0", clk, nil)

	s.SetSharing(true, true)
	frRes := trap("8.8.8.5", t0)
	frRes.Country = "FR"
	write(t, l, frRes)
	if err := s.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || !(*got)[0].EUIPsAcknowledged || !slices.Equal(batchPrefixes((*got)[0]), []string{"8.8.8.5/32"}) {
		t.Fatalf("opt-in batch = %+v", *got)
	}
}

func TestSenderOptOutAndBackoff(t *testing.T) {
	status, retryHeader, calls := http.StatusTooManyRequests, "120", 0
	hub := newFakeHub(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		calls++
		if retryHeader != "" {
			w.Header().Set("Retry-After", retryHeader)
		}
		w.WriteHeader(status)
	})
	l, clk := newLedger(t)
	write(t, l, trap("8.8.8.1", t0))

	cfg := config.Default().Reputation
	cfg.Share, cfg.HubURL, cfg.AllowInsecureHTTP = true, hub.URL, true
	s := NewSender(cfg, l, "test", clk, nil)

	assertCalls := func(wantErr bool, wantCalls int) {
		t.Helper()
		err := s.Flush(t.Context())
		if (err != nil) != wantErr || calls != wantCalls {
			t.Fatalf("Flush err=%v (wantErr=%v), calls=%d (want %d)", err, wantErr, calls, wantCalls)
		}
	}
	assertCalls(true, 1) // 429 + Retry-After: 120
	if p := l.ReputationSnapshot().Push; p.LastError == "" || p.Sent != 0 {
		t.Fatalf("push status after error = %+v", p)
	}
	clk.now = t0.Add(time.Minute)
	assertCalls(false, 1) // still inside Retry-After
	status, retryHeader, clk.now = http.StatusAccepted, "", t0.Add(2*time.Minute)
	assertCalls(false, 2) // retried same batch and succeeded
	if p := l.ReputationSnapshot().Push; p.LastError != "" || p.Sent != 2 {
		t.Fatalf("push status after recovery = %+v", p)
	}
	assertCalls(false, 2) // nothing new
}

func TestSenderOptOutNeverLeaksBacklog(t *testing.T) {
	hub, got, _ := captureHub(t)
	l, clk := newLedger(t)
	cfg := config.Default().Reputation
	cfg.Share, cfg.HubURL, cfg.AllowInsecureHTTP = false, hub.URL, true
	s := NewSender(cfg, l, "test", clk, nil)

	// Finding seen while opted out must never be sent — even after opting back in.
	write(t, l, trap("8.8.8.1", t0))
	if err := s.Flush(t.Context()); err != nil || len(*got) != 0 {
		t.Fatalf("opted-out flush sent data: err=%v got=%+v", err, *got)
	}
	s.SetSharing(true, false)
	if err := s.Flush(t.Context()); err != nil || len(*got) != 0 {
		t.Fatalf("re-enabling leaked opted-out backlog: err=%v got=%+v", err, *got)
	}

	// Only new findings after re-enabling are sent.
	clk.now = t0.Add(2 * time.Minute)
	write(t, l, trap("8.8.8.2", clk.now))
	if err := s.Flush(t.Context()); err != nil || len(*got) != 1 || !slices.Equal(batchPrefixes((*got)[0]), []string{"8.8.8.2/32"}) {
		t.Fatalf("post-opt-in batch = %+v (err=%v)", *got, err)
	}
}

func TestSenderOnlyWithheldIPsNoASNAdvancesWithoutHTTP(t *testing.T) {
	calls := 0
	hub := newFakeHub(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		calls++
		w.WriteHeader(http.StatusAccepted)
	})
	l, clk := newLedger(t)
	e := trap("8.8.8.1", t0)
	e.Country, e.ASN = "DE", 0 // withheld EU residential IP and no ASN
	write(t, l, e)

	cfg := config.Default().Reputation
	cfg.HubURL = hub.URL
	cfg.AllowInsecureHTTP = true
	s := NewSender(cfg, l, "test", clk, nil)
	if err := s.Flush(t.Context()); err != nil || calls != 0 {
		t.Fatalf("expected no HTTP call when everything is withheld, err=%v calls=%d", err, calls)
	}
}

func TestSenderRefusesRedirectAndLoopbackWithoutFlag(t *testing.T) {
	hub := newFakeHub(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		http.Redirect(w, r, "/other", http.StatusFound)
	})
	l, clk := newLedger(t)
	write(t, l, trap("8.8.8.1", t0))

	// Redirect rejected even with AllowInsecureHTTP.
	cfg := config.Default().Reputation
	cfg.HubURL = hub.URL
	cfg.AllowInsecureHTTP = true
	s := NewSender(cfg, l, "test", clk, nil)
	if err := s.Flush(t.Context()); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("want redirect refused as HTTP 302, got %v", err)
	}

	// Loopback blocked by netguard when AllowInsecureHTTP is false.
	cfg.AllowInsecureHTTP = false
	s2 := NewSender(cfg, l, "test", clk, nil)
	if err := s2.Flush(t.Context()); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("want loopback blocked by netguard, got %v", err)
	}
}

func TestInstallIDFilePersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "install.id")
	id1 := loadOrCreateInstallID(path, nil)
	if !isValidHexID(id1) {
		t.Fatalf("invalid install id %q", id1)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("install id mode = %o, want 0600", info.Mode().Perm())
	}
	id2 := loadOrCreateInstallID(path, nil)
	if id1 != id2 {
		t.Fatalf("install id did not persist: %q != %q", id1, id2)
	}
}
