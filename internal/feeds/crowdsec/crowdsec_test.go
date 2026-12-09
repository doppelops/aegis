package crowdsec_test

import (
	"context"
	"io"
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
	"github.com/doppelops/aegis/internal/feeds/crowdsec"
	"github.com/doppelops/aegis/pkg/engine"
)

type mutableClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *mutableClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *mutableClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func assertCS(t *testing.T, p *crowdsec.Provider, ip string, wantAction engine.Action, wantDelta int, label string) {
	t.Helper()
	res, err := p.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr(ip)}})
	if err != nil {
		t.Fatalf("%s: Evaluate: %v", label, err)
	}
	if res.ShortCircuit != wantAction || res.ScoreDelta != wantDelta {
		t.Fatalf("%s: Evaluate(%s) = (%q, %d), want (%q, %d)", label, ip, res.ShortCircuit, res.ScoreDelta, wantAction, wantDelta)
	}
}

func newMockLAPIServer(t testing.TB, mode *atomic.Int32, wantKey string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/decisions/stream" || r.Header.Get("X-Api-Key") != wantKey {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch mode.Load() {
		case 0:
			if r.URL.Query().Get("startup") != "true" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"new":[
				{"type":"ban","scope":"Ip","value":"203.0.113.5","duration":"1m"},
				{"type":"captcha","scope":"Range","value":"198.51.100.0/24","duration":"10m"},
				{"type":"ban","scope":"Ip","value":"198.51.100.99","duration":"10m"},
				{"type":"ban","scope":"Ip","value":"198.51.100.99","duration":"1m"},
				{"type":"ban","scope":"Range","value":"0.0.0.0/0","duration":"10m"},
				{"type":"ban","scope":"Country","value":"XX","duration":"10m"}
			],"deleted":null}`)
		case 1:
			if r.URL.Query().Get("startup") != "false" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"new":[{"type":"ban","scope":"Ip","value":"192.0.2.9","duration":"5m"}],"deleted":[{"type":"captcha","scope":"Range","value":"198.51.100.0/24"}]}`)
		case 2:
			w.WriteHeader(http.StatusInternalServerError)
		case 3:
			_, _ = io.WriteString(w, `{"message":"unauthorized"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCrowdSecStreamDeltaFailOpenRetentionAndTTLExpiry(t *testing.T) {
	clk := &mutableClock{t: time.Unix(1750000000, 0)}
	var mode, errs, lastBans, lastCaptchas atomic.Int32
	srv := newMockLAPIServer(t, &mode, "bouncer-secret-key")
	keyFile := filepath.Join(t.TempDir(), "cs.key")
	if err := os.WriteFile(keyFile, []byte("bouncer-secret-key\n"), 0o600); err != nil {
		t.Fatalf("WriteFile key: %v", err)
	}

	p, err := crowdsec.New(config.CrowdSecConfig{
		Enabled: true, LAPIURL: srv.URL, AllowInsecureHTTP: true, APIKeyFile: keyFile, PollInterval: config.Duration(10 * time.Second),
	}, crowdsec.Options{
		Clock:   clk,
		OnError: func(error) { errs.Add(1) },
		OnDecisions: func(b, c int) {
			lastBans.Store(int32(b))     //nolint:gosec // bounded test counts
			lastCaptchas.Store(int32(c)) //nolint:gosec // bounded test counts
		},
	})
	if err != nil {
		t.Fatalf("crowdsec.New: %v", err)
	}

	// 1. Initial startup=true sync loads ban + captcha, skips 0.0.0.0/0 and Country scope.
	p.SyncOnce(context.Background())
	assertCS(t, p, "203.0.113.5", engine.ActionDeny, 0, "startup ban")
	assertCS(t, p, "198.51.100.42", "", 40, "startup captcha range")
	assertCS(t, p, "192.0.2.9", "", 0, "broad prefix skipped")
	if lastBans.Load() != 2 || lastCaptchas.Load() != 1 {
		t.Fatalf("counts=(%d,%d), want (2,1)", lastBans.Load(), lastCaptchas.Load())
	}

	// 2. Incremental startup=false adds 192.0.2.9 ban and deletes 198.51.100.0/24 captcha.
	mode.Store(1)
	p.SyncOnce(context.Background())
	assertCS(t, p, "192.0.2.9", engine.ActionDeny, 0, "incremental ban")
	assertCS(t, p, "198.51.100.42", "", 0, "deleted captcha")

	// 3. LAPI 500 & error JSON retain unexpired decisions (including 198.51.100.99 whose 10m ban was NOT shortened to 1m) while pruning expired 203.0.113.5 after 2m!
	mode.Store(2)
	clk.Advance(2 * time.Minute)
	p.SyncOnce(context.Background())
	mode.Store(3)
	p.SyncOnce(context.Background())
	if errs.Load() != 2 {
		t.Fatalf("errs = %d, want 2", errs.Load())
	}
	assertCS(t, p, "203.0.113.5", "", 0, "expired ban pruned during LAPI outage")
	assertCS(t, p, "198.51.100.99", engine.ActionDeny, 0, "longer overlapping ban preserved (not shortened)")
	assertCS(t, p, "192.0.2.9", engine.ActionDeny, 0, "unexpired ban retained during LAPI outage")

	// 4. Rotating api_key_file keeps active bans live and re-runs startup=true for the new bouncer cursor.
	keyFile2 := filepath.Join(t.TempDir(), "cs2.key")
	_ = os.WriteFile(keyFile2, []byte("bouncer-secret-key-2"), 0o600)
	commitRot, err := p.PrepareReload(config.CrowdSecConfig{
		Enabled: true, LAPIURL: srv.URL, AllowInsecureHTTP: true, APIKeyFile: keyFile2, PollInterval: config.Duration(10 * time.Second),
	})
	if err != nil {
		t.Fatalf("PrepareReload rotate key: %v", err)
	}
	commitRot()
	assertCS(t, p, "192.0.2.9", engine.ActionDeny, 0, "active ban preserved across key rotation")
}

func TestCrowdSecRefusesRedirect(t *testing.T) {
	// Redirects must be refused so X-Api-Key is never forwarded to another host.
	var keyLeaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "" {
			keyLeaked.Store(true)
		}
		_, _ = io.WriteString(w, `{"new":null,"deleted":null}`)
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/decisions/stream", http.StatusFound)
	}))
	defer redir.Close()

	envVar := "AEGIS_TEST_CS_BOUNCER"
	t.Setenv(envVar, "s3cr3t-cs-val")
	var gotErr atomic.Pointer[string]
	p, err := crowdsec.New(config.CrowdSecConfig{
		Enabled: true, LAPIURL: redir.URL + "/secret-subpath", AllowInsecureHTTP: true, APIKeyEnv: envVar,
	}, crowdsec.Options{OnError: func(err error) { s := err.Error(); gotErr.Store(&s) }})
	if err != nil {
		t.Fatalf("crowdsec.New: %v", err)
	}
	p.SyncOnce(context.Background())
	if keyLeaked.Load() {
		t.Fatal("X-Api-Key leaked across HTTP redirect")
	}
	if s := gotErr.Load(); s == nil || strings.Contains(*s, "s3cr3t") || strings.Contains(*s, "secret-subpath") {
		t.Fatalf("redirect error = %v, want non-nil redacted error", s)
	}
}

func TestCrowdSecStopCancelsInFlight(t *testing.T) {
	// Stop() cancels an in-flight hanging LAPI poll promptly.
	started, release := make(chan struct{}, 1), make(chan struct{})
	defer close(release)
	hanging := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer hanging.Close()
	envVar := "AEGIS_TEST_CS_HANG"
	t.Setenv(envVar, "test-hang-val")
	pHang, err := crowdsec.New(config.CrowdSecConfig{
		Enabled: true, LAPIURL: hanging.URL, AllowInsecureHTTP: true, APIKeyEnv: envVar,
	}, crowdsec.Options{})
	if err != nil {
		t.Fatalf("crowdsec.New hang: %v", err)
	}
	stop := pHang.Start(context.Background())
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("background poll never started")
	}
	done := make(chan struct{})
	go func() {
		stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stop() hung on in-flight LAPI poll")
	}
}

func BenchmarkCrowdSecEvaluate(b *testing.B) {
	var mode atomic.Int32
	srv := newMockLAPIServer(b, &mode, "bench-val")
	envVar := "AEGIS_BENCH_CS_VAL"
	b.Setenv(envVar, "bench-val")
	p, err := crowdsec.New(config.CrowdSecConfig{
		Enabled: true, LAPIURL: srv.URL, AllowInsecureHTTP: true, APIKeyEnv: envVar,
	}, crowdsec.Options{})
	if err != nil {
		b.Fatal(err)
	}
	p.SyncOnce(context.Background())
	snap := &engine.EvalSnapshot{Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr("203.0.113.5")}}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		_, _ = p.Evaluate(ctx, snap)
	}
}

func FuzzParseStreamResponse(f *testing.F) {
	for _, seed := range []string{
		`{"new":null,"deleted":null}`,
		`{"new":[{"type":"ban","scope":"Ip","value":"203.0.113.1","duration":"4h"}],"deleted":[]}`,
		`{"new":[{"type":"captcha","scope":"range","value":"198.51.100.0/24","duration":"-5s"}]}`,
		`{}`,
		`[]`,
		`{"new":[null]}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		delta, err := crowdsec.ParseStreamResponse(strings.NewReader(body))
		if err != nil {
			return
		}
		for _, d := range delta.New {
			if !d.Prefix.IsValid() || d.Duration <= 0 {
				t.Fatalf("invalid normalized decision %+v", d)
			}
		}
	})
}
