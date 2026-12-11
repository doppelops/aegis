package webbotauth_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds/webbotauth"
	"github.com/doppelops/aegis/pkg/engine"
)

func jwksJSON(pub ed25519.PublicKey) string {
	return fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q,"use":"sig"}]}`, base64.RawURLEncoding.EncodeToString(pub))
}

func newRemoteJWKSServer(t *testing.T, mode, etagSeen *atomic.Int32, pub1, pub2 ed25519.PublicKey) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.Header().Set("ETag", `"k1"`)
			w.Header().Set("Last-Modified", "Mon, 01 Jan 2026 00:00:00 GMT")
			_, _ = io.WriteString(w, jwksJSON(pub1))
		case 1:
			if r.Header.Get("If-None-Match") == `"k1"` && r.Header.Get("If-Modified-Since") == "Mon, 01 Jan 2026 00:00:00 GMT" {
				etagSeen.Add(1)
				w.Header().Set("ETag", `"k1-refreshed"`)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		case 2:
			w.WriteHeader(http.StatusInternalServerError)
		case 3:
			_, _ = io.WriteString(w, `{"error":"broken"}`)
		case 4:
			if r.Header.Get("If-None-Match") == `"k1-refreshed"` {
				etagSeen.Add(1)
			}
			_, _ = io.WriteString(w, jwksJSON(pub2))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRemoteDirectorySyncETagFailOpenAndKeyRotation(t *testing.T) {
	now := time.Unix(1750000000, 0)
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	var mode, etagSeen, refreshErrs atomic.Int32
	srv := newRemoteJWKSServer(t, &mode, &etagSeen, pub1, pub2)
	dirURL := srv.URL + "/.well-known/http-message-signatures-directory"

	cfg := config.WebBotAuthConfig{
		Enabled: true, MaxClockSkew: config.Duration(time.Minute), MaxSignatureAge: config.Duration(5 * time.Minute),
		Hosts:       []string{"app.example.com"},
		Directories: []config.WebBotAuthDirectoryConfig{{Name: "crawler", URL: dirURL, RefreshInterval: config.Duration(time.Minute)}},
	}
	v, err := webbotauth.New(cfg, webbotauth.Options{
		Clock:        fixedClock{t: now},
		HTTPClient:   srv.Client(),
		OnRefreshErr: func(string, error) { refreshErrs.Add(1) },
	})
	if err != nil {
		t.Fatalf("webbotauth.New: %v", err)
	}

	check := func(priv ed25519.PrivateKey, pub ed25519.PublicKey, want engine.Action, label string) {
		t.Helper()
		hdr := signWebBotAuth(priv, "app.example.com", dirURL, webbotauth.Thumbprint(pub), "web-bot-auth", "", now.Unix(), now.Unix()+60, true)
		res, err := v.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: engine.RequestMeta{Host: "app.example.com", Method: "GET", Path: "/", Headers: hdr}})
		if err != nil || res.ShortCircuit != want {
			t.Fatalf("%s: got (%+v, %v), want %q", label, res, err, want)
		}
	}

	// 1. Initial sync loads pub1; query token in fetch URL is stripped from default Signature-Agent pinning.
	cfgWithQuery := cfg
	cfgWithQuery.Directories = []config.WebBotAuthDirectoryConfig{{Name: "crawler", URL: dirURL + "?token=s3cr3t", RefreshInterval: config.Duration(time.Minute)}}
	commitQ, err := v.PrepareReload(cfgWithQuery)
	if err != nil {
		t.Fatalf("PrepareReload query: %v", err)
	}
	commitQ()
	v.SyncOnce(context.Background())
	check(priv1, pub1, engine.ActionAllow, "v1 sync with query token stripped from default agent")

	// 2. Conditional 304 retains pub1 and refreshes ETag; 500 and corrupt JSON also retain pub1.
	mode.Store(1)
	v.SyncOnce(context.Background())
	mode.Store(2)
	v.SyncOnce(context.Background())
	mode.Store(3)
	v.SyncOnce(context.Background())
	if etagSeen.Load() != 1 || refreshErrs.Load() != 2 {
		t.Fatalf("etagSeen=%d refreshErrs=%d, want (1, 2)", etagSeen.Load(), refreshErrs.Load())
	}
	check(priv1, pub1, engine.ActionAllow, "fail-open retention")

	// 3. Reload keeping unchanged directory preserves cached pub1; v2 rotates pub1 -> pub2.
	commitKeep, err := v.PrepareReload(cfgWithQuery)
	if err != nil {
		t.Fatalf("PrepareReload keep: %v", err)
	}
	commitKeep()
	check(priv1, pub1, engine.ActionAllow, "reload preserves cache")

	mode.Store(4)
	v.SyncOnce(context.Background())
	if etagSeen.Load() != 2 {
		t.Fatalf("etagSeen=%d, want 2 (refreshed ETag sent)", etagSeen.Load())
	}
	check(priv1, pub1, "", "old key revoked after rotation")
	check(priv2, pub2, engine.ActionAllow, "new key active after rotation")
}

func TestRemoteDirectoryHardeningDowngrade304AndStopCancel(t *testing.T) {
	// 1. HTTPS -> HTTP redirect downgrade rejected even with allow_insecure_http: true; query secret redacted.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"keys":[]}`)
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/jwks.json", http.StatusFound)
	}))
	defer tlsSrv.Close()

	var lastErr atomic.Pointer[string]
	v, err := webbotauth.New(config.WebBotAuthConfig{
		Enabled: true, MaxClockSkew: config.Duration(time.Minute), MaxSignatureAge: config.Duration(5 * time.Minute),
		Hosts:       []string{"app.example.com"},
		Directories: []config.WebBotAuthDirectoryConfig{{Name: "d", URL: tlsSrv.URL + "/jwks.json?token=s3cr3t", AllowInsecureHTTP: true}},
	}, webbotauth.Options{
		HTTPClient: tlsSrv.Client(),
		OnRefreshErr: func(_ string, err error) {
			s := err.Error()
			lastErr.Store(&s)
		},
	})
	if err != nil {
		t.Fatalf("webbotauth.New: %v", err)
	}
	v.SyncOnce(context.Background())
	if got := lastErr.Load(); got == nil || strings.Contains(*got, "s3cr3t") {
		t.Fatalf("downgrade error = %v, want non-nil without secret", got)
	}

	// 2. Unconditional 304 on initial fetch fails closed (increments error) and oversized ETag is dropped.
	bad304 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
	defer bad304.Close()
	var err304 atomic.Int32
	v304, err := webbotauth.New(config.WebBotAuthConfig{
		Enabled: true, MaxClockSkew: config.Duration(time.Minute), MaxSignatureAge: config.Duration(5 * time.Minute),
		Hosts:       []string{"app.example.com"},
		Directories: []config.WebBotAuthDirectoryConfig{{Name: "u304", URL: bad304.URL, AllowInsecureHTTP: true}},
	}, webbotauth.Options{OnRefreshErr: func(string, error) { err304.Add(1) }})
	if err != nil {
		t.Fatalf("webbotauth.New 304: %v", err)
	}
	v304.SyncOnce(context.Background())
	if err304.Load() != 1 {
		t.Fatalf("unconditional 304 errs = %d, want 1", err304.Load())
	}
}

func TestRemoteDirectoryStopCancelsInFlightFetch(t *testing.T) {
	// Stop() cancels an in-flight hanging HTTP fetch without waiting for parent context.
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

	vHang, err := webbotauth.New(config.WebBotAuthConfig{
		Enabled: true, MaxClockSkew: config.Duration(time.Minute), MaxSignatureAge: config.Duration(5 * time.Minute),
		Hosts:       []string{"app.example.com"},
		Directories: []config.WebBotAuthDirectoryConfig{{Name: "hang", URL: hanging.URL, AllowInsecureHTTP: true}},
	}, webbotauth.Options{})
	if err != nil {
		t.Fatalf("webbotauth.New hang: %v", err)
	}
	stop := vHang.Start(context.Background())
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("background fetch never started")
	}
	done := make(chan struct{})
	go func() {
		stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stop() hung waiting on in-flight directory fetch")
	}
}

func TestRemoteDirectoryEnableWakeAndOversizedETagCapped(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	var hits, sawIfNoneMatch atomic.Int32
	fetchedCh := make(chan struct{}, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "" {
			sawIfNoneMatch.Add(1)
		}
		hits.Add(1)
		w.Header().Set("ETag", strings.Repeat("a", 2048)) // exceeds 1 KiB cap; must be dropped
		_, _ = io.WriteString(w, jwksJSON(pub))
		select {
		case fetchedCh <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()

	// Start disabled: zero fetches happen until PrepareReload enables web_bot_auth.
	cfg := config.WebBotAuthConfig{
		Enabled: false, MaxClockSkew: config.Duration(time.Minute), MaxSignatureAge: config.Duration(5 * time.Minute),
		Hosts:       []string{"app.example.com"},
		Directories: []config.WebBotAuthDirectoryConfig{{Name: "bot", URL: srv.URL, AllowInsecureHTTP: true, RefreshInterval: config.Duration(time.Hour)}},
	}
	v, err := webbotauth.New(cfg, webbotauth.Options{})
	if err != nil {
		t.Fatalf("webbotauth.New: %v", err)
	}
	stop := v.Start(context.Background())
	defer stop()
	v.SyncOnce(context.Background())
	if hits.Load() != 0 {
		t.Fatalf("disabled verifier performed %d fetches, want 0", hits.Load())
	}

	cfg.Enabled = true
	cfg.Directories[0].RefreshInterval = config.Duration(time.Minute)
	commit, err := v.PrepareReload(cfg)
	if err != nil {
		t.Fatalf("PrepareReload enable: %v", err)
	}
	commit()
	select {
	case <-fetchedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("enabling web_bot_auth did not wake background sync loop")
	}
	// Second SyncOnce verifies oversized ETag was dropped (no If-None-Match echoed).
	v.SyncOnce(context.Background())
	if sawIfNoneMatch.Load() != 0 {
		t.Fatalf("oversized ETag was echoed in If-None-Match (%d times)", sawIfNoneMatch.Load())
	}
}
