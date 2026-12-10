package feeds_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/pkg/engine"
)

func assertFeedAction(t *testing.T, st *feeds.Store, ip string, want engine.Action, label string) {
	t.Helper()
	res, err := st.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr(ip)}})
	if err != nil {
		t.Fatalf("%s: Evaluate(%s): %v", label, ip, err)
	}
	if res.ShortCircuit != want {
		t.Fatalf("%s: Evaluate(%s) ShortCircuit=%q, want %q (%+v)", label, ip, res.ShortCircuit, want, res)
	}
}

func newRemoteFeedTestServer(t *testing.T, mode, etagSeen, imsSeen *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Last-Modified", "Mon, 01 Jan 2026 00:00:00 GMT")
			_, _ = io.WriteString(w, "# Spamhaus-style\n203.0.113.0/24 ; botnet\n")
		case 1:
			if r.Header.Get("If-None-Match") == `"v1"` && r.Header.Get("If-Modified-Since") == "Mon, 01 Jan 2026 00:00:00 GMT" {
				etagSeen.Add(1)
				imsSeen.Add(1)
				w.Header().Set("ETag", `"v1-refreshed"`)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		case 2:
			w.WriteHeader(http.StatusInternalServerError)
		case 3:
			w.Header().Set("ETag", `"poison"`)
			_, _ = io.WriteString(w, "0.0.0.0/0\n")
		case 5:
			_, _ = io.WriteString(w, "# maintenance\n")
		case 4:
			if r.Header.Get("If-None-Match") == `"v1-refreshed"` {
				etagSeen.Add(1)
			}
			w.Header().Set("ETag", strings.Repeat("x", 2048)) // oversized validator must be ignored
			_, _ = io.WriteString(w, "198.51.100.0/24\n")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// assertEmptyReplyKeepsList: an empty reply is a broken source, not an instruction to unblock everything.
func assertEmptyReplyKeepsList(t *testing.T, st *feeds.Store, mode, refreshErrs *atomic.Int32) {
	t.Helper()
	before := refreshErrs.Load()
	mode.Store(5)
	st.SyncOnce(context.Background())
	if refreshErrs.Load() != before+1 {
		t.Fatalf("after an empty reply: errs=%d, want %d", refreshErrs.Load(), before+1)
	}
	assertFeedAction(t, st, "203.0.113.5", engine.ActionDeny, "v1 retained after empty reply")
}

func TestRemoteFeedETagFailOpenRetentionAndReloadMetrics(t *testing.T) {
	var mode, etagSeen, imsSeen, refreshErrs atomic.Int32
	var lastEntries atomic.Int64
	srv := newRemoteFeedTestServer(t, &mode, &etagSeen, &imsSeen)

	cfgs := []config.FeedConfig{{
		Name: "remote-block", Type: "http", Kind: "blocklist",
		URL: srv.URL + "/drop.txt", RefreshInterval: config.Duration(time.Minute),
	}}
	st, err := feeds.NewWithOptions(cfgs, feeds.Options{
		HTTPClient:    srv.Client(),
		OnRefreshErr:  func(string, error) { refreshErrs.Add(1) },
		OnFeedEntries: func(_, _ string, n int) { lastEntries.Store(int64(n)) },
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}

	// 1. Initial sync loads 203.0.113.0/24.
	st.SyncOnce(context.Background())
	assertFeedAction(t, st, "203.0.113.5", engine.ActionDeny, "v1 sync")
	if lastEntries.Load() != 1 {
		t.Fatalf("lastEntries=%d, want 1", lastEntries.Load())
	}

	// 2. Conditional ETag + Last-Modified 304 retains entries and updates ETag to v1-refreshed.
	mode.Store(1)
	st.SyncOnce(context.Background())
	if etagSeen.Load() != 1 || imsSeen.Load() != 1 || refreshErrs.Load() != 0 {
		t.Fatalf("etagSeen=%d imsSeen=%d errs=%d, want (1, 1, 0)", etagSeen.Load(), imsSeen.Load(), refreshErrs.Load())
	}
	assertFeedAction(t, st, "203.0.113.5", engine.ActionDeny, "after 304")

	// 3. Upstream 500 and poisoned 0.0.0.0/0 both retain v1.
	mode.Store(2)
	st.SyncOnce(context.Background())
	mode.Store(3)
	st.SyncOnce(context.Background())
	if refreshErrs.Load() != 2 {
		t.Fatalf("after 500+poison: errs=%d, want 2", refreshErrs.Load())
	}
	assertFeedAction(t, st, "192.0.2.9", "", "broad prefix rejected")
	assertFeedAction(t, st, "203.0.113.5", engine.ActionDeny, "v1 retained")

	assertEmptyReplyKeepsList(t, st, &mode, &refreshErrs)

	// 4. Reload keeping feed preserves cache; v2 swap sends updated ETag v1-refreshed.
	commitKeep, err := st.PrepareReload(cfgs)
	if err != nil {
		t.Fatalf("PrepareReload keep: %v", err)
	}
	commitKeep()
	assertFeedAction(t, st, "203.0.113.5", engine.ActionDeny, "reload keep")

	mode.Store(4)
	st.SyncOnce(context.Background())
	if etagSeen.Load() != 2 {
		t.Fatalf("expected refreshed ETag from 304 to be sent on v2 fetch, etagSeen=%d", etagSeen.Load())
	}
	assertFeedAction(t, st, "203.0.113.5", "", "old IP cleared after v2")
	assertFeedAction(t, st, "198.51.100.5", engine.ActionDeny, "new IP blocked after v2")

	// 5. Removing remote feed clears table and emits negative count (-1) for metric deletion.
	var deletedCount atomic.Int64
	st2, _ := feeds.NewWithOptions(cfgs, feeds.Options{
		HTTPClient: srv.Client(),
		OnFeedEntries: func(_, _ string, n int) {
			if n < 0 {
				deletedCount.Add(1)
			}
		},
	})
	commitEmpty, err := st2.PrepareReload(nil)
	if err != nil {
		t.Fatalf("PrepareReload empty: %v", err)
	}
	commitEmpty()
	if deletedCount.Load() != 1 {
		t.Fatalf("deletedCount=%d, want 1 metric deletion callback on removed feed", deletedCount.Load())
	}
	commitEmpty2, _ := st.PrepareReload(nil)
	commitEmpty2()
	assertFeedAction(t, st, "198.51.100.5", "", "removed remote feed cleared")
}

func TestRemoteFeedHardeningRedirectsUnconditional304AndSecretRedaction(t *testing.T) {
	// 1. HTTPS -> HTTP downgrade rejected even when allow_insecure_http is true.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "203.0.113.0/24\n")
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/list.txt", http.StatusFound)
	}))
	defer tlsSrv.Close()

	var lastErr atomic.Pointer[string]
	st, err := feeds.NewWithOptions([]config.FeedConfig{{
		Name: "downgrade", Type: "http", Kind: "blocklist",
		URL: tlsSrv.URL + "/list.txt?api_key=s3cr3t_token", AllowInsecureHTTP: true,
	}}, feeds.Options{
		HTTPClient: tlsSrv.Client(),
		OnRefreshErr: func(_ string, err error) {
			s := err.Error()
			lastErr.Store(&s)
		},
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	st.SyncOnce(context.Background())
	if got := lastErr.Load(); got == nil {
		t.Fatal("expected HTTPS->HTTP redirect downgrade error")
	} else if strings.Contains(*got, "s3cr3t_token") {
		t.Fatalf("refresh error leaked query token: %q", *got)
	}
	assertFeedAction(t, st, "203.0.113.10", "", "downgrade must not load entries")

	// 2. Unconditional 304 on initial fetch fails as an error.
	bad304 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
	defer bad304.Close()
	var err304 atomic.Int32
	st304, err := feeds.NewWithOptions([]config.FeedConfig{{
		Name: "bad304", Type: "http", Kind: "blocklist", URL: bad304.URL, AllowInsecureHTTP: true,
	}}, feeds.Options{OnRefreshErr: func(string, error) { err304.Add(1) }})
	if err != nil {
		t.Fatalf("NewWithOptions bad304: %v", err)
	}
	st304.SyncOnce(context.Background())
	if err304.Load() != 1 {
		t.Fatalf("unconditional 304 errs=%d, want 1", err304.Load())
	}
}

func TestRemoteFeedBackgroundStartAndStopCancelsInFlightFetch(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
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

	st, err := feeds.NewWithOptions([]config.FeedConfig{{
		Name: "hang", Type: "http", Kind: "blocklist", URL: hanging.URL, AllowInsecureHTTP: true,
	}}, feeds.Options{})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	// Parent context stays active; calling stop() alone must cancel the in-flight HTTP fetch promptly.
	stop := st.Start(context.Background())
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
		t.Fatal("stop() hung waiting on in-flight HTTP fetch")
	}
}
