package feeds_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestParseJSONPrefixesSupportedFormats(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
	}{
		{
			name: "googlebot and openai prefixes",
			body: `{"creationTime":"2026-01-01","prefixes":[{"ipv4Prefix":"66.249.64.0/19"},{"ipv6Prefix":"2001:4860:4801:10::/64"}]}`,
			want: 2,
		},
		{
			name: "aws prefixes and ipv6_prefixes",
			body: `{"prefixes":[{"ip_prefix":"52.94.76.0/22","region":"us-east-1"}],"ipv6_prefixes":[{"ipv6_prefix":"2600:1f00::/24"}]}`,
			want: 2,
		},
		{
			name: "cloudflare result cidrs",
			body: `{"success":true,"result":{"ipv4_cidrs":["173.245.48.0/20"],"ipv6_cidrs":["2400:cb00::/32"]}}`,
			want: 2,
		},
		{
			name: "plain json array with utf8 bom",
			body: "\xef\xbb\xbf" + `["203.0.113.0/24","2001:db8::/32"]`,
			want: 2,
		},
		{
			name: "valid empty prefixes list",
			body: `{"prefixes":[]}`,
			want: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := feeds.ParseJSONPrefixes(strings.NewReader(tc.body))
			if err != nil {
				t.Fatalf("ParseJSONPrefixes(%s): %v", tc.name, err)
			}
			if len(got) != tc.want {
				t.Fatalf("len = %d, want %d (%v)", len(got), tc.want, got)
			}
		})
	}
}

func TestParseJSONPrefixesRejectsMalformedAndErrorPayloads(t *testing.T) {
	rejects := []struct {
		name, body, wantSub string
	}{
		{name: "empty body", body: "   ", wantSub: "empty"},
		{name: "json null", body: "null", wantSub: "array or object"},
		{name: "json number", body: "123", wantSub: "array or object"},
		{name: "empty object", body: "{}", wantSub: "missing recognized prefix fields"},
		{name: "error json object", body: `{"error":"rate limited"}`, wantSub: "missing recognized prefix fields"},
		{name: "cloudflare success false", body: `{"success":false,"result":{"ipv4_cidrs":["173.245.48.0/20"]}}`, wantSub: "success=false"},
		{name: "cloudflare success false trailing", body: `{"result":{"ipv4_cidrs":["173.245.48.0/20"]},"success":false}`, wantSub: "success=false"},
		{name: "null array element", body: `[null]`, wantSub: "null or empty"},
		{name: "empty array element", body: `[""]`, wantSub: "null or empty"},
		{name: "prefixes null element", body: `{"prefixes":[null]}`, wantSub: "null or non-object"},
		{name: "prefixes empty object", body: `{"prefixes":[{}]}`, wantSub: "missing CIDR field"},
		{name: "prefixes empty ipv4Prefix", body: `{"prefixes":[{"ipv4Prefix":""}]}`, wantSub: "null or empty"},
		{name: "prefixes unrecognized key", body: `{"prefixes":[{"cidr":"66.249.64.0/19"}]}`, wantSub: "missing CIDR field"},
		{name: "ipv6_prefixes wrong key casing", body: `{"ipv6_prefixes":[{"ipv6Prefix":"2001:db8::/32"}]}`, wantSub: "missing CIDR field"},
		{name: "cloudflare null cidr", body: `{"success":true,"result":{"ipv4_cidrs":[null]}}`, wantSub: "null or empty"},
		{name: "trailing garbage", body: `["203.0.113.0/24"] trailing`, wantSub: "trailing"},
		{name: "broad ipv4 prefix rejected", body: `["0.0.0.0/0"]`, wantSub: "too broad"},
		{name: "broad ipv6 prefix rejected", body: `{"prefixes":[{"ipv6Prefix":"::/0"}]}`, wantSub: "too broad"},
		{name: "invalid entry redacts secret value", body: `["sk_live_s3cr3t_value"]`, wantSub: "invalid IP or CIDR"},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			_, err := feeds.ParseJSONPrefixes(strings.NewReader(tc.body))
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Fatalf("error leaked payload secret: %v", err)
			}
		})
	}
}

type repeatJSONArrayReader struct {
	remaining int
	started   bool
	done      bool
	buf       []byte
}

func (r *repeatJSONArrayReader) Read(p []byte) (int, error) {
	if len(r.buf) == 0 {
		if r.done {
			return 0, io.EOF
		}
		if !r.started {
			r.started = true
			r.buf = []byte(`["192.0.2.1"`)
			r.remaining--
		} else if r.remaining > 0 {
			r.buf = []byte(`,"192.0.2.1"`)
			r.remaining--
		} else {
			r.done = true
			r.buf = []byte(`]`)
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func TestParseJSONPrefixesSizeAndEntryCaps(t *testing.T) {
	oversized := io.MultiReader(strings.NewReader(`["203.0.113.0/24"]`), strings.NewReader(strings.Repeat(" ", (16<<20)+16)))
	if _, err := feeds.ParseJSONPrefixes(oversized); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversized json feed err = %v, want byte limit error", err)
	}
	if _, err := feeds.ParseJSONPrefixes(&repeatJSONArrayReader{remaining: 1_000_001}); !errors.Is(err, feeds.ErrFeedLimit) {
		t.Fatalf("1,000,001-entry json feed err = %v, want ErrFeedLimit", err)
	}
}

func TestJSONFileRemoteFailOpenReloadAndDirectAPIValidation(t *testing.T) {
	jsonPath := filepath.Join(t.TempDir(), "googlebot.json")
	if err := os.WriteFile(jsonPath, []byte(`{"prefixes":[{"ipv4Prefix":"66.249.64.0/19"}]}`), 0o600); err != nil {
		t.Fatalf("write json feed: %v", err)
	}
	stFile, err := feeds.New([]config.FeedConfig{{
		Name: "local-googlebot", Type: "file", Format: "json", Kind: "safelist", Path: jsonPath,
	}})
	if err != nil {
		t.Fatalf("feeds.New(file json): %v", err)
	}
	assertFeedAction(t, stFile, "66.249.66.1", engine.ActionAllow, "file json safelist")

	// Direct Go API rejects unsupported formats and inline format.
	if _, err := feeds.New([]config.FeedConfig{{Name: "i", Type: "inline", Format: "json", Kind: "blocklist", CIDRs: []string{"203.0.113.0/24"}}}); err == nil {
		t.Fatal("expected inline feed with format to fail")
	}
	if _, err := feeds.New([]config.FeedConfig{{Name: "f", Type: "file", Format: "xml", Kind: "blocklist", Path: jsonPath}}); err == nil {
		t.Fatal("expected file feed with unsupported format to fail")
	}
	if _, err := feeds.NewHTTPSource("https://example.com/x", "xml", false, nil).Fetch(context.Background(), "", ""); err == nil {
		t.Fatal("expected HTTPSource with unsupported format to fail closed")
	}

	var mode atomic.Int32 // 0=valid json, 1=error json object, 2=text cidr
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode.Load() {
		case 0:
			_, _ = io.WriteString(w, `{"prefixes":[{"ipv4Prefix":"66.249.64.0/19"}]}`)
		case 1:
			_, _ = io.WriteString(w, `{"prefixes":[null]}`)
		case 2:
			_, _ = io.WriteString(w, "198.51.100.0/24\n")
		}
	}))
	defer srv.Close()

	var errs atomic.Int32
	st, err := feeds.NewWithOptions([]config.FeedConfig{{
		Name: "crawl", Type: "http", Format: "json", Kind: "safelist",
		URL: srv.URL, AllowInsecureHTTP: true, RefreshInterval: config.Duration(time.Minute),
	}}, feeds.Options{OnRefreshErr: func(string, error) { errs.Add(1) }})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	st.SyncOnce(context.Background())
	assertFeedAction(t, st, "66.249.66.1", engine.ActionAllow, "initial remote json")

	// Error JSON payload retains last-known-good snapshot and bumps refresh errors.
	mode.Store(1)
	st.SyncOnce(context.Background())
	if errs.Load() != 1 {
		t.Fatalf("error json payload errs=%d, want 1", errs.Load())
	}
	assertFeedAction(t, st, "66.249.66.1", engine.ActionAllow, "fail-open retention on error json")

	// Reload changing format json -> cidr clears old cache and fetches with CIDR parser.
	mode.Store(2)
	commitCIDR, err := st.PrepareReload([]config.FeedConfig{{
		Name: "crawl", Type: "http", Format: "cidr", Kind: "safelist", URL: srv.URL, AllowInsecureHTTP: true,
	}})
	if err != nil {
		t.Fatalf("PrepareReload json->cidr: %v", err)
	}
	commitCIDR()
	assertFeedAction(t, st, "66.249.66.1", "", "old json cache cleared on format change")
	st.SyncOnce(context.Background())
	assertFeedAction(t, st, "198.51.100.5", engine.ActionAllow, "new cidr snapshot loaded")

	// Toggling "cidr" -> "" preserves cached snapshot without clearing.
	commitNorm, err := st.PrepareReload([]config.FeedConfig{{
		Name: "crawl", Type: "http", Kind: "safelist", URL: srv.URL, AllowInsecureHTTP: true,
	}})
	if err != nil {
		t.Fatalf("PrepareReload cidr->empty: %v", err)
	}
	commitNorm()
	assertFeedAction(t, st, "198.51.100.5", engine.ActionAllow, "cache preserved across cidr -> ''")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFeedPresetExpansionAndFetchViaStore(t *testing.T) {
	if _, err := feeds.New([]config.FeedConfig{{Preset: "does-not-exist"}}); err == nil {
		t.Fatal("expected unknown preset to fail in feeds.New")
	}
	// Direct Go API enforces duplicate names and refresh_interval bounds consistently with config.Decode.
	if _, err := feeds.New([]config.FeedConfig{{Preset: "googlebot"}, {Preset: "googlebot", Kind: "blocklist"}}); err == nil {
		t.Fatal("expected duplicate preset names to fail in feeds.New")
	}
	if _, err := feeds.New([]config.FeedConfig{{Preset: "googlebot", RefreshInterval: config.Duration(time.Millisecond)}}); err == nil {
		t.Fatal("expected sub-1m refresh_interval to fail in feeds.New")
	}
	if _, err := feeds.New([]config.FeedConfig{{Preset: "googlebot", RefreshInterval: config.Duration(-time.Minute)}}); err == nil {
		t.Fatal("expected negative refresh_interval to fail in feeds.New")
	}
	var gotURL string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotURL = r.URL.String()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"prefixes":[{"ipv4Prefix":"66.249.64.0/19"}]}`)),
		}, nil
	})}
	st, err := feeds.NewWithOptions([]config.FeedConfig{{Preset: "googlebot"}}, feeds.Options{HTTPClient: client})
	if err != nil {
		t.Fatalf("feeds.NewWithOptions(preset): %v", err)
	}
	st.SyncOnce(context.Background())
	if gotURL != "https://developers.google.com/static/search/apis/ipranges/googlebot.json" {
		t.Fatalf("fetched URL = %q, want official googlebot.json", gotURL)
	}
	assertFeedAction(t, st, "66.249.66.1", engine.ActionAllow, "googlebot preset safelist")

	// Reload keeping preset preserves cache; changing kind (safelist -> blocklist) clears cache until next sync.
	commitKeep, err := st.PrepareReload([]config.FeedConfig{{Preset: "googlebot"}})
	if err != nil {
		t.Fatalf("PrepareReload keep: %v", err)
	}
	commitKeep()
	assertFeedAction(t, st, "66.249.66.1", engine.ActionAllow, "preset cache preserved on reload")

	commitFlip, err := st.PrepareReload([]config.FeedConfig{{Preset: "googlebot", Kind: "blocklist"}})
	if err != nil {
		t.Fatalf("PrepareReload kind change: %v", err)
	}
	commitFlip()
	assertFeedAction(t, st, "66.249.66.1", "", "preset cache cleared on kind change")
	st.SyncOnce(context.Background())
	assertFeedAction(t, st, "66.249.66.1", engine.ActionDeny, "preset reloaded as blocklist")
}

func FuzzParseJSONPrefixes(f *testing.F) {
	for _, seed := range []string{
		`["203.0.113.0/24","2001:db8::/32"]`,
		"\xef\xbb\xbf" + `["203.0.113.0/24"]`,
		`{"prefixes":[{"ipv4Prefix":"66.249.64.0/19"},{"ipv6Prefix":"2001:4860::/32"}]}`,
		`{"prefixes":[{"ip_prefix":"52.94.76.0/22"}],"ipv6_prefixes":[{"ipv6_prefix":"2600:1f00::/24"}]}`,
		`{"success":true,"result":{"ipv4_cidrs":["173.245.48.0/20"],"ipv6_cidrs":["2400:cb00::/32"]}}`,
		`{"success":false}`,
		`{"prefixes":[null]}`,
		`{"prefixes":[{}]}`,
		`{"prefixes":[{"ipv4Prefix":""}]}`,
		`["203.0.113.0/24"] trailing`,
		`["::ffff:0.0.0.0/96"]`,
		`["fe80::1%eth0"]`,
		`{}`,
		`[null]`,
		`not json`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		prefixes, err := feeds.ParseJSONPrefixes(strings.NewReader(body))
		if err != nil {
			return
		}
		if len(prefixes) > 1_000_000 {
			t.Fatalf("len(prefixes)=%d exceeds 1,000,000 cap", len(prefixes))
		}
		for _, p := range prefixes {
			assertCanonicalFeedPrefix(t, p)
		}
	})
}
