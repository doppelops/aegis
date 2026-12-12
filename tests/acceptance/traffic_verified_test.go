package acceptance_test

import (
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/pkg/engine"
)

type fetchFunc func(*http.Request) (*http.Response, error)

func (f fetchFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A real crawler (its User-Agent from an address it publishes) is labelled verified on the traffic page,
// through the real feeds and engine, not tags written by hand. Another client from the same address, or
// the same User-Agent from elsewhere, is not.
func TestBuiltInCrawlerIsVerifiedOnTheTrafficLabels(t *testing.T) {
	client := &http.Client{Transport: fetchFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"prefixes":[{"ipv4Prefix":"17.58.0.0/16"}]}`)),
		}, nil
	})}
	st, err := feeds.NewWithOptions([]config.FeedConfig{{Preset: "applebot"}}, feeds.Options{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	st.SyncOnce(t.Context())
	eng := engine.New(nil, nil, st)
	if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: engine.ModeEnforce, Scoring: engine.DefaultScoringPolicy()}); err != nil {
		t.Fatal(err)
	}
	const applebot = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (Applebot/0.1)"
	for _, tc := range []struct {
		name, ip, ua string
		verified     bool
	}{
		{"Applebot from Apple's address", "17.58.1.1", applebot, true},
		{"Applebot's User-Agent from somewhere else", "198.51.100.9", applebot, false},
		{"another client from Apple's address", "17.58.1.1", "curl/8.5", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := engine.RequestMeta{ClientIP: netip.MustParseAddr(tc.ip), UserAgent: tc.ua}
			class, verified := ingress.Classify(meta, eng.Evaluate(t.Context(), meta))
			if verified != tc.verified {
				t.Errorf("verified = %v (class %s), want %v", verified, class, tc.verified)
			}
			if tc.verified && class.String() != "search-crawler" {
				t.Errorf("class = %s, want search-crawler", class)
			}
		})
	}
}
