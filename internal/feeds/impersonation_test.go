package feeds_test

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/pkg/engine"
)

func mockPresetHTTPClient(bodies map[string]string, status map[string]int) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		code := http.StatusOK
		if c, ok := status[r.URL.String()]; ok {
			code = c
		}
		body := bodies[r.URL.String()]
		return &http.Response{
			StatusCode: code,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})}
}

type crawlerImpersonationCase struct {
	name       string
	ip         string
	ua         string
	wantAction engine.Action
	wantScore  int
	wantReason string
	wantTags   []string
}

var crawlerImpersonationCases = []crawlerImpersonationCase{
	{"real Googlebot IP from feed is safelisted", "66.249.66.1", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", engine.ActionAllow, 0, "feed:safelist", []string{"feed:safelist", "crawler_verified:googlebot"}},
	{"real Applebot IP and UA is verified as applebot", "17.58.1.1", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (Applebot/0.1)", engine.ActionAllow, 0, "feed:safelist", []string{"feed:safelist", "crawler_verified:applebot"}},
	{"a browser UA from a crawler IP is safelisted but not verified", "66.249.66.1", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0 Safari/537.36", engine.ActionAllow, 0, "feed:safelist", []string{"feed:safelist"}},
	{"fake Googlebot UA from residential IP reaches PoW", "198.51.100.99", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", engine.ActionPoW, config.DefaultCrawlerImpersonationScore, "crawler_impersonation:googlebot", []string{"crawler_impersonation:googlebot"}},
	{"case-insensitive fake Bingbot UA reaches PoW", "198.51.100.99", "Mozilla/5.0 (compatible; BingBot/2.0; +http://www.bing.com/bingbot.htm)", engine.ActionPoW, config.DefaultCrawlerImpersonationScore, "crawler_impersonation:bingbot", []string{"crawler_impersonation:bingbot"}},
	{"fake Applebot UA reaches PoW", "198.51.100.99", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (Applebot/0.1)", engine.ActionPoW, config.DefaultCrawlerImpersonationScore, "crawler_impersonation:applebot", []string{"crawler_impersonation:applebot"}},
	{"fake OAI-SearchBot UA reaches PoW", "198.51.100.99", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0", engine.ActionPoW, config.DefaultCrawlerImpersonationScore, "crawler_impersonation:openai-searchbot", []string{"crawler_impersonation:openai-searchbot"}},
	{"Bingbot IP claiming Googlebot UA is flagged as impersonation", "40.77.167.10", "Googlebot/2.1", engine.ActionPoW, config.DefaultCrawlerImpersonationScore, "crawler_impersonation:googlebot", []string{"crawler_impersonation:googlebot"}},
	{"operator non-preset safelist IP still short-circuits allow", "198.51.100.1", "Googlebot/2.1", engine.ActionAllow, 0, "feed:safelist", []string{"feed:safelist"}},
	{"fake Googlebot from datacenter combines scores and tags", "203.0.113.5", "Googlebot/2.1", engine.ActionPoW, 15 + config.DefaultCrawlerImpersonationScore, "crawler_impersonation:googlebot", []string{"feed:datacenter", "crawler_impersonation:googlebot"}},
	{"fake Googlebot from blocklist still short-circuits deny", "192.0.2.5", "Googlebot/2.1", engine.ActionDeny, 90, "feed:blocklist", []string{"feed:blocklist"}},
	{"normal browser UA unaffected", "198.51.100.99", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", engine.ActionAllow, 0, "", nil},
	{"unconfigured crawler UA (GPTBot) unaffected by feeds", "198.51.100.99", "GPTBot/1.0", engine.ActionAllow, 0, "", nil},
}

func TestCrawlerImpersonationEndToEnd(t *testing.T) {
	const (
		googleURL = "https://developers.google.com/static/search/apis/ipranges/googlebot.json"
		bingURL   = "https://www.bing.com/toolbox/bingbot.json"
		appleURL  = "https://search.developer.apple.com/applebot.json"
		oaiURL    = "https://openai.com/searchbot.json"
	)
	client := mockPresetHTTPClient(map[string]string{
		googleURL: `{"prefixes":[{"ipv4Prefix":"66.249.64.0/19"}]}`,
		bingURL:   `{"prefixes":[{"ipv4Prefix":"40.77.167.0/24"}]}`,
		appleURL:  `{"prefixes":[{"ipv4Prefix":"17.58.0.0/16"}]}`,
		oaiURL:    `{"prefixes":[{"ipv4Prefix":"20.15.240.64/28"}]}`,
	}, nil)

	st, err := feeds.NewWithOptions([]config.FeedConfig{
		{Preset: "googlebot"},
		{Preset: "bingbot"},
		{Preset: "applebot"},
		{Preset: "openai-searchbot"},
		{Name: "office-safe", Type: "inline", Kind: "safelist", CIDRs: config.StringList{"198.51.100.1/32"}},
		{Name: "dc-pool", Type: "inline", Kind: "datacenter", CIDRs: config.StringList{"203.0.113.0/24"}},
		{Name: "bad-actors", Type: "inline", Kind: "blocklist", CIDRs: config.StringList{"192.0.2.0/24"}},
	}, feeds.Options{HTTPClient: client})
	if err != nil {
		t.Fatalf("feeds.NewWithOptions: %v", err)
	}

	eng := engine.New(nil, nil, st)
	if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: engine.ModeEnforce, Scoring: engine.DefaultScoringPolicy()}); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}

	// Before remote feeds sync, impersonation check must fail open (no penalty).
	decBefore := eng.Evaluate(t.Context(), engine.RequestMeta{
		ClientIP:  netip.MustParseAddr("198.51.100.99"),
		UserAgent: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
	})
	if decBefore.Action != engine.ActionAllow || decBefore.Score != 0 {
		t.Fatalf("unloaded feed penalized fake googlebot: action=%q score=%d audit=%+v", decBefore.Action, decBefore.Score, decBefore.Audit)
	}

	st.SyncOnce(t.Context())
	for _, tc := range crawlerImpersonationCases {
		t.Run(tc.name, func(t *testing.T) {
			dec := eng.Evaluate(t.Context(), engine.RequestMeta{
				ClientIP:  netip.MustParseAddr(tc.ip),
				UserAgent: tc.ua,
			})
			assertCrawlerDecision(t, dec, tc.wantAction, tc.wantScore, tc.wantReason, tc.wantTags)
		})
	}
}

func assertCrawlerDecision(t *testing.T, dec engine.Decision, wantAction engine.Action, wantScore int, wantReason string, wantTags []string) {
	t.Helper()
	if dec.Action != wantAction || dec.Score != wantScore {
		t.Fatalf("decision = action=%q score=%d audit=%+v, want action=%q score=%d",
			dec.Action, dec.Score, dec.Audit, wantAction, wantScore)
	}
	if wantReason == "" {
		return
	}
	if len(dec.Audit) == 0 || dec.Audit[0].Reason != wantReason {
		t.Fatalf("audit = %+v, want first reason %q", dec.Audit, wantReason)
	}
	if !slices.Equal(dec.Audit[0].Tags, wantTags) {
		t.Fatalf("audit tags = %v, want %v", dec.Audit[0].Tags, wantTags)
	}
}

func TestCrawlerImpersonationFailOpenOnFetchErrorOrEmptyFeed(t *testing.T) {
	const googleURL = "https://developers.google.com/static/search/apis/ipranges/googlebot.json"

	// 1. Remote fetch returns HTTP 500 -> fail open (no penalty).
	errClient := mockPresetHTTPClient(nil, map[string]int{googleURL: http.StatusInternalServerError})
	stErr, err := feeds.NewWithOptions([]config.FeedConfig{{Preset: "googlebot"}}, feeds.Options{HTTPClient: errClient})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	stErr.SyncOnce(t.Context())
	res, err := stErr.Evaluate(t.Context(), &engine.EvalSnapshot{
		Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr("198.51.100.5"), UserAgent: "Googlebot/2.1"},
	})
	if err != nil || res.ScoreDelta != 0 || res.Reason != "" {
		t.Fatalf("failed feed penalized request: (%+v, %v)", res, err)
	}

	// 2. Remote fetch returns valid JSON with empty prefixes -> fail open (no penalty).
	emptyClient := mockPresetHTTPClient(map[string]string{googleURL: `{"prefixes":[]}`}, nil)
	stEmpty, err := feeds.NewWithOptions([]config.FeedConfig{{Preset: "googlebot"}}, feeds.Options{HTTPClient: emptyClient})
	if err != nil {
		t.Fatalf("NewWithOptions empty: %v", err)
	}
	stEmpty.SyncOnce(t.Context())
	res, err = stEmpty.Evaluate(t.Context(), &engine.EvalSnapshot{
		Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr("198.51.100.5"), UserAgent: "Googlebot/2.1"},
	})
	if err != nil || res.ScoreDelta != 0 || res.Reason != "" {
		t.Fatalf("empty feed penalized request: (%+v, %v)", res, err)
	}
}

func TestCrawlerImpersonationOffSwitchCustomScoreAndHotReload(t *testing.T) {
	const googleURL = "https://developers.google.com/static/search/apis/ipranges/googlebot.json"
	client := mockPresetHTTPClient(map[string]string{
		googleURL: `{"prefixes":[{"ipv4Prefix":"66.249.64.0/19"}]}`,
	}, nil)

	// Start with impersonation_check: off -> real Googlebot still safelisted, fake Googlebot unscored.
	st, err := feeds.NewWithOptions([]config.FeedConfig{{Preset: "googlebot", ImpersonationCheck: "off"}}, feeds.Options{HTTPClient: client})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	st.SyncOnce(t.Context())

	fakeSnap := &engine.EvalSnapshot{Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr("198.51.100.5"), UserAgent: "Googlebot/2.1"}}
	res, err := st.Evaluate(t.Context(), fakeSnap)
	if err != nil || res.ScoreDelta != 0 {
		t.Fatalf("impersonation_check=off scored fake googlebot: (%+v, %v)", res, err)
	}
	assertFeedAction(t, st, "66.249.66.1", engine.ActionAllow, "real googlebot safelisted when impersonation off")

	// Hot-reload to enable custom score 70 without losing cached prefixes.
	commit, err := st.PrepareReload([]config.FeedConfig{{Preset: "googlebot", ImpersonationScore: 70}})
	if err != nil {
		t.Fatalf("PrepareReload custom score: %v", err)
	}
	commit()
	res, err = st.Evaluate(t.Context(), fakeSnap)
	if err != nil || res.ScoreDelta != 70 || res.Reason != "crawler_impersonation:googlebot" {
		t.Fatalf("after reload custom score = (%+v, %v), want delta=70 reason=crawler_impersonation:googlebot", res, err)
	}
}

func TestCrawlerImpersonationZeroAllocs(t *testing.T) {
	const googleURL = "https://developers.google.com/static/search/apis/ipranges/googlebot.json"
	client := mockPresetHTTPClient(map[string]string{
		googleURL: `{"prefixes":[{"ipv4Prefix":"66.249.64.0/19"}]}`,
	}, nil)
	st, err := feeds.NewWithOptions([]config.FeedConfig{{Preset: "googlebot"}}, feeds.Options{HTTPClient: client})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	st.SyncOnce(t.Context())

	cases := []engine.EvalSnapshot{
		{Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr("66.249.66.1"), UserAgent: "Googlebot/2.1"}},
		{Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr("198.51.100.5"), UserAgent: "Googlebot/2.1"}},
		{Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr("198.51.100.5"), UserAgent: "Mozilla/5.0 Chrome/131.0"}},
	}
	for i := range cases {
		snap := &cases[i]
		allocs := testing.AllocsPerRun(100, func() {
			_, _ = st.Evaluate(t.Context(), snap)
		})
		if allocs != 0 {
			t.Errorf("case %d (%s, %q): allocs = %.1f, want 0", i, snap.Meta.ClientIP, snap.Meta.UserAgent, allocs)
		}
	}
}

// The verified tag does not depend on scoring impersonation: with the check off, the real crawler is
// still recognized and a fake one is not penalized.
func TestVerifiedCrawlerWithImpersonationCheckOff(t *testing.T) {
	client := mockPresetHTTPClient(map[string]string{
		"https://developers.google.com/static/search/apis/ipranges/googlebot.json": `{"prefixes":[{"ipv4Prefix":"66.249.64.0/19"}]}`,
	}, nil)
	st, err := feeds.NewWithOptions([]config.FeedConfig{{Preset: "googlebot", ImpersonationCheck: "off"}}, feeds.Options{HTTPClient: client})
	if err != nil {
		t.Fatalf("feeds.NewWithOptions: %v", err)
	}
	st.SyncOnce(t.Context())
	eval := func(ip string) engine.SignalResult {
		t.Helper()
		res, err := st.Evaluate(t.Context(), &engine.EvalSnapshot{Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr(ip), UserAgent: "Googlebot/2.1"}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if got := eval("66.249.66.1").Tags; !slices.Equal(got, []string{"feed:safelist", "crawler_verified:googlebot"}) {
		t.Errorf("real Googlebot tags = %v", got)
	}
	if res := eval("198.51.100.99"); res.ScoreDelta != 0 || len(res.Tags) != 0 {
		t.Errorf("fake Googlebot with the check off = %+v, want no signal", res)
	}
}

// Evaluating a verified crawler allocates nothing (the results are built when the feeds load).
func TestVerifiedCrawlerEvaluateDoesNotAllocate(t *testing.T) {
	client := mockPresetHTTPClient(map[string]string{
		"https://developers.google.com/static/search/apis/ipranges/googlebot.json": `{"prefixes":[{"ipv4Prefix":"66.249.64.0/19"}]}`,
	}, nil)
	st, err := feeds.NewWithOptions([]config.FeedConfig{{Preset: "googlebot"}}, feeds.Options{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	st.SyncOnce(t.Context())
	snap := &engine.EvalSnapshot{Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr("66.249.66.1"), UserAgent: "Mozilla/5.0 (compatible; Googlebot/2.1)"}}
	if n := testing.AllocsPerRun(100, func() { _, _ = st.Evaluate(context.Background(), snap) }); n != 0 {
		t.Errorf("allocations = %v, want 0", n)
	}
}
