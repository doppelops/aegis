package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// visit is a stored web event ten minutes before pruneNow.
func visit(kind engine.EventKind, reason string, mod ...func(*engine.Event)) engine.Event {
	ev := engine.Event{Kind: kind, Timestamp: pruneNow.Add(-10 * time.Minute), Host: "a.example", Route: "web", Mode: engine.ModeEnforce, Reason: reason}
	for _, m := range mod {
		m(&ev)
	}
	return ev
}

func fromCloud(ev *engine.Event) {
	ev.ASN, ev.ASNOrg, ev.Country, ev.Datacenter = 64500, "Test Cloud", "DE", true
}
func fromHome(ev *engine.Event) { ev.ASN, ev.ASNOrg, ev.Country = 64501, "Home ISP", "US" }
func watching(ev *engine.Event) { ev.Mode = engine.ModeShadow }

// oneOfEverything has each way of stopping a visit once, plus router drops.
func oneOfEverything() []engine.Event {
	events := []engine.Event{
		visit(engine.EventRequestAllowed, "default-allow", fromHome),
		visit(engine.EventRequestAllowed, "default-allow", fromHome),
		visit(engine.EventChallengeIssued, "score-pow", fromCloud),
		visit(engine.EventChallengeIssued, "score-pow", fromCloud),
		visit(engine.EventChallengeIssued, "score-pow", fromCloud),
		visit(engine.EventChallengeSolved, "automation-observed:headless; interaction-observed:untrusted_events", fromHome), // both checks saw it
		visit(engine.EventChallengeFailed, "automation:webdriver", fromCloud),
		visit(engine.EventRequestDenied, "waf:942100"),
		visit(engine.EventRequestDenied, "waf:942100", watching),
		visit(engine.EventRequestDenied, "trap:/.env"),
		visit(engine.EventRequestDenied, "feed:blocklist", fromCloud),
		visit(engine.EventRequestDenied, "crawler_impersonation:googlebot"),
		visit(engine.EventRequestDenied, "behavior:burst"),
		visit(engine.EventRequestDenied, "score-deny", fromCloud),
		visit(engine.EventRequestDenied, "score-deny", fromHome),
		visit(engine.EventTokenReplayed, ""),
	}
	for _, ip := range []string{"198.51.100.1", "198.51.100.1", "198.51.100.2"} {
		events = append(events, engine.Event{Kind: engine.EventFirewallDrop, Timestamp: pruneNow.Add(-time.Hour), Host: "router", ClientIP: netip.MustParseAddr(ip)})
	}
	return events
}

func summaryOf(t *testing.T, h *Handler, query string) eventSummary {
	t.Helper()
	code, body := call(h, "GET", "/api/v1/events/summary"+query, "", ingestTok)
	if code != 200 {
		t.Fatalf("summary%s = %d %s", query, code, body)
	}
	var s eventSummary
	if err := json.Unmarshal([]byte(body), &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func methodCounts(s eventSummary) map[string][2]int64 {
	out := map[string][2]int64{}
	for _, m := range s.Methods {
		out[m.ID] = [2]int64{m.Blocked, m.Observed}
	}
	return out
}

func TestEventSummary(t *testing.T) {
	ring := NewEventRing(64)
	ring.Seed(oneOfEverything())
	s := summaryOf(t, pruneHandler(false, ring, ring), "")

	want := webSummary{Total: 12, Allowed: 2, Challenged: 3, ChallengeSolved: 1, ChallengeFailed: 1, Denied: 7, Replayed: 1, ChallengeStopRate: 0.667, DatacenterRequests: 5, DatacenterBlocked: 5}
	if s.Web != want || s.Truncated {
		t.Fatalf("web = %+v truncated=%v, want %+v", s.Web, s.Truncated, want)
	}
	if s.Router != (routerSummary{FirewallDrops: 3, UniqueIPs: 2}) {
		t.Fatalf("router = %+v", s.Router)
	}
	// {blocked, observed}; pow_wall is 3 issued - 1 solved - 1 refused by the automation check.
	wantMethods := map[string][2]int64{
		"pow_wall": {1, 0}, "automation": {1, 1}, "interaction": {0, 1}, "ladder": {0, 0}, "waf": {1, 1}, "traps": {1, 0}, "threat_feeds": {1, 0},
		"datacenter": {1, 0}, "impersonation": {1, 0}, "rate_limit": {2, 0}, "policy_scoring": {1, 0},
	}
	for id, got := range methodCounts(s) {
		if got != wantMethods[id] {
			t.Errorf("method %s = %v, want %v", id, got, wantMethods[id])
		}
	}
	if len(s.Methods) != len(wantMethods) || s.Methods[0].ID != "pow_wall" {
		t.Fatalf("methods = %+v", s.Methods)
	}
	cloud := asnSummary{ASN: 64500, ASNOrg: "Test Cloud", Datacenter: true, Total: 5, Blocked: 2, Challenged: 3}
	if len(s.TopASNs) != 2 || s.TopASNs[0] != cloud || s.TopCountries[0] != (countrySummary{Country: "DE", Total: 5, Blocked: 2, Challenged: 3}) {
		t.Fatalf("asns = %+v countries = %+v", s.TopASNs, s.TopCountries)
	}
	if len(s.TopHosts) != 1 || s.TopHosts[0] != (hostSummary{Host: "a.example", Allowed: 2, Challenged: 3, Blocked: 7}) {
		t.Fatalf("hosts = %+v", s.TopHosts)
	}
	checkTimeline(t, s.Timeline, timelineBucket{Allowed: 2, Challenged: 3, Blocked: 7, RouterDrops: 3})
}

// The ladder: two visitors challenged, both sent to press and hold by the faked-input check. One
// holds and passes; the other fails the hold and runs out of codes. Two challenges, not five.
func TestEventSummaryLadder(t *testing.T) {
	ring := NewEventRing(64)
	ring.Seed([]engine.Event{
		visit(engine.EventChallengeIssued, "score-pow", fromCloud),
		visit(engine.EventChallengeIssued, "score-pow", fromCloud),
		visit(engine.EventChallengeIssued, "interaction-stepup:untrusted_events", fromCloud),
		visit(engine.EventChallengeIssued, "interaction-stepup:untrusted_events", fromCloud),
		visit(engine.EventChallengeSolved, "stepup:hold; automation-observed:webdriver", fromCloud),
		visit(engine.EventChallengeIssued, "hold:not_held", fromCloud),
		visit(engine.EventChallengeIssued, "code:wrong", fromCloud),
		visit(engine.EventChallengeFailed, "code:wrong", fromCloud),
	})
	s := summaryOf(t, pruneHandler(false, ring, ring), "")
	if s.Web.Challenged != 2 || s.Web.ChallengeSolved != 1 || s.Web.ChallengeStopRate != 0.5 {
		t.Fatalf("web = %+v, want 2 challenged, 1 solved", s.Web)
	}
	got := methodCounts(s)
	if got["ladder"] != [2]int64{1, 2} || got["interaction"] != [2]int64{0, 2} || got["pow_wall"] != [2]int64{0, 0} || got["automation"] != [2]int64{0, 1} {
		t.Fatalf("ladder %v interaction %v pow_wall %v automation %v; want {1 2} {0 2} {0 0} {0 1}", got["ladder"], got["interaction"], got["pow_wall"], got["automation"])
	}
	if len(s.TopASNs) != 1 || s.TopASNs[0].Challenged != 2 || s.TopASNs[0].Total != 2 {
		t.Fatalf("asns = %+v, want 2 challenged visits", s.TopASNs)
	}
	checkTimeline(t, s.Timeline, timelineBucket{Challenged: 2})
}

func checkTimeline(t *testing.T, buckets []timelineBucket, want timelineBucket) {
	t.Helper()
	var sum timelineBucket
	for _, b := range buckets {
		sum.Allowed, sum.Challenged = sum.Allowed+b.Allowed, sum.Challenged+b.Challenged
		sum.Blocked, sum.RouterDrops = sum.Blocked+b.Blocked, sum.RouterDrops+b.RouterDrops
	}
	if sum != want {
		t.Fatalf("timeline adds up to %+v, want %+v", sum, want)
	}
}

func TestEventSummaryFilters(t *testing.T) {
	events := append(oneOfEverything(),
		visit(engine.EventRequestDenied, "score-deny", func(ev *engine.Event) { ev.Host, ev.Route = "b.example", "blog" }))
	ring := NewEventRing(64)
	ring.Seed(events)
	h := pruneHandler(false, ring, ring)
	for query, denied := range map[string]int64{"": 8, "?host=B.example": 1, "?route=blog": 1, "?route=web": 7, "?route=nope": 0} {
		s := summaryOf(t, h, query)
		if s.Web.Denied != denied || s.Router.FirewallDrops != 3 {
			t.Errorf("%q: denied=%d drops=%d, want %d and 3", query, s.Web.Denied, s.Router.FirewallDrops, denied)
		}
	}
	for _, bad := range []string{"?since=yesterday", "?since=2026-12-10T12:00:00Z&until=2026-12-10T11:00:00Z", "?since=2026-01-01T00:00:00Z"} {
		wantCall(t, h, "GET", "/api/v1/events/summary"+bad, "", 400, "error")
	}
	if code, _ := call(h, "GET", "/api/v1/events/summary", "", ""); code != 401 {
		t.Fatalf("without a token = %d, want 401", code)
	}
}

// scriptedHistory returns fixed counts and events, like a database that samples allowed visits.
type scriptedHistory struct {
	counts []engine.EventCount
	events []engine.Event
	err    error
}

func (s scriptedHistory) QueryCounts(context.Context, time.Time, time.Time) ([]engine.EventCount, error) {
	return s.counts, s.err
}

func (s scriptedHistory) QueryEvents(_ context.Context, q engine.EventQuery) ([]engine.Event, error) {
	var out []engine.Event
	for _, ev := range s.events {
		if q.Matches(ev) {
			out = append(out, ev)
		}
	}
	return out[max(0, len(out)-q.Limit):], s.err
}

// 200 allowed visits with 2 of them stored: totals are exact and each stored one stands for 100.
func TestEventSummarySampledAllowed(t *testing.T) {
	history := scriptedHistory{
		counts: []engine.EventCount{{Minute: pruneNow.Add(-10 * time.Minute), Kind: engine.EventRequestAllowed, Host: "a.example", Count: 200}},
		events: []engine.Event{visit(engine.EventRequestAllowed, "", fromHome), visit(engine.EventRequestAllowed, "", fromCloud)},
	}
	s := summaryOf(t, pruneHandler(false, NewEventRing(1), history), "")
	if s.Web.Allowed != 200 || s.Web.DatacenterRequests != 100 || len(s.TopASNs) != 2 || s.TopASNs[0].Total != 100 {
		t.Fatalf("web = %+v asns = %+v", s.Web, s.TopASNs)
	}
}

// Always-recorded allowed events (like MCP calls) are weighted as 1, not multiplied by the web sample weight.
func TestEventSummaryAlwaysRecordedAllowedWeightOne(t *testing.T) {
	mcpEv := visit(engine.EventRequestAllowed, "", fromCloud)
	mcpEv.Protocol = "mcp"
	history := scriptedHistory{
		counts: []engine.EventCount{{Minute: pruneNow.Add(-10 * time.Minute), Kind: engine.EventRequestAllowed, Host: "a.example", Count: 102}},
		events: []engine.Event{visit(engine.EventRequestAllowed, "", fromHome), mcpEv, mcpEv},
	}
	s := summaryOf(t, pruneHandler(false, NewEventRing(1), history), "")
	if s.Web.Allowed != 102 || s.Web.DatacenterRequests != 2 {
		t.Fatalf("web = %+v, want Allowed=102 DatacenterRequests=2 (2 un-sampled MCP events, not 68)", s.Web)
	}
}

func TestEventSummaryTruncatedAndUnavailable(t *testing.T) {
	many := make([]engine.Event, maxSummaryEvents+1)
	for i := range many {
		many[i] = visit(engine.EventRequestDenied, "score-deny")
	}
	if s := summaryOf(t, pruneHandler(false, NewEventRing(1), scriptedHistory{events: many}), ""); !s.Truncated {
		t.Fatal("more than the limit: want truncated")
	}
	h := pruneHandler(false, NewEventRing(1), scriptedHistory{err: errors.New("down")})
	wantCall(t, h, "GET", "/api/v1/events/summary", "", 503, "unavailable")
}

// A watch-only block is subtracted from the counts, which may already have dropped that minute.
func TestEventSummaryNeverCountsBelowZero(t *testing.T) {
	history := scriptedHistory{events: []engine.Event{visit(engine.EventRequestDenied, "waf:942100", watching)}}
	s := summaryOf(t, pruneHandler(false, NewEventRing(1), history), "")
	if s.Web.Denied != 0 || s.Web.Total != 0 || len(s.TopHosts) != 1 || s.TopHosts[0].Blocked != 0 {
		t.Fatalf("web = %+v hosts = %+v", s.Web, s.TopHosts)
	}
	checkTimeline(t, s.Timeline, timelineBucket{})
}

func TestSummaryTimelineBuckets(t *testing.T) {
	for span, step := range map[time.Duration]time.Duration{
		time.Hour: time.Minute, 6 * time.Hour: 10 * time.Minute, 24 * time.Hour: 30 * time.Minute,
		7 * 24 * time.Hour: 3 * time.Hour, 31 * 24 * time.Hour: 24 * time.Hour,
	} {
		b := newSummaryBuilder(pruneNow.Add(-span), pruneNow)
		if n := len(b.out.Timeline); b.step != step || n < 24 || n > maxTimelineBuckets+1 {
			t.Errorf("%v: step %v with %d buckets, want %v", span, b.step, n, step)
		}
	}
}

type fastIPHistory struct {
	scriptedHistory
	unique    int
	truncated bool
	counted   int
	queried   []engine.EventQuery
}

func (f *fastIPHistory) QueryEvents(ctx context.Context, q engine.EventQuery) ([]engine.Event, error) {
	f.queried = append(f.queried, q)
	return f.scriptedHistory.QueryEvents(ctx, q)
}

func (f *fastIPHistory) CountIngestedIPs(context.Context, time.Time, time.Time, int) (int, bool, error) {
	f.counted++
	return f.unique, f.truncated, f.err
}

func TestEventSummaryUsesIngestedIPCounter(t *testing.T) {
	h := &fastIPHistory{
		scriptedHistory: scriptedHistory{
			counts: []engine.EventCount{{Minute: pruneNow.Add(-time.Hour), Kind: engine.EventFirewallDrop, Host: "router", Count: 42}},
		},
		unique:    17,
		truncated: true,
	}
	s := summaryOf(t, pruneHandler(false, NewEventRing(1), h), "")
	if h.counted != 1 || s.Router != (routerSummary{FirewallDrops: 42, UniqueIPs: 17}) || !s.Truncated {
		t.Fatalf("counted=%d router=%+v truncated=%v", h.counted, s.Router, s.Truncated)
	}
	for _, q := range h.queried {
		for _, k := range q.Kinds {
			if engine.IsIngestedEventKind(k) {
				t.Fatalf("summary queried full ingested events when IngestedIPCounter is available: %+v", q)
			}
		}
	}
}

func TestEventSummaryTopPathsAndHumanRisk(t *testing.T) {
	ring := NewEventRing(64)
	events := []engine.Event{
		// High-volume datacenter scraping on dynamic 2-segment paths -> collapses to /fare-trends/*, 0 human risk.
		visit(engine.EventChallengeIssued, "score-pow", fromCloud, func(ev *engine.Event) {
			ev.Path, ev.Score, ev.Tags = "/fare-trends/nyc-lax", 80, []string{"feed:datacenter"}
		}),
		visit(engine.EventChallengeIssued, "score-pow", fromCloud, func(ev *engine.Event) {
			ev.Path, ev.Score, ev.Tags = "/fare-trends/sfo-nrt", 80, []string{"feed:datacenter"}
		}),
		visit(engine.EventChallengeIssued, "score-pow", fromCloud, func(ev *engine.Event) {
			ev.Path, ev.Score, ev.Tags = "/fare-trends/ord-lhr", 80, []string{"feed:datacenter"}
		}),
		visit(engine.EventChallengeIssued, "score-pow", fromCloud, func(ev *engine.Event) {
			ev.Path, ev.Score, ev.Tags = "/fare-trends/mia-mad", 80, []string{"feed:datacenter"}
		}),
		// Static two-segment path with <=3 children stays readable as /out/fare.
		visit(engine.EventChallengeIssued, "score-pow", fromCloud, func(ev *engine.Event) {
			ev.Path, ev.Score, ev.Tags = "/out/fare", 75, []string{"feed:datacenter"}
		}),
		// Hard bot proof (WAF, generic :proven tag, cluster campaign, operator block) on residential IP is NOT flagged as human risk.
		visit(engine.EventRequestDenied, "waf:942100", fromHome, func(ev *engine.Event) {
			ev.Path, ev.Method, ev.Traffic = "/search", "POST", "browser"
		}),
		visit(engine.EventChallengeIssued, "score-pow", fromHome, func(ev *engine.Event) {
			ev.Path, ev.Method, ev.Traffic, ev.Score = "/search", "POST", "browser", 65
			ev.Tags = []string{"detector:hard:proven"}
		}),
		visit(engine.EventRequestDenied, "console: block for 1h", fromHome, func(ev *engine.Event) {
			ev.Path, ev.Method, ev.Traffic, ev.EntityKind = "/search", "POST", "browser", engine.EntityCluster
		}),
		// Small number of residential browser navigations hit by a soft/burst check on /sign-in -> floats to #1.
		visit(engine.EventRequestAllowed, "default-allow", fromHome, func(ev *engine.Event) {
			ev.Path, ev.Method, ev.Traffic = "/sign-in", "GET", "browser"
		}),
		visit(engine.EventChallengeIssued, "score-metarefresh", fromHome, func(ev *engine.Event) {
			ev.Path, ev.Method, ev.Traffic, ev.Action, ev.Score = "/sign-in", "GET", "browser", engine.ActionMetaRefresh, 35
			ev.SecFetchMode, ev.Tags = "navigate", []string{"detector:soft-check"}
		}),
		visit(engine.EventChallengeIssued, "score-pow", fromHome, func(ev *engine.Event) {
			ev.Path, ev.Method, ev.Traffic, ev.Action, ev.Score = "/sign-in", "POST", "browser", engine.ActionPoW, 45
			ev.Tags = []string{"behavior:prefix_burst"}
		}),
		// Allowed-only path never appears in top_paths.
		visit(engine.EventRequestAllowed, "default-allow", fromHome, func(ev *engine.Event) {
			ev.Path = "/about"
		}),
	}
	ring.Seed(events)
	s := summaryOf(t, pruneHandler(false, ring, ring), "")
	// /sign-in floats first despite having fewer total stops than /fare-trends/*.
	want := []pathSummary{
		{Path: "/sign-in", Allowed: 1, Challenged: 2, TopReason: "behavior:prefix_burst", HumanRiskHits: 2},
		{Path: "/fare-trends/*", Challenged: 4, TopReason: "feed:datacenter"},
		{Path: "/search", Challenged: 1, Blocked: 2, TopReason: "console: block for 1h"},
		{Path: "/out/fare", Challenged: 1, TopReason: "feed:datacenter"},
	}
	if len(s.TopPaths) != len(want) {
		t.Fatalf("top_paths = %+v, want %+v", s.TopPaths, want)
	}
	for i, w := range want {
		if s.TopPaths[i] != w {
			t.Errorf("top_paths[%d] = %+v, want %+v", i, s.TopPaths[i], w)
		}
	}
}
