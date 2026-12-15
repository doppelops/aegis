package bolthistory_test

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/events/bolthistory"
	"github.com/doppelops/aegis/pkg/engine"
)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

var t0 = time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)

func open(t *testing.T, path string, c *clock, maxEvents int) *bolthistory.History {
	t.Helper()
	h, err := bolthistory.Open(bolthistory.Options{
		Path: path, Keep: time.Hour, MaxEvents: maxEvents, Clock: c, AllowedSamplePercent: 25,
		Kinds: []engine.EventKind{engine.EventRequestDenied, engine.EventChallengeIssued},
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestRecordPolicyCountsAndSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	c := &clock{t0}
	h := open(t, path, c, 1000)
	var batch []engine.Event
	for i := range 100 {
		batch = append(batch, engine.Event{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(time.Duration(i) * time.Second), Host: "Shop.example"})
	}
	batch = append(batch,
		engine.Event{Kind: engine.EventRequestDenied, Timestamp: t0.Add(10 * time.Minute), Host: "shop.example", Score: 500},
		engine.Event{Kind: engine.EventTokenReplayed, Timestamp: t0.Add(11 * time.Minute), Score: 600}, // not listed, not sampled
	)
	if err := h.WriteBatch(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}

	h = open(t, path, c, 1000) // a restart or redeploy
	defer func() { _ = h.Close() }()
	all, err := h.QueryEvents(context.Background(), engine.EventQuery{})
	if err != nil {
		t.Fatal(err)
	}
	stored := map[engine.EventKind]int{}
	for _, ev := range all {
		stored[ev.Kind]++
	}
	if stored[engine.EventRequestAllowed] != 25 || stored[engine.EventTokenReplayed] != 0 || all[len(all)-1].Score != 500 {
		t.Fatalf("stored %v and last %+v; want 25%% of 100 allowed, no unlisted kinds", stored, all[len(all)-1])
	}
	counts, err := h.QueryCounts(context.Background(), t0, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	totals := map[string]int64{}
	for _, c := range counts {
		totals[string(c.Kind)+"@"+c.Host] += c.Count
	}
	if totals["request.allowed@shop.example"] != 100 || totals["token.replayed@"] != 1 {
		t.Fatalf("counts %v; want exact totals (100 allowed, lower-cased host; 1 replayed)", totals)
	}
}

func TestCountsIncludeThePartialLastMinute(t *testing.T) {
	c := &clock{t0}
	h := open(t, filepath.Join(t.TempDir(), "e.db"), c, 1000)
	defer func() { _ = h.Close() }()
	evs := []engine.Event{{Kind: engine.EventRequestDenied, Timestamp: t0.Add(10 * time.Second)}, {Kind: engine.EventRequestDenied, Timestamp: t0.Add(70 * time.Second)}}
	if err := h.WriteBatch(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		until time.Time
		want  int64
	}{{t0.Add(30 * time.Second), 1}, {t0.Add(time.Minute), 1}, {t0.Add(90 * time.Second), 2}} {
		counts, err := h.QueryCounts(context.Background(), t0, tc.until)
		var total int64
		for _, ct := range counts {
			total += ct.Count
		}
		if err != nil || total != tc.want {
			t.Fatalf("until %s: total %d (%v), want %d", tc.until.Format(time.TimeOnly), total, err, tc.want)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.QueryCounts(ctx, t0, t0.Add(time.Hour)); err == nil {
		t.Fatal("a cancelled request should stop the scan")
	}
}

func TestQueryFiltersAndOrder(t *testing.T) {
	c := &clock{t0}
	h := open(t, filepath.Join(t.TempDir(), "events.db"), c, 1000)
	defer func() { _ = h.Close() }()
	var batch []engine.Event
	for i := range 10 {
		batch = append(batch, engine.Event{Kind: engine.EventRequestDenied, Timestamp: t0.Add(time.Duration(i) * time.Minute), Host: "a.example", Score: i})
	}
	batch = append(batch, engine.Event{Kind: engine.EventChallengeIssued, Timestamp: t0.Add(30 * time.Second), Host: "b.example", Score: 99})
	_ = h.WriteBatch(context.Background(), batch)
	cases := []struct {
		name string
		q    engine.EventQuery
		want []int
	}{
		{"range", engine.EventQuery{Since: t0.Add(3 * time.Minute), Until: t0.Add(5 * time.Minute)}, []int{3, 4}},
		{"until past end", engine.EventQuery{Until: t0.Add(time.Hour), Limit: 2}, []int{8, 9}},
		{"kind and host", engine.EventQuery{Kinds: []engine.EventKind{engine.EventChallengeIssued}, Host: "B.example"}, []int{99}},
		{"until before all", engine.EventQuery{Until: t0.Add(-time.Minute)}, nil},
	}
	for _, tc := range cases {
		got, err := h.QueryEvents(context.Background(), tc.q)
		if err != nil || len(got) != len(tc.want) {
			t.Fatalf("%s: got %d events (%v), want %v", tc.name, len(got), err, tc.want)
		}
		for i := range got {
			if got[i].Score != tc.want[i] {
				t.Fatalf("%s: got score %d at %d, want %v", tc.name, got[i].Score, i, tc.want)
			}
		}
	}
}

func TestPruneByAgeAndCount(t *testing.T) {
	c := &clock{t0}
	h := open(t, filepath.Join(t.TempDir(), "events.db"), c, 5)
	defer func() { _ = h.Close() }()
	var batch []engine.Event
	for i := range 8 {
		batch = append(batch, engine.Event{Kind: engine.EventRequestDenied, Timestamp: t0.Add(time.Duration(i) * time.Second), Score: i})
	}
	_ = h.WriteBatch(context.Background(), batch)
	got, _ := h.QueryEvents(context.Background(), engine.EventQuery{})
	if len(got) != 5 || got[0].Score != 3 {
		t.Fatalf("after count prune: %d events, first %+v; want the newest 5", len(got), got)
	}
	c.now = t0.Add(2 * time.Hour) // everything is now older than keep (1h)
	_ = h.WriteBatch(context.Background(), []engine.Event{{Kind: engine.EventRequestDenied, Timestamp: c.now, Score: 42}})
	got, _ = h.QueryEvents(context.Background(), engine.EventQuery{})
	if len(got) != 1 || got[0].Score != 42 {
		t.Fatalf("after age prune: %+v, want only the new event", got)
	}
	counts, _ := h.QueryCounts(context.Background(), t0.Add(-time.Hour), c.now.Add(time.Minute))
	if len(counts) != 1 || counts[0].Count != 1 {
		t.Fatalf("old counts should be pruned too: %+v", counts)
	}
}

func TestOpenRejectsBadOptionsAndLockedFile(t *testing.T) {
	if _, err := bolthistory.Open(bolthistory.Options{Path: filepath.Join(t.TempDir(), "x.db")}); err == nil {
		t.Fatal("zero keep/max_events accepted")
	}
	path := filepath.Join(t.TempDir(), "events.db")
	h := open(t, path, &clock{t0}, 1000)
	defer func() { _ = h.Close() }()
	if _, err := bolthistory.Open(bolthistory.Options{Path: path, Keep: time.Hour, MaxEvents: 1000}); err == nil {
		t.Fatal("second open of a locked file should fail")
	}
}

func TestDatacenterAndOutcomeFilters(t *testing.T) {
	h, err := bolthistory.Open(bolthistory.Options{
		Path: filepath.Join(t.TempDir(), "events.db"), Keep: time.Hour, MaxEvents: 1000, Clock: &clock{t0}, AllowedSamplePercent: 100,
		Kinds: engine.AllEventKinds(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	events := []engine.Event{
		{Kind: engine.EventRequestAllowed, Timestamp: t0, Reason: "allowed", UserAgent: "curl/8.5"},
		{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(time.Second), Reason: "allowed dc", Datacenter: true},
		{Kind: engine.EventRequestDenied, Timestamp: t0.Add(2 * time.Second), Reason: "denied", Mode: engine.ModeEnforce},
		{Kind: engine.EventRequestDenied, Timestamp: t0.Add(3 * time.Second), Reason: "denied watched", Mode: engine.ModeShadow},
		{Kind: engine.EventChallengeIssued, Timestamp: t0.Add(4 * time.Second), Reason: "challenge dc", Datacenter: true},
		{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(5 * time.Second), Reason: "drop"},
	}
	if err := h.WriteBatch(context.Background(), events); err != nil {
		t.Fatal(err)
	}
	for _, q := range []engine.EventQuery{
		{}, {Datacenter: true}, {Outcome: engine.OutcomeStopped}, {Outcome: engine.OutcomeBlocked},
		{Outcome: engine.OutcomeDropped}, {Datacenter: true, Outcome: engine.OutcomeStopped},
		{Outcome: engine.OutcomeBlocked, Kinds: []engine.EventKind{engine.EventRequestAllowed}},
	} {
		checkFilter(t, h, events, q)
	}
	got, _ := h.QueryEvents(context.Background(), engine.EventQuery{Outcome: engine.OutcomeAllowed})
	if len(got) == 0 || got[0].UserAgent != "curl/8.5" {
		t.Errorf("the User-Agent did not survive the history: %+v", got)
	}
}

// checkFilter compares what the history returns for q with what EventQuery.Matches says.
func checkFilter(t *testing.T, h *bolthistory.History, events []engine.Event, q engine.EventQuery) {
	t.Helper()
	var want []string
	for _, ev := range events {
		if q.Matches(ev) {
			want = append(want, ev.Reason)
		}
	}
	got, err := h.QueryEvents(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	var reasons []string
	for _, ev := range got {
		reasons = append(reasons, ev.Reason)
	}
	if !slices.Equal(reasons, want) {
		t.Errorf("%+v: returned %v, Matches says %v", q, reasons, want)
	}
}

func TestNotableAllowedAlwaysRecorded(t *testing.T) {
	h, err := bolthistory.Open(bolthistory.Options{
		Path: filepath.Join(t.TempDir(), "events.db"), Keep: time.Hour, MaxEvents: 1000, Clock: &clock{t0}, AllowedSamplePercent: 0,
		Kinds: []engine.EventKind{engine.EventRequestDenied},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	batch := []engine.Event{
		{Kind: engine.EventRequestAllowed, Timestamp: t0, Protocol: "web", Path: "/plain"},
		{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(time.Second), Protocol: "web", Path: "/bot", Tags: []string{"feed:safelist", "crawler_verified:googlebot"}},
		{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(2 * time.Second), Protocol: "mcp", Path: "/mcp/search"},
		{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(3 * time.Second), Protocol: "a2a", Path: "/a2a"},
		{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(4 * time.Second), Protocol: "web", Path: "/scored", Score: 20},
		{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(5 * time.Second), Protocol: "web", Path: "/shadow", Mode: engine.ModeShadow},
		{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(6 * time.Second), Protocol: "web", Path: "/robots", Tags: []string{"robots:disallowed"}},
		{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(7 * time.Second), Protocol: "web", Path: "/paced", Tags: []string{"crawler_verified:applebot", "crawler_throttle:search"}},
	}
	if err := h.WriteBatch(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	got, err := h.QueryEvents(context.Background(), engine.EventQuery{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/mcp/search", "/a2a", "/scored", "/shadow", "/robots", "/paced"}
	var paths []string
	for _, ev := range got {
		paths = append(paths, ev.Path)
	}
	if !slices.Equal(paths, want) {
		t.Fatalf("recorded paths = %v, want %v (plain & safelisted crawler visits stay sampled)", paths, want)
	}
	tagged, err := h.QueryEvents(t.Context(), engine.EventQuery{Tag: "robots:"})
	if err != nil || len(tagged) != 1 || tagged[0].Path != "/robots" {
		t.Fatalf("tag=robots: got %+v, %v", tagged, err)
	}
	watched, err := h.QueryEvents(t.Context(), engine.EventQuery{Outcome: engine.OutcomeWatched})
	if err != nil {
		t.Fatal(err)
	}
	var wpaths []string
	for _, ev := range watched {
		wpaths = append(wpaths, ev.Path)
	}
	if !slices.Equal(wpaths, []string{"/shadow", "/robots", "/paced"}) {
		t.Fatalf("outcome=watched paths = %v, want [/shadow /robots /paced]", wpaths)
	}
}
