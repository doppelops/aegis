package sqlhistory_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/events/sqlhistory"
	_ "github.com/doppelops/aegis/internal/events/sqlhistory/drivers"
	"github.com/doppelops/aegis/pkg/engine"
)

// prefixSeq keeps tables of tests opened in the same second apart.
var prefixSeq atomic.Int64

var t0 = time.Date(2026, 12, 9, 15, 0, 0, 123456789, time.UTC)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

// backends returns SQLite always, and the server databases whose AEGIS_TEST_*_DSN is set (make test-db).
func backends(t *testing.T) map[string]sqlhistory.Options {
	t.Helper()
	out := map[string]sqlhistory.Options{
		"sqlite": {Dialect: sqlhistory.SQLite, DSN: filepath.Join(t.TempDir(), "events.sqlite"), MaxEvents: 5},
	}
	if dsn := os.Getenv("AEGIS_TEST_POSTGRES_DSN"); dsn != "" {
		out["postgres"] = sqlhistory.Options{Dialect: sqlhistory.Postgres, DSN: dsn}
	}
	for name, env := range map[string]string{"mysql": "AEGIS_TEST_MYSQL_DSN", "mariadb": "AEGIS_TEST_MARIADB_DSN"} {
		if dsn := os.Getenv(env); dsn != "" {
			out[name] = sqlhistory.Options{Dialect: sqlhistory.MySQL, DSN: dsn}
		}
	}
	if dsn := os.Getenv("AEGIS_TEST_CLICKHOUSE_DSN"); dsn != "" {
		// The table TTL runs on the real clock, so the tests' fixed dates need a long keep.
		out["clickhouse"] = sqlhistory.Options{Dialect: sqlhistory.ClickHouse, DSN: dsn, Keep: 10 * 8760 * time.Hour}
	}
	return out
}

func open(t *testing.T, o sqlhistory.Options, clk *clock) *sqlhistory.History {
	t.Helper()
	o.Clock = clk
	if o.Keep == 0 {
		o.Keep = time.Hour
	}
	o.Kinds = engine.AllEventKinds() // every event, so all backends behave alike (sampling: TestSampling)
	o.AllowedSamplePercent = 100
	if o.Prefix == "" {
		o.Prefix = fmt.Sprintf("t%s_%d_", time.Now().Format("150405"), prefixSeq.Add(1)) // fresh tables per open
	}
	h, err := sqlhistory.Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	if err := h.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	return h
}

// TestConformance checks the EventHistory contract the console relies on, for every backend.
func TestConformance(t *testing.T) {
	for name, o := range backends(t) {
		t.Run(name, func(t *testing.T) {
			clk := &clock{now: t0}
			h := open(t, o, clk)
			ctx := context.Background()
			batch := []engine.Event{
				{Kind: engine.EventRequestAllowed, Timestamp: t0, Host: "A.example"},
				{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(time.Second), Host: "a.example"},
				{Kind: engine.EventChallengeIssued, Timestamp: t0.Add(2 * time.Second), Host: "a.example", Score: 40},
				{Kind: engine.EventRequestDenied, Timestamp: t0.Add(61 * time.Second), Host: "b.example", Reason: "ban"},
				{Kind: engine.EventChallengeSolved, Timestamp: t0.Add(62 * time.Second), Host: "b.example"},
			}
			if err := h.WriteBatch(ctx, batch); err != nil {
				t.Fatal(err)
			}
			checkEvents(t, h)
			checkCounts(t, h)
			// a second batch in the same minute adds to the counts (upsert)
			if err := h.WriteBatch(ctx, batch[:1]); err != nil {
				t.Fatal(err)
			}
			counts, _ := h.QueryCounts(ctx, t0.Truncate(time.Minute), t0.Truncate(time.Minute).Add(time.Minute))
			if i := slices.IndexFunc(counts, func(c engine.EventCount) bool { return c.Kind == engine.EventRequestAllowed }); len(counts) != 2 || i < 0 || counts[i].Count != 3 {
				t.Fatalf("counts in the first minute after a second batch = %+v, want allowed 3", counts)
			}
		})
	}
}

func TestRetention(t *testing.T) {
	for name, o := range backends(t) {
		if name == "clickhouse" {
			continue // the table TTL deletes in the background: TestClickHouseTTL
		}
		t.Run(name, func(t *testing.T) {
			clk := &clock{now: t0}
			h := open(t, o, clk)
			ctx := context.Background()
			old := engine.Event{Kind: engine.EventRequestDenied, Timestamp: t0, Host: "old.example"}
			if err := h.WriteBatch(ctx, []engine.Event{old}); err != nil {
				t.Fatal(err)
			}
			clk.now = t0.Add(2 * time.Hour) // past keep (1h); the next write prunes
			fresh := engine.Event{Kind: engine.EventRequestDenied, Timestamp: clk.now, Host: "new.example"}
			if err := h.WriteBatch(ctx, []engine.Event{fresh}); err != nil {
				t.Fatal(err)
			}
			got, _ := h.QueryEvents(ctx, engine.EventQuery{})
			counts, _ := h.QueryCounts(ctx, t0, clk.now.Add(time.Minute))
			if len(got) != 1 || got[0].Host != "new.example" || len(counts) != 1 {
				t.Fatalf("after keep: events %+v counts %+v, want only the new one", got, counts)
			}
		})
	}
}

func TestSQLiteMaxEvents(t *testing.T) {
	o := backends(t)["sqlite"] // MaxEvents 5
	clk := &clock{now: t0}
	h := open(t, o, clk)
	var batch []engine.Event
	for i := range 8 {
		batch = append(batch, engine.Event{Kind: engine.EventRequestDenied, Timestamp: t0.Add(time.Duration(i) * time.Second), Score: i})
	}
	if err := h.WriteBatch(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	got, _ := h.QueryEvents(context.Background(), engine.EventQuery{})
	if len(got) != 5 || got[0].Score != 3 {
		t.Fatalf("kept %d events starting at score %d, want the newest 5", len(got), got[0].Score)
	}
}

// TestUnreachableDatabaseDoesNotBlock: a database that is down answers ErrUnavailable quickly and
// does not retry on every call; Open itself succeeds.
func TestUnreachableDatabaseDoesNotBlock(t *testing.T) {
	h, err := sqlhistory.Open(sqlhistory.Options{
		Dialect: sqlhistory.Postgres, DSN: "postgres://aegis@127.0.0.1:1/none?connect_timeout=1", Prefix: "aegis_", Clock: &clock{now: t0},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	if err := h.WriteBatch(context.Background(), []engine.Event{{Kind: engine.EventRequestDenied, Timestamp: t0}}); !errors.Is(err, sqlhistory.ErrUnavailable) {
		t.Fatalf("write to a down database = %v, want ErrUnavailable", err)
	}
	start := time.Now()
	if _, err := h.QueryEvents(context.Background(), engine.EventQuery{}); !errors.Is(err, sqlhistory.ErrUnavailable) || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("query during backoff = %v after %s, want an immediate ErrUnavailable", err, time.Since(start))
	}
}

func TestSQLiteFileIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.sqlite")
	open(t, sqlhistory.Options{Dialect: sqlhistory.SQLite, DSN: path}, &clock{now: t0})
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, %v; want 0600", st.Mode().Perm(), err)
	}
}

func checkEvents(t *testing.T, h *sqlhistory.History) {
	t.Helper()
	ctx := context.Background()
	all, err := h.QueryEvents(ctx, engine.EventQuery{})
	if err != nil {
		t.Fatal(err)
	}
	// oldest first, times to the microsecond
	if len(all) != 5 || all[0].Kind != engine.EventRequestAllowed || all[3].Reason != "ban" ||
		!all[2].Timestamp.Equal(t0.Add(2*time.Second).Truncate(time.Microsecond)) {
		t.Fatalf("events = %+v", all)
	}
	for q, want := range map[*engine.EventQuery]int{
		{Host: "B.EXAMPLE"}: 2,
		{Kinds: []engine.EventKind{engine.EventChallengeIssued, engine.EventRequestDenied}}: 2,
		{Since: t0.Add(2 * time.Second)}: 3,
		{Until: t0.Add(2 * time.Second)}: 2,
		{Limit: 1}:                       1,
	} {
		got, err := h.QueryEvents(ctx, *q)
		if err != nil || len(got) != want {
			t.Fatalf("QueryEvents(%+v) = %d events, %v; want %d", *q, len(got), err, want)
		}
	}
}

func checkCounts(t *testing.T, h *sqlhistory.History) {
	t.Helper()
	ctx := context.Background()
	counts, err := h.QueryCounts(ctx, t0, t0.Add(90*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"request.allowed/a.example": 2, "challenge.issued/a.example": 1, "request.denied/b.example": 1, "challenge.solved/b.example": 1}
	if len(counts) != len(want) {
		t.Fatalf("counts = %+v", counts)
	}
	for _, c := range counts {
		if want[string(c.Kind)+"/"+c.Host] != c.Count {
			t.Fatalf("count %s/%s = %d, want %d", c.Kind, c.Host, c.Count, want[string(c.Kind)+"/"+c.Host])
		}
	}
}

// TestCancelledCallerDoesNotTriggerBackoff: a console request cancelled while the first connection
// is set up must not lock the history out for the backoff (agy's review).
func TestCancelledCallerDoesNotTriggerBackoff(t *testing.T) {
	h, err := sqlhistory.Open(sqlhistory.Options{Dialect: sqlhistory.SQLite, DSN: filepath.Join(t.TempDir(), "h.sqlite"), Prefix: "aegis_", Clock: &clock{now: t0}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = h.QueryEvents(ctx, engine.EventQuery{}) // the cancelled request
	if err := h.WriteBatch(context.Background(), []engine.Event{{Kind: engine.EventRequestDenied, Timestamp: t0}}); err != nil {
		t.Fatalf("write after a cancelled request = %v, want it to work", err)
	}
}

// TestOddSQLitePath: ?, # and % in the file name are not read as URI syntax.
func TestOddSQLitePath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a?b#c%20d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "events.sqlite")
	open(t, sqlhistory.Options{Dialect: sqlhistory.SQLite, DSN: path}, &clock{now: t0})
	if st, err := os.Stat(path); err != nil || st.Size() == 0 {
		t.Fatalf("database not written at %q: %v", path, err)
	}
}

// TestRetentionKeepsBoundaryMinuteCounts: counts for the minute holding the cutoff stay, since that
// minute still has kept events.
func TestRetentionKeepsBoundaryMinuteCounts(t *testing.T) {
	clk := &clock{now: t0.Truncate(time.Minute).Add(30 * time.Second)}
	h := open(t, backends(t)["sqlite"], clk)
	ctx := context.Background()
	boundary := clk.now.Add(time.Minute) // after the cutoff once an hour passes
	if err := h.WriteBatch(ctx, []engine.Event{{Kind: engine.EventRequestDenied, Timestamp: boundary}}); err != nil {
		t.Fatal(err)
	}
	clk.now = clk.now.Add(time.Hour + 45*time.Second) // cutoff = 45s into the boundary event's minute
	if err := h.WriteBatch(ctx, []engine.Event{{Kind: engine.EventRequestDenied, Timestamp: clk.now}}); err != nil {
		t.Fatal(err)
	}
	counts, _ := h.QueryCounts(ctx, boundary, clk.now.Add(time.Minute))
	if len(counts) != 2 {
		t.Fatalf("counts = %+v, want the boundary minute and the new one", counts)
	}
}

// TestNewerTablesRefused: tables a newer Aegis migrated further are left alone, never written.
func TestNewerTablesRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.sqlite")
	open(t, sqlhistory.Options{Dialect: sqlhistory.SQLite, DSN: path, Prefix: "aegis_"}, &clock{now: t0})
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO aegis_goose_db_version (version_id, is_applied) VALUES (99, 1)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	h, err := sqlhistory.Open(sqlhistory.Options{Dialect: sqlhistory.SQLite, DSN: path, Prefix: "aegis_", Clock: &clock{now: t0}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	if err := h.Ready(context.Background()); err == nil || !strings.Contains(err.Error(), "newer Aegis") {
		t.Fatalf("Ready on newer tables = %v, want a refusal", err)
	}
}

// TestConcurrentStartup: eight instances starting at once on one empty database all come up, and the
// tables are set up once. SQLite is one process's local file, so servers only.
func TestConcurrentStartup(t *testing.T) {
	for name, o := range backends(t) {
		if name == "sqlite" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			o.Prefix = "c" + time.Now().Format("150405") + "_"
			if err := startTogether(o, 8); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// startTogether opens n histories and makes them all connect at the same instant.
func startTogether(o sqlhistory.Options, n int) error {
	start, errs := make(chan struct{}), make(chan error, n)
	for range n {
		go func() {
			o := o
			o.Clock = &clock{now: t0}
			h, err := sqlhistory.Open(o)
			if err == nil {
				<-start
				err = h.Ready(context.Background())
				_ = h.Close()
			}
			errs <- err
		}()
	}
	close(start)
	var first error
	for range n {
		if err := <-errs; err != nil && first == nil {
			first = err
		}
	}
	return first
}

// TestLongHost: a visitor's junk Host header longer than the column is cut, not a failed batch.
func TestLongHost(t *testing.T) {
	for name, o := range backends(t) {
		t.Run(name, func(t *testing.T) {
			h := open(t, o, &clock{now: t0})
			long := strings.Repeat("a", 300) + ".example"
			if err := h.WriteBatch(context.Background(), []engine.Event{{Kind: engine.EventRequestDenied, Timestamp: t0, Host: long}}); err != nil {
				t.Fatalf("write with a 308-character host = %v", err)
			}
			got, err := h.QueryEvents(context.Background(), engine.EventQuery{Host: long})
			if err != nil || len(got) != 1 || got[0].Host != long {
				t.Fatalf("query by the long host = %d events, %v; want the event with its full host in the JSON", len(got), err)
			}
		})
	}
}

// TestMySQLDSNWithOddPassword: a password holding ? and / survives the parseTime/loc settings (the
// driver's own parser, not string editing). Server databases only.
func TestMySQLDSNWithOddPassword(t *testing.T) {
	dsn := os.Getenv("AEGIS_TEST_MYSQL_ODD_DSN")
	if dsn == "" {
		t.Skip("set by make test-db")
	}
	h := open(t, sqlhistory.Options{Dialect: sqlhistory.MySQL, DSN: dsn}, &clock{now: t0})
	if err := h.WriteBatch(context.Background(), []engine.Event{{Kind: engine.EventRequestDenied, Timestamp: t0}}); err != nil {
		t.Fatal(err)
	}
}

// TestSampling: record keeps the listed kinds and a share of allowed visits (not ClickHouse, which
// keeps every event).
func TestSampling(t *testing.T) {
	h, err := sqlhistory.Open(sqlhistory.Options{
		Dialect: sqlhistory.SQLite, DSN: filepath.Join(t.TempDir(), "h.sqlite"), Prefix: "aegis_", Clock: &clock{now: t0}, Keep: time.Hour,
		Kinds: []engine.EventKind{engine.EventRequestDenied}, AllowedSamplePercent: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	batch := []engine.Event{
		{Kind: engine.EventRequestAllowed, Timestamp: t0}, {Kind: engine.EventRequestAllowed, Timestamp: t0, Tags: []string{"feed:safelist"}},
		{Kind: engine.EventRequestAllowed, Timestamp: t0, Protocol: "mcp", Path: "/mcp/search"},
		{Kind: engine.EventRequestAllowed, Timestamp: t0, Score: 15, Path: "/scored"},
		{Kind: engine.EventRequestAllowed, Timestamp: t0, Tags: []string{"crawler_throttle:search"}, Path: "/paced"},
		{Kind: engine.EventChallengeSolved, Timestamp: t0}, {Kind: engine.EventRequestDenied, Timestamp: t0},
	}
	if err := h.WriteBatch(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	got, _ := h.QueryEvents(context.Background(), engine.EventQuery{})
	counts, _ := h.QueryCounts(context.Background(), t0, t0.Add(time.Minute))
	var total int64
	for _, c := range counts {
		total += c.Count
	}
	if len(got) != 5 || total != 7 {
		t.Fatalf("kept %d events and counted %d, want 5 (1 sampled web allowed + mcp + scored + tagged + denial) and all 7 counted", len(got), total)
	}
}

// TestClickHouseTTL: keep becomes the table TTL.
func TestClickHouseTTL(t *testing.T) {
	o, ok := backends(t)["clickhouse"]
	if !ok {
		t.Skip("set by make test-db")
	}
	o.Prefix = "ttl" + time.Now().Format("150405") + "_"
	open(t, o, &clock{now: t0}) // keep 10 years (backends)
	db, err := sql.Open("clickhouse", o.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var create string
	if err := db.QueryRow("SELECT create_table_query FROM system.tables WHERE database = currentDatabase() AND name = ?", o.Prefix+"events").Scan(&create); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(create, "TTL toDateTime(ts) + toIntervalSecond(315360000)") {
		t.Fatalf("table = %s, want a 10-year TTL", create)
	}
}

// TestSubSecondPaging: since and until compare to the microsecond on every database, so paging
// inside one busy second loses nothing (agy's review: ClickHouse bound times to the second).
func TestSubSecondPaging(t *testing.T) {
	for name, o := range backends(t) {
		t.Run(name, func(t *testing.T) {
			h := open(t, o, &clock{now: t0})
			sec := t0.Truncate(time.Second).Add(10 * time.Second)
			var batch []engine.Event
			for _, ms := range []int{100, 500, 900} {
				batch = append(batch, engine.Event{Kind: engine.EventRequestDenied, Timestamp: sec.Add(time.Duration(ms) * time.Millisecond), Host: "sub.example"})
			}
			if err := h.WriteBatch(context.Background(), batch); err != nil {
				t.Fatal(err)
			}
			for _, c := range []struct {
				q    engine.EventQuery
				want int
			}{
				{engine.EventQuery{Host: "sub.example", Until: sec.Add(500 * time.Millisecond)}, 1},
				{engine.EventQuery{Host: "sub.example", Since: sec.Add(500 * time.Millisecond)}, 2},
				{engine.EventQuery{Host: "sub.example", Since: sec.Add(100*time.Millisecond + time.Microsecond), Until: sec.Add(900 * time.Millisecond)}, 1},
			} {
				q, want := c.q, c.want
				got, err := h.QueryEvents(context.Background(), q)
				if err != nil || len(got) != want {
					t.Fatalf("QueryEvents(since %s, until %s) = %d events, %v; want %d", q.Since.Format(time.StampMicro), q.Until.Format(time.StampMicro), len(got), err, want)
				}
			}
		})
	}
}

// Datacenter and outcome filters run in the database, so they must agree with EventQuery.Matches on every backend.
func TestDatacenterAndOutcomeFilters(t *testing.T) {
	events := []engine.Event{
		{Kind: engine.EventRequestAllowed, Timestamp: t0, Host: "a.example", Reason: "allowed"},
		{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(time.Second), Host: "a.example", Reason: "allowed dc", Datacenter: true},
		{Kind: engine.EventRequestDenied, Timestamp: t0.Add(2 * time.Second), Host: "a.example", Reason: "denied", Mode: engine.ModeEnforce},
		{Kind: engine.EventRequestDenied, Timestamp: t0.Add(3 * time.Second), Host: "a.example", Reason: "denied watched", Mode: engine.ModeShadow},
		{Kind: engine.EventChallengeIssued, Timestamp: t0.Add(4 * time.Second), Host: "a.example", Reason: "challenge dc", Datacenter: true, Tags: []string{"detector:alpha"}},
		{Kind: engine.EventChallengeSolved, Timestamp: t0.Add(5 * time.Second), Host: "a.example", Reason: "automation-observed:webdriver"},
		{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(6 * time.Second), Host: "a.example", Reason: "allowed tagged", Tags: []string{"detector:beta"}},
		{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(7 * time.Second), Reason: "drop"},
	}
	for name, o := range backends(t) {
		t.Run(name, func(t *testing.T) {
			if name == "sqlite" {
				o.MaxEvents = 100 // the shared sqlite settings keep only 5
			}
			h := open(t, o, &clock{now: t0})
			if err := h.WriteBatch(context.Background(), events); err != nil {
				t.Fatal(err)
			}
			for _, q := range filterQueries {
				checkFilter(t, h, events, q)
			}
		})
	}
}

var filterQueries = []engine.EventQuery{
	{},
	{Datacenter: true},
	{Outcome: engine.OutcomeStopped},
	{Outcome: engine.OutcomeBlocked},
	{Outcome: engine.OutcomeChallenged},
	{Outcome: engine.OutcomeDropped},
	{Outcome: engine.OutcomeWatched},
	{Outcome: engine.OutcomeAllowed},
	{Tag: "detector:"},
	{Tag: "DETECTOR:ALPHA"},
	{Tag: "detector:", Outcome: engine.OutcomeWatched},
	{Datacenter: true, Outcome: engine.OutcomeStopped},
	{Outcome: engine.OutcomeStopped, Kinds: []engine.EventKind{engine.EventRequestDenied}},
	{Outcome: engine.OutcomeBlocked, Kinds: []engine.EventKind{engine.EventRequestAllowed}},
}

// checkFilter compares what the database returns for q with what EventQuery.Matches says.
func checkFilter(t *testing.T, h *sqlhistory.History, events []engine.Event, q engine.EventQuery) {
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
		t.Errorf("%+v: database returned %v, Matches says %v", q, reasons, want)
	}
}

// The whole event is stored as JSON, so the User-Agent and Referer need no new column.
func TestUserAgentAndRefererRoundTrip(t *testing.T) {
	for name, o := range backends(t) {
		t.Run(name, func(t *testing.T) {
			h := open(t, o, &clock{now: t0})
			ev := engine.Event{Kind: engine.EventRequestDenied, Timestamp: t0, Host: "a.example", Method: "GET", Path: "/x", UserAgent: "Scrapy/2.11", Referer: "https://example.net/p", StatusCode: 403, LatencyMs: 12, ResponseBytes: 10, ContentType: "text/plain"}
			if err := h.WriteBatch(context.Background(), []engine.Event{ev}); err != nil {
				t.Fatal(err)
			}
			got, err := h.QueryEvents(context.Background(), engine.EventQuery{})
			if err != nil || len(got) != 1 || got[0].UserAgent != ev.UserAgent || got[0].Referer != ev.Referer || got[0].StatusCode != 403 || got[0].LatencyMs != 12 || got[0].ResponseBytes != 10 || got[0].ContentType != "text/plain" {
				t.Fatalf("round trip = %+v, %v; want the request and response details back", got, err)
			}
		})
	}
}

func TestClientIPAndCIDRFilter(t *testing.T) {
	events := []engine.Event{
		{Kind: engine.EventRequestDenied, Timestamp: t0, Reason: "v4a", ClientIP: netip.MustParseAddr("198.51.100.10"), EntityID: "visitor:198.51.100.10", EntityKind: engine.EntityVisitor, Path: "/"},
		{Kind: engine.EventRequestDenied, Timestamp: t0.Add(time.Second), Reason: "v4b", ClientIP: netip.MustParseAddr("198.51.100.42"), EntityID: "crawler:applebot", EntityKind: engine.EntityCrawler, EntityLabel: "Applebot", Path: "/sign-in"},
		{Kind: engine.EventRequestDenied, Timestamp: t0.Add(2 * time.Second), Reason: "v6a", ClientIP: netip.MustParseAddr("2600:6c67:80:5:c218::1"), HeaderFP: "ge20nn12enus_abcdef012345", Path: "/sign-in/callback"},
		{Kind: engine.EventRequestDenied, Timestamp: t0.Add(3 * time.Second), Reason: "v6b", ClientIP: netip.MustParseAddr("2600:6c67:80:5:dc29::2"), HeaderFP: "ge20nn12enus_abcdef012345", Path: "/fare-trends/nyc-lax"},
		{Kind: engine.EventRequestDenied, Timestamp: t0.Add(4 * time.Second), Reason: "v6c", ClientIP: netip.MustParseAddr("2600:6c67:80:9::3"), HeaderFP: "po11nn040000_112233445566", Path: "/sign-in-help"},
	}
	for name, o := range backends(t) {
		t.Run(name, func(t *testing.T) {
			h := open(t, o, &clock{now: t0})
			if err := h.WriteBatch(t.Context(), events); err != nil {
				t.Fatal(err)
			}
			for _, q := range []engine.EventQuery{
				{ClientIP: netip.MustParsePrefix("198.51.100.10/32")},
				{ClientIP: netip.MustParsePrefix("198.51.100.0/24")},
				{ClientIP: netip.MustParsePrefix("2600:6c67:80:5:c218::1/128")},
				{ClientIP: netip.MustParsePrefix("2600:6c67:80:5::/64")},
				{ClientIP: netip.MustParsePrefix("2600:6c67:80::/56")},
				{ClientIP: netip.MustParsePrefix("203.0.113.0/24")},
				{HeaderFP: "ge20nn12enus_abcdef012345"},
				{HeaderFP: "PO11NN"},
				{EntityID: "visitor:198.51.100.10"},
				{EntityID: "crawler:applebot"},
				{EntityID: "visitor:198.51.100.42"},
				{Path: "/"},
				{Path: "/sign-in"},
				{Path: "/fare-trends/*"},
			} {
				checkFilter(t, h, events, q)
			}
		})
	}
}
