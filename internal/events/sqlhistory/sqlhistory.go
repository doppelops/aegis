// Package sqlhistory is the database event history (ADR-0014): SQLite and Postgres through
// database/sql, with the file backend's model: chosen events one by one, plus per-minute counts of
// every event so totals stay exact. A database that is down never blocks startup or slows visitors:
// the connection and schema are set up on first use and retried with backoff.
package sqlhistory

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/doppelops/aegis/internal/events"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultLimit   = 1000
	maxLimit       = 50_001 // the events summary reads up to 50,000 (the HTTP list stays at 10,000)
	pruneEvery     = time.Minute
	pruneBatch     = 5000
	pruneMaxRounds = 10 // batches per prune; a larger backlog continues on the next write
	connectTimeout = 5 * time.Second
	migrateTimeout = time.Minute // includes waiting for another instance's migration lock
	minBackoff     = time.Second
	maxBackoff     = time.Minute
)

// prefixRe is the table prefix rule (config validates the same): it is the only text put into SQL
// that is not a placeholder, so it is checked again here.
var prefixRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// statements are built once at Open from the validated prefix and the dialect's placeholders.
type statements struct {
	countEvents, upsertCount, insertEvent          string
	deleteOldEvents, deleteOldCounts, deleteOldest string
	selectEvents, selectCounts                     string

	// the same, split between ingested events and the rest ("web")
	ingestedCond                                             string
	countIngested, countIngestedIPs                          string
	oldestWeb, oldestIngested                                string
	deleteOldWeb, deleteOldIngested, deleteOldIngestedCounts string
	deleteOldestWeb, deleteOldestIngested                    string
}

func newStatements(d Dialect, p string) statements {
	var kinds []string
	for _, k := range engine.IngestedEventKinds() {
		kinds = append(kinds, "'"+string(k)+"'") // fixed names from the code, never input
	}
	ingested, web := "kind IN ("+strings.Join(kinds, ", ")+")", "kind NOT IN ("+strings.Join(kinds, ", ")+")"
	olderThan := func(table, column, class string) string {
		return d.deleteLimited(p+table, column+" < "+d.Bind(1)+" AND "+class, "", fmt.Sprint(pruneBatch))
	}
	q := statements{
		ingestedCond:            ingested,
		countIngested:           "SELECT COUNT(*) FROM " + p + "events WHERE " + ingested,
		countIngestedIPs:        "SELECT COUNT(DISTINCT ip) FROM " + p + "events",
		oldestWeb:               "SELECT MIN(ts) FROM " + p + "events WHERE " + web,
		oldestIngested:          "SELECT MIN(ts) FROM " + p + "events WHERE " + ingested,
		deleteOldWeb:            olderThan("events", "ts", web),
		deleteOldIngested:       olderThan("events", "ts", ingested),
		deleteOldIngestedCounts: olderThan("event_counts", "minute", ingested),
		deleteOldestWeb:         d.deleteLimited(p+"events", web, "ts, id", d.Bind(1)),
		deleteOldestIngested:    d.deleteLimited(p+"events", ingested, "ts, id", d.Bind(1)),

		countEvents: "SELECT COUNT(*) FROM " + p + "events",
		upsertCount: "INSERT INTO " + p + "event_counts (minute, kind, host, total) VALUES (" + d.binds(1, 4) + ")" + d.upsert(p),
		insertEvent: "INSERT INTO " + p + "events (ts, kind, host, route, ip, asn, country, ja4, action, mode, score, reason, data, asn_org, datacenter) VALUES (" +
			d.binds(1, 15) + ")",
		deleteOldEvents: d.deleteLimited(p+"events", "ts < "+d.Bind(1), "", fmt.Sprint(pruneBatch)),
		deleteOldCounts: d.deleteLimited(p+"event_counts", "minute < "+d.Bind(1), "", fmt.Sprint(pruneBatch)),
		deleteOldest:    d.deleteLimited(p+"events", "", "ts, id", d.Bind(1)),
		selectEvents:    "SELECT data FROM " + p + "events",
		selectCounts:    "SELECT minute, kind, host, total FROM " + p + "event_counts WHERE minute >= " + d.Bind(1) + " AND minute < " + d.Bind(2) + " ORDER BY minute DESC",
	}
	if d.countsQuery != nil {
		q.selectCounts = d.countsQuery(p)
	}
	return q
}

// ErrUnavailable means the database cannot be reached (yet); the API answers 503.
var ErrUnavailable = errors.New("sqlhistory: database unavailable")

var (
	_ engine.ManagedHistory    = (*History)(nil)
	_ engine.IngestedIPCounter = (*History)(nil)
	_ events.Writer            = (*History)(nil)
)

// Options configures a History. DSN is the connection string (for SQLite, a file path).
type Options struct {
	Dialect              Dialect
	DSN                  string
	Prefix               string        // validated table prefix (config.tablePrefixRe)
	Keep                 time.Duration // 0: delete nothing (the database's own retention applies)
	MaxEvents            int           // SQLite only; 0 = no count limit
	Kinds                []engine.EventKind
	AllowedSamplePercent int
	Ingested             engine.IngestedPolicy
	Clock                engine.Clock
	Logger               *slog.Logger // migration messages; nil: none
}

// History is safe for concurrent use.
type History struct {
	d    Dialect
	o    Options
	q    statements
	db   *sql.DB
	keep map[engine.EventKind]bool

	mu      sync.Mutex // guards ready, nextTry, backoff
	ready   bool
	nextTry time.Time
	backoff time.Duration

	wmu       sync.Mutex // serializes writes and guards the fields below
	policy    engine.IngestedPolicy
	sampleAcc int
	stored    int
	lastPrune time.Time
	hosts     events.HostLimiter
}

// Open prepares a History without connecting; the first write or query connects and creates the
// tables. It fails only on settings that can never work.
func Open(o Options) (*History, error) {
	if o.Clock == nil {
		o.Clock = engine.SystemClock{}
	}
	if !prefixRe.MatchString(o.Prefix) {
		return nil, errors.New("sqlhistory: invalid table prefix")
	}
	dsn := o.DSN
	if o.Dialect.Name == SQLite.Name {
		if err := createPrivate(o.DSN); err != nil {
			return nil, err
		}
		u := url.URL{Scheme: "file", Path: o.DSN, RawQuery: "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"}
		dsn = u.String() // escapes ?, # and % in the path
	}
	if norm := dsnNormalizers[o.Dialect.DriverName]; norm != nil {
		n, err := norm(dsn)
		if err != nil {
			return nil, fmt.Errorf("sqlhistory: %s connection string: %w", o.Dialect.Name, err)
		}
		dsn = n
	}
	if !slices.Contains(sql.Drivers(), o.Dialect.DriverName) {
		return nil, fmt.Errorf("sqlhistory: this Aegis was built without the %s driver (build tag aegis_no_%s)", o.Dialect.Name, o.Dialect.Name)
	}
	db, err := sql.Open(o.Dialect.DriverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlhistory: %s: %w", o.Dialect.Name, err)
	}
	o.Dialect.setup(db)
	h := &History{d: o.Dialect, o: o, q: newStatements(o.Dialect, o.Prefix), db: db, keep: map[engine.EventKind]bool{}, backoff: minBackoff, policy: o.Ingested}
	for _, k := range o.Kinds {
		h.keep[k] = true
	}
	return h, nil
}

// dsnNormalizers adjust a driver's connection string with the driver's own parser (package drivers
// registers them, so this package never imports a driver).
var dsnNormalizers = map[string]func(string) (string, error){}

// RegisterDSNNormalizer is called by package drivers at init.
func RegisterDSNNormalizer(driverName string, f func(string) (string, error)) {
	dsnNormalizers[driverName] = f
}

// createPrivate creates the SQLite file readable by its owner only (SQLite would use the umask).
func createPrivate(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|os.O_CREATE, 0o600) //nolint:gosec // G304: operator-configured path
	if err != nil {
		return fmt.Errorf("sqlhistory: create %q: %w", path, err)
	}
	return f.Close()
}

// Close closes the connection pool.
func (h *History) Close() error { return h.db.Close() }

// Ready connects and sets up the schema now if it is not done yet (used at startup, without waiting
// for the first event). The error says why the database is unavailable.
func (h *History) Ready(ctx context.Context) error { return h.ensure(ctx) }

func (h *History) ensure(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ready {
		return nil
	}
	now := h.o.Clock.Now()
	if now.Before(h.nextTry) {
		return ErrUnavailable
	}
	// Not the caller's context: a console request that is cancelled mid-connect must not count as the
	// database being down and lock everyone out for the backoff.
	if err := h.setup(context.WithoutCancel(ctx)); err != nil {
		h.nextTry = h.o.Clock.Now().Add(h.backoff) // after the attempt, which can take a while
		h.backoff = min(h.backoff*2, maxBackoff)
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	h.ready, h.backoff = true, minBackoff
	return nil
}

// setup connects, brings the tables up to date (migrate.go) and counts stored events for max_events.
func (h *History) setup(ctx context.Context) error {
	pctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	if err := h.db.PingContext(pctx); err != nil {
		return err
	}
	mctx, cancel := context.WithTimeout(ctx, migrateTimeout)
	defer cancel()
	if err := h.migrate(mctx); err != nil {
		return fmt.Errorf("migrate tables: %w", err)
	}
	if h.d.afterMigrate != nil {
		if err := h.d.afterMigrate(mctx, h.db, h.o.Prefix, h.o.Keep); err != nil {
			return fmt.Errorf("table settings: %w", err)
		}
	}
	if h.o.MaxEvents > 0 {
		cctx, cancel := context.WithTimeout(ctx, connectTimeout) // a fresh timeout: migrate may have taken a while
		defer cancel()
		return h.db.QueryRowContext(cctx, h.q.countEvents).Scan(&h.stored)
	}
	return nil
}

// SetSiteHosts names the operator's own hosts, which counts never fold together.
func (h *History) SetSiteHosts(hosts []string) { h.hosts.SetSiteHosts(hosts) }

// SetIngestedPolicy changes how ingested events are stored; the next write applies new limits.
func (h *History) SetIngestedPolicy(p engine.IngestedPolicy) {
	h.wmu.Lock()
	defer h.wmu.Unlock()
	h.policy, h.lastPrune = p, time.Time{}
}

// chosen applies events.history.record (listed kinds and notable allowed visits always, routine
// allowed visits by percentage) and, for ingested events, events.history.ingested.enabled.
func (h *History) chosen(ev engine.Event) bool {
	listed := h.keep[ev.Kind] || h.d.eventsOnly
	if engine.IsIngestedEventKind(ev.Kind) {
		return h.policy.Saves(listed)
	}
	if listed {
		return true
	}
	if ev.Kind != engine.EventRequestAllowed {
		return false
	}
	if engine.AlwaysRecordAllowed(ev) {
		return true
	}
	if h.o.AllowedSamplePercent <= 0 {
		return false
	}
	h.sampleAcc += h.o.AllowedSamplePercent
	if h.sampleAcc >= 100 {
		h.sampleAcc -= 100
		return true
	}
	return false
}

type countKey struct {
	minute time.Time
	kind   engine.EventKind
	host   string
}

// WriteBatch stores the chosen events and adds every event to the per-minute counts in one
// transaction, then prunes about once a minute.
func (h *History) WriteBatch(ctx context.Context, batch []engine.Event) error {
	if err := h.ensure(ctx); err != nil {
		return err
	}
	h.wmu.Lock()
	defer h.wmu.Unlock()
	counts := map[countKey]int64{}
	var keep []engine.Event
	for _, ev := range batch {
		counts[countKey{minute(ev.Timestamp), ev.Kind, h.hosts.Host(ev.Timestamp, ev.Kind, hostKey(ev.Host))}]++
		if h.chosen(ev) {
			keep = append(keep, ev)
		}
	}
	if err := h.write(ctx, keep, counts); err != nil {
		return fmt.Errorf("sqlhistory: write: %w", err)
	}
	h.stored += len(keep)
	now := h.o.Clock.Now()
	due := now.Sub(h.lastPrune) >= pruneEvery || (h.o.MaxEvents > 0 && h.stored > h.o.MaxEvents+h.policy.MaxEvents)
	if due && !h.d.eventsOnly { // eventsOnly: the table's TTL deletes (afterMigrate)
		h.lastPrune = now
		more, err := h.prune(ctx, now)
		if more {
			h.lastPrune = time.Time{} // a backlog: keep draining on the next write, a bounded step at a time
		}
		if err != nil {
			return fmt.Errorf("sqlhistory: prune: %w", err)
		}
	}
	return nil
}

func (h *History) write(ctx context.Context, keep []engine.Event, counts map[countKey]int64) error {
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := h.insertEvents(ctx, tx, keep); err != nil {
		return err
	}
	if h.d.eventsOnly {
		return tx.Commit()
	}
	upsert, err := tx.PrepareContext(ctx, h.q.upsertCount)
	if err != nil {
		return err
	}
	defer func() { _ = upsert.Close() }()
	for k, n := range counts {
		args := []any{h.d.TimeArg(k.minute), string(k.kind), k.host, n}
		if h.d.upsertRepeatsTotal {
			args = append(args, n)
		}
		if _, err := upsert.ExecContext(ctx, args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (h *History) insertEvents(ctx context.Context, tx *sql.Tx, keep []engine.Event) error {
	if len(keep) == 0 {
		return nil
	}
	ins, err := tx.PrepareContext(ctx, h.q.insertEvent)
	if err != nil {
		return err
	}
	defer func() { _ = ins.Close() }()
	for _, ev := range keep {
		ev.Timestamp = ev.Timestamp.UTC().Truncate(time.Microsecond)
		data, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("encode event: %w", err)
		}
		ip := ""
		if ev.ClientIP.IsValid() {
			ip = ev.ClientIP.String()
		}
		if _, err := ins.ExecContext(ctx, h.d.TimeArg(ev.Timestamp), string(ev.Kind), hostKey(ev.Host), ev.Route, ip,
			int64(ev.ASN), ev.Country, ev.JA4, string(ev.Action), string(ev.Mode), int64(ev.Score), ev.Reason, string(data), ev.ASNOrg, ev.Datacenter); err != nil {
			return err
		}
	}
	return nil
}

// prune deletes events older than their keep and counts of minutes wholly before Keep, then the
// oldest events beyond the limits. It runs at most pruneMaxRounds batches so a large backlog (keep
// lowered, or after an outage) never stalls the event sink; more reports that rows are left.
func (h *History) prune(ctx context.Context, now time.Time) (more bool, err error) {
	rounds := pruneMaxRounds
	for _, p := range []struct {
		stmt string
		keep time.Duration
	}{{h.q.deleteOldWeb, h.o.Keep}, {h.q.deleteOldIngested, cmp.Or(h.policy.Keep, h.o.Keep)}} {
		if p.keep <= 0 {
			continue
		}
		n, more, err := h.deleteBatches(ctx, p.stmt, h.d.TimeArg(now.Add(-p.keep)), &rounds)
		h.stored = max(0, h.stored-n) // count what was deleted even if a later batch failed
		if err != nil || more {
			return more, err
		}
	}
	if h.o.Keep > 0 {
		// the minute holding the cutoff still has kept events: keep its counts
		if _, more, err := h.deleteBatches(ctx, h.q.deleteOldCounts, h.d.TimeArg(minute(now.Add(-h.o.Keep))), &rounds); err != nil || more {
			return more, err
		}
	}
	return h.capEvents(ctx, &rounds)
}

// capEvents applies max_events: one limit for everything, or one each when ingested events have
// their own.
func (h *History) capEvents(ctx context.Context, rounds *int) (more bool, err error) {
	if h.o.MaxEvents <= 0 {
		return false, nil
	}
	if h.policy.MaxEvents <= 0 {
		return h.deleteExcess(ctx, h.q.deleteOldest, h.stored-h.o.MaxEvents, rounds)
	}
	total, ingested, err := h.countRows(ctx)
	if err != nil {
		return false, err
	}
	h.stored = total
	if more, err := h.deleteExcess(ctx, h.q.deleteOldestWeb, total-ingested-h.o.MaxEvents, rounds); err != nil || more {
		return more, err
	}
	return h.deleteExcess(ctx, h.q.deleteOldestIngested, ingested-h.policy.MaxEvents, rounds)
}

// deleteExcess deletes excess rows with stmt, oldest first.
func (h *History) deleteExcess(ctx context.Context, stmt string, excess int, rounds *int) (more bool, err error) {
	for excess > 0 {
		if *rounds == 0 {
			return true, nil
		}
		*rounds--
		n, err := h.deleteOnce(ctx, stmt, min(excess, pruneBatch))
		if err != nil {
			return false, err
		}
		if n == 0 {
			h.stored = max(0, h.stored-excess) // the count had drifted
			return false, nil
		}
		excess -= n
		h.stored = max(0, h.stored-n)
	}
	return false, nil
}

// deleteBatches runs a batched delete until it removes fewer than a full batch or *rounds runs out
// (more is then true).
func (h *History) deleteBatches(ctx context.Context, stmt string, arg any, rounds *int) (total int, more bool, err error) {
	for {
		if *rounds == 0 {
			return total, true, nil
		}
		*rounds--
		n, err := h.deleteOnce(ctx, stmt, arg)
		total += n
		if err != nil || n < pruneBatch {
			return total, false, err
		}
	}
}

func (h *History) deleteOnce(ctx context.Context, stmt string, arg any) (int, error) {
	res, err := h.db.ExecContext(ctx, stmt, arg)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// eventFilter builds the WHERE conditions and their arguments for q, with kinds already narrowed to the outcome.
func (h *History) eventFilter(q engine.EventQuery, kinds []engine.EventKind) (where []string, args []any) {
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(cond, "?", h.d.Bind(len(args))))
	}
	addTime := func(op string, t time.Time) {
		cond, arg := h.d.timeCond(op, h.d.Bind(len(args)+1), t.UTC().Truncate(time.Microsecond))
		args = append(args, arg)
		where = append(where, cond)
	}
	if !q.Since.IsZero() {
		addTime(">=", q.Since)
	}
	if !q.Until.IsZero() {
		addTime("<", q.Until)
	}
	if q.Host != "" {
		add("host = ?", hostKey(q.Host))
	}
	if q.Datacenter {
		add("datacenter = ?", true)
	}
	if q.ClientIP.IsValid() && q.ClientIP.IsSingleIP() {
		add("ip = ?", q.ClientIP.Addr().String())
	}
	if len(kinds) > 0 {
		marks := make([]string, len(kinds))
		for i, k := range kinds {
			args = append(args, string(k))
			marks[i] = h.d.Bind(len(args))
		}
		where = append(where, "kind IN ("+strings.Join(marks, ", ")+")")
	}
	if q.Outcome.ExcludesWatched() { // a watch-only deny was let through
		where = append(where, "NOT (kind = '"+string(engine.EventRequestDenied)+"' AND mode = '"+string(engine.ModeShadow)+"')")
	}
	return where, args
}

// QueryEvents returns the newest events matching q, oldest first.
func (h *History) QueryEvents(ctx context.Context, q engine.EventQuery) ([]engine.Event, error) {
	if err := h.ensure(ctx); err != nil {
		return nil, err
	}
	kinds, none := q.KindFilter()
	if none {
		return nil, nil
	}
	where, args := h.eventFilter(q, kinds)
	// The filter adds only fixed column names and the dialect's placeholders; every value is an argument.
	query := h.q.selectEvents
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	limit := clampLimit(q.Limit)
	// Tag, OutcomeWatched, HeaderFP, EntityID, Path, and CIDR prefix filters inspect JSON or match ranges in Go (portable across SQL dialects).
	postFilter := q.Tag != "" || q.HeaderFP != "" || q.EntityID != "" || q.Path != "" || q.Outcome == engine.OutcomeWatched || (q.ClientIP.IsValid() && !q.ClientIP.IsSingleIP())
	query += " ORDER BY " + cmp.Or(h.d.newestFirst, "ts DESC, id DESC")
	if !postFilter {
		args = append(args, limit)
		query += " LIMIT " + h.d.Bind(len(args))
	}
	rows, err := h.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlhistory: query: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanEvents(rows, q, postFilter, limit)
}

func scanEvents(rows *sql.Rows, q engine.EventQuery, postFilter bool, limit int) ([]engine.Event, error) {
	var out []engine.Event
	for rows.Next() {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return nil, fmt.Errorf("sqlhistory: query: %w", err)
		}
		var ev engine.Event
		if json.Unmarshal(data, &ev) != nil { // skip a record from a newer or damaged version
			continue
		}
		if postFilter && !q.Matches(ev) {
			continue
		}
		out = append(out, ev)
		if len(out) >= limit {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlhistory: query: %w", err)
	}
	slices.Reverse(out)
	return out, nil
}

// CountIngestedIPs counts distinct client IPs for ingested events in [since, until) in SQL without
// transferring or decoding individual event rows.
func (h *History) CountIngestedIPs(ctx context.Context, since, until time.Time, _ int) (int, bool, error) {
	if err := h.ensure(ctx); err != nil {
		return 0, false, err
	}
	where := []string{h.q.ingestedCond, "ip != ''"}
	var args []any
	addTime := func(op string, t time.Time) {
		cond, arg := h.d.timeCond(op, h.d.Bind(len(args)+1), t.UTC().Truncate(time.Microsecond))
		args = append(args, arg)
		where = append(where, cond)
	}
	if !since.IsZero() {
		addTime(">=", since)
	}
	if !until.IsZero() {
		addTime("<", until)
	}
	query := h.q.countIngestedIPs + " WHERE " + strings.Join(where, " AND ")
	var unique int
	if err := h.db.QueryRowContext(ctx, query, args...).Scan(&unique); err != nil {
		return 0, false, fmt.Errorf("sqlhistory: count ingested IPs: %w", err)
	}
	return unique, false, nil
}

// QueryCounts returns per-minute counts in [since, until), oldest first; a partial last minute (the
// live one) is included.
func (h *History) QueryCounts(ctx context.Context, since, until time.Time) ([]engine.EventCount, error) {
	if err := h.ensure(ctx); err != nil {
		return nil, err
	}
	rows, err := h.db.QueryContext(ctx, h.q.selectCounts, h.d.countsArg(minute(since)), h.d.countsArg(minuteCeil(until)))
	if err != nil {
		return nil, fmt.Errorf("sqlhistory: counts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := h.hosts.Rows()
	for rows.Next() {
		var raw any
		var c engine.EventCount
		if err := rows.Scan(&raw, &c.Kind, &c.Host, &c.Count); err != nil {
			return nil, fmt.Errorf("sqlhistory: counts: %w", err)
		}
		if c.Minute, err = h.d.ParseTime(raw); err != nil {
			return nil, err
		}
		out.Add(c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlhistory: counts: %w", err)
	}
	return out.Sorted(), nil
}

// maxHost is the stored host's length limit (MySQL's VARCHAR(255)); real hostnames are at most 253.
const maxHost = 255

// hostKey is a host as stored and matched: lower case, at most maxHost bytes, cut on a character
// boundary. Visitors choose the Host header, so a junk one must not fail the whole batch.
func hostKey(h string) string {
	h = strings.ToLower(h)
	if len(h) <= maxHost {
		return h
	}
	cut := maxHost
	for cut > 0 && !utf8.RuneStart(h[cut]) {
		cut--
	}
	return h[:cut]
}

func clampLimit(n int) int {
	if n <= 0 {
		return defaultLimit
	}
	return min(n, maxLimit)
}

func minute(t time.Time) time.Time { return t.UTC().Truncate(time.Minute) }

// minuteCeil rounds t up to the next whole minute unless it already is one.
func minuteCeil(t time.Time) time.Time {
	if m := minute(t); !m.Equal(t.UTC()) {
		return m.Add(time.Minute)
	}
	return t.UTC()
}
