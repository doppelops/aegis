package sqlhistory

import (
	"context"
	"database/sql"
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

// Dialect is what differs between the SQL databases. The drivers are registered by package drivers.
type Dialect struct {
	Name       string
	DriverName string
	RowID      string                // a column naming one row, for batched deletes
	Bind       func(n int) string    // the n-th placeholder (1-based)
	TimeArg    func(t time.Time) any // a time as stored
	ParseTime  func(v any) (time.Time, error)
	setup      func(db *sql.DB)
	goose      goose.Dialect
	// upsertTail adds to an existing per-minute count (nil: ON CONFLICT ... DO UPDATE).
	upsertTail func(prefix string) string
	// upsertRepeatsTotal: the tail binds the count a second time (MySQL).
	upsertRepeatsTotal bool
	// eventsOnly: every event is kept and counts are computed from it; no counts table, no
	// sampling, and retention is the database's (ClickHouse).
	eventsOnly bool
	// newestFirst orders QueryEvents (default: ts DESC, id DESC).
	newestFirst string
	// timeFilter compares ts with a bound time at microsecond precision: the SQL for one bind and
	// its argument (nil: the bind itself with TimeArg).
	timeFilter func(bind string, t time.Time) (string, any)
	// countsQuery replaces the counts-table query (prefix filled in; binds since and until).
	countsQuery func(prefix string) string
	// afterMigrate applies settings that are not migrations, such as a TTL from keep.
	afterMigrate func(ctx context.Context, db *sql.DB, prefix string, keep time.Duration) error
	// limitedDelete deletes at most limit rows matching where in order (nil: a subquery on RowID).
	limitedDelete func(table, where, order, limit string) string
	// locker returns goose's lock so two Aegis instances never migrate at once (nil: none needed).
	locker func(prefix string) (goose.ProviderOption, error)
}

// SQLite stores times as Unix microseconds and uses a single connection (WAL mode, busy timeout), so
// batch writes, retention deletes and console queries never collide.
var SQLite = Dialect{
	Name: "sqlite", DriverName: "sqlite", RowID: "rowid",
	Bind:    func(int) string { return "?" },
	TimeArg: func(t time.Time) any { return t.UnixMicro() },
	ParseTime: func(v any) (time.Time, error) {
		n, ok := v.(int64)
		if !ok {
			return time.Time{}, fmt.Errorf("sqlhistory: unexpected time value %T", v)
		}
		return time.UnixMicro(n).UTC(), nil
	},
	setup: func(db *sql.DB) { db.SetMaxOpenConns(1) },
	goose: goose.DialectSQLite3, // one connection and a local file: no lock needed
}

// Postgres stores times as TIMESTAMPTZ and the event as JSONB. aegis_events has no key that leaves
// out ts, so operators can turn it into a TimescaleDB hypertable unchanged (ADR-0014).
var Postgres = Dialect{
	Name: "postgres", DriverName: "pgx", RowID: "ctid",
	Bind:    func(n int) string { return fmt.Sprintf("$%d", n) },
	TimeArg: func(t time.Time) any { return t.UTC() },
	ParseTime: func(v any) (time.Time, error) {
		t, ok := v.(time.Time)
		if !ok {
			return time.Time{}, fmt.Errorf("sqlhistory: unexpected time value %T", v)
		}
		return t.UTC(), nil
	},
	setup: func(db *sql.DB) {
		db.SetMaxOpenConns(4)
		db.SetConnMaxIdleTime(5 * time.Minute)
	},
	goose: goose.DialectPostgres,
	locker: func(prefix string) (goose.ProviderOption, error) {
		// An advisory lock per prefix, so installs sharing a database do not wait on each other.
		// Retry every second (goose's default is 5s) for up to 55s, inside migrateTimeout.
		l, err := lock.NewPostgresSessionLocker(lock.WithLockID(lockID(prefix)), lock.WithLockTimeout(1, 55))
		if err != nil {
			return nil, err
		}
		return goose.WithSessionLocker(l), nil
	},
}

// MySQL (8.0+) and MariaDB (10.6+) through go-sql-driver/mysql. Times are UTC DATETIME(6), passed
// as text; package drivers forces parseTime=true (goose's lock needs it) and loc=UTC, so reads are
// never shifted by a time zone or a daylight-saving gap.
var MySQL = Dialect{
	Name: "mysql", DriverName: "mysql",
	Bind:    func(int) string { return "?" },
	TimeArg: func(t time.Time) any { return t.UTC().Format(mysqlTime) },
	ParseTime: func(v any) (time.Time, error) {
		switch t := v.(type) {
		case time.Time: // parseTime=true with loc=UTC (forced by package drivers)
			return t.UTC(), nil
		case []byte:
			return time.Parse(mysqlTime, string(t))
		case string:
			return time.Parse(mysqlTime, t)
		default:
			return time.Time{}, fmt.Errorf("sqlhistory: unexpected time value %T", v)
		}
	},
	setup: func(db *sql.DB) {
		db.SetMaxOpenConns(4)
		db.SetConnMaxLifetime(3 * time.Minute) // under MySQL's and proxies' idle timeouts
	},
	goose: goose.DialectMySQL,
	locker: func(prefix string) (goose.ProviderOption, error) {
		l, err := lock.NewMySQLTableLocker(lock.WithTableName(prefix+"goose_lock"), lock.WithTableLockTimeout(time.Second, 55))
		if err != nil {
			return nil, err
		}
		return goose.WithLocker(l), nil
	},
	// The count bound again: VALUES() is deprecated in MySQL 8.0.20+ and MariaDB has no row alias.
	upsertTail:         func(string) string { return " ON DUPLICATE KEY UPDATE total = total + ?" },
	upsertRepeatsTotal: true,
	// MySQL has no LIMIT in IN subqueries, but a single-table DELETE takes ORDER BY and LIMIT.
	limitedDelete: func(table, where, order, limit string) string {
		q := "DELETE FROM " + table
		if where != "" {
			q += " WHERE " + where
		}
		if order != "" {
			q += " ORDER BY " + order
		}
		return q + " LIMIT " + limit
	},
}

const mysqlTime = "2006-01-02 15:04:05.000000"

// ClickHouse through its official driver. Times are DateTime64(6, 'UTC'); every event is kept and
// counts are grouped per minute at query time (ADR-0014).
var ClickHouse = Dialect{
	Name: "clickhouse", DriverName: "clickhouse",
	Bind:    func(int) string { return "?" },
	TimeArg: func(t time.Time) any { return t.UTC() },
	ParseTime: func(v any) (time.Time, error) {
		t, ok := v.(time.Time)
		if !ok {
			return time.Time{}, fmt.Errorf("sqlhistory: unexpected time value %T", v)
		}
		return t.UTC(), nil
	},
	setup: func(db *sql.DB) {
		db.SetMaxOpenConns(4)
		db.SetConnMaxLifetime(10 * time.Minute)
	},
	goose:       goose.DialectClickHouse, // goose has no ClickHouse lock; the migration is idempotent
	eventsOnly:  true,
	newestFirst: "ts DESC",
	// The driver binds a time.Time with second precision (toDateTime): pass microseconds instead.
	timeFilter: func(bind string, t time.Time) (string, any) {
		return "fromUnixTimestamp64Micro(" + bind + ", 'UTC')", t.UTC().UnixMicro()
	},
	countsQuery: func(p string) string {
		return "SELECT toStartOfMinute(ts) AS minute, kind, host, toInt64(count()) AS total FROM " + p +
			"events WHERE ts >= fromUnixTimestamp64Micro(?, 'UTC') AND ts < fromUnixTimestamp64Micro(?, 'UTC') GROUP BY minute, kind, host ORDER BY minute DESC"
	},
	afterMigrate: clickHouseTTL,
}

// clickHouseTTL sets the events table's TTL to keep, only when it differs (a change rewrites data).
// keep 0 leaves whatever TTL the operator set.
func clickHouseTTL(ctx context.Context, db *sql.DB, prefix string, keep time.Duration) error {
	if keep <= 0 {
		return nil
	}
	ttl := fmt.Sprintf("toDateTime(ts) + toIntervalSecond(%d)", int64(keep/time.Second))
	var create string
	if err := db.QueryRowContext(ctx, "SELECT create_table_query FROM system.tables WHERE database = currentDatabase() AND name = ?",
		prefix+"events").Scan(&create); err != nil {
		return fmt.Errorf("read table: %w", err)
	}
	if strings.Contains(create, "TTL "+ttl) {
		return nil
	}
	_, err := db.ExecContext(ctx, "ALTER TABLE "+prefix+"events MODIFY TTL "+ttl)
	return err
}

// timeCond is "ts <op> <bound time>" with its argument, at microsecond precision on every database.
func (d Dialect) timeCond(op, bind string, t time.Time) (string, any) {
	if d.timeFilter != nil {
		expr, arg := d.timeFilter(bind, t)
		return "ts " + op + " " + expr, arg
	}
	return "ts " + op + " " + bind, d.TimeArg(t)
}

// countsArg is a counts-query bound: ClickHouse takes microseconds, the others the stored form.
func (d Dialect) countsArg(t time.Time) any {
	if d.timeFilter != nil {
		_, arg := d.timeFilter("", t)
		return arg
	}
	return d.TimeArg(t)
}

// upsert is the per-minute count statement's tail for table prefix p.
func (d Dialect) upsert(p string) string {
	if d.upsertTail != nil {
		return d.upsertTail(p)
	}
	return " ON CONFLICT (minute, kind, host) DO UPDATE SET total = " + p + "event_counts.total + excluded.total"
}

// deleteLimited deletes at most limit rows of table matching where (may be empty) in order.
func (d Dialect) deleteLimited(table, where, order, limit string) string {
	if d.limitedDelete != nil {
		return d.limitedDelete(table, where, order, limit)
	}
	sub := "SELECT " + d.RowID + " FROM " + table
	if where != "" {
		sub += " WHERE " + where
	}
	if order != "" {
		sub += " ORDER BY " + order
	}
	return "DELETE FROM " + table + " WHERE " + d.RowID + " IN (" + sub + " LIMIT " + limit + ")"
}

// lockID is a stable advisory lock number for a table prefix.
func lockID(prefix string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("aegis-history:" + prefix))
	return int64(h.Sum64() >> 1) // shifted into the positive int64 range
}

// binds returns n placeholders starting at the from-th, comma-separated.
func (d Dialect) binds(from, n int) string {
	parts := make([]string, n)
	for i := range n {
		parts[i] = d.Bind(from + i)
	}
	return strings.Join(parts, ", ")
}
