package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// Event history backends.
const (
	EventHistoryMemory     = "memory"     // the last server.admin.max_recent_events, lost on restart (default)
	EventHistoryFile       = "file"       // the built-in embedded database file; survives restarts and deploys
	EventHistorySQLite     = "sqlite"     // a SQLite database file (ADR-0014)
	EventHistoryPostgres   = "postgres"   // a PostgreSQL database (ADR-0014)
	EventHistoryMySQL      = "mysql"      // a MySQL or MariaDB database (ADR-0014)
	EventHistoryClickHouse = "clickhouse" // a ClickHouse database; keeps every event (ADR-0014)

	defaultHistoryFilePath   = "/var/lib/aegis/events.db"
	defaultHistorySQLitePath = "/var/lib/aegis/events.sqlite"
	defaultTablePrefix       = "aegis_"
)

var tablePrefixRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// IsDatabase reports whether backend keeps history in a SQL database (ADR-0014).
func IsDatabase(backend string) bool {
	switch backend {
	case EventHistorySQLite, EventHistoryPostgres, EventHistoryMySQL, EventHistoryClickHouse:
		return true
	}
	return false
}

// Event output types.
const (
	EventOutputStdout = "stdout"
	EventOutputFile   = "file"
)

// EventsConfig chooses where events (allowed, challenged, blocked, banned...) are kept and sent.
type EventsConfig struct {
	History        EventHistoryConfig  `yaml:"history" json:"history" doc:"Where the console's event history is kept."`
	RecordRequests bool                `yaml:"record_requests" json:"record_requests" doc:"Keep request details on events, to see which pages and clients a rule or the firewall fired on: method, path (never the query string), User-Agent, Referer, TLS server name, first Accept-Language tag, HTTP version, Sec-Fetch hints, MCP method and tool, request size, and the response's status, size, content type and latency. Never cookies, credentials or bodies. Off by default because paths and User-Agents can hold identifiers. Applies on reload."`
	Outputs        []EventOutputConfig `yaml:"outputs,omitempty" json:"outputs,omitempty" doc:"Optional extra copies of every event as JSON lines, for a log shipper (Vector, Fluent Bit, Grafana Alloy, a cloud agent) to send anywhere."`
}

// EventHistoryConfig selects the event history backend.
type EventHistoryConfig struct {
	Backend     string            `yaml:"backend" json:"backend" doc:"memory (default: the last server.admin.max_recent_events, lost on restart), file (the built-in database file), sqlite, postgres, mysql (also MariaDB) or clickhouse (ADR-0014)."`
	Path        string            `yaml:"path" json:"path" doc:"Database file for backend file (default /var/lib/aegis/events.db) or sqlite (default /var/lib/aegis/events.sqlite)."`
	DSNEnv      string            `yaml:"dsn_env,omitempty" json:"dsn_env,omitempty" doc:"Environment variable holding the connection string for a server database backend (it usually holds a password)."`
	DSNFile     string            `yaml:"dsn_file,omitempty" json:"dsn_file,omitempty" doc:"File holding the connection string for a server database backend (instead of dsn_env)."`
	TablePrefix string            `yaml:"table_prefix,omitempty" json:"table_prefix,omitempty" doc:"Prefix of the tables Aegis creates in a database backend, so installs can share a database (default aegis_)."`
	Keep        Duration          `yaml:"keep" json:"keep" doc:"How long history is kept [1h,8760h] (default 168h). Backends postgres and clickhouse also allow 0: Aegis deletes nothing and the database's own retention applies."`
	MaxEvents   int               `yaml:"max_events" json:"max_events" doc:"Most events backend file or sqlite keeps; the oldest go first [1000,10000000] (default 100000)."`
	Record      EventRecordConfig `yaml:"record" json:"record" doc:"Which events are kept one by one. Per-minute counts of every event are always kept, so totals stay exact."`

	Ingested EventIngestedConfig `yaml:"ingested,omitempty" json:"ingested" doc:"Router and firewall logs sent to POST /api/v1/events: whether history saves them, and their own limits. Changes apply without a restart."`
}

// EventIngestedConfig is how history treats ingested events (router and firewall logs).
type EventIngestedConfig struct {
	Enabled   *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty" doc:"Save them in history. Not set: saved when record.kinds lists firewall.drop. Off, they still show live, count in charts, raise alerts and ban."`
	Keep      Duration `yaml:"keep,omitempty" json:"keep,omitempty" doc:"How long to keep them [1h,8760h]. Not set: the same as history.keep. Not for backend clickhouse."`
	MaxEvents int      `yaml:"max_events,omitempty" json:"max_events,omitempty" doc:"Most of them backend file or sqlite keeps, apart from other events [100,1000000]. Not set: they share history.max_events."`
}

// IngestedPolicy is the ingested settings in the form history backends take.
func (h EventHistoryConfig) IngestedPolicy() engine.IngestedPolicy {
	return engine.IngestedPolicy{Save: h.Ingested.Enabled, Keep: h.Ingested.Keep.Duration(), MaxEvents: h.Ingested.MaxEvents}
}

// EffectivePath is the database file for backend file or sqlite, applying the backend's default.
func (h EventHistoryConfig) EffectivePath() string {
	if h.Backend == EventHistorySQLite && (h.Path == "" || h.Path == defaultHistoryFilePath) {
		return defaultHistorySQLitePath
	}
	return h.Path
}

// EffectiveTablePrefix is table_prefix or its default.
func (h EventHistoryConfig) EffectiveTablePrefix() string {
	if h.TablePrefix == "" {
		return defaultTablePrefix
	}
	return h.TablePrefix
}

// EffectiveAllowedSamplePercent is record.allowed_sample_percent, or when it is not set, the
// backend's default: 1 for file, 100 for a database (which is chosen to keep every visit).
func (h EventHistoryConfig) EffectiveAllowedSamplePercent() int {
	switch {
	case h.Record.AllowedSamplePercent != nil:
		return *h.Record.AllowedSamplePercent
	case IsDatabase(h.Backend):
		return 100
	default:
		return 1
	}
}

// Equal reports whether two history settings are the same, apart from ingested, which can change
// while running.
func (h EventHistoryConfig) Equal(o EventHistoryConfig) bool {
	return h.Backend == o.Backend && h.Path == o.Path && h.DSNEnv == o.DSNEnv && h.DSNFile == o.DSNFile &&
		h.TablePrefix == o.TablePrefix && h.Keep == o.Keep && h.MaxEvents == o.MaxEvents &&
		slices.Equal(h.Record.Kinds, o.Record.Kinds) && h.EffectiveAllowedSamplePercent() == o.EffectiveAllowedSamplePercent()
}

// EventRecordConfig chooses which events the file backend stores individually.
type EventRecordConfig struct {
	Kinds                StringList `yaml:"kinds" json:"kinds" doc:"Event kinds always kept (default: every kind except request.allowed)."`
	AllowedSamplePercent *int       `yaml:"allowed_sample_percent,omitempty" json:"allowed_sample_percent,omitempty" doc:"Percent of allowed visits (request.allowed) kept when that kind is not listed in kinds [0,100]. Not set: 1 for backend file, 100 for a database."`
}

// EventOutputConfig is one extra destination for events, one JSON object per line.
type EventOutputConfig struct {
	Type        string `yaml:"type" json:"type" doc:"stdout or file."`
	Path        string `yaml:"path,omitempty" json:"path,omitempty" doc:"File to append to (type file)."`
	MaxSizeMB   int    `yaml:"max_size_mb,omitempty" json:"max_size_mb,omitempty" doc:"Rotate the file at this size [1,10240] (default 100)."`
	MaxFiles    int    `yaml:"max_files,omitempty" json:"max_files,omitempty" doc:"Rotated files to keep besides the current one [1,100] (default 5)."`
	MaxAgeDays  int    `yaml:"max_age_days,omitempty" json:"max_age_days,omitempty" doc:"Delete rotated files older than this many days, checked at startup and at each rotation [0,3650] (default 0: no age limit)."`
	Compression string `yaml:"compression,omitempty" json:"compression,omitempty" doc:"Compress rotated files: none, gzip or zstd (default none)."`
	Scope       string `yaml:"scope,omitempty" json:"scope,omitempty" doc:"Which events to write: all (default), web (everything but ingested logs) or ingested (router and firewall logs only)."`
}

func defaultEvents() EventsConfig {
	return EventsConfig{History: EventHistoryConfig{
		Backend: EventHistoryMemory, Path: defaultHistoryFilePath, Keep: Duration(168 * time.Hour), MaxEvents: 100000,
		Record: EventRecordConfig{Kinds: defaultRecordKinds()},
	}}
}

// keepsEverything reports whether record keeps every event: all kinds but request.allowed listed, and
// allowed visits listed or kept at 100% (unset counts as 100 here, the database default).
func (r EventRecordConfig) keepsEverything() bool {
	for _, k := range engine.AllEventKinds() {
		if k != engine.EventRequestAllowed && !slices.Contains(r.Kinds, string(k)) {
			return false
		}
	}
	return slices.Contains(r.Kinds, string(engine.EventRequestAllowed)) || r.AllowedSamplePercent == nil || *r.AllowedSamplePercent == 100
}

func defaultRecordKinds() StringList {
	var kinds StringList
	for _, k := range engine.AllEventKinds() {
		if k != engine.EventRequestAllowed {
			kinds = append(kinds, string(k))
		}
	}
	return kinds
}

// ValidateEvents checks the events section without touching the disk.
func ValidateEvents(ev EventsConfig) error {
	h := ev.History
	if err := oneOf("events.history.backend", h.Backend, EventHistoryMemory, EventHistoryFile, EventHistorySQLite, EventHistoryPostgres, EventHistoryMySQL, EventHistoryClickHouse); err != nil {
		return err
	}
	if err := validateHistoryStore(h); err != nil {
		return err
	}
	if h.Backend != EventHistoryMemory {
		if err := validateEventRecord(h.Record); err != nil {
			return err
		}
		if err := validateIngested(h); err != nil {
			return err
		}
	}
	return validateEventOutputs(ev.Outputs, h)
}

// validateIngested checks the ingested limits, refusing any the backend would silently ignore.
func validateIngested(h EventHistoryConfig) error {
	in := h.Ingested
	if k := in.Keep.Duration(); k != 0 {
		if h.Backend == EventHistoryClickHouse {
			return errors.New("config: events.history.ingested.keep is not supported by backend clickhouse (its table TTL covers every event)")
		}
		if k < time.Hour || k > 8760*time.Hour {
			return fmt.Errorf("config: events.history.ingested.keep must be in [1h,8760h] (got %s)", k)
		}
	}
	if n := in.MaxEvents; n != 0 {
		if h.Backend != EventHistoryFile && h.Backend != EventHistorySQLite {
			return fmt.Errorf("config: events.history.ingested.max_events is only for backend file or sqlite, not %s", h.Backend)
		}
		if n < 100 || n > 1_000_000 {
			return fmt.Errorf("config: events.history.ingested.max_events must be in [100,1000000] (got %d)", n)
		}
	}
	return nil
}

// validateHistoryStore checks where history is kept and for how long.
func validateHistoryStore(h EventHistoryConfig) error {
	switch h.Backend {
	case EventHistoryFile, EventHistorySQLite:
		if p := h.EffectivePath(); strings.TrimSpace(p) == "" || strings.ContainsRune(p, 0) {
			return fmt.Errorf("config: events.history.path is required for backend %s", h.Backend)
		}
		if h.MaxEvents < 1000 || h.MaxEvents > 10_000_000 {
			return fmt.Errorf("config: events.history.max_events must be in [1000,10000000] (got %d)", h.MaxEvents)
		}
	case EventHistoryPostgres, EventHistoryMySQL, EventHistoryClickHouse:
		if (h.DSNEnv == "") == (h.DSNFile == "") {
			return fmt.Errorf("config: backend %s needs exactly one of events.history.dsn_env or dsn_file", h.Backend)
		}
		if h.Backend == EventHistoryClickHouse && !h.Record.keepsEverything() {
			return errors.New("config: backend clickhouse keeps every event (it has no counts table); remove the narrower events.history.record")
		}
	default:
		return nil
	}
	if h.TablePrefix != "" && !tablePrefixRe.MatchString(h.TablePrefix) {
		return fmt.Errorf("config: events.history.table_prefix must match %s", tablePrefixRe)
	}
	return validateKeep(h)
}

// validateKeep checks the retention age; postgres and clickhouse may leave it to the database (0).
func validateKeep(h EventHistoryConfig) error {
	k := h.Keep.Duration()
	if k == 0 && (h.Backend == EventHistoryPostgres || h.Backend == EventHistoryClickHouse) {
		return nil
	}
	if k < time.Hour || k > 8760*time.Hour {
		return fmt.Errorf("config: events.history.keep must be in [1h,8760h] (got %s)", k)
	}
	return nil
}

func validateEventOutputs(outputs []EventOutputConfig, h EventHistoryConfig) error {
	stdout := 0
	for i, o := range outputs {
		if err := validateEventOutput(i, o, h); err != nil {
			return err
		}
		for j := range i {
			if o.Type == EventOutputFile && outputs[j].Type == EventOutputFile && samePath(o.Path, outputs[j].Path) {
				return fmt.Errorf("config: events.outputs[%d].path is also used by events.outputs[%d]", i, j)
			}
		}
		if o.Type == EventOutputStdout {
			stdout++
		}
	}
	if stdout > 1 {
		return errors.New("config: events.outputs may list stdout only once")
	}
	return nil
}

func validateEventOutput(i int, o EventOutputConfig, h EventHistoryConfig) error {
	field := fmt.Sprintf("events.outputs[%d]", i)
	if err := oneOf(field+".type", o.Type, EventOutputStdout, EventOutputFile); err != nil {
		return err
	}
	if err := oneOfOptional(field+".scope", o.Scope, "all", "web", "ingested"); err != nil {
		return err
	}
	if o.Type != EventOutputFile {
		return nil
	}
	if strings.TrimSpace(o.Path) == "" || strings.ContainsRune(o.Path, 0) {
		return fmt.Errorf("config: %s.path is required for type file", field)
	}
	if (h.Backend == EventHistoryFile || h.Backend == EventHistorySQLite) && samePath(o.Path, h.EffectivePath()) {
		return fmt.Errorf("config: %s.path must differ from events.history.path", field)
	}
	return validateOutputRotation(field, o)
}

// validateOutputRotation checks a file output's rotation limits.
func validateOutputRotation(field string, o EventOutputConfig) error {
	if o.MaxSizeMB != 0 && (o.MaxSizeMB < 1 || o.MaxSizeMB > 10240) {
		return fmt.Errorf("config: %s.max_size_mb must be in [1,10240] (got %d)", field, o.MaxSizeMB)
	}
	if o.MaxFiles < 0 || o.MaxFiles > 100 {
		return fmt.Errorf("config: %s.max_files must be in [1,100] (got %d)", field, o.MaxFiles)
	}
	if o.MaxAgeDays < 0 || o.MaxAgeDays > 3650 {
		return fmt.Errorf("config: %s.max_age_days must be in [0,3650] (got %d)", field, o.MaxAgeDays)
	}
	return oneOfOptional(field+".compression", o.Compression, "none", "gzip", "zstd")
}

func validateEventRecord(r EventRecordConfig) error {
	known := engine.AllEventKinds()
	for _, k := range r.Kinds {
		if !slices.Contains(known, engine.EventKind(k)) {
			return fmt.Errorf("config: events.history.record.kinds: unknown event kind %q", k)
		}
	}
	if p := r.AllowedSamplePercent; p != nil && (*p < 0 || *p > 100) {
		return fmt.Errorf("config: events.history.record.allowed_sample_percent must be in [0,100] (got %d)", *p)
	}
	return nil
}

// samePath reports whether two configured file paths name the same file (after cleaning, so
// "/var/lib//aegis/x" and "/var/lib/aegis/x" match).
func samePath(a, b string) bool {
	return filepath.Clean(a) == filepath.Clean(b)
}
