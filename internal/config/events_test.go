package config

import (
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

func TestValidateEvents(t *testing.T) {
	file := func(mut func(*EventsConfig)) EventsConfig {
		ev := defaultEvents()
		ev.History.Backend = EventHistoryFile
		mut(&ev)
		return ev
	}
	if err := ValidateEvents(defaultEvents()); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if err := ValidateEvents(file(func(*EventsConfig) {})); err != nil {
		t.Fatalf("file defaults: %v", err)
	}
	if got := defaultEvents().History.Record.Kinds; len(got) != len(engine.AllEventKinds())-1 || strings.Contains(strings.Join(got, ","), "request.allowed") {
		t.Fatalf("default kinds = %v, want every kind except request.allowed", got)
	}
	bad := map[string]EventsConfig{
		"backend":          {History: EventHistoryConfig{Backend: "s3"}},
		"path":             file(func(e *EventsConfig) { e.History.Path = " " }),
		"keep":             file(func(e *EventsConfig) { e.History.Keep = Duration(time.Minute) }),
		"max_events":       file(func(e *EventsConfig) { e.History.MaxEvents = 10 }),
		"kinds":            file(func(e *EventsConfig) { e.History.Record.Kinds = StringList{"request.maybe"} }),
		"sample":           file(func(e *EventsConfig) { e.History.Record.AllowedSamplePercent = new(101) }),
		"output type":      {History: defaultEvents().History, Outputs: []EventOutputConfig{{Type: "kafka"}}},
		"output path":      {History: defaultEvents().History, Outputs: []EventOutputConfig{{Type: EventOutputFile}}},
		"output same file": file(func(e *EventsConfig) { e.Outputs = []EventOutputConfig{{Type: EventOutputFile, Path: e.History.Path}} }),
		"output size":      {History: defaultEvents().History, Outputs: []EventOutputConfig{{Type: EventOutputFile, Path: "/x", MaxSizeMB: 99999}}},
		"output files":     {History: defaultEvents().History, Outputs: []EventOutputConfig{{Type: EventOutputFile, Path: "/x", MaxFiles: 101}}},
		"output age":       {History: defaultEvents().History, Outputs: []EventOutputConfig{{Type: EventOutputFile, Path: "/x", MaxAgeDays: -1}}},
		"output compress":  {History: defaultEvents().History, Outputs: []EventOutputConfig{{Type: EventOutputFile, Path: "/x", Compression: "brotli"}}},
		"output unclean": file(func(e *EventsConfig) {
			e.Outputs = []EventOutputConfig{{Type: EventOutputFile, Path: "/var/lib//aegis/events.db"}}
		}),
		"two outputs, one file": {History: defaultEvents().History, Outputs: []EventOutputConfig{{Type: EventOutputFile, Path: "/x/e.jsonl"}, {Type: EventOutputFile, Path: "/x/./e.jsonl"}}},
		"two stdout":            {History: defaultEvents().History, Outputs: []EventOutputConfig{{Type: EventOutputStdout}, {Type: EventOutputStdout}}},
	}
	for name, ev := range bad {
		if err := ValidateEvents(ev); err == nil {
			t.Fatalf("%s: accepted %+v", name, ev)
		}
	}
	good := EventsConfig{History: defaultEvents().History, Outputs: []EventOutputConfig{{Type: EventOutputFile, Path: "/x/e.jsonl", MaxAgeDays: 30, Compression: "zstd"}}}
	if err := ValidateEvents(good); err != nil {
		t.Fatalf("age and zstd rejected: %v", err)
	}
}

func TestEventHistoryPathMustDifferFromStore(t *testing.T) {
	cfg := Default()
	cfg.Server.Proxy.Routes = []RouteConfig{{Name: "web", Upstream: "http://127.0.0.1:8081"}}
	cfg.Store.Backend, cfg.Store.Path = "bbolt", "/var/lib/aegis/state.db"
	cfg.Events.History.Backend, cfg.Events.History.Path = EventHistoryFile, "/var/lib/aegis/state.db"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "events.history.path") {
		t.Fatalf("shared path: %v", err)
	}
	cfg.Events.History.Path = "/var/lib/aegis//state.db"
	if err := cfg.Validate(); err == nil {
		t.Fatal("an uncleaned spelling of store.path was accepted")
	}
	cfg.Events.History.Path = "/var/lib/aegis/events.db"
	cfg.Events.Outputs = []EventOutputConfig{{Type: EventOutputFile, Path: "/var/lib/aegis/state.db"}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "events.outputs[0].path") {
		t.Fatalf("output on store.path: %v", err)
	}
	cfg.Events.Outputs = nil
	if err := cfg.Validate(); err != nil {
		t.Fatalf("separate paths: %v", err)
	}
	next := cfg
	next.Events.History.Record.AllowedSamplePercent = new(50)
	if got := DiffRestartRequired(cfg, next); len(got) != 1 || got[0] != "events.history" {
		t.Fatalf("restart-required diff = %v", got)
	}
}

func TestDatabaseHistorySettings(t *testing.T) {
	pg := defaultEvents()
	pg.History.Backend = EventHistoryPostgres
	if err := ValidateEvents(pg); err == nil || !strings.Contains(err.Error(), "dsn_env or dsn_file") {
		t.Fatalf("postgres without a DSN = %v", err)
	}
	pg.History.DSNEnv = "AEGIS_HISTORY_DSN"
	pg.History.Keep = 0
	if err := ValidateEvents(pg); err != nil {
		t.Fatalf("postgres with keep 0 (database retention) = %v", err)
	}
	if got := pg.History.EffectiveAllowedSamplePercent(); got != 100 {
		t.Fatalf("database default sample = %d, want 100", got)
	}
	pg.History.TablePrefix = "Bad-Prefix"
	if err := ValidateEvents(pg); err == nil || !strings.Contains(err.Error(), "table_prefix") {
		t.Fatalf("bad table prefix = %v", err)
	}
	pg.History.TablePrefix, pg.History.DSNFile = "", "/run/secrets/dsn"
	if err := ValidateEvents(pg); err == nil {
		t.Fatal("postgres with both dsn_env and dsn_file accepted")
	}

	lite := defaultEvents()
	lite.History.Backend = EventHistorySQLite
	if lite.History.EffectivePath() != defaultHistorySQLitePath || lite.History.EffectiveAllowedSamplePercent() != 100 {
		t.Fatalf("sqlite defaults: path %q sample %d", lite.History.EffectivePath(), lite.History.EffectiveAllowedSamplePercent())
	}
	lite.History.Keep = 0
	if err := ValidateEvents(lite); err == nil {
		t.Fatal("sqlite with keep 0 accepted; only postgres may leave retention to the database")
	}
	file := defaultEvents()
	file.History.Backend = EventHistoryFile
	if file.History.EffectiveAllowedSamplePercent() != 1 {
		t.Fatal("file backend default sample is not 1")
	}
	file.History.Record.AllowedSamplePercent = new(0)
	if file.History.EffectiveAllowedSamplePercent() != 0 {
		t.Fatal("an explicit 0 must win over the default")
	}
}

func TestMySQLHistorySettings(t *testing.T) {
	my := defaultEvents()
	my.History.Backend, my.History.DSNEnv = EventHistoryMySQL, "AEGIS_HISTORY_DSN"
	if err := ValidateEvents(my); err != nil || my.History.EffectiveAllowedSamplePercent() != 100 {
		t.Fatalf("mysql with a DSN = %v, sample %d", err, my.History.EffectiveAllowedSamplePercent())
	}
	my.History.Keep = 0
	if err := ValidateEvents(my); err == nil {
		t.Fatal("mysql with keep 0 accepted; it has no retention of its own")
	}
	my.History.Keep, my.History.DSNEnv = Duration(time.Hour), ""
	if err := ValidateEvents(my); err == nil {
		t.Fatal("mysql without a DSN accepted")
	}
}

func TestClickHouseHistorySettings(t *testing.T) {
	ch := defaultEvents()
	ch.History.Backend, ch.History.DSNEnv = EventHistoryClickHouse, "AEGIS_HISTORY_DSN"
	if err := ValidateEvents(ch); err != nil {
		t.Fatalf("clickhouse with the default record = %v", err)
	}
	ch.History.Keep = 0
	if err := ValidateEvents(ch); err != nil {
		t.Fatalf("clickhouse with keep 0 (the table's own TTL) = %v", err)
	}
	ch.History.Record.AllowedSamplePercent = new(10)
	if err := ValidateEvents(ch); err == nil {
		t.Fatal("clickhouse sampling allowed visits accepted; it has no counts table")
	}
	ch.History.Record.AllowedSamplePercent = nil
	for _, kinds := range []StringList{{"request.denied"}, {"request.allowed"}} {
		ch.History.Record.Kinds = kinds
		if err := ValidateEvents(ch); err == nil {
			t.Fatalf("clickhouse with the narrower kinds list %v accepted", kinds)
		}
	}
}
