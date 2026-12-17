package aegiscmd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestEventStoresKeepHistoryAcrossRestart(t *testing.T) {
	cfg := config.Default()
	cfg.Reputation.Enabled = false // counted on its own in TestReputationEndToEnd
	cfg.Server.Admin.MaxRecentEvents = 10
	cfg.Events.History.Backend = config.EventHistoryFile
	cfg.Events.History.Path = filepath.Join(t.TempDir(), "events.db")
	cfg.Events.Outputs = []config.EventOutputConfig{{Type: config.EventOutputStdout}}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var stdout bytes.Buffer

	es, err := newEventStores(cfg, &stdout, telemetry.NewMetrics(), logger)
	if err != nil {
		t.Fatal(err)
	}
	if len(es.seed) != 0 || len(es.busSinks()) != 2 {
		t.Fatalf("fresh start: seed=%d sinks=%d, want 0 and 2 (history + stdout)", len(es.seed), len(es.busSinks()))
	}
	now := time.Now().UTC()
	for _, s := range es.busSinks() {
		_ = s.Handle(context.Background(), engine.Event{Kind: engine.EventRequestDenied, Timestamp: now, Host: "shop.example", Score: 77})
		_ = s.Handle(context.Background(), engine.Event{Kind: engine.EventRequestAllowed, Timestamp: now})
	}
	if err := es.close(); err != nil { // shutdown flushes the queues
		t.Fatal(err)
	}
	if lines := strings.Count(stdout.String(), "\n"); lines != 2 {
		t.Fatalf("stdout output wrote %d lines, want every event (2): %q", lines, stdout.String())
	}

	es, err = newEventStores(cfg, io.Discard, telemetry.NewMetrics(), logger) // the restart
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = es.close() }()
	if len(es.seed) != 1 || es.seed[0].Score != 77 {
		t.Fatalf("seed after restart = %+v, want the denied event (allowed visits are sampled at 1%%)", es.seed)
	}
	if es.historyOr(nil) == nil {
		t.Fatal("file backend should answer history queries")
	}
}

func TestEventStoresMemoryDefaultAndBadOutput(t *testing.T) {
	cfg := config.Default()
	cfg.Reputation.Enabled = false // counted on its own in TestReputationEndToEnd
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	es, err := newEventStores(cfg, io.Discard, nil, logger)
	if err != nil || len(es.busSinks()) != 0 || es.historyOr(nil) != nil {
		t.Fatalf("memory default: %v sinks=%d", err, len(es.busSinks()))
	}
	cfg.Events.Outputs = []config.EventOutputConfig{{Type: config.EventOutputFile, Path: filepath.Join(t.TempDir(), "missing", "dir", "events.jsonl")}}
	if _, err := newEventStores(cfg, io.Discard, nil, logger); err == nil {
		t.Fatal("unwritable output path should fail startup")
	}
}

// TestSQLiteHistorySurvivesRestart: the sqlite backend keeps events across a restart like file does.
func TestSQLiteHistorySurvivesRestart(t *testing.T) {
	cfg := config.Default()
	cfg.Events.History.Backend = config.EventHistorySQLite
	cfg.Events.History.Path = filepath.Join(t.TempDir(), "events.sqlite")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	es, err := newEventStores(cfg, io.Discard, telemetry.NewMetrics(), logger)
	if err != nil {
		t.Fatal(err)
	}
	ev := engine.Event{Kind: engine.EventRequestAllowed, Timestamp: time.Now().UTC(), Host: "a.example"}
	for _, s := range es.busSinks() {
		_ = s.Handle(context.Background(), ev) // allowed visits: kept at the database default of 100%
	}
	if err := es.close(); err != nil {
		t.Fatal(err)
	}
	es, err = newEventStores(cfg, io.Discard, telemetry.NewMetrics(), logger) // the restart
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = es.close() })
	if len(es.seed) != 1 || es.seed[0].Host != "a.example" {
		t.Fatalf("seed after restart = %+v, want the allowed visit", es.seed)
	}
}

// TestUnreachablePostgresDoesNotStopStartup: ADR-0014, a database that is down never blocks startup.
func TestUnreachablePostgresDoesNotStopStartup(t *testing.T) {
	cfg := config.Default()
	cfg.Events.History.Backend = config.EventHistoryPostgres
	cfg.Events.History.DSNEnv = "AEGIS_TEST_UNREACHABLE_DSN"
	t.Setenv("AEGIS_TEST_UNREACHABLE_DSN", "postgres://aegis@127.0.0.1:1/none?connect_timeout=1")
	var logs strings.Builder
	es, err := newEventStores(cfg, io.Discard, telemetry.NewMetrics(), slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatalf("startup with a down database = %v, want it to start", err)
	}
	t.Cleanup(func() { _ = es.close() })
	if es.history == nil || !strings.Contains(logs.String(), "event history database unavailable") {
		t.Fatalf("history %v, logs %q", es.history, logs.String())
	}
}
