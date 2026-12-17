package aegiscmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"

	"github.com/doppelops/aegis/internal/alerts"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/events"
	"github.com/doppelops/aegis/internal/events/bolthistory"
	"github.com/doppelops/aegis/internal/events/sqlhistory"
	_ "github.com/doppelops/aegis/internal/events/sqlhistory/drivers" // SQLite and Postgres drivers (ADR-0014)
	"github.com/doppelops/aegis/internal/reputation"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
	"github.com/doppelops/aegis/pkg/plugin"
)

// eventStores holds the event history and outputs chosen in cfg.Events (ADR-0011).
type eventStores struct {
	history engine.EventHistory // nil means the in-memory ring answers queries
	seed    []engine.Event      // newest stored events, used to refill the ring at startup
	sinks   []*events.Sink
	alerts  *alerts.Dispatcher
	plugins   []plugin.NamedEventWriter // the plugins' writers, for their Console panels
	rep       *reputation.Ledger        // nil when reputation is off
	repSender *reputation.Sender        // nil when reputation is off or hub_url is empty
}

// reputationReader is the reputation ledger for plugins, or nil (not a nil *Ledger) when it is off.
func (es *eventStores) reputationReader() engine.ReputationReader {
	if es.rep == nil {
		return nil
	}
	return es.rep
}

// newEventStores opens events.history (backend file) and events.outputs. stdout receives stdout outputs.
func newEventStores(cfg config.Config, stdout io.Writer, metrics *telemetry.Metrics, logger *slog.Logger) (*eventStores, error) {
	es := &eventStores{}
	if hist, err := openHistory(cfg.Events.History, logger); err != nil {
		return nil, err
	} else if hist != nil {
		seed, err := hist.QueryEvents(context.Background(), engine.EventQuery{Limit: cfg.Server.Admin.MaxRecentEvents})
		switch {
		case err == nil:
			es.seed = seed
		case config.IsDatabase(cfg.Events.History.Backend):
			// A database that is down must not stop Aegis (ADR-0014): start without the refill; history
			// reads answer 503 and writes retry until it is back.
			logger.Warn("event history database unavailable; starting without it", "backend", cfg.Events.History.Backend, "error", err)
		default:
			_ = hist.Close()
			return nil, err
		}
		es.history = hist
		es.setSiteHosts(cfg.SiteHosts())
		es.add(hist, "history", metrics, logger)
	}
	for i, o := range cfg.Events.Outputs {
		var w *events.LineWriter
		switch o.Type {
		case config.EventOutputStdout:
			w = events.NewStreamWriter(stdout)
		default:
			var err error
			if w, err = events.OpenFileWriter(events.FileOptions{
				Path: o.Path, MaxSizeMB: o.MaxSizeMB, MaxFiles: o.MaxFiles, MaxAgeDays: o.MaxAgeDays, Compression: o.Compression,
			}); err != nil {
				return nil, errors.Join(err, es.close())
			}
		}
		es.add(events.Scoped(w, o.Scope), fmt.Sprintf("output-%d-%s", i, o.Type), metrics, logger)
	}
	if cfg.Reputation.Enabled { // its own queue too: what it notes never slows a request
		es.rep = reputation.New(cfg.Reputation, slices.Concat(config.ExpandTrustedProxies(cfg.Identity.TrustedProxies), config.CloudflareRanges()), nil)
		es.add(es.rep, "reputation", metrics, logger)
		es.repSender = reputation.NewSender(cfg.Reputation, es.rep, version, nil, logger)
	}
	writers, err := plugin.BuildEventWriters(plugin.Env{Logger: logger, Clock: engine.SystemClock{}, Reputation: es.reputationReader()})
	if err != nil {
		return nil, errors.Join(err, es.close())
	}
	es.plugins = writers
	for _, nw := range writers {
		es.add(nw.Writer, "plugin-"+nw.Name, metrics, logger) // each with its own queue: a slow one holds up no other
	}
	return es, nil
}

// historyStore is a history backend that also takes the event sink's batches.
type historyStore interface {
	engine.EventHistory
	events.Writer
}

// openHistory opens events.history; nil when events stay in memory. A database backend connects on
// first use, so a database that is down does not fail here.
func openHistory(h config.EventHistoryConfig, logger *slog.Logger) (historyStore, error) {
	kinds := make([]engine.EventKind, 0, len(h.Record.Kinds))
	for _, k := range h.Record.Kinds {
		kinds = append(kinds, engine.EventKind(k))
	}
	switch h.Backend {
	case config.EventHistoryFile:
		return bolthistory.Open(bolthistory.Options{
			Path: h.Path, Keep: h.Keep.Duration(), MaxEvents: h.MaxEvents, Kinds: kinds, AllowedSamplePercent: h.EffectiveAllowedSamplePercent(),
			Ingested: h.IngestedPolicy(),
		})
	case config.EventHistorySQLite, config.EventHistoryPostgres, config.EventHistoryMySQL, config.EventHistoryClickHouse:
		o := sqlhistory.Options{
			Dialect: sqlhistory.SQLite, DSN: h.EffectivePath(), Prefix: h.EffectiveTablePrefix(), Keep: h.Keep.Duration(),
			MaxEvents: h.MaxEvents, Kinds: kinds, AllowedSamplePercent: h.EffectiveAllowedSamplePercent(), Logger: logger,
			Ingested: h.IngestedPolicy(),
		}
		if h.Backend != config.EventHistorySQLite {
			dsn, err := config.ResolveSecret(h.DSNEnv, h.DSNFile)
			if err != nil {
				return nil, fmt.Errorf("events.history: %w", err)
			}
			o.Dialect, o.DSN, o.MaxEvents = sqlhistory.Postgres, dsn, 0 // server databases: bounded by age only
			switch h.Backend {
			case config.EventHistoryMySQL:
				o.Dialect = sqlhistory.MySQL
			case config.EventHistoryClickHouse:
				o.Dialect = sqlhistory.ClickHouse
			}
		}
		return sqlhistory.Open(o)
	default:
		return nil, nil
	}
}

func (es *eventStores) add(w events.Writer, name string, metrics *telemetry.Metrics, logger *slog.Logger) {
	es.sinks = append(es.sinks, events.NewSink(w, events.Options{
		Name:   name,
		OnDrop: func() { metrics.IncEventSinkDropped(name) },
		OnError: func(err error) {
			metrics.IncEventSinkError(name)
			logger.Warn("event history or output write failed", "sink", name, "error", err)
		},
	}))
}

// busSinks lists the sinks to register on the event bus.
func (es *eventStores) busSinks() []engine.EventSink {
	out := make([]engine.EventSink, 0, len(es.sinks))
	for _, s := range es.sinks {
		out = append(out, s)
	}
	return out
}

// setIngested applies events.history.ingested to the running history, so it changes without a restart.
func (es *eventStores) setIngested(p engine.IngestedPolicy) {
	if h, ok := es.history.(interface{ SetIngestedPolicy(engine.IngestedPolicy) }); ok {
		h.SetIngestedPolicy(p)
	}
}

// setSiteHosts tells the history which hosts are the operator's own.
func (es *eventStores) setSiteHosts(hosts []string) {
	if h, ok := es.history.(interface{ SetSiteHosts([]string) }); ok {
		h.SetSiteHosts(hosts)
	}
}

// historyOr returns the configured history, or fallback (the ring) when events stay in memory.
func (es *eventStores) historyOr(fallback engine.EventHistory) engine.EventHistory {
	if es.history != nil {
		return es.history
	}
	return fallback
}

// startBus starts bus and returns a stop func that stops it, then flushes and closes history and
// outputs, so every queued event is written before the files close.
func (es *eventStores) startBus(ctx context.Context, bus *engine.EventBus, logger *slog.Logger) func() {
	stopBus := bus.Start(ctx)
	return func() {
		stopBus()
		if err := es.close(); err != nil {
			logger.Warn("closing event history or outputs failed", "error", err)
		}
	}
}

// close flushes and closes every sink; call it after the event bus has stopped.
func (es *eventStores) close() error {
	var errs []error
	for _, s := range es.sinks {
		errs = append(errs, s.Close())
	}
	if es.alerts != nil {
		errs = append(errs, es.alerts.Close())
	}
	return errors.Join(errs...)
}
