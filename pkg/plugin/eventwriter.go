package plugin

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/doppelops/aegis/pkg/engine"
)

// EventWriter receives Aegis's events in batches, always from the same single goroutine. Aegis queues
// events for it in a bounded queue of its own: when the queue is full, events are dropped and counted
// in aegis_event_sink_dropped_total, never waited for. A failed write is counted in
// aegis_event_sink_errors_total and logged. Close is called once at shutdown, after the last batch.
type EventWriter interface {
	WriteBatch(ctx context.Context, batch []engine.Event) error
	Close() error
}

// EventHolder is an EventWriter that holds events between calls and sends them later in bigger
// pieces. Aegis hands it batches with Hold instead of WriteBatch and calls Tick about once a second,
// so held events can go out on time without new ones. sent reports whether a call really sent
// something. Close must send what is still held, within a bounded time.
type EventHolder interface {
	EventWriter
	Hold(ctx context.Context, batch []engine.Event) (sent bool, err error)
	Tick(ctx context.Context) (sent bool, err error)
}

// NamedEventWriter is one destination for events. Name labels its metrics (sink "plugin-<name>") and
// logs: 1-32 characters of a-z, 0-9, _ and -, unique among all registered writers.
type NamedEventWriter struct {
	Name   string
	Writer EventWriter
}

var writerName = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

// RegisterEventWriters adds a factory of event destinations. It may return none (its feature is off)
// or several; each gets its own queue, so a slow one holds up no other. Factories run once at start-up,
// before the other plugins are built: their Env has no Store.
func RegisterEventWriters(name string, f func(Env) ([]NamedEventWriter, error)) {
	register(name, kindWriters, func(e Env) (any, error) { return f(e) })
}

// BuildEventWriters runs every RegisterEventWriters factory and checks the names. On an error it
// closes the writers already made. aegiscmd calls it once at start-up.
func BuildEventWriters(env Env) ([]NamedEventWriter, error) {
	registry.Lock()
	entries := slices.Clone(registry.entries)
	registry.Unlock()
	var out []NamedEventWriter
	for _, e := range entries {
		if e.kind != kindWriters {
			continue
		}
		v, err := e.make(env)
		if err == nil {
			out, err = addWriters(out, v.([]NamedEventWriter))
		}
		if err != nil {
			return nil, errors.Join(fmt.Errorf("plugin %q: %w", e.name, err), closeWriters(out))
		}
	}
	return out, nil
}

// addWriters appends ws to out once every name in ws checks out; otherwise it closes all of ws and
// leaves out (the caller's to close) as it was.
func addWriters(out, ws []NamedEventWriter) ([]NamedEventWriter, error) {
	for i, w := range ws {
		same := func(o NamedEventWriter) bool { return o.Name == w.Name }
		if !writerName.MatchString(w.Name) || w.Writer == nil || slices.ContainsFunc(out, same) || slices.ContainsFunc(ws[:i], same) {
			return out, errors.Join(fmt.Errorf("event writer name %q is invalid, taken or has no writer", w.Name), closeWriters(ws))
		}
	}
	return append(out, ws...), nil
}

func closeWriters(ws []NamedEventWriter) error {
	var errs []error
	for _, w := range ws {
		if w.Writer != nil {
			errs = append(errs, w.Writer.Close())
		}
	}
	return errors.Join(errs...)
}
