// Package events delivers bus events to slow destinations (the history file, JSON-lines outputs)
// without ever blocking the event bus (ADR-0001, ADR-0011).
package events

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// Writer stores or forwards a batch of events. Calls come from one goroutine at a time.
type Writer interface {
	WriteBatch(ctx context.Context, batch []engine.Event) error
	Close() error
}

// HoldingWriter is a Writer that holds events between calls and sends them later in bigger pieces.
// The Sink hands it batches with Hold instead of WriteBatch and calls Tick every FlushInterval, so held
// events go out on time without new ones. sent reports whether a call really sent something. Close
// must send what is still held, within a bounded time: the Sink calls it last, at shutdown.
type HoldingWriter interface {
	Writer
	Hold(ctx context.Context, batch []engine.Event) (sent bool, err error)
	Tick(ctx context.Context) (sent bool, err error)
}

// Options tunes a Sink. Zero values use the defaults.
type Options struct {
	Name          string        // sink name for metrics and logs
	QueueSize     int           // events waiting to be written (default 4096)
	MaxBatch      int           // most events per write (default 512)
	FlushInterval time.Duration // longest wait before a partial batch is written (default 1s)
	OnDrop        func()        // called once per event dropped because the queue was full or closed
	OnError       func(error)   // called once per failed write
}

// Sink is an engine.EventSink that queues events and writes them in batches on its own goroutine.
type Sink struct {
	name    string
	ch      chan engine.Event // never closed, so a Handle racing Close cannot panic
	w       Writer
	opts    Options
	stop    chan struct{}
	done    chan struct{}
	stopped atomic.Bool
	once    sync.Once
	err     error
}

var _ engine.EventSink = (*Sink)(nil)

// NewSink starts a Sink writing to w. Call Close to flush and stop it.
func NewSink(w Writer, o Options) *Sink {
	if o.QueueSize <= 0 {
		o.QueueSize = 4096
	}
	if o.MaxBatch <= 0 {
		o.MaxBatch = 512
	}
	if o.FlushInterval <= 0 {
		o.FlushInterval = time.Second
	}
	if o.OnDrop == nil {
		o.OnDrop = func() {}
	}
	if o.OnError == nil {
		o.OnError = func(error) {}
	}
	s := &Sink{name: o.Name, ch: make(chan engine.Event, o.QueueSize), w: w, opts: o, stop: make(chan struct{}), done: make(chan struct{})}
	go s.run()
	return s
}

// Name implements engine.EventSink.
func (s *Sink) Name() string { return s.name }

// Handle queues ev without blocking; a full or closed queue drops it.
func (s *Sink) Handle(_ context.Context, ev engine.Event) error {
	if !s.stopped.Load() {
		select {
		case s.ch <- ev:
			return nil
		default:
		}
	}
	s.opts.OnDrop()
	return nil
}

// Close writes everything already queued, stops the writer goroutine and closes the Writer.
func (s *Sink) Close() error {
	s.once.Do(func() {
		s.stopped.Store(true)
		close(s.stop)
		<-s.done
		s.err = s.w.Close()
	})
	return s.err
}

func (s *Sink) run() {
	defer close(s.done)
	ticker := time.NewTicker(s.opts.FlushInterval)
	defer ticker.Stop()
	batch := make([]engine.Event, 0, s.opts.MaxBatch)
	for {
		select {
		case ev := <-s.ch:
			batch = s.add(batch, ev)
		case <-ticker.C:
			batch = s.flush(batch)
			if hw, ok := s.w.(HoldingWriter); ok {
				if _, err := hw.Tick(context.Background()); err != nil {
					s.opts.OnError(err)
				}
			}
		case <-s.stop:
			s.drain(batch)
			return
		}
	}
}

// drain writes whatever is still queued after Close.
func (s *Sink) drain(batch []engine.Event) {
	for {
		select {
		case ev := <-s.ch:
			batch = s.add(batch, ev)
		default:
			s.flush(batch)
			return
		}
	}
}

func (s *Sink) add(batch []engine.Event, ev engine.Event) []engine.Event {
	if batch = append(batch, ev); len(batch) >= s.opts.MaxBatch {
		return s.flush(batch)
	}
	return batch
}

func (s *Sink) flush(batch []engine.Event) []engine.Event {
	if len(batch) == 0 {
		return batch
	}
	var err error
	if hw, ok := s.w.(HoldingWriter); ok {
		_, err = hw.Hold(context.Background(), batch)
	} else {
		err = s.w.WriteBatch(context.Background(), batch)
	}
	if err != nil {
		s.opts.OnError(err)
	}
	return batch[:0]
}
