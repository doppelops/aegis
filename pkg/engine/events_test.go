package engine_test

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/doppelops/aegis/pkg/engine"
)

// recSink records delivered events; when gate is non-nil each Handle blocks until it closes.
type recSink struct {
	mu   sync.Mutex
	got  []engine.Event
	gate chan struct{}
	err  error
}

func (s *recSink) Name() string { return "rec" }

func (s *recSink) Handle(ctx context.Context, ev engine.Event) error {
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, ev)
	return s.err
}

func (s *recSink) kinds() []engine.EventKind {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]engine.EventKind, len(s.got))
	for i, ev := range s.got {
		out[i] = ev.Kind
	}
	return out
}

func TestEventBusFansOutToAllSinksDespiteErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failing := &recSink{err: errors.New("sink down")}
		ok := &recSink{}
		bus := engine.NewEventBus(4, nil, failing, ok)
		stop := bus.Start(t.Context())
		for _, k := range []engine.EventKind{engine.EventRequestAllowed, engine.EventRequestDenied} {
			if !bus.Publish(engine.Event{Kind: k}) {
				t.Fatalf("Publish(%s) = false", k)
			}
		}
		synctest.Wait()
		for _, s := range []*recSink{failing, ok} {
			if got := s.kinds(); len(got) != 2 || got[0] != engine.EventRequestAllowed || got[1] != engine.EventRequestDenied {
				t.Fatalf("sink got %v, want [request.allowed request.denied]", got)
			}
		}
		stop()
	})
}

func TestEventBusDropsNewestWhenSaturated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var drops atomic.Int32
		sink := &recSink{gate: make(chan struct{})}
		bus := engine.NewEventBus(2, func() { drops.Add(1) }, sink)
		stop := bus.Start(t.Context())

		bus.Publish(engine.Event{Reason: "in-flight"})
		synctest.Wait() // worker is now parked inside the gated sink
		for i, want := range []bool{true, true, false, false} {
			if got := bus.Publish(engine.Event{Reason: "queued"}); got != want {
				t.Fatalf("Publish #%d = %v, want %v", i, got, want)
			}
		}
		if drops.Load() != 2 {
			t.Fatalf("drops = %d, want 2", drops.Load())
		}
		close(sink.gate)
		stop() // Stop drains already-queued events before returning
		if n := len(sink.kinds()); n != 3 {
			t.Fatalf("delivered = %d, want 3", n)
		}
		if bus.Publish(engine.Event{}) || drops.Load() != 3 {
			t.Fatalf("Publish after Stop must be rejected and counted as a drop (drops=%d)", drops.Load())
		}
	})
}

func TestEventBusConcurrentPublishAndStopNeverPanics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var drops atomic.Int32
		sink := &recSink{}
		bus := engine.NewEventBus(8, func() { drops.Add(1) }, sink)
		bus.Start(t.Context())
		var accepted atomic.Int32
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				for range 64 {
					if bus.Publish(engine.Event{Kind: engine.EventRequestAllowed}) {
						accepted.Add(1)
					}
				}
			})
		}
		wg.Go(bus.Stop)
		wg.Go(bus.Stop) // Stop is idempotent
		wg.Wait()
		if total := accepted.Load() + drops.Load(); total != 16*64 {
			t.Fatalf("accepted+dropped = %d, want %d", total, 16*64)
		}
		if delivered := len(sink.kinds()); delivered > int(accepted.Load()) {
			t.Fatalf("delivered %d > accepted %d", delivered, accepted.Load())
		}
	})
}

func TestEventBusContextCancelStopsWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &recSink{gate: make(chan struct{})}
		bus := engine.NewEventBus(0, nil, sink)
		ctx, cancel := context.WithCancel(t.Context())
		stop := bus.Start(ctx)
		if bus.Start(ctx) == nil {
			t.Fatal("second Start must still return a stop func")
		}
		bus.Publish(engine.Event{})
		synctest.Wait()
		cancel() // sink observes ctx.Done and the worker exits without waiting on the gate
		stop()
	})
}

func TestEventBusRejectsPublishAfterContextCancelExitsWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var drops atomic.Int32
		bus := engine.NewEventBus(4, func() { drops.Add(1) }, &recSink{})
		ctx, cancel := context.WithCancel(t.Context())
		stop := bus.Start(ctx)
		cancel()
		synctest.Wait() // worker has exited via ctx.Done
		if bus.Publish(engine.Event{}) {
			t.Fatal("Publish after worker exit = true, want false")
		}
		if drops.Load() != 1 {
			t.Fatalf("drops = %d, want 1", drops.Load())
		}
		stop()
	})
}

func TestEventBusIgnoresNilSinksAndOwnsSinkSlice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ok := &recSink{}
		sinks := []engine.EventSink{nil, ok}
		bus := engine.NewEventBus(4, nil, sinks...)
		sinks[1] = nil // caller mutation after construction must not affect the bus
		stop := bus.Start(t.Context())
		bus.Publish(engine.Event{Kind: engine.EventRequestAllowed})
		stop()
		if got := ok.kinds(); len(got) != 1 {
			t.Fatalf("real sink got %v, want one event", got)
		}
	})
}

func TestNilEventBusIsNoop(t *testing.T) {
	var bus *engine.EventBus
	if bus.Publish(engine.Event{}) {
		t.Fatal("nil bus Publish = true")
	}
	bus.Start(t.Context())()
	bus.Stop()
}

func TestEventBusDropsRequestDetailsUnlessAsked(t *testing.T) {
	sent := engine.Event{Kind: engine.EventRequestAllowed, Method: "GET", Path: "/hello", UserAgent: "curl/8.5", Referer: "https://example.net/a",
		StatusCode: 200, LatencyMs: 5, ResponseBytes: 9, ContentType: "text/html",
		HTTPProto: "HTTP/2.0", MCPMethod: "tools/call", MCPTool: "search_deals", AcceptLanguage: "en-US", SecFetchSite: "cross-site", SecFetchMode: "cors",
		RequestBytes: 42, TLSSNI: "app.example.com",
		// How the request was judged and routed carries nothing about the visitor, so it is always kept.
		Profile: "shop", Protocol: "mcp", Verified: true, VerifiedCaller: "web_bot_auth:acme", Tags: []string{"feed:datacenter", "web_bot_auth:verified"}, PassTier: engine.ActionPoW}
	// What an event keeps when request details are not recorded: only the always-safe fields.
	bare := engine.Event{Kind: engine.EventRequestAllowed, Profile: sent.Profile, Protocol: sent.Protocol, Verified: true, VerifiedCaller: sent.VerifiedCaller, Tags: sent.Tags, PassTier: sent.PassTier}
	for _, keep := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			sink := &recSink{}
			bus := engine.NewEventBus(4, nil, sink).RecordRequests(keep)
			stop := bus.Start(t.Context())
			bus.Publish(sent)
			synctest.Wait()
			stop()
			sink.mu.Lock()
			defer sink.mu.Unlock()
			want := bare
			if keep {
				want = sent
			}
			if len(sink.got) != 1 || !reflect.DeepEqual(sink.got[0], want) {
				t.Errorf("keep=%v: got %+v, want one event %+v (request and response details kept only when asked)", keep, sink.got, want)
			}
		})
	}
}

func TestEventBusRecordRequestsSwitchesLive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &recSink{}
		bus := engine.NewEventBus(4, nil, sink)
		stop := bus.Start(t.Context())
		bus.Publish(engine.Event{Kind: engine.EventRequestAllowed, Path: "/a"})
		bus.RecordRequests(true)
		bus.Publish(engine.Event{Kind: engine.EventRequestAllowed, Path: "/b"})
		bus.RecordRequests(false)
		bus.Publish(engine.Event{Kind: engine.EventRequestAllowed, Path: "/c"})
		synctest.Wait()
		stop()
		sink.mu.Lock()
		defer sink.mu.Unlock()
		var got []string
		for _, ev := range sink.got {
			got = append(got, ev.Path)
		}
		if len(got) != 3 || got[0] != "" || got[1] != "/b" || got[2] != "" {
			t.Fatalf("paths = %q, want [\"\" \"/b\" \"\"]", got)
		}
	})
}

func TestAlwaysRecordAllowed(t *testing.T) {
	cases := []struct {
		name string
		ev   engine.Event
		want bool
	}{
		{"plain web", engine.Event{Kind: engine.EventRequestAllowed, Protocol: "web", Action: engine.ActionAllow, Mode: engine.ModeEnforce}, false},
		{"safelisted crawler", engine.Event{Kind: engine.EventRequestAllowed, Protocol: "web", Tags: []string{"feed:safelist", "crawler_verified:googlebot"}}, false},
		{"datacenter zero score", engine.Event{Kind: engine.EventRequestAllowed, Protocol: "web", Tags: []string{"feed:datacenter"}}, false},
		{"mcp protocol", engine.Event{Kind: engine.EventRequestAllowed, Protocol: "mcp"}, true},
		{"a2a protocol", engine.Event{Kind: engine.EventRequestAllowed, Protocol: "a2a"}, true},
		{"agent protocol", engine.Event{Kind: engine.EventRequestAllowed, Protocol: "agent"}, true},
		{"mcp tool on web route", engine.Event{Kind: engine.EventRequestAllowed, Protocol: "web", MCPMethod: "tools/call", MCPTool: "search"}, true},
		{"shadow mode", engine.Event{Kind: engine.EventRequestAllowed, Mode: engine.ModeShadow}, true},
		{"non-allow trial action", engine.Event{Kind: engine.EventRequestAllowed, Action: engine.ActionPoW}, true},
		{"positive risk score", engine.Event{Kind: engine.EventRequestAllowed, Score: 15}, true},
		{"web bot auth tag", engine.Event{Kind: engine.EventRequestAllowed, Tags: []string{"web_bot_auth:verified"}}, true},
		{"crawler throttle observe", engine.Event{Kind: engine.EventRequestAllowed, Tags: []string{"crawler_verified:applebot", "crawler_throttle:search"}}, true},
		{"robots observe", engine.Event{Kind: engine.EventRequestAllowed, Tags: []string{"robots:disallowed"}}, true},
		{"behavior tag", engine.Event{Kind: engine.EventRequestAllowed, Tags: []string{"behavior:mcp_burst"}}, true},
		{"plugin custom tag", engine.Event{Kind: engine.EventRequestAllowed, Tags: []string{"cohort:network"}}, true},
	}
	for _, tc := range cases {
		if got := engine.AlwaysRecordAllowed(tc.ev); got != tc.want {
			t.Errorf("%s: AlwaysRecordAllowed = %v, want %v", tc.name, got, tc.want)
		}
	}
}
