// Package plugin lets a program built on Aegis add its own detectors and challenge checks without a
// copy of Aegis's code. A plugin package registers itself in an init function; the program's main
// imports it for that side effect and runs aegiscmd.Main:
//
//	package main
//
//	import (
//		"os"
//
//		"github.com/doppelops/aegis/cmd/aegis/aegiscmd"
//		_ "example.com/myaegis/probes" // calls plugin.RegisterVerifyCheck in init
//	)
//
//	func main() { os.Exit(aegiscmd.Main(os.Args[1:], aegiscmd.Build{})) }
//
// Aegis builds every registered plugin once at start-up, in registration order. A plugin that also
// implements io.Closer is closed at shutdown. Plugins keep their own settings; the Aegis config file
// does not configure them.
package plugin

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"

	"github.com/doppelops/aegis/pkg/engine"
)

// Env is what Aegis hands a plugin factory.
type Env struct {
	Logger *slog.Logger
	Clock  engine.Clock
	// Store holds Aegis's decisions: bans written here (Automated: true, with an expiry) are enforced,
	// listed and lifted like any other. Write off the request path, from a goroutine of the plugin's own.
	Store engine.StateStore
	// Reputation reads the addresses and networks Aegis noted as bad (config reputation); nil when off.
	Reputation engine.ReputationReader
}

type entry struct {
	name string
	kind kind
	make func(Env) (any, error)
}

type kind int

const (
	kindSignal kind = iota
	kindRecorder
	kindCheck
	kindWriters // built apart, by BuildEventWriters
	kindPanel
	kindEnricher
	kindObserver
	kindBranding
	kindEntity
	kindResponse
)

var registry struct {
	sync.Mutex
	entries []entry
}

func register(name string, k kind, f func(Env) (any, error)) {
	registry.Lock()
	defer registry.Unlock()
	if name == "" || f == nil {
		panic("plugin: Register needs a name and a factory")
	}
	if slices.ContainsFunc(registry.entries, func(e entry) bool { return e.name == name }) {
		panic(fmt.Sprintf("plugin: %q registered twice", name))
	}
	registry.entries = append(registry.entries, entry{name: name, kind: k, make: f})
}

// RegisterSignalProvider adds a detector to the engine. Registered providers score after the built-in
// Behavior and Load providers (so they see the load:backpressure tag) and before Policy. If the provider also implements engine.OutcomeRecorder
// it is wired as one too, so a stateful detector that learns from outcomes is a single value; so is
// one that implements engine.DecisionObserver or engine.ResponseObserver.
func RegisterSignalProvider[T engine.SignalProvider](name string, f func(Env) (T, error)) {
	register(name, kindSignal, func(e Env) (any, error) { return f(e) })
}

// RegisterOutcomeRecorder adds a recorder that sees every request outcome inline, as Behavior does.
// Its RecordTokenBinding can report a replay and its AllowVerify can refuse a /verify submission.
func RegisterOutcomeRecorder[T engine.OutcomeRecorder](name string, f func(Env) (T, error)) {
	register(name, kindRecorder, func(e Env) (any, error) { return f(e) })
}

// RegisterVerifyCheck adds a check run on every accepted challenge answer, after the built-in
// challenge.automation check.
func RegisterVerifyCheck[T engine.VerifyCheck](name string, f func(Env) (T, error)) {
	register(name, kindCheck, func(e Env) (any, error) { return f(e) })
}

// RegisterRequestEnricher adds a hook run immediately after identity extraction to populate derived
// metadata on RequestMeta (such as HeaderFP) before signal providers, policy rules, and challenge
// verification run.
func RegisterRequestEnricher[T engine.RequestEnricher](name string, f func(Env) (T, error)) {
	register(name, kindEnricher, func(e Env) (any, error) { return f(e) })
}

// RegisterDecisionObserver adds a read-only observer invoked once at the end of Engine.Evaluate with
// the request metadata and final Decision.
func RegisterDecisionObserver[T engine.DecisionObserver](name string, f func(Env) (T, error)) {
	register(name, kindObserver, func(e Env) (any, error) { return f(e) })
}

// RegisterResponseObserver adds a hook that sees each origin response the inline proxy forwards,
// before the client does (engine.ResponseObserver; it may also implement engine.TrailerObserver). A
// plugin registered any other way that implements engine.ResponseObserver is wired as one too.
func RegisterResponseObserver[T engine.ResponseObserver](name string, f func(Env) (T, error)) {
	register(name, kindResponse, func(e Env) (any, error) { return f(e) })
}

// RegisterBrandingResolver adds a hook that can adjust or enforce visitor-facing challenge and block
// page branding per route and host.
func RegisterBrandingResolver[T engine.BrandingResolver](name string, f func(Env) (T, error)) {
	register(name, kindBranding, func(e Env) (any, error) { return f(e) })
}

// RegisterEntityResolver adds a hook that names the entity behind a request when an event is built
// (for example a campaign of many addresses), ahead of the built-in visitor-by-address rule. See
// engine.EntityResolver.
func RegisterEntityResolver[T engine.EntityResolver](name string, f func(Env) (T, error)) {
	register(name, kindEntity, func(e Env) (any, error) { return f(e) })
}

// Set is the plugins built for one Aegis process.
type Set struct {
	Providers []engine.SignalProvider
	Recorders []engine.OutcomeRecorder
	Checks    []engine.VerifyCheck
	Enrichers []engine.RequestEnricher
	Observers []engine.DecisionObserver // every built plugin that implements engine.DecisionObserver
	Branding  []engine.BrandingResolver
	Entities  []engine.EntityResolver
	Responses []engine.ResponseObserver // every built plugin that implements engine.ResponseObserver, in build order
	Panels    []Panel                   // every built plugin that implements Panel, in build order (see CollectPanels)
	closers   []io.Closer
}

// Build makes every registered plugin. aegiscmd calls it once at start-up; a program does not need to.
func Build(env Env) (*Set, error) {
	registry.Lock()
	entries := slices.Clone(registry.entries)
	registry.Unlock()
	s := &Set{}
	for _, e := range entries {
		if e.kind == kindWriters {
			continue
		}
		v, err := e.make(env)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("plugin %q: %w", e.name, err), s.Close())
		}
		s.add(e.kind, v)
	}
	return s, nil
}

func (s *Set) add(k kind, v any) {
	switch k {
	case kindSignal:
		s.Providers = append(s.Providers, v.(engine.SignalProvider))
		if r, ok := v.(engine.OutcomeRecorder); ok {
			s.Recorders = append(s.Recorders, r)
		}
	case kindRecorder:
		s.Recorders = append(s.Recorders, v.(engine.OutcomeRecorder))
	case kindCheck:
		s.Checks = append(s.Checks, v.(engine.VerifyCheck))
	case kindEnricher:
		s.Enrichers = append(s.Enrichers, v.(engine.RequestEnricher))
	case kindBranding:
		s.Branding = append(s.Branding, v.(engine.BrandingResolver))
	case kindEntity:
		s.Entities = append(s.Entities, v.(engine.EntityResolver))
	case kindWriters, kindPanel, kindResponse, kindObserver: // writers never come here (Build skips them); the rest are added below
	}
	if o, ok := v.(engine.DecisionObserver); ok {
		s.Observers = append(s.Observers, o)
	}
	if o, ok := v.(engine.ResponseObserver); ok {
		s.Responses = append(s.Responses, o)
	}
	if p, ok := v.(Panel); ok {
		s.Panels = append(s.Panels, p)
	}
	if c, ok := v.(io.Closer); ok {
		s.closers = append(s.closers, c)
	}
}

// Close closes every plugin that implements io.Closer, last built first. A nil Set closes nothing.
func (s *Set) Close() error {
	if s == nil {
		return nil
	}
	var errs []error
	for _, c := range slices.Backward(s.closers) {
		errs = append(errs, c.Close())
	}
	s.closers = nil
	return errors.Join(errs...)
}
