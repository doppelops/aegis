package aegiscmd

import (
	"net/http"
	"slices"

	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/pkg/engine"
	"github.com/doppelops/aegis/pkg/plugin"
)

func newEngine(pol engine.PolicyEvaluator, builtin []engine.SignalProvider, load engine.SignalProvider, plugins *plugin.Set) *engine.Engine {
	eng := engine.New(engine.SystemClock{}, pol, signalProviders(builtin, load, plugins.Providers)...)
	for _, p := range builtin {
		if obs, ok := p.(engine.DecisionObserver); ok {
			eng.AddDecisionObserver(obs)
		}
	}
	eng.AddDecisionObserver(plugins.Observers...)
	ingress.SetEntityResolvers(plugins.Entities)
	return eng
}

type enrichingExtractor struct {
	base      engine.IdentityExtractor
	enrichers []engine.RequestEnricher
}

// withRequestEnrichers returns base alone when no plugin enriches requests.
func withRequestEnrichers(base engine.IdentityExtractor, enrichers []engine.RequestEnricher) engine.IdentityExtractor {
	if len(enrichers) == 0 {
		return base
	}
	return enrichingExtractor{base: base, enrichers: enrichers}
}

func (e enrichingExtractor) Extract(r *http.Request) (engine.RequestMeta, error) {
	meta, err := e.base.Extract(r)
	if err != nil {
		return meta, err
	}
	for _, en := range e.enrichers {
		en.Enrich(&meta)
	}
	return meta, nil
}

// recorders fans one outcome out to the built-in recorder and every plugin recorder. Each one sees
// every call (none is skipped because an earlier one already decided), so their counters stay right.
type recorders []engine.OutcomeRecorder

// signalProviders is the scoring order: the built-in providers, then Load, then the plugins, so a
// plugin sees the load:backpressure tag (pkg/plugin).
func signalProviders(builtin []engine.SignalProvider, load engine.SignalProvider, plugins []engine.SignalProvider) []engine.SignalProvider {
	return append(append(slices.Clip(builtin), load), plugins...)
}

// withPluginRecorders returns base alone when no plugin records outcomes.
func withPluginRecorders(base engine.OutcomeRecorder, extra []engine.OutcomeRecorder) engine.OutcomeRecorder {
	if len(extra) == 0 {
		return base
	}
	return append(recorders{base}, extra...)
}

func (rs recorders) RecordStatus(meta engine.RequestMeta, status int) {
	for _, r := range rs {
		r.RecordStatus(meta, status)
	}
}

func (rs recorders) RecordEvent(ev engine.Event) {
	for _, r := range rs {
		r.RecordEvent(ev)
	}
}

// RecordTokenBinding reports a replay if any recorder does.
func (rs recorders) RecordTokenBinding(meta engine.RequestMeta, tokenID string, bindingFP uint64) bool {
	replayed := false
	for _, r := range rs {
		replayed = r.RecordTokenBinding(meta, tokenID, bindingFP) || replayed
	}
	return replayed
}

// AllowVerify allows a /verify submission only if every recorder does.
func (rs recorders) AllowVerify(meta engine.RequestMeta) bool {
	allow := true
	for _, r := range rs {
		allow = r.AllowVerify(meta) && allow
	}
	return allow
}
