package aegiscmd

import (
	"github.com/doppelops/aegis/pkg/engine"
)

// recorders fans one outcome out to the built-in recorder and every plugin recorder. Each one sees
// every call (none is skipped because an earlier one already decided), so their counters stay right.
type recorders []engine.OutcomeRecorder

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
