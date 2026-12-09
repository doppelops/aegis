package store

import (
	"cmp"
	"context"
	"strconv"

	"github.com/doppelops/aegis/pkg/engine"
)

var (
	_ engine.SignalProvider = (*DecisionProvider)(nil)

	denyTags     = []string{"store:deny"}
	autoDenyTags = []string{"store:auto-deny"}
)

// DecisionProvider enforces StateStore Deny decisions; manual decisions run ahead of safelists
// while automated behavioral decisions run after safelists (docs/CONFIG.md §3).
type DecisionProvider struct {
	st        engine.StateStore
	automated bool
}

// NewDecisionProvider wraps st as a high-priority SignalProvider for manual operator bans placed before feeds.
func NewDecisionProvider(st engine.StateStore) *DecisionProvider { return &DecisionProvider{st: st} }

// NewAutomatedDecisionProvider wraps st for runtime automated bans placed after safelist feeds.
func NewAutomatedDecisionProvider(st engine.StateStore) *DecisionProvider {
	return &DecisionProvider{st: st, automated: true}
}

// Name returns the SignalProvider name recorded in decision audit trails.
func (p *DecisionProvider) Name() string {
	if p != nil && p.automated {
		return "store:auto"
	}
	return "store"
}

// Evaluate checks IP, prefix, ASN, and JA4 scopes (IP/prefix only for automated) and short-circuits on matching ActionDeny.
func (p *DecisionProvider) Evaluate(ctx context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	if p == nil || p.st == nil || snap == nil {
		return engine.SignalResult{}, nil
	}
	m := snap.Meta
	checks := [4]struct {
		scope engine.Scope
		key   string
	}{{engine.ScopeIP, ""}, {engine.ScopePrefix, ""}, {engine.ScopeASN, ""}, {engine.ScopeJA4, ""}}
	if m.ClientIP.IsValid() {
		checks[0].key = m.ClientIP.Unmap().String()
	}
	if m.Prefix.IsValid() {
		checks[1].key = m.Prefix.Masked().String()
	}
	if !p.automated {
		if m.ASN != 0 {
			checks[2].key = strconv.FormatUint(uint64(m.ASN), 10)
		}
		checks[3].key = m.JA4
	}
	tags, fallback := denyTags, "manual-deny"
	if p.automated {
		tags, fallback = autoDenyTags, "auto-deny"
	}
	for _, c := range checks {
		if c.key == "" {
			continue
		}
		if d, ok, err := p.st.GetDecision(ctx, c.scope, c.key); err != nil {
			return engine.SignalResult{}, err
		} else if ok && d.Action == engine.ActionDeny && d.Automated == p.automated {
			return engine.SignalResult{Tags: tags, ShortCircuit: engine.ActionDeny, Reason: cmp.Or(d.Reason, fallback)}, nil
		}
	}
	return engine.SignalResult{}, nil
}
