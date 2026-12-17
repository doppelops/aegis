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
	powTags      = []string{"store:pow"}
	allowTags    = []string{"store:allow"}
	autoDenyTags = []string{"store:auto-deny"}
)

// DecisionProvider enforces StateStore decisions; manual decisions run ahead of safelists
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

// uaMatcher is implemented by the stores that hold ScopeUA decisions (MemoryStore and the stores
// that mirror into one).
type uaMatcher interface {
	MatchUserAgent(ua string) (engine.StoredDecision, bool)
}

// Evaluate applies the strongest matching decision: deny short-circuits, pow asks for at least a
// proof of work, allow short-circuits allow. Manual decisions match the IP, prefix, ASN, JA4, header
// fingerprint, country and User-Agent; automated ones only deny an IP or prefix.
func (p *DecisionProvider) Evaluate(ctx context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	if p == nil || p.st == nil || snap == nil {
		return engine.SignalResult{}, nil
	}
	d, err := p.strongest(ctx, &snap.Meta)
	if err != nil || d.Action == "" {
		return engine.SignalResult{}, err
	}
	switch {
	case p.automated:
		return engine.SignalResult{Tags: autoDenyTags, ShortCircuit: engine.ActionDeny, Reason: cmp.Or(d.Reason, "auto-deny")}, nil
	case d.Action == engine.ActionDeny:
		return engine.SignalResult{Tags: denyTags, ShortCircuit: engine.ActionDeny, Reason: cmp.Or(d.Reason, "manual-deny")}, nil
	case d.Action == engine.ActionPoW:
		return engine.SignalResult{Tags: powTags, ShortCircuit: engine.ActionPoW, Reason: cmp.Or(d.Reason, "manual-pow")}, nil
	default:
		return engine.SignalResult{Tags: allowTags, ShortCircuit: engine.ActionAllow, Reason: cmp.Or(d.Reason, "manual-allow")}, nil
	}
}

// strongest returns the strongest decision of this provider's kind that matches m (deny over pow
// over allow), or a zero decision.
func (p *DecisionProvider) strongest(ctx context.Context, m *engine.RequestMeta) (engine.StoredDecision, error) {
	var best engine.StoredDecision
	for _, c := range p.exactKeys(m) {
		if c.key == "" {
			continue
		}
		d, ok, err := p.st.GetDecision(ctx, c.scope, c.key)
		if err != nil {
			return engine.StoredDecision{}, err
		}
		if ok && p.beats(d, best) {
			if best = d; d.Action == engine.ActionDeny {
				return best, nil
			}
		}
	}
	return p.matchUA(m.UserAgent, best), nil
}

// matchUA returns the store's ScopeUA decision for ua when it beats best, else best.
func (p *DecisionProvider) matchUA(ua string, best engine.StoredDecision) engine.StoredDecision {
	um, ok := p.st.(uaMatcher)
	if !ok || p.automated {
		return best
	}
	if d, ok := um.MatchUserAgent(ua); ok && p.beats(d, best) {
		return d
	}
	return best
}

type scopeKey struct {
	scope engine.Scope
	key   string
}

// exactKeys lists the exact-match keys of m this provider looks up; "" means none for that scope.
func (p *DecisionProvider) exactKeys(m *engine.RequestMeta) [6]scopeKey {
	keys := [6]scopeKey{{engine.ScopeIP, ""}, {engine.ScopePrefix, ""}, {engine.ScopeASN, ""}, {engine.ScopeJA4, ""}, {engine.ScopeHeaderFP, ""}, {engine.ScopeCountry, ""}}
	if m.ClientIP.IsValid() {
		keys[0].key = m.ClientIP.Unmap().String()
	}
	if m.Prefix.IsValid() {
		keys[1].key = m.Prefix.Masked().String()
	}
	if !p.automated {
		if m.ASN != 0 {
			keys[2].key = strconv.FormatUint(uint64(m.ASN), 10)
		}
		keys[3].key, keys[4].key, keys[5].key = m.JA4, m.HeaderFP, m.Country
	}
	return keys
}

// beats reports whether d is a decision this provider applies (manual ones of any action, or
// automated denies) and is stronger than best.
func (p *DecisionProvider) beats(d, best engine.StoredDecision) bool {
	return d.Automated == p.automated && (!p.automated || d.Action == engine.ActionDeny) && ActionRank(d.Action) > ActionRank(best.Action)
}
