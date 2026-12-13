package challenge

import (
	"encoding/json"
	"net/http"
	"slices"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	maxInteractionBytes = 256
	interactionNonceLen = 8 // the page echoes this much of the nonce
)

// interactionReport is what the built-in page sends in the "interaction" form field: how many events
// were faked by script, and yes/no flags the page worked out itself. Never coordinates, keys or text.
type interactionReport struct {
	Nonce     string   `json:"n"` // the challenge nonce's first interactionNonceLen characters
	Untrusted int      `json:"u"` // events with isTrusted === false (dispatched by a script)
	Flags     []string `json:"f"` // lin (robotic straight path), met (metronome timing), early (input in the first 50 ms)
}

// interactionFlags maps a page flag to its tag and weight. Unknown flags are ignored.
var interactionFlags = map[string]struct {
	tag    string
	weight int
}{
	"lin":   {"robotic_path", weakSignal},
	"met":   {"metronome_timing", weakSignal},
	"early": {"instant_input", weakSignal / 2},
}

// scoreInteraction scores an "interaction" field for the challenge with this nonce. Only positive
// evidence of faked input scores: a missing field, or a visitor who touched nothing, scores 0.
func scoreInteraction(raw, nonce string) (score int, tags []string) {
	if raw == "" {
		return 0, nil
	}
	var rep interactionReport
	if len(raw) > maxInteractionBytes || json.Unmarshal([]byte(raw), &rep) != nil {
		return weakSignal, []string{"malformed_interaction"}
	}
	// The built-in page always echoes this challenge's nonce, so a mismatch is a report copied from
	// another challenge: enough on its own at the default threshold.
	if rep.Nonce != nonce[:min(len(nonce), interactionNonceLen)] {
		score, tags = 2*weakSignal, append(tags, "nonce_mismatch")
	}
	if rep.Untrusted > 0 {
		score, tags = score+strongSignal, append(tags, "untrusted_events")
	}
	seen := map[string]bool{}
	for _, f := range rep.Flags {
		if w, ok := interactionFlags[f]; ok && !seen[f] {
			seen[f] = true
			score, tags = score+w.weight, append(tags, w.tag)
		}
	}
	slices.Sort(tags) // the order the page listed flags in is not a signal
	return score, tags
}

// interactionCheck is the built-in engine.VerifyCheck for challenge.interaction. It observes, or sends
// the visitor to the press-and-hold step (step_up); it never refuses on client-side evidence alone.
type interactionCheck struct {
	cfg     func() config.InteractionCheckConfig
	metrics *telemetry.Metrics
}

func (interactionCheck) Name() string { return "interaction" }

func (a interactionCheck) Check(r *http.Request, _ engine.RequestMeta, sub engine.VerifySubmission) engine.VerifyCheckResult {
	cfg := a.cfg()
	if sub.Kind != engine.ActionPoW || cfg.Mode == "off" {
		return engine.VerifyCheckResult{}
	}
	score, tags := scoreInteraction(r.Form.Get("interaction"), sub.Nonce)
	if score < cfg.Threshold {
		return engine.VerifyCheckResult{Score: score}
	}
	a.metrics.ObserveInteraction(cfg.Mode)
	return engine.VerifyCheckResult{Score: score, Tags: tags, StepUp: cfg.Mode == "step_up"}
}
