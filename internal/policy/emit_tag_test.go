package policy_test

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestEmitTagPropagatesWithoutMutatingSnapshot(t *testing.T) {
	ev, err := policy.New(config.PoliciesConfig{
		Profiles: map[string]config.ProfileConfig{
			"default": {Rules: []config.RuleConfig{
				// Build CEL activation early to verify later emitted tags update it too.
				{ID: "early-cel", CEL: `req.method == "POST"`, Weight: 0},
				{ID: "tag-webmcp", Paths: config.StringList{"/mcp/*"}, CEL: `"X-Webmcp-Agent" in headers && headers["X-Webmcp-Agent"] == "1"`, EmitTag: "custom:webmcp"},
				{ID: "tag-shadow-trial", Paths: config.StringList{"/mcp/*"}, Action: "deny", Mode: "shadow", EmitTag: "custom:should-not-emit"},
				{ID: "match-struct-tag", Tags: config.StringList{"custom:webmcp"}, Weight: 10, EmitTag: "custom:seen-struct"},
				{ID: "match-cel-tag", CEL: `"custom:seen-struct" in tags`, Weight: 5},
			}},
		},
	})
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	origTags := []string{"feed:datacenter"}
	snap := &engine.EvalSnapshot{
		Meta: engine.RequestMeta{
			Method:  http.MethodPost,
			Path:    "/mcp/search",
			Headers: http.Header{"X-Webmcp-Agent": {"1"}},
		},
		Tags: origTags,
	}
	out, err := ev.Evaluate(t.Context(), snap)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !slices.Equal(snap.Tags, []string{"feed:datacenter"}) {
		t.Fatalf("snap.Tags mutated: %v", snap.Tags)
	}
	if !slices.Equal(out.Tags, []string{"custom:webmcp", "custom:seen-struct"}) {
		t.Fatalf("out.Tags = %v, want [custom:webmcp custom:seen-struct]", out.Tags)
	}
	if out.ScoreDelta != 15 {
		t.Fatalf("ScoreDelta = %d, want 15", out.ScoreDelta)
	}
	var auditTags []string
	for _, a := range out.Audit {
		auditTags = append(auditTags, a.Tags...)
	}
	if !slices.Equal(auditTags, []string{"custom:webmcp", "custom:seen-struct"}) {
		t.Fatalf("audit tags = %v, want [custom:webmcp custom:seen-struct]", auditTags)
	}
}

func TestEmitTagZeroWeightFlowsToAlwaysRecordAndPostPolicy(t *testing.T) {
	pol, err := policy.New(config.PoliciesConfig{
		Profiles: map[string]config.ProfileConfig{
			"default": {Rules: []config.RuleConfig{
				{ID: "tag-only", Paths: config.StringList{"/mcp/*"}, EmitTag: "custom:webmcp"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	var postSaw []string
	post := postPolicyTagWatcher{fn: func(snap *engine.EvalSnapshot) {
		postSaw = slices.Clone(snap.Tags)
	}}
	eng := engine.New(nil, pol, post)
	dec := eng.Evaluate(t.Context(), engine.RequestMeta{Method: http.MethodPost, Path: "/mcp/search"})
	if dec.Action != engine.ActionAllow || dec.Score != 0 {
		t.Fatalf("dec = %+v, want allow score 0", dec)
	}
	if !slices.Equal(postSaw, []string{"custom:webmcp"}) {
		t.Fatalf("post-policy saw tags %v, want [custom:webmcp]", postSaw)
	}
	if !engine.AlwaysRecordAllowed(engine.Event{Kind: engine.EventRequestAllowed, Action: dec.Action, Tags: postSaw}) {
		t.Fatal("expected emitted custom tag to trigger AlwaysRecordAllowed")
	}
}

type postPolicyTagWatcher struct {
	fn func(*engine.EvalSnapshot)
}

func (postPolicyTagWatcher) Name() string         { return "watcher" }
func (postPolicyTagWatcher) RunAfterPolicy() bool { return true }
func (w postPolicyTagWatcher) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	w.fn(snap)
	return engine.SignalResult{}, nil
}
