package policy_test

import (
	"context"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/pkg/engine"
)

func writeTempAnubis(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "botPolicies.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func TestAnubisRulesPrecedenceCELShimsAndEngineIntegration(t *testing.T) {
	p := writeTempAnubis(t, `bots:
  - name: cel-shims
    expression: 'path == "/shim" && userAgent == "UA/1" && remoteAddress == "192.0.2.7" && host == "example.com" && method == "POST" && headers["X-Tag"] == "ok"'
    action: CHALLENGE
    challenge: {difficulty: 5, algorithm: fast}
  - name: cidr-v4-mapped
    remote_addresses: ["198.51.100.0/24"]
    action: CHALLENGE
    challenge: {algorithm: metarefresh}
  - name: weigh-and-continue
    path_regex: "^/combo"
    action: WEIGH
    weight: {adjust: 50}
  - name: challenge-after-weigh
    path_regex: "^/combo"
    action: CHALLENGE
    challenge: {difficulty: 6, algorithm: fast}
`)
	// Native default rule runs before imported Anubis rules (operator override).
	cfg := config.PoliciesConfig{
		AnubisImports: config.StringList{p},
		Profiles: map[string]config.ProfileConfig{
			"default": {Rules: []config.RuleConfig{
				{ID: "native-skip", Paths: config.StringList{"/skip-me"}, Action: "skip_challenge"},
				{ID: "native-override", Paths: config.StringList{"/shim"}, Methods: config.StringList{"GET"}, Action: "allow"},
			}},
		},
	}
	ev, err := policy.New(cfg)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	eng := engine.New(nil, ev)
	if err := eng.Reload(engine.RuntimeSnapshot{
		Enforcement: engine.ModeEnforce,
		Scoring:     engine.ScoringPolicy{MetaRefresh: 20, PoW: 40, Deny: 90, PowMin: 14, PowMax: 22},
	}); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}

	shimMeta := engine.RequestMeta{
		Host: "example.com", Method: "POST", Path: "/shim", UserAgent: "UA/1",
		ClientIP: netip.MustParseAddr("::ffff:192.0.2.7"), Headers: http.Header{"X-Tag": {"ok"}},
	}
	shimPass := shimMeta
	shimPass.PassTier, shimPass.PassDifficulty = engine.ActionPoW, 20
	cases := []struct {
		name       string
		meta       engine.RequestMeta
		wantAction engine.Action
		wantDiff   int
		wantReason string
	}{
		{"native override wins", engine.RequestMeta{Method: "GET", Path: "/shim"}, engine.ActionAllow, 0, "policy:native-override"},
		{"cel shims pow 20", shimMeta, engine.ActionPoW, 20, "policy:anubis:cel-shims"},
		{"pass clears challenge", shimPass, engine.ActionAllow, 0, "pass-token"},
		{"v4-mapped cidr metarefresh", engine.RequestMeta{ClientIP: netip.MustParseAddr("::ffff:198.51.100.9"), Path: "/x"}, engine.ActionMetaRefresh, 0, "policy:anubis:cidr-v4-mapped"},
		{"difficulty clamped to max", engine.RequestMeta{Path: "/combo"}, engine.ActionPoW, 22, "policy:anubis:challenge-after-weigh"},
	}
	for _, tc := range cases {
		dec := eng.Evaluate(context.Background(), tc.meta)
		if dec.Action != tc.wantAction || dec.Difficulty != tc.wantDiff || dec.Reason != tc.wantReason {
			t.Fatalf("%s: got %+v, want action=%s diff=%d reason=%s", tc.name, dec, tc.wantAction, tc.wantDiff, tc.wantReason)
		}
	}
	// Deny-tier score must NOT be downgraded by a CHALLENGE rule.
	if err := eng.Reload(engine.RuntimeSnapshot{
		Enforcement: engine.ModeEnforce,
		Scoring:     engine.ScoringPolicy{MetaRefresh: 20, PoW: 40, Deny: 45, PowMin: 14, PowMax: 22},
	}); err != nil {
		t.Fatalf("eng.Reload deny=45: %v", err)
	}
	if dec := eng.Evaluate(context.Background(), engine.RequestMeta{Path: "/combo"}); dec.Action != engine.ActionDeny || dec.Difficulty != 0 {
		t.Fatalf("deny-tier score downgraded by CHALLENGE: %+v", dec)
	}
}

func TestAnubisHeadersRegexMultiValueAndHost(t *testing.T) {
	p := writeTempAnubis(t, `bots:
  - name: multi-hdr
    headers_regex:
      X-Bad: "^yes$"
    action: DENY
  - name: host-hdr
    headers_regex:
      Host: "^admin\\.example\\.com$"
    action: DENY
`)
	ev, err := policy.New(config.PoliciesConfig{AnubisImports: config.StringList{p}})
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	// Prepending a benign value must NOT bypass headers_regex on a multi-valued header.
	if out := eval(t, ev, engine.EvalSnapshot{Meta: engine.RequestMeta{Headers: http.Header{"X-Bad": {"benign", "yes"}}}}); out.Action != engine.ActionDeny {
		t.Fatalf("multi-value header bypass: got %+v, want deny", out)
	}
	// Host header is matched via RequestMeta.Host (Go net/http strips Host from r.Header).
	if out := eval(t, ev, engine.EvalSnapshot{Meta: engine.RequestMeta{Host: "admin.example.com"}}); out.Action != engine.ActionDeny {
		t.Fatalf("Host header match: got %+v, want deny", out)
	}
	if out := eval(t, ev, engine.EvalSnapshot{Meta: engine.RequestMeta{Host: "public.example.com"}}); out.Action != "" {
		t.Fatalf("non-matching Host: got %+v, want no match", out)
	}
}

func TestAnubisCompileErrorsAndCanonicalIsolation(t *testing.T) {
	// Anubis shim variables must NOT leak into canonical Aegis CEL rules.
	if _, err := policy.New(config.PoliciesConfig{
		Profiles: map[string]config.ProfileConfig{"default": {Rules: []config.RuleConfig{{ID: "leak", CEL: `userAgent == "x"`, Action: "deny"}}}},
	}); err == nil {
		t.Fatal("canonical Aegis CEL accepted Anubis shim var userAgent, want compile error")
	}
	// Bad CEL inside imported botPolicies.yaml fails closed.
	badCEL := writeTempAnubis(t, "bots:\n  - {name: badcel, expression: 'unknownVar == 1', action: DENY}\n")
	if _, err := policy.New(config.PoliciesConfig{AnubisImports: config.StringList{badCEL}}); err == nil {
		t.Fatal("invalid Anubis CEL succeeded, want error")
	}
	// Duplicate rule ID between native default profile and imported Anubis rule fails closed.
	dup := writeTempAnubis(t, "bots:\n  - {name: clash, path_regex: ^/, action: DENY}\n")
	if _, err := policy.New(config.PoliciesConfig{
		AnubisImports: config.StringList{dup},
		Profiles:      map[string]config.ProfileConfig{"default": {Rules: []config.RuleConfig{{ID: "anubis:clash", Action: "allow"}}}},
	}); err == nil {
		t.Fatal("duplicate native/anubis rule ID succeeded, want error")
	}
	// Checked callback receives positive weight sum and direct-challenge flag.
	wPath := writeTempAnubis(t, "bots:\n  - {name: w1, path_regex: ^/a, action: WEIGH, weight: {adjust: 15}}\n  - {name: w2, path_regex: ^/b, action: WEIGH, weight: {adjust: -5}}\n  - {name: c1, path_regex: ^/c, action: CHALLENGE}\n")
	var gotW int
	var gotC bool
	if _, err := policy.NewChecked(config.PoliciesConfig{AnubisImports: config.StringList{wPath}}, func(w int, c bool) error {
		gotW, gotC = w, c
		return nil
	}); err != nil || gotW != 15 || !gotC {
		t.Fatalf("NewChecked = (err=%v, w=%d, c=%v), want (nil, 15, true)", err, gotW, gotC)
	}
}
