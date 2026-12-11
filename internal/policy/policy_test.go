package policy_test

import (
	"bytes"
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/pkg/engine"
)

func profiles(rules ...config.RuleConfig) config.PoliciesConfig {
	return config.PoliciesConfig{Profiles: map[string]config.ProfileConfig{"p": {Rules: rules}}}
}

func mustNew(t *testing.T, cfg config.PoliciesConfig) *policy.Evaluator {
	t.Helper()
	ev, err := policy.New(cfg)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	return ev
}

func eval(t *testing.T, ev *policy.Evaluator, snap engine.EvalSnapshot) engine.PolicyOutcome {
	t.Helper()
	out, err := ev.Evaluate(context.Background(), &snap)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	return out
}

func baseMeta() engine.RequestMeta {
	return engine.RequestMeta{
		Profile: "p", Host: "example.com", Method: "GET", Path: "/api/v1/users", UserAgent: "curl/8.5.0",
		JA4: "t13d1516h2_8daaf6152771_02713d6af862", ClientIP: netip.MustParseAddr("192.0.2.7"),
		Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASN: 64500, Country: "NL",
		Headers: http.Header{"Cf-Worker": {"evil.example"}, "Accept": {"text/html", "*/*"}},
	}
}

func TestStructuredMatchers(t *testing.T) {
	tests := []struct {
		name string
		rule config.RuleConfig
		tags []string
		want bool
	}{
		{"subtree glob matches nested path", config.RuleConfig{Paths: config.StringList{"/api/*"}}, nil, true},
		{"subtree glob matches its root", config.RuleConfig{Paths: config.StringList{"/api/v1/users/*"}}, nil, true},
		{"subtree glob rejects sibling prefix", config.RuleConfig{Paths: config.StringList{"/ap/*"}}, nil, false},
		{"segment glob matches one segment", config.RuleConfig{Paths: config.StringList{"/api/*/users"}}, nil, true},
		{"paths are OR-ed", config.RuleConfig{Paths: config.StringList{"/nope", "/api/v1/users"}}, nil, true},
		{"methods are case-insensitive and OR-ed", config.RuleConfig{Methods: config.StringList{"post", "get"}}, nil, true},
		{"method mismatch", config.RuleConfig{Methods: config.StringList{"POST"}}, nil, false},
		{"asn OR-ed", config.RuleConfig{ASN: config.Uint32List{1, 64500}}, nil, true},
		{"asn mismatch", config.RuleConfig{ASN: config.Uint32List{13335}}, nil, false},
		{"all tags AND-ed", config.RuleConfig{Tags: config.StringList{"feed:datacenter", "!feed:blocklist"}}, []string{"feed:datacenter"}, true},
		{"missing required tag", config.RuleConfig{Tags: config.StringList{"feed:datacenter", "feed:other"}}, []string{"feed:datacenter"}, false},
		{"negated tag present", config.RuleConfig{Tags: config.StringList{"!feed:datacenter"}}, []string{"feed:datacenter"}, false},
		{"fields are AND-ed", config.RuleConfig{Paths: config.StringList{"/api/*"}, Methods: config.StringList{"DELETE"}}, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.rule.ID, tc.rule.Action = "r", "deny"
			out := eval(t, mustNew(t, profiles(tc.rule)), engine.EvalSnapshot{Meta: baseMeta(), Tags: tc.tags})
			if got := out.Action == engine.ActionDeny; got != tc.want {
				t.Fatalf("matched = %v, want %v (outcome %+v)", got, tc.want, out)
			}
		})
	}
}

func TestCELSurfaceAndHelpers(t *testing.T) {
	exprs := []string{
		`req.ip == "192.0.2.7" && req.prefix == "192.0.2.0/24" && req.asn == 64500u && req.country == "NL"`,
		`req.ja4.startsWith("t13d") && req.host == "example.com" && req.method == "GET" && req.path == "/api/v1/users"`,
		`"Cf-Worker" in headers && headers["Accept"] == "text/html, */*" && "feed:datacenter" in tags && score == 15`,
		`in_cidr(req.ip, "192.0.2.0/24") && in_cidr("::ffff:192.0.2.7", "192.0.2.0/24") && !in_cidr(req.ip, "2001:db8::/32") && !in_cidr("", "192.0.2.0/24")`,
		`in_cidr(req.ip, "::ffff:192.0.2.0/120") && !in_cidr(req.ip, "::ffff:198.51.100.0/120") && in_cidr("::ffff:192.0.2.7", "::ffff:192.0.2.0/120")`,
		`path_match(req.path, "/api/*") && path_match(req.path, "/api/*/users") && !path_match(req.path, "/admin/*")`,
		`regex(req.ua, "^curl/[0-9.]+$") && regex(req.ua, req.method == "GET" ? "^curl/" : "^nope")`,
		`req.ua.lowerAscii().contains("curl/") && req.host.upperAscii() == "EXAMPLE.COM" && headers["Accept"].lowerAscii().startsWith("text/")`,
	}
	for _, expr := range exprs {
		ev := mustNew(t, profiles(config.RuleConfig{ID: "r", CEL: expr, Action: "deny"}))
		out := eval(t, ev, engine.EvalSnapshot{Meta: baseMeta(), Tags: []string{"feed:datacenter"}, Score: 15})
		if out.Action != engine.ActionDeny || len(out.Audit) != 1 || out.Audit[0].Reason == engine.ReasonPolicyError {
			t.Errorf("expr %q outcome = %+v, want deny", expr, out)
		}
	}

	// req.ip is canonical even when a caller passes an IPv4-mapped address.
	meta := baseMeta()
	meta.ClientIP = netip.MustParseAddr("::ffff:192.0.2.7")
	ev := mustNew(t, profiles(config.RuleConfig{ID: "r", CEL: `req.ip == "192.0.2.7" && in_cidr(req.ip, "192.0.2.0/24")`, Action: "deny"}))
	if out := eval(t, ev, engine.EvalSnapshot{Meta: meta}); out.Action != engine.ActionDeny {
		t.Errorf("mapped client IP outcome = %+v, want deny", out)
	}
}

func TestRuleOrderingWeightsSkipAndMode(t *testing.T) {
	cfg := config.PoliciesConfig{Profiles: map[string]config.ProfileConfig{
		"p": {Enforcement: "enforce", Rules: []config.RuleConfig{
			{ID: "w1", Tags: config.StringList{"feed:datacenter"}, Weight: 20},
			{ID: "skip", Paths: config.StringList{"/api/*"}, Action: "skip_challenge"},
			{ID: "w2", CEL: "score >= 35", Weight: 10, Mode: "shadow"},
			{ID: "never", CEL: "score < 35", Weight: 100},
			{ID: "stop", CEL: "score == 45", Action: "deny"},
			{ID: "after-terminal", Action: "allow"},
		}},
	}}
	ev := mustNew(t, cfg)
	out := eval(t, ev, engine.EvalSnapshot{Meta: baseMeta(), Tags: []string{"feed:datacenter"}, Score: 15})
	if out.ScoreDelta != 30 || !out.SkipChallenge {
		t.Fatalf("outcome = %+v, want delta 30 and skip", out)
	}
	if out.Action != engine.ActionDeny || out.Reason != "policy:stop" || len(out.Audit) != 4 {
		t.Fatalf("outcome = %+v, want terminal deny from rule stop with 4 audit entries", out)
	}
	// Config validation rejects w2's mode; the evaluator must still never let it downgrade a terminal deny.
	if out.Mode != engine.ModeEnforce {
		t.Fatalf("mode = %q, want terminal rule to inherit profile enforce over earlier shadow weight rule", out.Mode)
	}

	// Profile enforcement applies when no matched rule overrides it.
	if out := eval(t, ev, engine.EvalSnapshot{Meta: engine.RequestMeta{Profile: "p", Path: "/"}}); out.Mode != engine.ModeEnforce || out.Action != engine.ActionAllow {
		t.Fatalf("outcome = %+v, want enforce-mode allow from after-terminal", out)
	}
}

func TestModePrecedence(t *testing.T) {
	// Rule "w" carries a mode that config validation rejects; the evaluator ignores it regardless.
	ev := mustNew(t, config.PoliciesConfig{Profiles: map[string]config.ProfileConfig{"p": {Enforcement: "enforce", Rules: []config.RuleConfig{
		{ID: "w", Weight: 100, Mode: "shadow"},
		{ID: "explicit", Tags: config.StringList{"t"}, Action: "deny", Mode: "shadow"},
		{ID: "inherit", Tags: config.StringList{"u"}, Action: "deny"},
	}}}})
	tests := []struct {
		name, tag, wantReason string
		want                  engine.Mode
		wantTrial             string
	}{
		{"score-based deny keeps profile mode despite shadow weight rule", "", "", engine.ModeEnforce, ""},
		{"terminal rule on trial is noted without changing the mode", "t", "", engine.ModeEnforce, "policy:explicit"},
		{"terminal rule without mode inherits profile, not earlier rule", "u", "policy:inherit", engine.ModeEnforce, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := eval(t, ev, engine.EvalSnapshot{Meta: engine.RequestMeta{Profile: "p"}, Tags: []string{tc.tag}})
			if out.Mode != tc.want || out.RuleMode || out.TrialReason != tc.wantTrial || out.Reason != tc.wantReason || out.ScoreDelta != 100 {
				t.Fatalf("outcome = %+v, want mode %q, reason %q, delta 100", out, tc.want, tc.wantReason)
			}
		})
	}
}

func TestCELRuntimeErrorFailsOpenAndContinues(t *testing.T) {
	ev := mustNew(t, profiles(
		config.RuleConfig{ID: "missing-key", CEL: `headers["X-Missing"] == "1"`, Action: "deny"},
		config.RuleConfig{ID: "bad-dynamic-regex", CEL: `regex(req.ua, headers["Cf-Worker"] + "(")`, Action: "deny"},
		config.RuleConfig{ID: "next", Weight: 5},
	))
	out := eval(t, ev, engine.EvalSnapshot{Meta: baseMeta()})
	if out.Action != "" || out.ScoreDelta != 5 || len(out.Audit) != 3 {
		t.Fatalf("outcome = %+v, want fail-open with later weight applied", out)
	}
	for i, id := range []string{"missing-key", "bad-dynamic-regex"} {
		if a := out.Audit[i]; a.Reason != engine.ReasonPolicyError || a.RuleID != id || a.Provider != "policy" || a.Err == "" {
			t.Fatalf("audit[%d] = %+v, want policy-error for %s", i, a, id)
		}
	}
}

func TestDefaultProfile(t *testing.T) {
	acme := engine.EvalSnapshot{Meta: engine.RequestMeta{Path: "/.well-known/acme-challenge/tok"}}
	if out := eval(t, mustNew(t, config.PoliciesConfig{}), acme); out.Action != engine.ActionAllow {
		t.Fatalf("built-in default ACME outcome = %+v, want allow", out)
	}
	if out := eval(t, mustNew(t, config.PoliciesConfig{}), engine.EvalSnapshot{Meta: engine.RequestMeta{Path: "/"}}); out.Action != "" || out.ScoreDelta != 0 {
		t.Fatalf("built-in default clean outcome = %+v, want zero friction", out)
	}
	custom := config.PoliciesConfig{Profiles: map[string]config.ProfileConfig{"default": {Rules: []config.RuleConfig{{ID: "w", Weight: 7}}}}}
	if out := eval(t, mustNew(t, custom), acme); out.Action != "" || out.ScoreDelta != 7 {
		t.Fatalf("custom default outcome = %+v, want built-in replaced", out)
	}
	if _, err := mustNew(t, custom).Evaluate(context.Background(), &engine.EvalSnapshot{Meta: engine.RequestMeta{Profile: "ghost"}}); err == nil {
		t.Fatal("unknown profile: want error")
	}
}

func TestCompileErrorsAndAtomicReload(t *testing.T) {
	bad := []config.RuleConfig{
		{ID: "unknown-var", CEL: `req.pth == "/"`},
		{ID: "non-bool", CEL: `score + 1`},
		{ID: "syntax", CEL: `req.path ==`},
		{ID: "bad-regex", CEL: `regex(req.ua, "(")`},
		{ID: "bad-cidr", CEL: `in_cidr(req.ip, "10.0.0.0/33")`},
		{ID: "short-mapped-cidr", CEL: `in_cidr(req.ip, "::ffff:0.0.0.0/90")`},
		{ID: "bad-glob-cel", CEL: `path_match(req.path, "[")`},
		{ID: "bad-glob", Paths: config.StringList{"/a/[/x"}},
	}
	ev := mustNew(t, profiles(config.RuleConfig{ID: "keep", Action: "deny"}))
	for _, rc := range bad {
		if _, err := policy.New(profiles(rc)); err == nil || !strings.Contains(err.Error(), rc.ID) {
			t.Errorf("New(%s) err = %v, want error naming the rule", rc.ID, err)
		}
		if _, err := ev.PrepareReload(profiles(rc)); err == nil {
			t.Errorf("PrepareReload(%s) succeeded, want rejection", rc.ID)
		}
	}
	snap := engine.EvalSnapshot{Meta: baseMeta()}
	if out := eval(t, ev, snap); out.Action != engine.ActionDeny {
		t.Fatalf("rejected reloads disturbed active rules: %+v", out)
	}
	commit, err := ev.PrepareReload(profiles(config.RuleConfig{ID: "new", Action: "allow"}))
	if err != nil {
		t.Fatalf("PrepareReload: %v", err)
	}
	if out := eval(t, ev, snap); out.Action != engine.ActionDeny {
		t.Fatalf("PrepareReload mutated active state before commit: %+v", out)
	}
	commit()
	if out := eval(t, ev, snap); out.Action != engine.ActionAllow || ev.Name() != "policy" {
		t.Fatalf("after commit outcome = %+v, want allow", out)
	}
}

func BenchmarkEvaluate(b *testing.B) {
	ev, err := policy.New(profiles(
		config.RuleConfig{ID: "structured", Paths: config.StringList{"/admin/*"}, Tags: config.StringList{"!feed:safelist"}, Action: "deny"},
		config.RuleConfig{ID: "cel", CEL: `regex(req.ua, "^curl/") && in_cidr(req.ip, "192.0.2.0/24")`, Weight: 30},
	))
	if err != nil {
		b.Fatal(err)
	}
	snap := engine.EvalSnapshot{Meta: baseMeta()}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ev.Evaluate(context.Background(), &snap); err != nil {
			b.Fatal(err)
		}
	}
}

func TestCleanTrafficAllocationFree(t *testing.T) {
	ev := mustNew(t, config.PoliciesConfig{})
	snap := engine.EvalSnapshot{Meta: engine.RequestMeta{Method: "GET", Path: "/"}}
	if allocs := testing.AllocsPerRun(100, func() { _, _ = ev.Evaluate(context.Background(), &snap) }); allocs != 0 {
		t.Fatalf("built-in default clean Evaluate allocs = %.1f, want 0", allocs)
	}
}

func FuzzCompileFromYAML(f *testing.F) {
	const base = "version: 1\nserver:\n  mode: forward-auth\nidentity:\n  trusted_proxies: [\"127.0.0.1/32\"]\npolicies:\n  profiles:\n    default:\n      rules:\n"
	f.Add([]byte(base + "        - id: r1\n          cel: 'req.path.startsWith(\"/admin\")'\n          action: deny\n"))
	f.Add([]byte(base + "        - id: bad\n          cel: 'req.nonexistent == \"x\"'\n          action: deny\n"))
	f.Add([]byte(base + "        - id: nonbool\n          cel: 'req.path'\n          action: deny\n"))
	f.Add([]byte(base + "        - id: fn\n          cel: 'regex(req.ua, \"bot\") && in_cidr(req.ip, \"203.0.113.0/24\")'\n          weight: 25\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		if len(data) > 256<<10 {
			return
		}
		cfg, err := config.Decode(bytes.NewReader(data))
		if err != nil {
			return
		}
		_, _ = policy.New(cfg.Policies)
	})
}

// The site receives every copy of a repeated header, so rules must see every copy too.
func TestCELSeesEveryCopyOfAHeader(t *testing.T) {
	meta := baseMeta()
	meta.Headers = http.Header{"X-Name": {"harmless", "blocked"}}
	ev := mustNew(t, profiles(config.RuleConfig{ID: "r", CEL: `headers["X-Name"].contains("blocked")`, Action: "deny"}))
	if out := eval(t, ev, engine.EvalSnapshot{Meta: meta}); out.Action != engine.ActionDeny {
		t.Errorf("outcome = %+v, want deny", out)
	}
}
