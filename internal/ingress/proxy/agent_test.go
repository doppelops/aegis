package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type agentExtractor struct{}

func (agentExtractor) Extract(r *http.Request) (engine.RequestMeta, error) {
	ip, _ := netip.ParseAddr("198.51.100.20")
	return engine.RequestMeta{Host: r.Host, Method: r.Method, Path: r.URL.Path, UserAgent: r.UserAgent(), ClientIP: ip, ASN: 64500, ASNOrg: "Example Net"}, nil
}

// scriptedPolicy answers every request the same way, with the given tags in its audit trail.
type scriptedPolicy struct {
	action engine.Action
	tags   []string
}

func (scriptedPolicy) Name() string { return "policy" }
func (p scriptedPolicy) Evaluate(context.Context, *engine.EvalSnapshot) (engine.PolicyOutcome, error) {
	return engine.PolicyOutcome{Action: p.action, Audit: []engine.AuditEntry{{Provider: "policy", Action: p.action, Tags: p.tags}}}, nil
}

// blockAll is a firewall that blocks every request it is asked about.
type blockAll struct{}

func (blockAll) Inspect(*http.Request, netip.Addr) (int, []int, error) {
	return http.StatusForbidden, []int{949110}, nil
}

type agentEnv struct {
	h       *proxy.Handler
	mon     *ingress.SiteMonitor
	metrics *telemetry.Metrics
	mu      sync.Mutex
	bodies  [][]byte
	hits    int
}

func newAgentEnv(t *testing.T, proto, routeWAF string, pol scriptedPolicy) *agentEnv {
	t.Helper()
	env := &agentEnv{mon: ingress.NewSiteMonitor(nil), metrics: telemetry.NewMetrics()}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		env.mu.Lock()
		env.bodies, env.hits = append(env.bodies, b), env.hits+1
		env.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(origin.Close)
	eng := engine.New(nil, pol)
	snap := engine.RuntimeSnapshot{Enforcement: engine.ModeEnforce, Routes: []engine.Route{{Name: "agents", Upstream: origin.URL, Protocol: proto}}}
	if err := eng.Reload(snap); err != nil {
		t.Fatal(err)
	}
	h, err := proxy.New(eng, agentExtractor{}, env.metrics, nil, proxy.Options{Monitor: env.mon})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatal(err)
	}
	h.SetFirewall(blockAll{}, "enforce", []config.RouteConfig{{Name: "agents", Protocol: proto, WAF: routeWAF}})
	env.h = h
	return env
}

func (env *agentEnv) post(path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://site.example"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "test-agent/1.0")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	return rec
}

func (env *agentEnv) summary() ingress.AgentSummary {
	return env.mon.Agents().Summary(func(string) bool { return false })
}

const toolCall = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"search_deals","arguments":{"q":"secret-argument"}}}`

func TestMCPRouteReadsMethodAndToolAndForwardsTheWholeBody(t *testing.T) {
	big := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"big_tool","arguments":{"blob":"` + strings.Repeat("x", 40<<10) + `"}}}`
	lateMethod := `{"params":{"arguments":{"blob":"` + strings.Repeat("y", 20<<10) + `"}},"method":"tools/list"}`
	env := newAgentEnv(t, "mcp", "", scriptedPolicy{action: engine.ActionAllow})
	for _, body := range []string{toolCall, big, lateMethod} {
		if rec := env.post("/mcp", body, nil); rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	}
	for i, want := range []string{toolCall, big, lateMethod} {
		if !bytes.Equal(env.bodies[i], []byte(want)) {
			t.Fatalf("upstream body %d differs from what was sent (got %d bytes, want %d)", i, len(env.bodies[i]), len(want))
		}
	}
	sum := env.summary()
	got := map[string]uint64{}
	for _, m := range sum.Methods {
		got[m.Protocol+"|"+m.Method+"|"+m.Tool] = m.Requests
	}
	for _, key := range []string{"mcp|tools/call|search_deals", "mcp|tools/call|big_tool", "mcp|(none)|"} {
		if got[key] != 1 {
			t.Errorf("methods = %v, want one %q (a method past the 16 KiB peek is not found, but the body still arrives whole)", got, key)
		}
	}
	if sum.Protocols["mcp"] != 3 {
		t.Errorf("mcp total = %d, want 3", sum.Protocols["mcp"])
	}
	raw, _ := json.Marshal(sum)
	if strings.Contains(string(raw), "secret-argument") {
		t.Error("tool arguments leaked into the summary")
	}
}

func TestMCPRouteUsesHeadersBeforeReadingTheBody(t *testing.T) {
	env := newAgentEnv(t, "mcp", "", scriptedPolicy{action: engine.ActionAllow})
	env.post("/mcp", "not json at all", map[string]string{"Mcp-Method": "tools/call", "Mcp-Name": "from_header"})
	env.post("/mcp", `{"method":"initialize"}`, map[string]string{"Content-Type": "text/plain"})
	rows := env.summary().Methods
	seen := map[string]bool{}
	for _, m := range rows {
		seen[m.Method+"|"+m.Tool] = true
	}
	if !seen["tools/call|from_header"] || !seen["(none)|"] {
		t.Fatalf("methods = %+v, want the header method with its tool and a (none) for a non-JSON body", rows)
	}
	if string(env.bodies[0]) != "not json at all" || string(env.bodies[1]) != `{"method":"initialize"}` {
		t.Fatalf("upstream bodies = %q", env.bodies)
	}
}

func TestAgentRoutesAnswerChallengesAndBlocksWithJSON(t *testing.T) {
	tests := []struct {
		proto  string
		action engine.Action
		status int
		body   string
	}{
		{"mcp", engine.ActionPoW, 429, `{"error":{"code":-32029,"message":"rate limited"},"id":null,"jsonrpc":"2.0"}`},
		{"a2a", engine.ActionMetaRefresh, 429, `{"error":{"code":-32029,"message":"rate limited"},"id":null,"jsonrpc":"2.0"}`},
		{"agent", engine.ActionPoW, 429, `{"error":"rate_limited"}`},
		{"mcp", engine.ActionDeny, 403, `{"error":{"code":-32003,"message":"forbidden"},"id":null,"jsonrpc":"2.0"}`},
		{"a2a", engine.ActionDeny, 403, `{"error":{"code":-32003,"message":"forbidden"},"id":null,"jsonrpc":"2.0"}`},
		{"agent", engine.ActionDeny, 403, `{"error":"forbidden"}`},
	}
	for _, tt := range tests {
		env := newAgentEnv(t, tt.proto, "", scriptedPolicy{action: tt.action})
		rec := env.post("/"+tt.proto, toolCall, nil)
		if rec.Code != tt.status || rec.Body.String() != tt.body {
			t.Errorf("%s %s: got %d %q, want %d %q", tt.proto, tt.action, rec.Code, rec.Body.String(), tt.status, tt.body)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json" || rec.Header().Get("Cache-Control") != "no-store, private" {
			t.Errorf("%s %s: headers = %v, want JSON and no-store", tt.proto, tt.action, rec.Header())
		}
		if ra := rec.Header().Get("Retry-After"); (tt.status == 429) != (ra == "30") {
			t.Errorf("%s %s: Retry-After = %q", tt.proto, tt.action, ra)
		}
		if env.hits != 0 {
			t.Errorf("%s %s: the request reached the upstream", tt.proto, tt.action)
		}
		if row := env.summary().Methods; len(row) != 1 || row[0].Denied != 1 {
			t.Errorf("%s %s: methods = %+v, want one denied request", tt.proto, tt.action, row)
		}
	}
}

func TestWebRouteBlockIsStillPlainText(t *testing.T) {
	env := newAgentEnv(t, "", "", scriptedPolicy{action: engine.ActionDeny})
	rec := env.post("/", "{}", nil)
	if rec.Code != 403 || strings.Contains(rec.Body.String(), "jsonrpc") {
		t.Fatalf("web deny = %d %q, want the unchanged plain 403", rec.Code, rec.Body.String())
	}
}

func TestAgentRouteFirewallIsOffUnlessAsked(t *testing.T) {
	for _, tt := range []struct {
		proto, waf string
		want       int
	}{
		{"mcp", "", 200}, {"a2a", "", 200}, {"agent", "", 200}, {"mcp", "enforce", 403}, {"", "", 403},
	} {
		env := newAgentEnv(t, tt.proto, tt.waf, scriptedPolicy{action: engine.ActionAllow})
		if rec := env.post("/mcp", toolCall, nil); rec.Code != tt.want {
			t.Errorf("protocol %q waf %q: status %d, want %d", tt.proto, tt.waf, rec.Code, tt.want)
		}
	}
}

func TestSignatureAgentIsRecordedWithoutFetching(t *testing.T) {
	env := newAgentEnv(t, "", "", scriptedPolicy{action: engine.ActionAllow, tags: []string{"web_bot_auth:verified", "web_bot_auth:openai"}})
	for _, v := range []string{`"https://chatgpt.com"`, `sig1="https://Bot.Example:8443/x"`, `"http://plain.example"`, `"https://10.0.0.1"`, `"https://localhost"`, "bare", "\"https://a\x01b.example\"", `"https://user@evil.example"`} {
		env.post("/page", "{}", map[string]string{"Signature-Agent": v})
	}
	got := map[string]uint64{}
	for _, s := range env.summary().SignatureAgents {
		got[s.Agent] = s.Verified
	}
	if len(got) != 2 || got["https://chatgpt.com"] != 1 || got["https://bot.example:8443"] != 1 {
		t.Fatalf("signature agents = %v, want only chatgpt.com and bot.example:8443", got)
	}
	if callers := env.summary().Callers; len(callers) != 1 || callers[0].Name != "web_bot_auth:openai" || !callers[0].Verified {
		t.Fatalf("callers = %+v, want one verified web_bot_auth:openai", callers)
	}
	if env.summary().Protocols["mcp"] != 0 {
		t.Error("web traffic was counted as mcp")
	}
}

func TestDiscoveryPathsAreCountedOnAnyRoute(t *testing.T) {
	env := newAgentEnv(t, "", "", scriptedPolicy{action: engine.ActionAllow})
	for _, p := range []string{"/.well-known/agent-card.json", "/llms.txt", "/agent-skills/search/SKILL.md", "/about"} {
		req := httptest.NewRequest(http.MethodGet, "http://site.example"+p, nil)
		req.Header.Set("User-Agent", "crawler/2")
		env.h.ServeHTTP(httptest.NewRecorder(), req)
	}
	sum := env.summary()
	if sum.Protocols["discovery"] != 3 {
		t.Fatalf("discovery = %d, want 3 (the /about page is not discovery)", sum.Protocols["discovery"])
	}
	tools := map[string]bool{}
	for _, m := range sum.Methods {
		tools[m.Tool] = true
	}
	if !tools["/agent-skills/*"] || tools["/agent-skills/search/SKILL.md"] {
		t.Errorf("methods = %+v, want skills folded into /agent-skills/*", sum.Methods)
	}
	if len(sum.Callers) != 1 || sum.Callers[0].Name != "crawler/2" || sum.Callers[0].Requests != 3 {
		t.Errorf("callers = %+v, want one crawler/2 with 3 requests", sum.Callers)
	}
}

func TestAgentMetricLabelsStayBounded(t *testing.T) {
	env := newAgentEnv(t, "mcp", "", scriptedPolicy{action: engine.ActionAllow})
	for i := 0; i < 50; i++ {
		env.post("/mcp", `{"method":"evil/`+strings.Repeat("a", i+1)+`"}`, nil)
	}
	env.post("/mcp", toolCall, nil)
	rec := httptest.NewRecorder()
	env.metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	var series int
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if strings.HasPrefix(line, "aegis_agent_requests_total{") {
			series++
			if strings.Contains(line, "evil") {
				t.Fatalf("untrusted method became a label: %s", line)
			}
		}
	}
	if series != 2 { // mcp/other/2xx and mcp/tools/call/2xx
		t.Fatalf("series = %d, want 2", series)
	}
}

func TestMCPPeekEdgeCases(t *testing.T) {
	tests := []struct {
		name, body, wantMethod, wantTool string
	}{
		{"name before method", `{"params":{"name":"t1"},"method":"tools/call"}`, "tools/call", "t1"},
		{"a name inside the arguments is not the tool", `{"method":"tools/call","params":{"arguments":{"name":"evil"},"name":"real"}}`, "tools/call", "real"},
		{"only the arguments carry a name", `{"method":"tools/call","params":{"arguments":{"name":"evil"}}}`, "tools/call", ""},
		{"a tool name is kept only for tool and prompt calls", `{"method":"resources/read","params":{"name":"x"}}`, "resources/read", ""},
		{"prompts/get keeps the name", `{"method":"prompts/get","params":{"name":"greet"}}`, "prompts/get", "greet"},
		{"params as a list", `{"method":"tools/call","params":[1,{"name":"x"}],"id":1}`, "tools/call", ""},
		{"a batch has no single method", `[{"method":"tools/call","params":{"name":"x"}}]`, "(none)", ""},
		{"cut off in the middle of a value", `{"method":"tools/call","params":{"name":"half`, "tools/call", ""},
		{"control characters are dropped from the tool", `{"method":"tools/call","params":{"name":"a\u0000b\u001b"}}`, "tools/call", "ab"},
		{"control characters are dropped from the method", `{"method":"x\u001b[31m"}`, "x[31m", ""},
		{"not an object", `"tools/call"`, "(none)", ""},
	}
	for _, tt := range tests {
		env := newAgentEnv(t, "mcp", "", scriptedPolicy{action: engine.ActionAllow})
		env.post("/mcp", tt.body, nil)
		rows := env.summary().Methods
		if len(rows) != 1 || rows[0].Method != tt.wantMethod || rows[0].Tool != tt.wantTool {
			t.Errorf("%s: methods = %+v, want %q / %q", tt.name, rows, tt.wantMethod, tt.wantTool)
		}
		if string(env.bodies[0]) != tt.body {
			t.Errorf("%s: the upstream received a changed body", tt.name)
		}
	}
}

// tripwireBody fails the test if anything reads it.
type tripwireBody struct{ t *testing.T }

func (b tripwireBody) Read([]byte) (int, error) {
	b.t.Error("the request body was read")
	return 0, io.EOF
}
func (tripwireBody) Close() error { return nil }

func TestBannedClientsNeverHaveTheBodyRead(t *testing.T) {
	for _, action := range []engine.Action{engine.ActionDeny, engine.ActionPoW, engine.ActionMetaRefresh} {
		env := newAgentEnv(t, "mcp", "", scriptedPolicy{action: action})
		env.h.SetBanStore(bannedIP{"198.51.100.20"})
		req := httptest.NewRequest(http.MethodPost, "http://site.example/mcp", nil)
		req.Body = tripwireBody{t}
		req.ContentLength = agentPeekLimitForTest
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		env.h.ServeHTTP(rec, req)
		if rec.Code != 403 && rec.Code != 429 {
			t.Fatalf("%s: status %d, want a JSON refusal", action, rec.Code)
		}
		if rows := env.summary().Methods; len(rows) != 1 || rows[0].Method != "(none)" {
			t.Errorf("%s: methods = %+v, want one (none) row: the refusal is still counted", action, rows)
		}
	}
}

// bannedIP is a state store holding one deny decision, for that address.
type bannedIP struct{ ip string }

func (b bannedIP) GetDecision(_ context.Context, scope engine.Scope, key string) (engine.StoredDecision, bool, error) {
	return engine.StoredDecision{Scope: scope, Key: key, Action: engine.ActionDeny}, scope == engine.ScopeIP && key == b.ip, nil
}
func (bannedIP) PutDecision(context.Context, engine.StoredDecision) error       { return nil }
func (bannedIP) DeleteDecision(context.Context, engine.Scope, string) error     { return nil }
func (bannedIP) ListDecisions(context.Context) ([]engine.StoredDecision, error) { return nil, nil }
func (bannedIP) Close() error                                                   { return nil }

// timedTestBody records the read limits the handler sets on it, as the server's body timer would see them.
type timedTestBody struct {
	io.Reader
	limits []time.Time
}

func (b *timedTestBody) LimitRead(t time.Time) { b.limits = append(b.limits, t) }
func (*timedTestBody) Close() error            { return nil }

func TestBodyReadAheadOfThePolicyIsTimeBounded(t *testing.T) {
	env := newAgentEnv(t, "mcp", "", scriptedPolicy{action: engine.ActionDeny}) // refused by the policy, which no ban lookup can foresee
	body := &timedTestBody{Reader: strings.NewReader(toolCall)}
	req := httptest.NewRequest(http.MethodPost, "http://site.example/mcp", nil)
	req.Body = body
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if len(body.limits) != 2 || !body.limits[0].After(time.Now()) || !body.limits[0].Before(time.Now().Add(3*time.Second)) || !body.limits[1].IsZero() {
		t.Fatalf("read limits = %v, want a deadline within 3s, then cleared", body.limits)
	}
	if rows := env.summary().Methods; len(rows) != 1 || rows[0].Method != "tools/call" || rows[0].Denied != 1 {
		t.Errorf("methods = %+v, want the refused tools/call counted once", rows)
	}
}

// capturePolicy allows every request and keeps what the policy was shown.
type capturePolicy struct{ got *engine.RequestMeta }

func (capturePolicy) Name() string { return "policy" }
func (p capturePolicy) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.PolicyOutcome, error) {
	*p.got = snap.Meta
	return engine.PolicyOutcome{Action: engine.ActionAllow}, nil
}

func TestPolicySeesTheAgentCallAndAHashedSession(t *testing.T) {
	var seen engine.RequestMeta
	eng := engine.New(nil, capturePolicy{&seen})
	if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: engine.ModeEnforce, Routes: []engine.Route{{Name: "agents", Upstream: "http://127.0.0.1:1", Protocol: "mcp"}}}); err != nil {
		t.Fatal(err)
	}
	h, err := proxy.New(eng, agentExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Reload(engine.RuntimeSnapshot{Enforcement: engine.ModeEnforce, Routes: []engine.Route{{Name: "agents", Upstream: "http://127.0.0.1:1", Protocol: "mcp"}}}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://site.example/mcp", strings.NewReader(toolCall))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", "raw-session-secret")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if seen.Protocol != "mcp" || seen.MCPMethod != "tools/call" || seen.MCPTool != "search_deals" {
		t.Fatalf("policy saw %q %q %q, want mcp tools/call search_deals", seen.Protocol, seen.MCPMethod, seen.MCPTool)
	}
	if len(seen.MCPSessionHash) != 16 || strings.Contains(seen.MCPSessionHash, "raw") {
		t.Fatalf("session hash = %q, want 16 hex characters and not the raw id", seen.MCPSessionHash)
	}
}

const agentPeekLimitForTest = 16 << 10

func TestDeeplyNestedBodyIsHandledSafely(t *testing.T) {
	env := newAgentEnv(t, "mcp", "", scriptedPolicy{action: engine.ActionAllow})
	body := `{"method":"tools/call","params":{"name":"x","arguments":` + strings.Repeat("[", 15000)
	if rec := env.post("/mcp", body, nil); rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	rows := env.summary().Methods
	if len(rows) != 1 || rows[0].Method != "tools/call" || rows[0].Tool != "x" {
		t.Fatalf("methods = %+v, want what came before the nesting", rows)
	}
	if string(env.bodies[0]) != body {
		t.Fatal("the upstream received a changed body")
	}
}

func TestEveryRequestIsLabelledByTrafficClass(t *testing.T) {
	env := newAgentEnv(t, "web", "", scriptedPolicy{action: engine.ActionAllow, tags: []string{"feed:safelist", "crawler_verified:googlebot"}})
	for _, ua := range []string{"Mozilla/5.0 Chrome/131.0", "GPTBot/1.2", "curl/8.5"} {
		req := httptest.NewRequest(http.MethodGet, "http://site.example/deals", nil)
		req.Header.Set("User-Agent", ua)
		env.h.ServeHTTP(httptest.NewRecorder(), req)
	}
	got := map[string][2]uint64{}
	for _, r := range env.summary().Traffic {
		got[r.Class] = [2]uint64{r.Requests, r.Verified}
	}
	// The scripted policy tags every request as coming from a Googlebot address, which backs the label.
	if got["search-crawler"] != [2]uint64{3, 3} {
		t.Errorf("traffic = %v, want 3 verified search-crawler requests", got)
	}
	env = newAgentEnv(t, "web", "", scriptedPolicy{action: engine.ActionAllow})
	for _, ua := range []string{"Mozilla/5.0 Chrome/131.0", "GPTBot/1.2", "curl/8.5", "curl/8.5"} {
		req := httptest.NewRequest(http.MethodGet, "http://site.example/deals", nil)
		req.Header.Set("User-Agent", ua)
		env.h.ServeHTTP(httptest.NewRecorder(), req)
	}
	got = map[string][2]uint64{}
	for _, r := range env.summary().Traffic {
		got[r.Class] = [2]uint64{r.Requests, r.Verified}
	}
	if got["browser"][0] != 1 || got["ai-training"][0] != 1 || got["script"][0] != 2 {
		t.Errorf("traffic = %v, want 1 browser, 1 ai-training, 2 script", got)
	}
	mcp := newAgentEnv(t, "mcp", "", scriptedPolicy{action: engine.ActionAllow})
	mcp.post("/mcp", toolCall, nil)
	for _, r := range mcp.summary().Traffic {
		if r.Class == "agent" && r.Requests != 1 {
			t.Errorf("agent row = %+v, want 1 request", r)
		}
	}
}
