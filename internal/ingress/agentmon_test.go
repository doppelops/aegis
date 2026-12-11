package ingress_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/ingress"
)

func TestParseSignatureAgent(t *testing.T) {
	good := map[string]string{
		`"https://chatgpt.com"`:               "https://chatgpt.com",
		`"HTTPS://ChatGPT.com/some/path?x=1"`: "https://chatgpt.com",
		`sig1="https://bot.example:8443/dir"`: "https://bot.example:8443",
		`"https://a.b.example"`:               "https://a.b.example",
	}
	for in, want := range good {
		if got, ok := ingress.ParseSignatureAgent(in); !ok || got != want {
			t.Errorf("ParseSignatureAgent(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{
		"", "bare", `"http://plain.example"`, `"https://10.0.0.1"`, `"https://[::1]"`, `"https://localhost"`, `"https://printer.local"`,
		`"https://svc.internal"`, `"https://nodots"`, `"https://user@evil.example"`, "\"https://a\x00b.example\"", `"https://a b.example"`,
		`"https://x.example\"`, `"ftp://x.example"`, `"https://` + strings.Repeat("a", 300) + `.example"`, `"https://x.example`,
	} {
		if got, ok := ingress.ParseSignatureAgent(in); ok {
			t.Errorf("ParseSignatureAgent(%q) = %q, want refused", in, got)
		}
	}
}

func TestAgentMonitorTablesAreBounded(t *testing.T) {
	m := ingress.NewAgentMonitor(nil)
	for i := range 2000 {
		m.Observe(ingress.AgentObservation{
			Protocol: "mcp", Method: fmt.Sprintf("m%d", i), Tool: "t", Status: 200,
			Caller: fmt.Sprintf("caller-%d", i), ASN: uint32(i),
			SignatureAgent: fmt.Sprintf("https://bot%d.example", i),
		})
	}
	sum := m.Summary(nil)
	if sum.Protocols["mcp"] != 2000 {
		t.Fatalf("mcp total = %d, want 2000 (totals are exact even when tables are full)", sum.Protocols["mcp"])
	}
	if len(sum.Methods) > 50 || len(sum.Callers) > 50 {
		t.Fatalf("summary returned %d methods and %d callers, want at most 50 each", len(sum.Methods), len(sum.Callers))
	}
	if len(sum.SignatureAgents) != 64 {
		t.Fatalf("signature agents = %d, want the 64 cap (the rest dropped while the first were recent)", len(sum.SignatureAgents))
	}
	var other uint64
	for _, r := range sum.Methods {
		if r.Method == "(other)" {
			other = r.Requests
		}
	}
	if other != 2000-256 {
		t.Fatalf("(other) methods row = %d requests, want %d folded in", other, 2000-256)
	}
}

func TestSignatureAgentSlotsFreeUpWhenStale(t *testing.T) {
	clock := &steppingClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	m := ingress.NewAgentMonitor(clock)
	for i := range 64 {
		m.Observe(ingress.AgentObservation{SignatureAgent: fmt.Sprintf("https://old%d.example", i)})
	}
	m.Observe(ingress.AgentObservation{SignatureAgent: "https://new.example"})
	if hasAgent(m, "https://new.example") {
		t.Fatal("a new value replaced a recent one")
	}
	clock.now = clock.now.Add(2 * time.Hour)
	m.Observe(ingress.AgentObservation{SignatureAgent: "https://new.example"})
	if !hasAgent(m, "https://new.example") {
		t.Fatal("a new value was not kept after the old ones went stale")
	}
}

func TestCleanAgentTextAndMethodLabel(t *testing.T) {
	if got := ingress.CleanAgentText("tools/call\x00\x1b[31m\n"+strings.Repeat("é", 100), ingress.AgentNameLen); got != "tools/call[31m" {
		t.Errorf("CleanAgentName = %q, want control and non-ASCII bytes dropped", got)
	}
	if got := ingress.CleanAgentText(strings.Repeat("a", 200), ingress.AgentNameLen); len(got) != 64 {
		t.Errorf("CleanAgentName length = %d, want 64", len(got))
	}
	for in, want := range map[string]string{"tools/call": "tools/call", "initialize": "initialize", "discovery": "discovery", "evil": "other", "": "other", "tools/call ": "other"} {
		if got := ingress.AgentMethodLabel(in); got != want {
			t.Errorf("AgentMethodLabel(%q) = %q, want %q", in, got, want)
		}
	}
	for path, label := range map[string]string{"/llms.txt": "/llms.txt", "/agent-skills/a/b": "/agent-skills/*", "/agent-skills": "/agent-skills/*", "/agent-skillset": ""} {
		if got, ok := ingress.IsAgentDiscoveryPath(path); got != label || ok != (label != "") {
			t.Errorf("IsAgentDiscoveryPath(%q) = %q, %v", path, got, ok)
		}
	}
}

func hasAgent(m *ingress.AgentMonitor, origin string) bool {
	for _, s := range m.Summary(nil).SignatureAgents {
		if s.Agent == origin {
			return true
		}
	}
	return false
}

type steppingClock struct{ now time.Time }

func (c *steppingClock) Now() time.Time { return c.now }
