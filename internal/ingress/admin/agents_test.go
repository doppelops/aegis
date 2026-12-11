package admin_test

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestAgentsSummaryEndpoint(t *testing.T) {
	cfg := config.Default()
	cfg.WebBotAuth = config.WebBotAuthConfig{Enabled: true, Directories: []config.WebBotAuthDirectoryConfig{
		{Name: "openai", URL: "https://chatgpt.com/.well-known/http-message-signatures-directory"},
	}}
	mon := ingress.NewSiteMonitor(engine.SystemClock{})
	am := mon.Agents()
	for range 3 {
		am.Observe(ingress.AgentObservation{Protocol: "mcp", Method: "tools/call", Tool: "search", Status: 200, Caller: "busy", ASN: 64500})
	}
	am.Observe(ingress.AgentObservation{Protocol: "mcp", Method: "initialize", Status: 503, Caller: "quiet"})
	am.Observe(ingress.AgentObservation{Protocol: "a2a", Method: "message/send", Status: 429, Caller: "quiet", SignatureAgent: "https://chatgpt.com", Verified: true})
	am.Observe(ingress.AgentObservation{SignatureAgent: "https://other.example"})
	srv := httptest.NewServer(admin.New(telemetry.NewMetrics(), admin.Options{Config: cfg, Monitor: mon}))
	t.Cleanup(srv.Close)

	code, body := getStatusBody(t, srv.URL+"/api/v1/agents/summary")
	if code != 200 {
		t.Fatalf("status = %d: %s", code, body)
	}
	var got ingress.AgentSummary
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	checkAgentSummary(t, got)
	if code, _ := getStatusBody(t, srv.URL+"/api/v1/agents/summary"); code != 200 {
		t.Error("second read failed")
	}
}

func TestAgentsSummaryWithoutMonitorIsEmpty(t *testing.T) {
	srv := httptest.NewServer(admin.New(telemetry.NewMetrics(), admin.Options{Config: config.Default()}))
	t.Cleanup(srv.Close)
	code, body := getStatusBody(t, srv.URL+"/api/v1/agents/summary")
	if code != 200 {
		t.Fatalf("status = %d: %s", code, body)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil || got["methods"] == nil || got["callers"] == nil || got["signature_agents"] == nil {
		t.Fatalf("body = %s (%v), want empty arrays, not null", body, err)
	}
}

func checkAgentSummary(t *testing.T, got ingress.AgentSummary) {
	t.Helper()
	if got.Protocols["mcp"] != 4 || got.Protocols["a2a"] != 1 || got.Protocols["agent"] != 0 || got.Protocols["discovery"] != 0 {
		t.Errorf("protocols = %v", got.Protocols)
	}
	if len(got.Methods) != 3 || got.Methods[0].Tool != "search" || got.Methods[0].Requests != 3 {
		t.Errorf("methods = %+v, want search (3) first", got.Methods)
	}
	checkMethodCounts(t, got.Methods)
	if len(got.Callers) != 2 || got.Callers[0].Name != "busy" || got.Callers[1].Name != "quiet" || !got.Callers[1].Verified || got.Callers[1].Denied != 1 {
		t.Errorf("callers = %+v, want busy then quiet (verified, 1 denied)", got.Callers)
	}
	checkTrusted(t, got.SignatureAgents)
}

func checkMethodCounts(t *testing.T, methods []ingress.AgentMethodRow) {
	t.Helper()
	for _, m := range methods {
		switch m.Method {
		case "initialize":
			if m.Errors != 1 {
				t.Errorf("initialize errors = %d, want 1", m.Errors)
			}
		case "message/send":
			if m.Denied != 1 {
				t.Errorf("message/send denied = %d, want 1", m.Denied)
			}
		}
	}
}

func checkTrusted(t *testing.T, rows []ingress.SignatureAgentRow) {
	t.Helper()
	trusted := map[string]bool{}
	for _, s := range rows {
		trusted[s.Agent] = s.Trusted
	}
	if len(trusted) != 2 || !trusted["https://chatgpt.com"] || trusted["https://other.example"] {
		t.Errorf("signature agents = %+v, want chatgpt.com trusted (configured directory) and other.example not", rows)
	}
}
