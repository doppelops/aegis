package admin_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

func mustDigests(t *testing.T, toks ...string) [][32]byte {
	t.Helper()
	out := make([][32]byte, len(toks))
	for i, tok := range toks {
		out[i] = sha256.Sum256([]byte(tok))
	}
	return out
}

// recordingPolicy captures the RequestMeta explain hands the engine and adds a fixed weight.
type recordingPolicy struct{ got *engine.RequestMeta }

func (recordingPolicy) Name() string { return "rec" }

func (p recordingPolicy) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.PolicyOutcome, error) {
	*p.got = snap.Meta
	return engine.PolicyOutcome{ScoreDelta: 25, Audit: []engine.AuditEntry{{Provider: "rec", RuleID: "r1", Delta: 25}}}, nil
}

func metaView(m engine.RequestMeta) string {
	return fmt.Sprintf("%s %s %s %s %s %s probe=%s %s %d tls=%t %s/%s", m.ClientIP, m.Prefix, m.Host, m.Method, m.Path,
		m.UserAgent, m.Headers.Get("X-Probe"), m.Country, m.ASN, m.IsTLS, m.Route, m.Profile)
}

func newExplainServer(t *testing.T, eng *engine.Engine) *httptest.Server {
	t.Helper()
	cfg := config.Default()
	cfg.Server.Proxy.Routes = []config.RouteConfig{{Name: "api", Upstream: "http://127.0.0.1:1", Profile: "strict"}}
	srv := httptest.NewServer(admin.New(telemetry.NewMetrics(), admin.Options{Config: cfg, Engine: eng}))
	t.Cleanup(srv.Close)
	return srv
}

func postExplain(t *testing.T, url, body string) (int, string) {
	t.Helper()
	resp, err := http.Post(url+"/api/v1/explain", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST explain: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func TestExplainBuildsCanonicalMetaAndReturnsDecision(t *testing.T) {
	var got engine.RequestMeta
	srv := newExplainServer(t, engine.New(nil, recordingPolicy{got: &got}))

	code, body := postExplain(t, srv.URL, `{"client_ip":"::ffff:198.51.100.77","host":"shop.example","method":"post","path":"/cart",
		"ja4":"t13d1516h2_8daaf6152771_b186095e22b6","asn":64500,"country":"de","route":"api","headers":{"user-agent":"curl/8","x-probe":"1"}}`)
	if code != http.StatusOK {
		t.Fatalf("explain = %d %s", code, body)
	}
	var dec engine.Decision
	if err := json.Unmarshal([]byte(body), &dec); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if dec.Action != engine.ActionMetaRefresh || dec.Score != 25 || dec.Mode != engine.ModeEnforce || len(dec.Audit) != 1 || dec.Audit[0].RuleID != "r1" {
		t.Fatalf("decision = %+v", dec)
	}
	want := "198.51.100.77 198.51.100.0/24 shop.example POST /cart curl/8 probe=1 DE 64500 tls=true api/strict"
	if v := metaView(got); v != want {
		t.Fatalf("meta = %q\nwant   %q", v, want)
	}

	if code, _ := postExplain(t, srv.URL, `{"client_ip":"2001:db8:1:2:3::9","profile":"web"}`); code != http.StatusOK {
		t.Fatalf("explain v6 = %d", code)
	}
	if v, want := metaView(got), "2001:db8:1:2:3::9 2001:db8:1::/56  GET /  probe=  0 tls=false /web"; v != want {
		t.Fatalf("v6 meta = %q\nwant      %q", v, want)
	}
}

func TestExplainRejectsMalformedRequests(t *testing.T) {
	srv := newExplainServer(t, engine.New(nil, nil))
	for name, body := range map[string]string{
		"unknown field":  `{"client_ip":"192.0.2.1","cookie":"x"}`,
		"trailing JSON":  `{"client_ip":"192.0.2.1"}{}`,
		"bad ip":         `{"client_ip":"192.0.2"}`,
		"missing ip":     `{}`,
		"relative path":  `{"client_ip":"192.0.2.1","path":"admin"}`,
		"oversized body": `{"client_ip":"192.0.2.1","path":"/` + strings.Repeat("a", 9<<10) + `"}`,
	} {
		if code, out := postExplain(t, srv.URL, body); code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d (%s), want 400", name, code, out)
		}
	}
	if code, _ := postExplain(t, newExplainServer(t, nil).URL, `{"client_ip":"192.0.2.1"}`); code != http.StatusServiceUnavailable {
		t.Fatalf("explain without engine = %d, want 503", code)
	}
}
