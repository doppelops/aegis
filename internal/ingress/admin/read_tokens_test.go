package admin_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
)

const (
	testWriteToken = "write-admin-token-0123456789abcdef0123456789"
	testReadToken  = "readonly-admin-token-0123456789abcdef0123456"
)

func doAdminReq(h http.Handler, method, path, tok, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://127.0.0.1:9090"+path, bytes.NewBufferString(body))
	req.Host = "127.0.0.1:9090"
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestReadOnlyBearerTokensAllowReadsAndForbidWrites(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Admin.Writable = true
	cfg.Server.Admin.TokenEnv = "AEGIS_ADMIN_TOKEN"
	cfg.Server.Admin.ReadTokensEnv = "AEGIS_ADMIN_READ_TOKENS"

	h := admin.New(telemetry.NewMetrics(), admin.Options{
		Store:             newMapStore(),
		Config:            cfg,
		BearerDigests:     [][32]byte{sha256.Sum256([]byte(testWriteToken))},
		ReadBearerDigests: [][32]byte{sha256.Sum256([]byte(testReadToken))},
	})

	// 1. Read-only token can read status, config (redacted), and capabilities (writable=false).
	if rr := doAdminReq(h, http.MethodGet, "/api/v1/status", testReadToken, ""); rr.Code != http.StatusOK {
		t.Fatalf("read-only GET /status = %d, want 200", rr.Code)
	}
	capRes := doAdminReq(h, http.MethodGet, "/api/v1/capabilities", testReadToken, "")
	if capRes.Code != http.StatusOK {
		t.Fatalf("read-only GET /capabilities = %d, want 200", capRes.Code)
	}
	var caps struct {
		Writable       bool `json:"writable"`
		ConfigWritable bool `json:"config_writable"`
	}
	if err := json.Unmarshal(capRes.Body.Bytes(), &caps); err != nil || caps.Writable || caps.ConfigWritable {
		t.Fatalf("read-only capabilities = %+v (err=%v), want writable=false", caps, err)
	}

	cfgRes := doAdminReq(h, http.MethodGet, "/api/v1/config", testReadToken, "")
	if cfgRes.Code != http.StatusOK || strings.Contains(cfgRes.Body.String(), "AEGIS_ADMIN_READ_TOKENS") {
		t.Fatalf("read_tokens_env must be redacted in GET /config: %d %s", cfgRes.Code, cfgRes.Body.String())
	}

	// 2. Read-only token is rejected with 403 Forbidden (not 401) on mutations.
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/v1/decisions", `{"scope":"ip","key":"203.0.113.5","action":"deny","ttl":"1h"}`},
		{http.MethodDelete, "/api/v1/decisions?scope=ip&key=203.0.113.5", ""},
		{http.MethodPut, "/api/v1/config", "version: 1\n"},
		{http.MethodPost, "/api/v1/events/prune", `{}`},
	} {
		rr := doAdminReq(h, tc.method, tc.path, testReadToken, tc.body)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("read-only %s %s = %d, want 403 (%s)", tc.method, tc.path, rr.Code, rr.Body.String())
		}
	}

	// 3. Full write token succeeds on write and reports writable=true.
	if rr := doAdminReq(h, http.MethodPost, "/api/v1/decisions", testWriteToken,
		`{"scope":"ip","key":"203.0.113.5","action":"deny","ttl":"1h"}`); rr.Code != http.StatusCreated {
		t.Fatalf("write token POST /decisions = %d, want 201 (%s)", rr.Code, rr.Body.String())
	}
	writeCaps := doAdminReq(h, http.MethodGet, "/api/v1/capabilities", testWriteToken, "")
	if !strings.Contains(writeCaps.Body.String(), `"writable":true`) {
		t.Fatalf("write token capabilities expected writable=true, got %s", writeCaps.Body.String())
	}
}

func TestReadOnlyTokenOnlyRejectsUnauthenticatedAndServerOnlyValidation(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Proxy.Routes = []config.RouteConfig{{Name: "site", Hosts: config.StringList{"*"}, Paths: config.StringList{"/*"}, Upstream: "http://127.0.0.1:8081", Profile: "default"}}
	cfg.Server.Admin.ReadTokensEnv = "AEGIS_READ_ONLY_ENV"
	cfg.Server.Admin.ReadTokensFile = "/etc/aegis/read.tokens"
	if err := cfg.Validate(); err == nil {
		t.Fatal("setting both read_tokens_env and read_tokens_file must fail Validate")
	}

	cfg.Server.Admin.ReadTokensFile = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid read_tokens_env rejected: %v", err)
	}
	next := cfg
	next.Server.Admin.ReadTokensEnv = "OTHER_ENV"
	if err := admin.CheckServerOnlyFields(cfg, next); err == nil {
		t.Fatal("CheckServerOnlyFields must block changing server.admin.read_tokens_env")
	}

	// When only read tokens are configured, unauthenticated TCP reads must get 401.
	h := admin.New(telemetry.NewMetrics(), admin.Options{
		Store:             newMapStore(),
		Config:            cfg,
		ReadBearerDigests: [][32]byte{sha256.Sum256([]byte(testReadToken))},
	})
	if rr := doAdminReq(h, http.MethodGet, "/api/v1/status", "", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /status with read token set = %d, want 401", rr.Code)
	}
	if rr := doAdminReq(h, http.MethodGet, "/api/v1/status", testReadToken, ""); rr.Code != http.StatusOK {
		t.Fatalf("authenticated read token GET /status = %d, want 200", rr.Code)
	}
	// Reload revoking read token immediately blocks subsequent requests.
	h.UpdateState(cfg, [][32]byte{sha256.Sum256([]byte(testWriteToken))}, nil)
	if rr := doAdminReq(h, http.MethodGet, "/api/v1/status", testReadToken, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("revoked read token GET /status = %d, want 401", rr.Code)
	}
}
