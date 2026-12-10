package cloudflare_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/integrations/cloudflare"
)

func newAPI(t *testing.T, zoneName string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("sent %s %s; Aegis must only read from Cloudflare", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer cf-token" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":9109,"message":"Invalid access token\u001b[31m"}]}`)
			return
		}
		switch path := r.URL.Path; {
		case strings.HasPrefix(path, "/client/v4/redirect/"):
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case path == "/client/v4/user/tokens/verify":
			_, _ = io.WriteString(w, `{"success":true,"result":{"status":"active"}}`)
		case path == "/client/v4/zones/z1":
			_, _ = io.WriteString(w, `{"success":true,"result":{"id":"z1","name":"`+zoneName+`"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":7003,"message":"Could not route"}]}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// cfEnv is the environment variable the tests put the fake API key in.
const cfEnv = "AEGIS_TEST_CF"

func cfg(baseURL string) config.CloudflareConfig {
	return config.CloudflareConfig{
		Enabled: true, APIBaseURL: baseURL + "/client/v4", AllowInsecureHTTP: true, APITokenEnv: cfEnv,
		Zones: []config.CloudflareZoneConfig{{Name: "example.com", ZoneID: "z1"}},
	}
}

func steps(t *testing.T, c *cloudflare.Client) string {
	t.Helper()
	check := c.Test(context.Background())
	var b strings.Builder
	for _, s := range check.Steps {
		status := "fail"
		if s.OK {
			status = "ok"
		}
		b.WriteString(s.Name + "=" + status + ":" + s.Detail + "\n")
	}
	return b.String()
}

func TestTestReadsTokenAndZones(t *testing.T) {
	t.Setenv(cfEnv, "cf-token")
	c, err := cloudflare.New(cfg(newAPI(t, "example.com").URL), nil)
	if err != nil {
		t.Fatal(err)
	}
	if check := c.Test(context.Background()); !check.OK {
		t.Fatalf("check failed:\n%s", steps(t, c))
	}
	st := c.Status()
	if !st.Enabled || !st.TokenSet || len(st.Zones) != 1 || st.Zones[0].Hosts[0] != "*" {
		t.Fatalf("status = %+v", st)
	}
}

func TestTestReportsProblems(t *testing.T) {
	api := newAPI(t, "other.example")
	t.Setenv(cfEnv, "cf-token")
	c, err := cloudflare.New(cfg(api.URL), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := steps(t, c); !strings.Contains(got, `zone example.com=fail:cloudflare: zone z1 is "other.example", not "example.com"`) {
		t.Fatalf("zone name mismatch not reported:\n%s", got)
	}

	t.Setenv(cfEnv, "wrong-token")
	c, _ = cloudflare.New(cfg(api.URL), nil)
	got := steps(t, c)
	if !strings.Contains(got, "token=fail:cloudflare: GET /user/tokens/verify returned HTTP 403: 9109 Invalid access token") || strings.Contains(got, "\x1b") {
		t.Fatalf("bad token not reported cleanly:\n%s", got)
	}

	t.Setenv(cfEnv, "")
	c, err = cloudflare.New(cfg(api.URL), nil)
	if err != nil {
		t.Fatalf("a missing token must not block startup: %v", err)
	}
	if st := c.Status(); st.TokenSet {
		t.Fatal("status says token set")
	}
	if got := steps(t, c); !strings.HasPrefix(got, "token=fail:") {
		t.Fatalf("missing token not reported:\n%s", got)
	}

	off, _ := cloudflare.New(config.CloudflareConfig{}, nil)
	if got := steps(t, off); !strings.HasPrefix(got, "enabled=fail:") || off.Status().Enabled {
		t.Fatalf("disabled integration:\n%s", got)
	}
}

func TestReloadAndRedirects(t *testing.T) {
	api := newAPI(t, "example.com")
	t.Setenv(cfEnv, "cf-token")
	c, _ := cloudflare.New(config.CloudflareConfig{}, nil)
	commit, err := c.PrepareReload(cfg(api.URL))
	if err != nil {
		t.Fatal(err)
	}
	if c.Status().Enabled {
		t.Fatal("reload applied before commit")
	}
	commit()
	if !c.Status().Enabled {
		t.Fatal("reload not applied")
	}
	if _, err := c.PrepareReload(config.CloudflareConfig{APITokenEnv: "A", APITokenFile: "/b"}); err == nil {
		t.Fatal("invalid config accepted on reload")
	}

	// The token is never sent across a redirect.
	redir := cfg(api.URL)
	redir.APIBaseURL = api.URL + "/client/v4/redirect"
	redir.Zones = nil
	rc, _ := cloudflare.New(redir, nil)
	if got := steps(t, rc); !strings.Contains(got, "redirects are not allowed") {
		t.Fatalf("redirect followed:\n%s", got)
	}
}
