package acceptance_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

const applebotUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15 (Applebot/0.1)"

// An operator challenges a crawler by User-Agent for one hour from the Console: only that crawler is
// challenged, even from a safelisted address, a block on its address outranks the challenge, the
// challenge lifts by itself after the hour, and a User-Agent can never be allowed.
func TestExpiringDecisionScopesUserAgentChallengeForAnHour(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	t.Cleanup(origin.Close)
	clk := newStepClock(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
	s := newBanTTLStack(t, origin.URL, writeTestKeys(t), filepath.Join(t.TempDir(), "aegis.db"), clk)
	t.Cleanup(s.shutdown)

	for _, body := range []string{
		`{"scope":"ua","key":"Applebot","action":"allow","ttl":"1h"}`,
		`{"scope":"country","key":"US","action":"allow","ttl":"1h"}`,
		`{"scope":"ua","key":"ab","action":"pow","ttl":"1h"}`,
		`{"scope":"ip","key":"198.51.100.7","action":"challenge"}`,
	} {
		if code := s.putDecision(t, body); code != http.StatusBadRequest {
			t.Fatalf("PUT %s = %d, want 400", body, code)
		}
	}
	if code := s.putDecision(t, `{"scope":"ua","key":"Applebot","action":"pow","ttl":"1h","reason":"applebot 1h"}`); code != http.StatusCreated {
		t.Fatalf("PUT ua pow = %d, want 201", code)
	}
	s.assertOnlyApplebotChallenged(t)

	if code := s.putDecision(t, `{"scope":"ip","key":"198.51.100.8","action":"deny","ttl":"24h"}`); code != http.StatusCreated {
		t.Fatalf("PUT ip deny = %d, want 201", code)
	}
	if code, _ := s.getAs(t, "198.51.100.8", applebotUA); code != http.StatusForbidden {
		t.Fatalf("Applebot from a blocked address = %d, want 403 (block outranks challenge)", code)
	}

	clk.Advance(time.Hour + time.Second)
	if _, body := s.getAs(t, "198.51.100.7", applebotUA); body != "origin-ok" {
		t.Fatalf("Applebot after the hour = %q, want the origin", body)
	}
	for _, d := range s.listDecisions(t) {
		if d.Scope == engine.ScopeUA {
			t.Fatalf("expired ua decision still listed: %+v", d)
		}
	}
}

// assertOnlyApplebotChallenged checks that Applebot, in any case, is challenged from a plain and from
// a safelisted address, while a browser from the same addresses reaches the origin.
func (s banTTLStack) assertOnlyApplebotChallenged(t *testing.T) {
	t.Helper()
	for _, ip := range []string{"198.51.100.7", "192.0.2.200"} { // 192.0.2.200 is safelisted
		if code, body := s.getAs(t, ip, applebotUA); body == "origin-ok" {
			t.Fatalf("Applebot from %s reached the origin (status %d), want a challenge", ip, code)
		}
		if _, body := s.getAs(t, ip, browserUA); body != "origin-ok" {
			t.Fatalf("browser from %s = %q, want the origin", ip, body)
		}
	}
	if _, body := s.getAs(t, "198.51.100.7", strings.ToUpper(applebotUA)); body == "origin-ok" {
		t.Fatal("upper-case Applebot reached the origin, want a challenge (match ignores case)")
	}
}

func (s banTTLStack) putDecision(t *testing.T, body string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, s.adminSrv.URL+"/api/v1/decisions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+slice7bTok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("POST decision: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func (s banTTLStack) getAs(t *testing.T, ip, ua string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, s.proxySrv.URL+"/page", nil)
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("X-JA4", browserJA4)
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", acceptHTML)
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("GET as %s: %v", ip, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}
