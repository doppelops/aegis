package challenge_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/challenge"
)

// The default page posts its solution with fetch() and Accept: application/json, then navigates itself.
// It must get the pass cookie and the next URL as JSON, not a 303 (Chrome applies form-action CSP to the
// redirects after a form POST and cancels any that leave the host).
func TestVerifyFetchGetsNextAsJSON(t *testing.T) {
	h := newHarness(t, 0, nil)
	_, form := h.issue(t, "/landing?x=1", strongMeta, powDec)
	req := httptest.NewRequest(http.MethodPost, "/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	res := h.chal.Verify(rec, req, strongMeta)

	if res.Status != http.StatusOK || !res.Solved {
		t.Fatalf("fetch verify = %+v, want 200 solved", res)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Fatalf("fetch verify Location = %q, want none", loc)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if len(rec.Result().Cookies()) != 1 {
		t.Fatalf("cookies = %v, want the pass cookie", rec.Result().Cookies())
	}
	var body struct {
		Next string `json:"next"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Next != "/landing?x=1" {
		t.Fatalf("body = %q (%v), want next=/landing?x=1", rec.Body.String(), err)
	}

	// The same token is now spent: a replay through either path is refused.
	if _, res := h.verify(http.MethodPost, form, strongMeta); res.Status != http.StatusForbidden {
		t.Fatalf("replay after fetch verify = %+v, want 403", res)
	}
}

// A plain form POST (custom templates, no-fetch fallback) keeps the 303.
func TestVerifyFormPostKeeps303(t *testing.T) {
	h := newHarness(t, 0, nil)
	_, form := h.issue(t, "/a", strongMeta, powDec)
	rec, res := h.verify(http.MethodPost, form, strongMeta)
	if res.Status != http.StatusSeeOther || rec.Header().Get("Location") != "/a" {
		t.Fatalf("form verify = %+v Location=%q, want 303 /a", res, rec.Header().Get("Location"))
	}
}

func TestChallengePageNamesTheSite(t *testing.T) {
	h := newHarness(t, 0, nil)
	rec, _ := h.issue(t, "/a", strongMeta, powDec) // httptest requests carry Host: example.com
	if !strings.Contains(rec.Body.String(), `<p class="site">example.com</p>`) {
		t.Fatal("pow page does not name the site")
	}
	if strings.Contains(rec.Body.String(), "Checking your browser") {
		t.Fatal("pow page still uses the generic 'Checking your browser' wording")
	}
}

func TestSiteName(t *testing.T) {
	cases := []struct{ next, host, want string }{
		{"/a", "Example.Net", "example.net"},
		{"/a", "example.net:8443", "example.net"},
		{"/a", "example.net.", "example.net"},
		{"/a", "[::1]:8080", "this site"},
		{"/a", "", "this site"},
		{"/a", "evil.com<script>", "this site"},
		{"https://app.example.com/x", "auth.example.com", "app.example.com"},
	}
	for _, tc := range cases {
		if got := challenge.SiteName(tc.next, tc.host); got != tc.want {
			t.Errorf("SiteName(%q, %q) = %q, want %q", tc.next, tc.host, got, tc.want)
		}
	}
}
