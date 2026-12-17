package acceptance_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const slice5bYAMLTemplate = `
version: 1
server:
  proxy:
    routes:
      - {name: trial, paths: ["/shadow/*"], upstream: ORIGIN, profile: trial}
      - {name: web, hosts: ["*"], paths: ["/*"], upstream: ORIGIN}
identity:
  trusted_proxies: ["127.0.0.1/32"]
  client_ip_headers: ["X-Real-IP"]
  ja4_header: "X-JA4"
scoring:
  thresholds: {metarefresh: 15, pow: 40, deny: 90}
  pow_difficulty: {min: 4, max: 8}
challenge:
  token:
    signing_keys_file: KEYS
feeds:
  - {name: suspicious, type: inline, kind: challengelist, cidrs: ["203.0.113.0/24"]}
  - {name: cloud, type: inline, kind: datacenter, cidrs: ["192.0.2.0/24"]}
  - {name: bad, type: inline, kind: blocklist, cidrs: ["198.51.100.0/24"]}
policies:
  profiles:
    trial: {enforcement: shadow}
`

const (
	browserUA   = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
	browserJA4  = "t13d1516h2_8daaf6152771_b0da82dd1658"
	otherJA4    = "t13d1715h2_5b57614c22b0_3d5424432f57"
	verifyPath  = "/.well-known/aegis/verify"
	acceptHTML  = "text/html,application/xhtml+xml,*/*;q=0.8"
	challengeIP = "203.0.113.10"
)

type challengeStack struct {
	srv        *httptest.Server
	client     *http.Client
	metrics    *telemetry.Metrics
	events     chan engine.Event
	originHits *atomic.Int32
}

func writeTestKeys(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keys.json")
	raw := `{"active_kid":"k1","keys":[{"kid":"k1","alg":"HS256","secret":"` + strings.Repeat("A", 43) + `"}]}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write keys: %v", err)
	}
	return path
}

// newTestChallenger loads cfg's signing keys into a fresh codec and wires a Challenger around it.
func newTestChallenger(t *testing.T, cfg config.Config, metrics *telemetry.Metrics) *challenge.Challenger {
	t.Helper()
	codec := challenge.NewHS256Codec(nil)
	mustLoadCodec(t, codec, cfg.Challenge.Token.SigningKeysFile)
	return challenge.NewChallenger(codec, challenge.NewNonceCache(nil, 0, metrics.IncNonceCacheFull), metrics, cfg.Challenge)
}

func newChallengeStack(t *testing.T) challengeStack {
	t.Helper()
	return newChallengeStackFrom(t, slice5bYAMLTemplate)
}

func newChallengeStackFrom(t *testing.T, tmpl string) challengeStack {
	t.Helper()
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "origin-ok")
	}))
	t.Cleanup(origin.Close)
	yml := strings.NewReplacer("ORIGIN", origin.URL, "KEYS", strconv.Quote(writeTestKeys(t))).Replace(tmpl)
	cfg, err := config.Decode(strings.NewReader(yml))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	feedStore, err := feeds.New(cfg.Feeds)
	if err != nil {
		t.Fatalf("feeds.New: %v", err)
	}
	pol, err := policy.New(cfg.Policies)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	ext := mustIdentity(t, cfg.Identity)
	t.Cleanup(func() { _ = ext.Close() })
	metrics := telemetry.NewMetrics()
	sink := &chanSink{events: make(chan engine.Event, 256)}
	bus := engine.NewEventBus(256, metrics.IncEventsDropped, sink)
	t.Cleanup(bus.Start(context.Background()))
	eng := engine.New(nil, pol, feedStore)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	h, err := proxy.New(eng, ext, metrics, nil, proxy.Options{EventBus: bus, Challenger: newTestChallenger(t, cfg, metrics)})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return challengeStack{srv: srv, client: client, metrics: metrics, events: sink.events, originHits: &hits}
}

type clientID struct{ ip, ua, ja4, accept string }

var browser = clientID{ip: challengeIP, ua: browserUA, ja4: browserJA4, accept: acceptHTML}

type result struct {
	status int
	hdr    http.Header
	body   string
}

func (s challengeStack) do(t *testing.T, method, target string, id clientID, form url.Values, cookies ...*http.Cookie) result {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, s.srv.URL+target, body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("X-Real-IP", id.ip)
	req.Header.Set("User-Agent", id.ua)
	req.Header.Set("X-JA4", id.ja4)
	req.Header.Set("Accept", id.accept)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return result{status: resp.StatusCode, hdr: resp.Header, body: string(raw)}
}

// waitKind drains events until one of kind arrives (other lifecycle events interleave freely).
func (s challengeStack) waitKind(t *testing.T, kind engine.EventKind) engine.Event {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev := <-s.events:
			if ev.Kind == kind {
				return ev
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %s event", kind)
			return engine.Event{}
		}
	}
}

func assertNoStore(t *testing.T, what string, r result) {
	t.Helper()
	if got := r.hdr.Get("Cache-Control"); got != "no-store, private" {
		t.Fatalf("%s Cache-Control = %q, want \"no-store, private\"", what, got)
	}
}

var (
	powFormRe   = regexp.MustCompile(`data-nonce="([^"]+)" data-difficulty="(\d+)"`)
	tokenFieldR = regexp.MustCompile(`name="token" value="([^"]+)"`)
	metaRe      = regexp.MustCompile(`http-equiv="refresh" content="[^"]*url=([^"]+)"`)
)

// solvePoW brute-forces the counter a real browser's WebCrypto loop would find.
func solvePoW(t *testing.T, page string) url.Values {
	t.Helper()
	m, tok := powFormRe.FindStringSubmatch(page), tokenFieldR.FindStringSubmatch(page)
	if m == nil || tok == nil {
		t.Fatalf("PoW page missing nonce/difficulty/token:\n%s", page)
	}
	bits, _ := strconv.Atoi(m[2])
	for i := 0; ; i++ {
		sum := sha256.Sum256([]byte(m[1] + ":" + strconv.Itoa(i)))
		if binary.BigEndian.Uint32(sum[:4])>>(32-bits) == 0 {
			return url.Values{"token": {html.UnescapeString(tok[1])}, "solution": {strconv.Itoa(i)}}
		}
	}
}

func passCookie(t *testing.T, r result) *http.Cookie {
	t.Helper()
	for _, c := range (&http.Response{Header: r.hdr}).Cookies() {
		if c.Name == "aegis_pass" && c.Value != "" {
			if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.MaxAge != 86400 {
				t.Fatalf("pass cookie attributes = %+v, want HttpOnly SameSite=Lax Path=/ Max-Age=86400", c)
			}
			return c
		}
	}
	t.Fatalf("no aegis_pass cookie minted; headers = %v", r.hdr)
	return nil
}

func TestSlice5b_InlinePoWChallengeMintsBoundPassCookie(t *testing.T) {
	s := newChallengeStack(t)
	solved := s.assertPoWChallenge(t, "/account?tab=1", browser)

	// A wrong solution never mints a cookie.
	wrong := url.Values{"token": solved["token"], "solution": {"x"}}
	if r := s.do(t, http.MethodPost, verifyPath, browser, wrong); r.status != http.StatusForbidden || len(r.hdr.Values("Set-Cookie")) != 0 {
		t.Fatalf("wrong solution = %d, want 403 without cookie", r.status)
	}
	if ev := s.waitKind(t, engine.EventChallengeFailed); ev.Reason == "" {
		t.Fatalf("challenge.failed event = %+v", ev)
	}

	// A valid solve mints the bound pass cookie and redirects to the original relative URL.
	ok := s.do(t, http.MethodPost, verifyPath, browser, solved)
	if ok.status != http.StatusSeeOther || ok.hdr.Get("Location") != "/account?tab=1" {
		t.Fatalf("verify = %d Location=%q, want 303 /account?tab=1", ok.status, ok.hdr.Get("Location"))
	}
	assertNoStore(t, "verify", ok)
	cookie := passCookie(t, ok)
	if ev := s.waitKind(t, engine.EventChallengeSolved); ev.TokenID == "" || strings.Contains(ev.TokenID, ".") {
		t.Fatalf("challenge.solved event = %+v, want jti only", ev)
	}

	// Replaying the same solved nonce is rejected even though signature and PoW are valid.
	if r := s.do(t, http.MethodPost, verifyPath, browser, solved); r.status != http.StatusForbidden || len(r.hdr.Values("Set-Cookie")) != 0 {
		t.Fatalf("replay = %d cookies=%v, want 403 without cookie", r.status, r.hdr.Values("Set-Cookie"))
	}

	// Follow-up request with the pass cookie reaches the origin directly.
	if r := s.do(t, http.MethodGet, "/account", browser, nil, cookie); r.status != http.StatusOK || r.body != "origin-ok" {
		t.Fatalf("pass-cookie request = %d %q, want 200 origin-ok", r.status, r.body)
	}

	s.assertRebindRechallenges(t, cookie)

	// A valid pass never overrides an explicit deny.
	blocked := clientID{ip: "198.51.100.7", ua: browserUA, ja4: browserJA4, accept: acceptHTML}
	if r := s.do(t, http.MethodGet, "/account", blocked, nil, cookie); r.status != http.StatusForbidden || strings.Contains(r.body, "data-nonce") {
		t.Fatalf("blocklisted IP with pass cookie = %d, want plain 403 deny", r.status)
	}

	s.assertNonBrowserJSON(t)
	if hits := s.originHits.Load(); hits != 2 {
		t.Fatalf("origin hits = %d, want 2 (only pass-cookie requests)", hits)
	}
}

// assertNonBrowserJSON checks curl gets machine-readable 429 JSON instead of challenge HTML.
func (s challengeStack) assertNonBrowserJSON(t *testing.T) {
	t.Helper()
	curl := s.do(t, http.MethodGet, "/account", clientID{ip: challengeIP, ua: "curl/8.5.0", accept: "*/*"}, nil)
	var body map[string]string
	if curl.status != http.StatusTooManyRequests || json.Unmarshal([]byte(curl.body), &body) != nil || body["error"] == "" {
		t.Fatalf("curl = %d %q, want 429 JSON", curl.status, curl.body)
	}
	assertNoStore(t, "non-browser JSON", curl)
}

// assertPoWChallenge checks the elevated-risk browser receives inline PoW HTML instead of reaching the
// origin, and returns a solved verify form.
func (s challengeStack) assertPoWChallenge(t *testing.T, target string, id clientID) url.Values {
	t.Helper()
	page := s.do(t, http.MethodGet, target, id, nil)
	if page.status != http.StatusForbidden || !strings.Contains(page.hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("challenge page = %d %q, want 403 text/html", page.status, page.hdr.Get("Content-Type"))
	}
	assertNoStore(t, "challenge page", page)
	if csp := page.hdr.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "script-src 'sha256-") {
		t.Fatalf("challenge CSP = %q", csp)
	}
	if !strings.Contains(page.body, "crypto.subtle.digest") || !strings.Contains(page.body, `action="`+verifyPath+`"`) {
		t.Fatalf("PoW page missing WebCrypto solver or verify action:\n%s", page.body)
	}
	if ev := s.waitKind(t, engine.EventChallengeIssued); ev.Action != engine.ActionPoW || ev.Route != "web" {
		t.Fatalf("challenge.issued event = %+v", ev)
	}
	return solvePoW(t, page.body)
}

// assertRebindRechallenges presents cookie with a different JA4 or UA: the cookie is discarded,
// token.binding_mismatch is emitted, and the client is re-challenged — never banned.
func (s challengeStack) assertRebindRechallenges(t *testing.T, cookie *http.Cookie) {
	t.Helper()
	for _, moved := range []clientID{
		{ip: challengeIP, ua: browserUA, ja4: otherJA4, accept: acceptHTML},
		{ip: challengeIP, ua: browserUA + " Chrome/999", ja4: browserJA4, accept: acceptHTML},
	} {
		r := s.do(t, http.MethodGet, "/account", moved, nil, cookie)
		if r.status != http.StatusForbidden || !strings.Contains(r.body, "data-nonce") {
			t.Fatalf("mismatched binding = %d, want PoW re-challenge", r.status)
		}
		cleared := (&http.Response{Header: r.hdr}).Cookies()
		if len(cleared) != 1 || cleared[0].Name != "aegis_pass" || cleared[0].MaxAge >= 0 {
			t.Fatalf("binding mismatch Set-Cookie = %v, want aegis_pass cleared", r.hdr.Values("Set-Cookie"))
		}
		if ev := s.waitKind(t, engine.EventTokenBindingMismatch); ev.TokenID == "" {
			t.Fatalf("token.binding_mismatch event = %+v", ev)
		}
	}
	if r := s.do(t, http.MethodGet, "/account", browser, nil, cookie); r.status != http.StatusOK {
		t.Fatalf("original binding after mismatch = %d, want 200 (no ban)", r.status)
	}
}

func TestSlice5b_MetaRefreshShadowAndTierEscalation(t *testing.T) {
	s := newChallengeStack(t)
	dc := clientID{ip: "192.0.2.7", ua: browserUA, ja4: browserJA4, accept: acceptHTML}

	page := s.do(t, http.MethodGet, "/docs", dc, nil)
	m := metaRe.FindStringSubmatch(page.body)
	if page.status != http.StatusForbidden || m == nil || strings.Contains(page.body, "<script") {
		t.Fatalf("metarefresh page = %d:\n%s", page.status, page.body)
	}
	assertNoStore(t, "metarefresh page", page)
	ok := s.do(t, http.MethodGet, html.UnescapeString(m[1]), dc, nil)
	if ok.status != http.StatusSeeOther || ok.hdr.Get("Location") != "/docs" {
		t.Fatalf("metarefresh verify = %d Location=%q", ok.status, ok.hdr.Get("Location"))
	}
	cookie := passCookie(t, ok)
	if r := s.do(t, http.MethodGet, "/docs", dc, nil, cookie); r.status != http.StatusOK {
		t.Fatalf("metarefresh pass = %d, want 200", r.status)
	}

	// A metarefresh-tier pass does not clear a PoW-tier challenge for the same binding.
	if r := s.do(t, http.MethodGet, "/docs", browser, nil, cookie); r.status != http.StatusForbidden || !strings.Contains(r.body, "data-nonce") {
		t.Fatalf("metarefresh pass at PoW tier = %d, want PoW challenge", r.status)
	}

	// Shadow profile records the would-be challenge but proxies upstream.
	if r := s.do(t, http.MethodGet, "/shadow/page", browser, nil); r.status != http.StatusOK || r.body != "origin-ok" {
		t.Fatalf("shadow challenge = %d %q, want 200 origin-ok", r.status, r.body)
	}
	assertMetricsContain(t, s.metrics, `aegis_decisions_total{action="pow",mode="shadow",route="trial"} 1`)

	// Oversized and non-form submissions fail closed without a cookie.
	big := url.Values{"token": {strings.Repeat("a", 8<<10)}}
	if r := s.do(t, http.MethodPost, verifyPath, browser, big); r.status < 400 || len(r.hdr.Values("Set-Cookie")) != 0 {
		t.Fatalf("oversized verify = %d, want 4xx without cookie", r.status)
	}
}

// What a challenge check sees in an answer is on the answer's event as "<check>:<tag>", so the
// Events tag filter (and an add-on's View events link) finds it, whether the answer passed or not.
func TestSlice5b_ChallengeCheckTagsReachTheAnswersEvent(t *testing.T) {
	s := newChallengeStackFrom(t, strings.Replace(slice5bYAMLTemplate, "challenge:\n", "challenge:\n  automation: {mode: observe, threshold: 80}\n", 1))
	solved := s.assertPoWChallenge(t, "/account", browser)
	solved.Set("signals", `{"wd":true}`)
	if r := s.do(t, http.MethodPost, verifyPath, browser, solved); r.status != http.StatusSeeOther {
		t.Fatalf("verify = %d, want 303: observe never refuses", r.status)
	}
	ev := s.waitKind(t, engine.EventChallengeSolved)
	if ev.Reason != "automation-observed:webdriver" || !slices.Equal(ev.Tags, []string{"automation:webdriver"}) {
		t.Fatalf("challenge.solved reason %q tags %v, want the check's tag", ev.Reason, ev.Tags)
	}
	if !(engine.EventQuery{Tag: "automation:"}).Matches(ev) {
		t.Fatal("GET /api/v1/events?tag=automation: would not find the answer")
	}
}
