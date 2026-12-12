package webbotauth_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds/webbotauth"
	"github.com/doppelops/aegis/pkg/engine"
)

const labelsAgent = "https://bot.example.com/.well-known/http-message-signatures-directory"

// labelsFixture is one trusted directory whose key (optionally) carries a validity window.
type labelsFixture struct {
	v     *webbotauth.Verifier
	priv  ed25519.PrivateKey
	thumb string
	now   time.Time
}

func newLabelsFixture(t *testing.T, keyWindow string, cfg func(*config.WebBotAuthConfig)) labelsFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q,"use":"sig"%s}]}`, base64.RawURLEncoding.EncodeToString(pub), keyWindow)
	path := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(path, []byte(jwks), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1750000000, 0)
	c := config.WebBotAuthConfig{
		Enabled: true, MaxClockSkew: config.Duration(30 * time.Second), MaxSignatureAge: config.Duration(10 * time.Minute),
		Hosts:       []string{"app.example.com"},
		Directories: []config.WebBotAuthDirectoryConfig{{Name: "bot", Agent: labelsAgent, Path: path, Action: "tag"}},
	}
	if cfg != nil {
		cfg(&c)
	}
	v, err := webbotauth.New(c, webbotauth.Options{Clock: fixedClock{t: now}})
	if err != nil {
		t.Fatal(err)
	}
	return labelsFixture{v: v, priv: priv, thumb: webbotauth.Thumbprint(pub), now: now}
}

func (f labelsFixture) eval(t *testing.T, hdr http.Header) engine.SignalResult {
	t.Helper()
	res, err := f.v.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: engine.RequestMeta{Host: "app.example.com", Method: "GET", Path: "/", Headers: hdr}})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// The label precedence: crypto before the clock, a trusted key's own window counts, and a signature
// that is not Web Bot Auth is left alone.
func TestWebBotAuthFailureLabels(t *testing.T) {
	f := newLabelsFixture(t, "", nil)
	n := f.now.Unix()
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)

	for _, tc := range []struct {
		name string
		hdr  http.Header
		want []string
	}{
		{"valid", signWebBotAuth(f.priv, "app.example.com", labelsAgent, f.thumb, "web-bot-auth", "", n-5, n+60, true), []string{"web_bot_auth:verified", "web_bot_auth:bot"}},
		{"genuine but stale is expired", signWebBotAuth(f.priv, "app.example.com", labelsAgent, f.thumb, "web-bot-auth", "", n-400, n-100, true), []string{"web_bot_auth:expired"}},
		{"forged and stale is invalid, not expired", signWebBotAuth(otherPriv, "app.example.com", labelsAgent, f.thumb, "web-bot-auth", "", n-400, n-100, true), []string{"web_bot_auth:invalid"}},
		{"forged in window is invalid", signWebBotAuth(otherPriv, "app.example.com", labelsAgent, f.thumb, "web-bot-auth", "", n-5, n+60, true), []string{"web_bot_auth:invalid"}},
		{"made for another host is invalid", signWebBotAuth(f.priv, "other.example.net", labelsAgent, f.thumb, "web-bot-auth", "", n-5, n+60, true), []string{"web_bot_auth:invalid"}},
		{"agent no directory trusts is unknown", signWebBotAuth(f.priv, "app.example.com", "https://new-bot.example.org", f.thumb, "web-bot-auth", "", n-5, n+60, true), []string{"web_bot_auth:unknown"}},
		{"an API signature with another tag is left alone", signWebBotAuth(f.priv, "app.example.com", labelsAgent, f.thumb, "webhook-v1", "", n-5, n+60, true), nil},
		{"another tag with no Signature-Agent is left alone", signWebBotAuth(f.priv, "app.example.com", "", f.thumb, "other", "", n-5, n+60, false), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := f.eval(t, tc.hdr)
			if !slices.Equal(res.Tags, tc.want) || res.ShortCircuit != "" || res.ScoreDelta != 0 {
				t.Fatalf("result = %+v, want tags %v, no score, no short-circuit", res, tc.want)
			}
		})
	}
}

// A key whose own not-after has passed no longer verifies: its genuine signatures are labelled expired.
func TestWebBotAuthExpiredKeyWindow(t *testing.T) {
	f := newLabelsFixture(t, fmt.Sprintf(`,"exp":%d`, 1750000000-3600), nil)
	n := f.now.Unix()
	res := f.eval(t, signWebBotAuth(f.priv, "app.example.com", labelsAgent, f.thumb, "web-bot-auth", "", n-5, n+60, true))
	if !slices.Equal(res.Tags, []string{"web_bot_auth:expired"}) {
		t.Fatalf("signature from an expired key = %+v, want web_bot_auth:expired", res)
	}
}

// A request that has no signature headers is free, and a label is a shared value, not built per request.
func TestWebBotAuthLabelCost(t *testing.T) {
	f := newLabelsFixture(t, "", nil)
	n := f.now.Unix()
	plain := &engine.EvalSnapshot{Meta: engine.RequestMeta{Host: "app.example.com", Method: "GET", Path: "/", Headers: http.Header{"User-Agent": {"Mozilla/5.0"}}}}
	if allocs := testing.AllocsPerRun(100, func() { _, _ = f.v.Evaluate(context.Background(), plain) }); allocs != 0 {
		t.Fatalf("a request without signature headers allocates %.0f times, want 0", allocs)
	}
	bad := signWebBotAuth(f.priv, "other.example.net", labelsAgent, f.thumb, "web-bot-auth", "", n-5, n+60, true)
	a, b := f.eval(t, bad), f.eval(t, bad)
	if len(a.Tags) != 1 || &a.Tags[0] != &b.Tags[0] {
		t.Fatal("failure labels are built per request; they must be shared static values")
	}
	good := signWebBotAuth(f.priv, "app.example.com", labelsAgent, f.thumb, "web-bot-auth", "", n-5, n+60, true)
	c, d := f.eval(t, good), f.eval(t, good)
	if &c.Tags[0] != &d.Tags[0] {
		t.Fatal("verified tags are built per request; they must be shared static values")
	}
}

// skip_datacenter_challenge only adds a tag to verified agents; it never makes a failure look verified.
func TestWebBotAuthSkipDatacenterTag(t *testing.T) {
	for _, skip := range []bool{false, true} {
		f := newLabelsFixture(t, "", func(c *config.WebBotAuthConfig) { c.SkipDatacenterChallenge = skip })
		n := f.now.Unix()
		ok := f.eval(t, signWebBotAuth(f.priv, "app.example.com", labelsAgent, f.thumb, "web-bot-auth", "", n-5, n+60, true))
		bad := f.eval(t, signWebBotAuth(f.priv, "other.example.net", labelsAgent, f.thumb, "web-bot-auth", "", n-5, n+60, true))
		if got := slices.Contains(ok.Tags, "web_bot_auth:skip_datacenter"); got != skip {
			t.Fatalf("skip=%v: verified tags %v, skip tag present = %v", skip, ok.Tags, got)
		}
		if slices.Contains(bad.Tags, "web_bot_auth:skip_datacenter") || slices.Contains(bad.Tags, "web_bot_auth:verified") {
			t.Fatalf("skip=%v: invalid signature got %v", skip, bad.Tags)
		}
	}
}
