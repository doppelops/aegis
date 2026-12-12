package webbotauth_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds/webbotauth"
	"github.com/doppelops/aegis/pkg/engine"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

func makeTestKeyAndJWKS(t testing.TB, kid string) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	x := base64.RawURLEncoding.EncodeToString(pub)
	kidField := ""
	if kid != "" {
		kidField = fmt.Sprintf(`,"kid":%q`, kid)
	}
	jwks := fmt.Sprintf(`{"keys":[{"kty":"RSA","n":"ignored"},{"kty":"OKP","crv":"Ed25519","x":%q,"use":"sig"%s}]}`, x, kidField)
	p := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(p, []byte(jwks), 0o600); err != nil {
		t.Fatalf("WriteFile jwks: %v", err)
	}
	return pub, priv, p
}

func signWebBotAuth(priv ed25519.PrivateKey, host, agentURL, keyID, tag, alg string, created, expires int64, includeAgent bool) http.Header {
	hdr := http.Header{}
	comps := []string{"@authority"}
	lines := []string{fmt.Sprintf(`"@authority": %s`, strings.ToLower(host))}
	if agentURL != "" {
		hdr.Set("Signature-Agent", fmt.Sprintf("%q", agentURL))
		if includeAgent {
			comps = append(comps, "signature-agent")
			lines = append(lines, fmt.Sprintf(`"signature-agent": %q`, agentURL))
		}
	}
	quotedComps := make([]string, len(comps))
	for i, c := range comps {
		quotedComps[i] = `"` + c + `"`
	}
	algParam := ""
	if alg != "" {
		algParam = fmt.Sprintf(`;alg=%q`, alg)
	}
	params := fmt.Sprintf(`(%s);created=%d;expires=%d;keyid=%q;tag=%q%s`, strings.Join(quotedComps, " "), created, expires, keyID, tag, algParam)
	lines = append(lines, `"@signature-params": `+params)
	sig := ed25519.Sign(priv, []byte(strings.Join(lines, "\n")))
	hdr.Set("Signature-Input", "sig1="+params)
	hdr.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")
	return hdr
}

func TestWebBotAuthVerifyAllowTagAndThumbprint(t *testing.T) {
	now := time.Unix(1750000000, 0)
	pub1, priv1, path1 := makeTestKeyAndJWKS(t, "")
	_, priv2, path2 := makeTestKeyAndJWKS(t, "rot-key-2")
	thumb1 := webbotauth.Thumbprint(pub1)

	var verified, invalid atomic.Int32
	v, err := webbotauth.New(config.WebBotAuthConfig{
		Enabled:         true,
		MaxClockSkew:    config.Duration(time.Minute),
		MaxSignatureAge: config.Duration(10 * time.Minute),
		Hosts:           []string{"app.example.com"},
		Directories: []config.WebBotAuthDirectoryConfig{
			{Name: "crawler-a", Agent: "https://crawler-a.example.com/.well-known/http-message-signatures-directory", Path: path1, Action: "allow"},
			{Name: "agent-b", Path: path2, Action: "tag"},
		},
	}, webbotauth.Options{
		Clock: fixedClock{t: now},
		OnVerify: func(res string) {
			if res == "verified" {
				verified.Add(1)
			} else {
				invalid.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatalf("webbotauth.New: %v", err)
	}

	// 1. Valid Ed25519 signature matched by RFC 7638 thumbprint + Signature-Agent origin -> ActionAllow.
	hdr1 := signWebBotAuth(priv1, "App.Example.com", "https://crawler-a.example.com", thumb1, "web-bot-auth", "", now.Unix()-10, now.Unix()+290, true)
	res1, err := v.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: engine.RequestMeta{Host: "app.example.com", Method: "GET", Path: "/", Headers: hdr1}})
	if err != nil || res1.ShortCircuit != engine.ActionAllow || !slices.Contains(res1.Tags, "web_bot_auth:crawler-a") {
		t.Fatalf("valid allow sig = (%+v, %v), want ActionAllow + tag", res1, err)
	}

	// 2. Valid Ed25519 signature matched by explicit kid with action: tag -> tags only (no short-circuit).
	hdr2 := signWebBotAuth(priv2, "app.example.com", "", "rot-key-2", "web-bot-auth", "ed25519", now.Unix(), now.Unix()+120, false)
	res2, err := v.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: engine.RequestMeta{Host: "app.example.com", Method: "GET", Path: "/", Headers: hdr2}})
	if err != nil || res2.ShortCircuit != "" || !slices.Contains(res2.Tags, "web_bot_auth:agent-b") {
		t.Fatalf("valid tag sig = (%+v, %v), want tag-only", res2, err)
	}
	if verified.Load() != 2 || invalid.Load() != 0 {
		t.Fatalf("counts = (%d, %d), want (2, 0)", verified.Load(), invalid.Load())
	}
}

// attackCase is a request that must not verify; want is the label it gets ("" = not a Web Bot Auth attempt).
type attackCase struct {
	name string
	want string
	host string
	hdr  http.Header
}

func assertAttackLabels(t *testing.T, v *webbotauth.Verifier, cases []attackCase, counts func() map[string]int) {
	t.Helper()
	wantCounts := map[string]int{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := v.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: engine.RequestMeta{Host: tc.host, Method: "GET", Path: "/", Headers: tc.hdr}})
			if err != nil || res.ShortCircuit != "" || res.ScoreDelta != 0 {
				t.Fatalf("%s unexpectedly verified or scored: (%+v, %v)", tc.name, res, err)
			}
			var wantTags []string
			if tc.want != "" {
				wantTags = []string{"web_bot_auth:" + tc.want}
			}
			if !slices.Equal(res.Tags, wantTags) {
				t.Fatalf("%s tags = %v, want %v", tc.name, res.Tags, wantTags)
			}
		})
		if tc.want != "" {
			wantCounts[tc.want]++
		}
	}
	if got := counts(); !maps.Equal(got, wantCounts) {
		t.Fatalf("metric outcomes = %v, want %v", got, wantCounts)
	}
}

func TestWebBotAuthRejectsAttacksAndReloadRotatesKeys(t *testing.T) {
	now := time.Unix(1750000000, 0)
	pub, priv, jwksPath := makeTestKeyAndJWKS(t, "")
	thumb := webbotauth.Thumbprint(pub)
	agentURL := "https://bot.example.com/.well-known/http-message-signatures-directory"

	var mu sync.Mutex
	seen := map[string]int{}
	v, err := webbotauth.New(config.WebBotAuthConfig{
		Enabled:         true,
		MaxClockSkew:    config.Duration(30 * time.Second),
		MaxSignatureAge: config.Duration(5 * time.Minute),
		Hosts:           []string{"app.example.com"},
		Directories:     []config.WebBotAuthDirectoryConfig{{Name: "bot", Agent: agentURL, Path: jwksPath, Action: "allow"}},
	}, webbotauth.Options{Clock: fixedClock{t: now}, OnVerify: func(r string) {
		mu.Lock()
		seen[r]++
		mu.Unlock()
	}})
	if err != nil {
		t.Fatalf("webbotauth.New: %v", err)
	}

	cases := []attackCase{
		{name: "cross-host replay", want: "invalid", host: "victim.example.com", hdr: signWebBotAuth(priv, "evil.example.com", agentURL, thumb, "web-bot-auth", "", now.Unix(), now.Unix()+60, true)},
		{name: "expired signature", want: "expired", host: "app.example.com", hdr: signWebBotAuth(priv, "app.example.com", agentURL, thumb, "web-bot-auth", "", now.Unix()-200, now.Unix()-60, true)},
		{name: "validity window exceeds max_signature_age", want: "invalid", host: "app.example.com", hdr: signWebBotAuth(priv, "app.example.com", agentURL, thumb, "web-bot-auth", "", now.Unix(), now.Unix()+600, true)},
		{name: "wrong tag", want: "", host: "app.example.com", hdr: signWebBotAuth(priv, "app.example.com", agentURL, thumb, "other-tag", "", now.Unix(), now.Unix()+60, true)},
		{name: "unsupported alg", want: "invalid", host: "app.example.com", hdr: signWebBotAuth(priv, "app.example.com", agentURL, thumb, "web-bot-auth", "rsa-pss-sha512", now.Unix(), now.Unix()+60, true)},
		{name: "uncovered Signature-Agent", want: "invalid", host: "app.example.com", hdr: signWebBotAuth(priv, "app.example.com", agentURL, thumb, "web-bot-auth", "", now.Unix(), now.Unix()+60, false)},
		{name: "mismatched Signature-Agent", want: "unknown", host: "app.example.com", hdr: signWebBotAuth(priv, "app.example.com", "https://impostor.example.com", thumb, "web-bot-auth", "", now.Unix(), now.Unix()+60, true)},
		{name: "omitted Signature-Agent when directory pins agent", want: "unknown", host: "app.example.com", hdr: signWebBotAuth(priv, "app.example.com", "", thumb, "web-bot-auth", "", now.Unix(), now.Unix()+60, false)},
		{name: "empty SF Signature-Agent", want: "invalid", host: "app.example.com", hdr: func() http.Header {
			h := signWebBotAuth(priv, "app.example.com", "", thumb, "web-bot-auth", "", now.Unix(), now.Unix()+60, false)
			h["Signature-Agent"] = []string{`""`}
			return h
		}()},
		{name: "multi-header Signature-Agent smuggling", want: "invalid", host: "app.example.com", hdr: func() http.Header {
			h := signWebBotAuth(priv, "app.example.com", "", thumb, "web-bot-auth", "", now.Unix(), now.Unix()+60, false)
			h["Signature-Agent"] = []string{"", fmt.Sprintf("%q", "https://impostor.example.com")}
			return h
		}()},
		{name: "int64 overflow created/expires bypass", want: "invalid", host: "app.example.com", hdr: signWebBotAuth(priv, "app.example.com", agentURL, thumb, "web-bot-auth", "", -200, 9223372036854775707, true)},
	}
	assertAttackLabels(t, v, cases, func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		return maps.Clone(seen)
	})

	// Multiple Signature-Input / Signature header lines (RFC 9421 / RFC 9110 §5.3) verify when valid on line 2.
	multiHdr := signWebBotAuth(priv, "app.example.com", agentURL, thumb, "web-bot-auth", "", now.Unix(), now.Unix()+60, true)
	multiHdr["Signature-Input"] = append([]string{`cdn=("@authority");created=1750000000;expires=1750000060;keyid="cdn";tag="other"`}, multiHdr["Signature-Input"]...)
	multiHdr["Signature"] = append([]string{`cdn=:` + base64.StdEncoding.EncodeToString(make([]byte, 64)) + `:`}, multiHdr["Signature"]...)
	if res, err := v.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: engine.RequestMeta{Host: "app.example.com", Method: "GET", Path: "/", Headers: multiHdr}}); err != nil || res.ShortCircuit != engine.ActionAllow {
		t.Fatalf("multi-header RFC 9421 verification failed: (%+v, %v)", res, err)
	}

	// Corrupt JWKS fails reload closed, preserving previous keyset.
	badPath := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(badPath, []byte(`{"error":"bad"}`), 0o600)
	if _, err := v.PrepareReload(config.WebBotAuthConfig{
		Enabled: true, MaxClockSkew: config.Duration(time.Minute), MaxSignatureAge: config.Duration(5 * time.Minute),
		Hosts:       []string{"app.example.com"},
		Directories: []config.WebBotAuthDirectoryConfig{{Name: "bot", Path: badPath}},
	}); err == nil {
		t.Fatal("expected corrupt JWKS reload to fail closed")
	}
}

func TestWebBotAuthParserHardening(t *testing.T) {
	for _, badIn := range []string{
		`sig1=("@authority");created=1;expires=2;keyid="k";tag="web-bot-auth";alg=rsa-pss`,
		`sig1=("@authority");created=1;expires=2;keyid="k";tag="web-bot-auth";alg`,
		`sig1=("@authority");created=1;created=2;expires=3;keyid="k";tag="web-bot-auth"`,
		`sig1=("@authority");created=1;expires=2;keyid="k";tag="web-bot-auth", sig1=("@authority");created=1;expires=2;keyid="k";tag="web-bot-auth"`,
		"sig1=(\"@authority\");created=1;expires=2;keyid=\"k\";tag=\"web-bot-auth\"\n",
	} {
		if _, err := webbotauth.ParseSignatureInput(badIn); err == nil {
			t.Fatalf("ParseSignatureInput unexpectedly accepted %q", badIn)
		}
	}
	b64 := base64.StdEncoding.EncodeToString(make([]byte, 64))
	for _, badSig := range []string{
		`sig1=:` + b64 + `:TRAILING`,
		`sig1=:` + b64 + `:, sig1=:` + b64 + `:`,
	} {
		if _, err := webbotauth.ParseSignature(badSig); err == nil {
			t.Fatalf("ParseSignature unexpectedly accepted %q", badSig)
		}
	}
}

func BenchmarkEvaluateNoHeaders(b *testing.B) {
	_, _, jwksPath := makeTestKeyAndJWKS(b, "")
	v, err := webbotauth.New(config.WebBotAuthConfig{
		Enabled: true, MaxClockSkew: config.Duration(time.Minute), MaxSignatureAge: config.Duration(10 * time.Minute),
		Hosts:       []string{"app.example.com"},
		Directories: []config.WebBotAuthDirectoryConfig{{Name: "bot", Path: jwksPath}},
	}, webbotauth.Options{})
	if err != nil {
		b.Fatal(err)
	}
	snap := &engine.EvalSnapshot{Meta: engine.RequestMeta{Host: "example.com", Method: "GET", Path: "/", Headers: http.Header{"User-Agent": {"Mozilla/5.0"}}}}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		_, _ = v.Evaluate(ctx, snap)
	}
}

func FuzzParseSignatureHeaders(f *testing.F) {
	f.Add(`sig1=("@authority" "signature-agent");created=1700000000;expires=1700000300;keyid="abc";tag="web-bot-auth"`, `sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:`, `"https://bot.example.com"`)
	f.Add(`a=("@authority");keyid="x\"y"`, `a=:bad:`, `"unterminated`)
	f.Add(``, ``, ``)
	f.Fuzz(func(_ *testing.T, sigIn, sig, agent string) {
		_, _ = webbotauth.ParseSignatureInput(sigIn)
		_, _ = webbotauth.ParseSignature(sig)
		_, _ = webbotauth.UnquoteStructuredString(agent)
	})
}

func FuzzParseJWKS(f *testing.F) {
	f.Add(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`)
	f.Add(`{"keys":[]}`)
	f.Add(`{}`)
	f.Fuzz(func(_ *testing.T, body string) {
		_, _ = webbotauth.ParseJWKS(strings.NewReader(body))
	})
}
