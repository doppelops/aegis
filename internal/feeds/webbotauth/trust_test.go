package webbotauth_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds/webbotauth"
	"github.com/doppelops/aegis/pkg/engine"
)

func evaluateSigned(t *testing.T, v *webbotauth.Verifier, priv ed25519.PrivateKey, kid, signedHost string, now time.Time) engine.Action {
	t.Helper()
	hdr := signWebBotAuth(priv, signedHost, "", kid, "web-bot-auth", "", now.Unix(), now.Unix()+60, false)
	res, err := v.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: engine.RequestMeta{Host: signedHost, Authority: signedHost, Method: "GET", Path: "/", Headers: hdr}})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	return res.ShortCircuit
}

func TestSignatureMustBeForOneOfOurHosts(t *testing.T) {
	now := time.Unix(1750000000, 0)
	_, priv, path := makeTestKeyAndJWKS(t, "k")
	tests := []struct {
		name, signedHost string
		hosts            []string
		want             engine.Action
	}{
		{"our host", "app.example.com", []string{"app.example.com"}, engine.ActionAllow},
		{"our host with port, case and trailing dot", "App.Example.com.:8443", []string{"app.example.com"}, engine.ActionAllow},
		{"our IPv6 address", "[2001:db8::1]:8443", []string{"2001:db8::1"}, engine.ActionAllow},
		{"someone else's host", "attacker.example", []string{"app.example.com"}, ""},
		{"no hosts known", "app.example.com", nil, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, err := webbotauth.New(config.WebBotAuthConfig{
				Enabled: true, MaxSignatureAge: config.Duration(10 * time.Minute), Hosts: tc.hosts,
				Directories: []config.WebBotAuthDirectoryConfig{{Name: "bot", Path: path}},
			}, webbotauth.Options{Clock: fixedClock{t: now}})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if got := evaluateSigned(t, v, priv, "k", tc.signedHost, now); got != tc.want {
				t.Fatalf("short circuit = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestKeyValidityWindow(t *testing.T) {
	now := time.Unix(1750000000, 0)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tests := []struct {
		name, window string
		want         engine.Action
	}{
		{"no window", "", engine.ActionAllow},
		{"inside window in seconds", `,"nbf":1749000000,"exp":1751000000`, engine.ActionAllow},
		{"inside window in milliseconds", `,"nbf":1749000000000,"exp":1751000000000`, engine.ActionAllow},
		{"expired", `,"exp":1749000000`, ""},
		{"expired in milliseconds", `,"exp":1749000000000`, ""},
		{"not valid yet", `,"nbf":1751000000`, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "jwks.json")
			jwks := fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k","x":%q%s}]}`, base64.RawURLEncoding.EncodeToString(pub), tc.window)
			if err := os.WriteFile(path, []byte(jwks), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			v, err := webbotauth.New(config.WebBotAuthConfig{
				Enabled: true, MaxSignatureAge: config.Duration(10 * time.Minute), Hosts: []string{"app.example.com"},
				Directories: []config.WebBotAuthDirectoryConfig{{Name: "bot", Path: path}},
			}, webbotauth.Options{Clock: fixedClock{t: now}})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if got := evaluateSigned(t, v, priv, "k", "app.example.com", now); got != tc.want {
				t.Fatalf("short circuit = %q, want %q", got, tc.want)
			}
		})
	}
}
