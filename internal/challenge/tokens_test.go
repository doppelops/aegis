package challenge_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

type stepClock struct{ now time.Time }

func (c *stepClock) Now() time.Time { return c.now }

func makeKeyJSON(t *testing.T, active string, keys ...map[string]string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"active_kid": active, "keys": keys})
	if err != nil {
		t.Fatalf("marshal keys: %v", err)
	}
	return raw
}

func b64Key(b byte, n int) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, n))
}

func TestParseAndLoadKeySetValidation(t *testing.T) {
	secret := b64Key(0xaa, 32)
	valid := makeKeyJSON(t, "k1", map[string]string{"kid": "k1", "alg": "HS256", "secret": secret})
	if _, err := challenge.ParseKeySet(valid); err != nil {
		t.Fatalf("ParseKeySet valid failed: %v", err)
	}

	badCases := []struct {
		name string
		raw  []byte
	}{
		{"invalid json", []byte("{not-json")},
		{"unknown field", []byte(`{"active_kid":"k1","extra":1,"keys":[{"kid":"k1","alg":"HS256","secret":"` + secret + `"}]}`)},
		{"trailing json", append(valid, []byte("{}")...)},
		{"empty active_kid", makeKeyJSON(t, "", map[string]string{"kid": "k1", "alg": "HS256", "secret": secret})},
		{"missing active_kid in keys", makeKeyJSON(t, "k2", map[string]string{"kid": "k1", "alg": "HS256", "secret": secret})},
		{"wrong alg", makeKeyJSON(t, "k1", map[string]string{"kid": "k1", "alg": "EdDSA", "secret": secret})},
		{"short key", makeKeyJSON(t, "k1", map[string]string{"kid": "k1", "alg": "HS256", "secret": b64Key(0xaa, 16)})},
		{"duplicate kid", makeKeyJSON(t, "k1",
			map[string]string{"kid": "k1", "alg": "HS256", "secret": secret},
			map[string]string{"kid": "k1", "alg": "HS256", "secret": b64Key(0xbb, 32)},
		)},
	}
	for _, tc := range badCases {
		if _, err := challenge.ParseKeySet(tc.raw); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		} else if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: error leaked secret: %v", tc.name, err)
		}
	}

	dir := t.TempDir()
	if _, err := challenge.LoadKeySet(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("expected missing file error")
	}
	if _, err := challenge.LoadKeySet(dir); err == nil {
		t.Error("expected directory error")
	}
	bigPath := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte(" "), (64<<10)+10), 0o600); err != nil {
		t.Fatalf("write big file: %v", err)
	}
	if _, err := challenge.LoadKeySet(bigPath); err == nil {
		t.Error("expected oversized file error")
	}
}

func mustInitCodec(t *testing.T, clk engine.Clock, raw []byte) *challenge.HS256Codec {
	t.Helper()
	ks, err := challenge.ParseKeySet(raw)
	if err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
	codec := challenge.NewHS256Codec(clk)
	commit, err := codec.PrepareReload(ks)
	if err != nil {
		t.Fatalf("PrepareReload: %v", err)
	}
	commit()
	return codec
}

func TestHS256CodecLifecycleAndTampering(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)}
	if _, err := challenge.NewHS256Codec(clk).Issue(engine.TokenClaims{ExpiresAt: clk.Now().Add(time.Minute)}, "b"); err == nil {
		t.Fatal("expected Issue on uninitialized codec to fail")
	}
	codec := mustInitCodec(t, clk, makeKeyJSON(t, "k1", map[string]string{"kid": "k1", "alg": "HS256", "secret": b64Key(0x11, 32)}))

	for _, badExp := range []time.Time{clk.Now(), clk.Now().Add(500 * time.Millisecond)} {
		if _, err := codec.Issue(engine.TokenClaims{ExpiresAt: badExp}, "b"); err == nil {
			t.Fatalf("expected expiry %v to fail", badExp)
		}
	}
	tok, err := codec.Issue(engine.TokenClaims{ExpiresAt: clk.Now().Add(time.Hour), ClearedTier: "pow"}, "bind-a")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	claims, status, err := codec.Verify(tok, "bind-a")
	if err != nil || status != engine.TokenValid || claims.ClearedTier != "pow" || claims.TokenID == "" {
		t.Fatalf("Verify valid = (%+v, %q, %v)", claims, status, err)
	}

	// Tampered payload or alg=none must report TokenInvalidMAC before trusting claims.
	parts := strings.Split(tok, ".")
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`))
	if _, st, _ := codec.Verify(noneHdr+"."+parts[1]+"."+parts[2], "bind-a"); st != engine.TokenInvalidMAC {
		t.Fatalf("alg=none status = %q, want invalid_mac", st)
	}
	tamperedPay := base64.RawURLEncoding.EncodeToString([]byte(`{"jti":"evil","iat":1,"exp":9999999999,"bh":"x"}`))
	if _, st, _ := codec.Verify(parts[0]+"."+tamperedPay+"."+parts[2], "bind-a"); st != engine.TokenInvalidMAC {
		t.Fatalf("tampered payload status = %q, want invalid_mac", st)
	}

	// Expiry check using injected clock (zero time.Sleep).
	clk.now = clk.now.Add(2 * time.Hour)
	if _, st, _ := codec.Verify(tok, "bind-a"); st != engine.TokenExpired {
		t.Fatalf("expired token status = %q, want expired", st)
	}

	// Clear drops all keys cleanly.
	codec.Clear()
	if _, st, err := codec.Verify(tok, "bind-a"); err == nil || st != engine.TokenInvalidMAC {
		t.Fatalf("after Clear Verify = (%q, %v), want error", st, err)
	}
}

func TestBindingKeyAndConfigHasStrongBinding(t *testing.T) {
	m1 := engine.RequestMeta{JA4: "a;ua=1", UserAgent: "b"}
	m2 := engine.RequestMeta{JA4: "a", UserAgent: "ua=1;b"}
	k1, s1 := challenge.BindingKey(m1, []string{"ja4", "ua"})
	k2, s2 := challenge.BindingKey(m2, []string{"ja4", "ua"})
	if !s1 || !s2 || k1 == k2 {
		t.Fatalf("length-prefixed binding collision or weak flag: (%q,%v) vs (%q,%v)", k1, s1, k2, s2)
	}

	if _, strong := challenge.BindingKey(engine.RequestMeta{UserAgent: "Mozilla/5.0"}, []string{"ja4", "asn", "ua"}); strong {
		t.Fatal("UA-only runtime request should report strong=false")
	}
	if _, strong := challenge.BindingKey(engine.RequestMeta{Prefix: netip.MustParsePrefix("203.0.113.0/24")}, []string{"ip_prefix", "ua"}); !strong {
		t.Fatal("ip_prefix runtime request should report strong=true")
	}

	cfg := config.Default()
	if challenge.ConfigHasStrongBinding(cfg) {
		t.Fatal("default config without TLS/JA4/ASN/ip_prefix must be weak")
	}
	cfgTLS := config.Default()
	cfgTLS.Server.TLS.Enabled = true
	if !challenge.ConfigHasStrongBinding(cfgTLS) {
		t.Fatal("TLS-enabled config with ja4 bind_field must be strong")
	}
	cfgPrefix := config.Default()
	cfgPrefix.Challenge.Token.BindFields = config.StringList{"ip_prefix", "ua"}
	if !challenge.ConfigHasStrongBinding(cfgPrefix) {
		t.Fatal("ip_prefix bind_field must be strong")
	}
	cfgASNNoTrust := config.Default()
	cfgASNNoTrust.Identity.TrustedProxies = nil
	cfgASNNoTrust.Identity.ASNHeader = "X-ASN"
	if challenge.ConfigHasStrongBinding(cfgASNNoTrust) {
		t.Fatal("asn_header without trusted_proxies must be weak")
	}
	cfgJA4NoTrust := config.Default()
	cfgJA4NoTrust.Identity.TrustedProxies = nil
	cfgJA4NoTrust.Identity.JA4Header = "X-JA4"
	if challenge.ConfigHasStrongBinding(cfgJA4NoTrust) {
		t.Fatal("ja4_header without trusted_proxies must be weak")
	}
	cfgASN := config.Default()
	cfgASN.Identity.ASNHeader = "X-ASN"
	if !challenge.ConfigHasStrongBinding(cfgASN) {
		t.Fatal("asn_header with trusted_proxies and asn bind_field must be strong")
	}
}

func FuzzParseKeySet(f *testing.F) {
	f.Add([]byte(`{"active_kid":"k1","keys":[{"kid":"k1","alg":"HS256","secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(_ *testing.T, raw []byte) {
		_, _ = challenge.ParseKeySet(raw)
	})
}

func FuzzHS256Verify(f *testing.F) {
	clk := &stepClock{now: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)}
	ks, err := challenge.ParseKeySet([]byte(`{"active_kid":"k1","keys":[{"kid":"k1","alg":"HS256","secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`))
	if err != nil {
		f.Fatalf("seed keyset: %v", err)
	}
	codec := challenge.NewHS256Codec(clk)
	commit, err := codec.PrepareReload(ks)
	if err != nil {
		f.Fatalf("PrepareReload: %v", err)
	}
	commit()
	validTok, err := codec.Issue(engine.TokenClaims{ExpiresAt: clk.Now().Add(time.Hour)}, "seed-bind")
	if err != nil {
		f.Fatalf("Issue seed: %v", err)
	}
	f.Add(validTok, "seed-bind")
	f.Add("a.b.c", "")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, tok, bind string) {
		claims, status, err := codec.Verify(tok, bind)
		if err != nil {
			t.Fatalf("unexpected error on initialized codec: %v", err)
		}
		if status == engine.TokenValid && claims.TokenID == "" {
			t.Fatal("valid token returned empty TokenID")
		}
	})
}

func TestHS256VerifyAllocBudget(t *testing.T) {
	// Hard allocs/op regression gate per docs/ENGINEERING.md §5 (~27 non-race, ~34 under -race on Go 1.26).
	const maxHS256VerifyAllocs = 36
	clk := &stepClock{now: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)}
	codec := mustInitCodec(t, clk, []byte(`{"active_kid":"k1","keys":[{"kid":"k1","alg":"HS256","secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`))
	tok, err := codec.Issue(engine.TokenClaims{ExpiresAt: clk.Now().Add(time.Hour)}, "ja4=1:x;ua=1:y;")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		if _, st, _ := codec.Verify(tok, "ja4=1:x;ua=1:y;"); st != engine.TokenValid {
			t.Fatalf("unexpected status %q", st)
		}
	}); allocs > maxHS256VerifyAllocs {
		t.Fatalf("HS256Codec.Verify allocs = %.1f, want <= %d", allocs, maxHS256VerifyAllocs)
	}
}

func BenchmarkHS256Verify(b *testing.B) {
	clk := &stepClock{now: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)}
	ks, err := challenge.ParseKeySet([]byte(`{"active_kid":"k1","keys":[{"kid":"k1","alg":"HS256","secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`))
	if err != nil {
		b.Fatalf("ParseKeySet: %v", err)
	}
	codec := challenge.NewHS256Codec(clk)
	commit, _ := codec.PrepareReload(ks)
	commit()
	tok, err := codec.Issue(engine.TokenClaims{ExpiresAt: clk.Now().Add(time.Hour)}, "ja4=1:x;ua=1:y;")
	if err != nil {
		b.Fatalf("Issue: %v", err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, st, _ := codec.Verify(tok, "ja4=1:x;ua=1:y;"); st != engine.TokenValid {
			b.Fatalf("unexpected status %q", st)
		}
	}
}
