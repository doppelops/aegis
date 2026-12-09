package acceptance_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

func mustLoadCodec(t *testing.T, codec *challenge.HS256Codec, keysPath string) {
	t.Helper()
	ks, err := challenge.LoadKeySet(keysPath)
	if err != nil {
		t.Fatalf("LoadKeySet: %v", err)
	}
	commit, err := codec.PrepareReload(ks)
	if err != nil {
		t.Fatalf("PrepareReload: %v", err)
	}
	commit()
}

func TestSlice5a1_HS256DualKeyRotationAndBinding(t *testing.T) {
	dir := t.TempDir()
	keysPath := filepath.Join(dir, "keys.json")
	writeKeys := func(active string, keys []map[string]string) {
		raw, err := json.Marshal(map[string]any{"active_kid": active, "keys": keys})
		if err != nil {
			t.Fatalf("marshal keys: %v", err)
		}
		if err := os.WriteFile(keysPath, raw, 0o600); err != nil {
			t.Fatalf("write keys: %v", err)
		}
	}
	k1 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	k2 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))
	writeKeys("k1", []map[string]string{{"kid": "k1", "alg": "HS256", "secret": k1}})

	clk := fixedClock{now: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
	codec := challenge.NewHS256Codec(clk)
	mustLoadCodec(t, codec, keysPath)

	meta := engine.RequestMeta{
		ClientIP:  netip.MustParseAddr("203.0.113.10"),
		Prefix:    netip.MustParsePrefix("203.0.113.0/24"),
		ASN:       13335,
		JA4:       "t13d1516h2_8daaf6152771_b0da82dd1658",
		UserAgent: "Mozilla/5.0",
	}
	bindKey, strong := challenge.BindingKey(meta, []string{"ja4", "asn", "ua"})
	if !strong {
		t.Fatal("expected ja4+asn+ua binding to be strong")
	}

	tok1, err := codec.Issue(engine.TokenClaims{ExpiresAt: clk.Now().Add(time.Hour), ClearedTier: "pow"}, bindKey)
	if err != nil {
		t.Fatalf("Issue tok1: %v", err)
	}

	// Rotate to k2 while keeping k1 in keys.json: tok1 must remain valid and tok2 signs with k2.
	writeKeys("k2", []map[string]string{
		{"kid": "k2", "alg": "HS256", "secret": k2},
		{"kid": "k1", "alg": "HS256", "secret": k1},
	})
	mustLoadCodec(t, codec, keysPath)

	claims1, status, err := codec.Verify(tok1, bindKey)
	if err != nil || status != engine.TokenValid || claims1.TokenID == "" {
		t.Fatalf("Verify tok1 after rotation = (%+v, %q, %v), want valid with jti", claims1, status, err)
	}
	otherMeta := meta
	otherMeta.UserAgent = "curl/8.5"
	otherBind, _ := challenge.BindingKey(otherMeta, []string{"ja4", "asn", "ua"})
	mismClaims, status, err := codec.Verify(tok1, otherBind)
	if err != nil || status != engine.TokenBindingMismatch || mismClaims.TokenID != claims1.TokenID {
		t.Fatalf("Verify binding mismatch = (%+v, %q, %v), want TokenBindingMismatch with same jti", mismClaims, status, err)
	}

	cfgYAML := fmt.Sprintf("version: 1\nserver:\n  proxy:\n    routes:\n      - name: default\n        upstream: \"http://127.0.0.1:3000\"\nchallenge:\n  token:\n    signing_keys_file: %q\n    require_strong_binding: true\n", keysPath)
	cfg, err := config.Decode(strings.NewReader(cfgYAML))
	if err != nil {
		t.Fatalf("Decode config with signing_keys_file: %v", err)
	}
	if challenge.ConfigHasStrongBinding(cfg) {
		t.Fatal("expected UA-only default config without TLS/headers/MMDB to report weak binding")
	}
}
