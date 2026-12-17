package aegiscmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds/webbotauth"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// oneNetworkMMDB answers every address with ASN 64500, "Test Cloud".
func oneNetworkMMDB() []byte {
	mStr := func(s string) []byte {
		if len(s) < 29 {
			return append([]byte{(2 << 5) | byte(len(s))}, s...) //nolint:gosec // bounded above
		}
		return append([]byte{(2 << 5) | 29, byte(len(s) - 29)}, s...) //nolint:gosec // short static keys
	}
	mU16 := func(v uint16) []byte { return binary.BigEndian.AppendUint16([]byte{(5 << 5) | 2}, v) }
	mU32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32([]byte{(6 << 5) | 4}, v) }
	out := append([]byte{0x00, 0x00, 0x11, 0x00, 0x00, 0x11}, make([]byte, 16)...)
	out = append(out, (7<<5)|2)
	out = append(append(out, mStr("autonomous_system_number")...), mU32(64500)...)
	out = append(append(out, mStr("autonomous_system_organization")...), mStr("Test Cloud")...)
	out = append(append(out, "\xab\xcd\xefMaxMind.com"...), (7<<5)|5)
	out = append(append(out, mStr("node_count")...), mU32(1)...)
	out = append(append(out, mStr("record_size")...), mU16(24)...)
	out = append(append(out, mStr("ip_version")...), mU16(6)...)
	out = append(append(out, mStr("binary_format_major_version")...), mU16(2)...)
	return append(append(out, mStr("binary_format_minor_version")...), mU16(0)...)
}

func datacenterRuntime(t *testing.T, extra string) *runtimeState {
	t.Helper()
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys.json")
	if err := runKeygen([]string{"--out", keys}, io.Discard, io.Discard); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	db := filepath.Join(dir, "asn.mmdb")
	if err := os.WriteFile(db, oneNetworkMMDB(), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Decode(strings.NewReader(fmt.Sprintf(`version: 1
server:
  proxy:
    routes:
      - name: default
        upstream: "http://127.0.0.1:1"
identity:
  trusted_proxies: ["127.0.0.1/32"]
  geoip_asn_mmdb: %q
challenge:
  token:
    signing_keys_file: %q
`, db, keys) + extra))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	rt, err := buildProxy(t.Context(), cfg, telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatalf("buildProxy: %v", err)
	}
	t.Cleanup(func() { _ = rt.idExt.Close(); _ = rt.stateStore.Close() })
	return rt
}

func evaluateFrom(t *testing.T, rt *runtimeState, ip string) (engine.Event, engine.Decision) {
	t.Helper()
	req := httptest.NewRequest("GET", "http://example.test/", nil)
	req.RemoteAddr = "127.0.0.1:5000"
	req.Header.Set("X-Forwarded-For", ip)
	meta, err := rt.idExt.Extract(req)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	dec := rt.eng.Evaluate(t.Context(), meta)
	return ingress.NewEvent(engine.EventRequestAllowed, meta, dec, ""), dec
}

// The preset challenges visitors on a datacenter feed, leaves others and safelisted ones alone, and
// events say which network they came from.
func TestDatacenterChallengePreset(t *testing.T) {
	rt := datacenterRuntime(t, `feeds:
  - {name: hosting, type: inline, kind: datacenter, cidrs: ["203.0.113.0/24"]}
  - {name: good-bot, type: inline, kind: safelist, cidrs: ["203.0.113.200/32"]}
policies:
  profiles:
    default:
      presets: [datacenter-challenge]
`)
	for _, tc := range []struct {
		ip         string
		action     engine.Action
		datacenter bool
	}{
		{"203.0.113.9", engine.ActionPoW, true},
		{"198.51.100.9", engine.ActionAllow, false},
		{"203.0.113.200", engine.ActionAllow, true},
	} {
		ev, dec := evaluateFrom(t, rt, tc.ip)
		if dec.Action != tc.action || ev.Datacenter != tc.datacenter || ev.ASN != 64500 || ev.ASNOrg != "Test Cloud" {
			t.Fatalf("%s: action=%s datacenter=%v asn=%d org=%q, want %s %v 64500 Test Cloud", tc.ip, dec.Action, ev.Datacenter, ev.ASN, ev.ASNOrg, tc.action, tc.datacenter)
		}
	}
	if !rt.feedStore.IsDatacenter(netip.MustParseAddr("203.0.113.9")) || rt.feedStore.IsDatacenter(netip.MustParseAddr("198.51.100.9")) {
		t.Fatal("IsDatacenter does not follow the datacenter feed")
	}
}

// A scraper that changes address on every request is still counted when the bucket is per network.
func TestASNBucketCatchesRotatingAddresses(t *testing.T) {
	rt := datacenterRuntime(t, `behavior:
  enabled: true
  buckets:
    - {name: per_network, scope: asn, window: 1m, limit: 5, score_delta: 50}
`)
	for i := range 5 {
		if _, dec := evaluateFrom(t, rt, fmt.Sprintf("198.51.%d.1", i)); dec.Action != engine.ActionAllow {
			t.Fatalf("request %d: action=%s, want allow under the limit", i+1, dec.Action)
		}
	}
	if _, dec := evaluateFrom(t, rt, "192.0.2.77"); dec.Action == engine.ActionAllow {
		t.Fatalf("sixth request from a new address was allowed (reason %q)", dec.Reason)
	}
}

// A verified signed agent from a datacenter address is challenged unless the operator opts in with
// web_bot_auth.skip_datacenter_challenge; a forged or untrusted signature is challenged either way.
func TestDatacenterChallengeSkipsVerifiedSignedAgents(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := filepath.Join(t.TempDir(), "bot-jwks.json")
	mustWriteFile(t, jwks, fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q,"use":"sig"}]}`, base64.RawURLEncoding.EncodeToString(pub)))
	agent := "https://signed-bot.example.com/.well-known/http-message-signatures-directory"
	thumb := webbotauth.Thumbprint(pub)

	for _, skip := range []bool{false, true} {
		rt := datacenterRuntime(t, fmt.Sprintf(`feeds:
  - {name: hosting, type: inline, kind: datacenter, cidrs: ["203.0.113.0/24"]}
web_bot_auth:
  enabled: true
  hosts: ["example.test"]
  skip_datacenter_challenge: %v
  directories: [{name: signed-bot, agent: %q, path: %q, action: tag}]
policies:
  profiles:
    default:
      presets: [datacenter-challenge]
`, skip, agent, jwks))
		sigIn, sig, agentHdr := signE2ERequest(t, priv, "example.test", agent, thumb)
		_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
		forgedIn, forgedSig, _ := signE2ERequest(t, otherPriv, "example.test", agent, thumb)
		untrustedIn, untrustedSig, untrustedAgent := signE2ERequest(t, priv, "example.test", "https://stranger.example.org", thumb)

		for _, tc := range []struct {
			name, ip, in, sig, agent string
			want                     engine.Action
		}{
			{"verified signed agent from a datacenter", "203.0.113.9", sigIn, sig, agentHdr, map[bool]engine.Action{false: engine.ActionPoW, true: engine.ActionAllow}[skip]},
			{"forged signature from a datacenter", "203.0.113.9", forgedIn, forgedSig, agentHdr, engine.ActionPoW},
			{"untrusted signing agent from a datacenter", "203.0.113.9", untrustedIn, untrustedSig, untrustedAgent, engine.ActionPoW},
			{"unsigned visitor from a datacenter", "203.0.113.9", "", "", "", engine.ActionPoW},
			{"verified signed agent elsewhere", "198.51.100.9", sigIn, sig, agentHdr, engine.ActionAllow},
		} {
			req := httptest.NewRequest("GET", "http://example.test/", nil)
			req.RemoteAddr = "127.0.0.1:5000"
			req.Header.Set("X-Forwarded-For", tc.ip)
			if tc.in != "" {
				req.Header.Set("Signature-Input", tc.in)
				req.Header.Set("Signature", tc.sig)
				req.Header.Set("Signature-Agent", tc.agent)
			}
			meta, err := rt.idExt.Extract(req)
			if err != nil {
				t.Fatal(err)
			}
			if dec := rt.eng.Evaluate(t.Context(), meta); dec.Action != tc.want {
				t.Fatalf("skip_datacenter_challenge=%v, %s: action=%s (reason %q), want %s", skip, tc.name, dec.Action, dec.Reason, tc.want)
			}
		}
	}
}
