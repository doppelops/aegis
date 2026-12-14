package challenge_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// The pinned pow-argon2id vector. A browser solver must reproduce these bytes exactly.
const (
	vecNonce    = "aegis-test-nonce"
	vecSolution = "22"
	vecSalt     = "0b5e85e3069ed182e3cacec941cbe5f9"
	vecDigest   = "067c3fda604d51edf85b404908ed6296e0915ac21cba134ac9c3a111bb4e14b7"
)

func TestArgon2idVector(t *testing.T) {
	salt := sha256.Sum256([]byte("aegis-pow-v1:" + vecNonce))
	if got := hex.EncodeToString(salt[:16]); got != vecSalt {
		t.Fatalf("salt = %s, want %s", got, vecSalt)
	}
	if got := hex.EncodeToString(challenge.Argon2Digest(vecNonce, vecSolution, 4096, 1, 1)); got != vecDigest {
		t.Fatalf("digest = %s, want %s", got, vecDigest)
	}
}

const argonBits = 2

func argonConfig(c *config.ChallengeConfig) {
	c.DefaultKind = "pow-argon2id"
	c.PoW.Argon2MemoryKiB, c.PoW.Argon2Bits = 1024, argonBits
}

// issueArgon serves an Argon2id challenge and returns one correct and one wrong submission for it.
func issueArgon(t *testing.T, h harness) (good, bad url.Values) {
	t.Helper()
	rec, form := h.issue(t, "/", strongMeta, powDec)
	m := nonceRe.FindStringSubmatch(rec.Body.String())
	if m == nil || m[2] != strconv.Itoa(argonBits) {
		t.Fatalf("page difficulty = %v, want argon2_bits %d rather than the SHA-256 difficulty", m, argonBits)
	}
	token := form.Get("token")
	for i := 0; good == nil || bad == nil; i++ {
		s := strconv.Itoa(i)
		sum := challenge.Argon2Digest(m[1], s, 1024, 1, 1)
		if binary.BigEndian.Uint64(sum[:8])>>(64-argonBits) == 0 {
			good = url.Values{"token": {token}, "solution": {s}}
		} else {
			bad = url.Values{"token": {token}, "solution": {s}}
		}
	}
	return good, bad
}

func wantVerify(t *testing.T, h harness, form url.Values, meta engine.RequestMeta, status int, reason string) {
	t.Helper()
	rec, res := h.verify(http.MethodPost, form, meta)
	if rec.Code != status || res.Status != status || (reason != "" && res.Reason != reason) || res.Solved != (reason == "") {
		t.Fatalf("Verify = %d %+v, want %d %q", rec.Code, res, status, reason)
	}
}

func TestArgon2idSolveOnce(t *testing.T) {
	h := newHarness(t, 0, argonConfig)
	good, _ := issueArgon(t, h)
	wantVerify(t, h, good, strongMeta, http.StatusSeeOther, "")
	wantVerify(t, h, good, strongMeta, http.StatusForbidden, "replayed")
}

// A heavy check spends the challenge first, so one challenge buys one Argon2id run, right or wrong.
func TestArgon2idWrongAnswerSpendsChallenge(t *testing.T) {
	h := newHarness(t, 0, argonConfig)
	good, bad := issueArgon(t, h)
	wantVerify(t, h, bad, strongMeta, http.StatusForbidden, "invalid-solution")
	wantVerify(t, h, good, strongMeta, http.StatusForbidden, "replayed")
}

func TestArgon2idMalformedAnswerRunsNothing(t *testing.T) {
	h := newHarness(t, 0, argonConfig)
	good, _ := issueArgon(t, h)
	for _, s := range []string{"", "abc", "-1", strings.Repeat("1", 17)} {
		wantVerify(t, h, url.Values{"token": good["token"], "solution": {s}}, strongMeta, http.StatusForbidden, "invalid-solution")
	}
	wantVerify(t, h, good, strongMeta, http.StatusSeeOther, "")
}

func TestArgon2idBusyServerKeepsChallengeUsable(t *testing.T) {
	h := newHarness(t, 0, argonConfig)
	good, _ := issueArgon(t, h)
	release := h.chal.OccupyHeavySlots()
	wantVerify(t, h, good, strongMeta, http.StatusServiceUnavailable, "verify-busy")
	release()
	wantVerify(t, h, good, strongMeta, http.StatusSeeOther, "")
}

func TestArgon2idConcurrencySetting(t *testing.T) {
	h := newHarness(t, 0, nil)
	if got, want := h.chal.HeavySlots(), min(runtime.GOMAXPROCS(0), 4); got != want {
		t.Fatalf("default slots = %d, want %d", got, want)
	}
	cfg := config.Default().Challenge
	cfg.PoW.Argon2MaxConcurrent = 7
	h.chal.SetConfig(cfg)
	if got := h.chal.HeavySlots(); got != 7 {
		t.Fatalf("slots after reload = %d, want 7", got)
	}
}

// The algorithm is signed into the token, so a config reload does not change challenges already issued.
func TestArgon2idChallengeSurvivesReload(t *testing.T) {
	h := newHarness(t, 0, argonConfig)
	good, _ := issueArgon(t, h)
	h.chal.SetConfig(config.Default().Challenge)
	wantVerify(t, h, good, strongMeta, http.StatusSeeOther, "")
}

// pow-sha256 tokens carry none of the new claims, so they are the same as before this setting existed.
func TestSHA256TokenHasNoNewClaims(t *testing.T) {
	h := newHarness(t, 0, nil)
	_, form := h.issue(t, "/", strongMeta, powDec)
	parts := strings.Split(form.Get("token"), ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	for _, claim := range []string{`"a":`, `"m":`, `"t":`, `"p":`, `"fb":`} {
		if strings.Contains(string(payload), claim) {
			t.Errorf("pow-sha256 payload contains %s: %s", claim, payload)
		}
	}
	wantVerify(t, h, form, strongMeta, http.StatusSeeOther, "")
}

func TestVerifyRateLimit(t *testing.T) {
	h := newHarness(t, 0, func(c *config.ChallengeConfig) { c.PoW.VerifyRateLimit = 2 })
	meta := func(ip string) engine.RequestMeta {
		m := strongMeta
		m.ClientIP = netip.MustParseAddr(ip)
		return m
	}
	solve := func(ip string, status int, reason string) {
		t.Helper()
		_, form := h.issue(t, "/", meta(ip), powDec)
		wantVerify(t, h, form, meta(ip), status, reason)
	}
	// Unsigned junk is refused before it is counted, so it cannot use up someone's allowance.
	for range 5 {
		wantVerify(t, h, url.Values{"token": {"junk"}}, meta("192.0.2.1"), http.StatusForbidden, string(engine.TokenMalformed))
	}
	solve("192.0.2.1", http.StatusSeeOther, "")
	solve("192.0.2.1", http.StatusSeeOther, "")
	solve("192.0.2.1", http.StatusTooManyRequests, "verify-rate-limit")
	solve("192.0.2.2", http.StatusSeeOther, "")
	// IPv6 addresses in one /64 share an allowance.
	solve("2001:db8::1", http.StatusSeeOther, "")
	solve("2001:db8::2", http.StatusSeeOther, "")
	solve("2001:db8::3", http.StatusTooManyRequests, "verify-rate-limit")
	solve("2001:db8:0:1::1", http.StatusSeeOther, "")
	h.clk.now = h.clk.now.Add(time.Minute)
	solve("192.0.2.1", http.StatusSeeOther, "")
}

// Extra bits a provider asked for (Decision.ExtraBits) make an Argon2id challenge harder too, up to
// the Argon2id maximum.
func TestArgon2idExtraBits(t *testing.T) {
	for _, c := range []struct{ base, extra, want int }{
		{argonBits, 0, argonBits}, {argonBits, 3, argonBits + 3}, {8, engine.MaxExtraBits, config.MaxArgon2Bits},
	} {
		h := newHarness(t, 0, func(cfg *config.ChallengeConfig) { argonConfig(cfg); cfg.PoW.Argon2Bits = c.base })
		dec := powDec
		dec.ExtraBits = c.extra
		rec, _ := h.issue(t, "/", strongMeta, dec)
		if m := nonceRe.FindStringSubmatch(rec.Body.String()); m == nil || m[2] != strconv.Itoa(c.want) {
			t.Errorf("argon2_bits %d + extra %d: page difficulty = %v, want %d", c.base, c.extra, m, c.want)
		}
	}
}
