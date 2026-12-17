package poppy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

const agentID = "https://agent.example/client.json"

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

// agent is a Personal Agent operator: its published keys (one ES256, one PS384) and a delegated key.
type agent struct {
	es, dlg *ecdsa.PrivateKey
	ps      *rsa.PrivateKey
	keys    map[string]crypto.PublicKey
}

var testAgent = func() *agent {
	es, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ps, _ := rsa.GenerateKey(rand.Reader, 2048)
	dlg, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &agent{es: es, ps: ps, dlg: dlg, keys: map[string]crypto.PublicKey{"es-1": &es.PublicKey, "ps-1": &ps.PublicKey}}
}()

func enc(v any) string {
	b, _ := json.Marshal(v)
	return b64.EncodeToString(b)
}

// sign makes a compact JWS of header and claims with key (ES256 or PS384 by its type).
func sign(header, claims map[string]any, key crypto.Signer) string {
	in := enc(header) + "." + enc(claims)
	var sig []byte
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		h := sha256.Sum256([]byte(in))
		r, s, _ := ecdsa.Sign(rand.Reader, k, h[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case *rsa.PrivateKey:
		h := sha512.Sum384([]byte(in))
		sig, _ = rsa.SignPSS(rand.Reader, k, crypto.SHA384, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
	return in + "." + b64.EncodeToString(sig)
}

func ecJWK(pub *ecdsa.PublicKey) map[string]any {
	b, _ := pub.Bytes() // 0x04 || x || y
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64.EncodeToString(b[1:33]), "y": b64.EncodeToString(b[33:])}
}

// thumb is the RFC 7638 thumbprint, computed independently: encoding/json sorts map keys, which for
// an EC key is the RFC's required member order (crv, kty, x, y).
func thumb(pub *ecdsa.PublicKey) string {
	b, _ := json.Marshal(ecJWK(pub))
	h := sha256.Sum256(b)
	return b64.EncodeToString(h[:])
}

// session is a Session JWT and the delegation it carries, each editable before signing.
type session struct {
	dlgHeader, dlgClaims, header, claims map[string]any
	dlgKey                               crypto.Signer
}

func newSession(now time.Time) *session {
	return &session{
		dlgHeader: map[string]any{"typ": "poppy-delegation+jwt", "alg": "ES256", "kid": "es-1"},
		dlgClaims: map[string]any{"iss": agentID, "iat": now.Unix() - 60, "exp": now.Unix() + 6*3600, "jti": "d-1",
			"cnf": map[string]any{"jwk": ecJWK(&testAgent.dlg.PublicKey)}},
		header: map[string]any{"typ": "poppy-session+jwt", "alg": "ES256", "kid": thumb(&testAgent.dlg.PublicKey)},
		claims: map[string]any{"iss": agentID, "aud": "https://shop.example", "sid": "s-1", "sub": "u-1", "jti": "j-1",
			"htm": "GET", "htu": "https://shop.example/orders/7", "iat": now.Unix()},
		dlgKey: testAgent.es,
	}
}

func (s *session) token() string {
	if _, ok := s.header["poppy_dlg"]; !ok {
		s.header["poppy_dlg"] = sign(s.dlgHeader, s.dlgClaims, s.dlgKey)
	}
	return sign(s.header, s.claims, testAgent.dlg)
}

func meta(tok string) engine.RequestMeta {
	return engine.RequestMeta{Method: "GET", Host: "shop.example", Authority: "shop.example", Path: "/orders/7",
		Headers: http.Header{Header: {tok}}}
}

// fixture is a checker with testAgent's keys read, and what a check needs.
type fixture struct {
	k       *checker
	clk     *clock
	p       policy
	cs      clients
	rekeyed []string
}

func newFixture() *fixture {
	f := &fixture{clk: &clock{time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}, p: policy{allowed: []string{agentID}, maxAge: time.Minute}}
	f.k = newChecker(f.clk, func(id string) { f.rekeyed = append(f.rekeyed, id) })
	f.cs = clients{agentID: {id: agentID, host: "agent.example", keys: testAgent.keys, tags: []string{TagVerified, TagClientPrefix + "agent.example"}}}
	return f
}

func (f *fixture) check(m engine.RequestMeta) (verdict, *client, string) {
	return f.k.check(&f.p, f.cs, m, m.Headers.Get(Header), false)
}

// A session delegated by either published key (ES256, PS384) is verified.
func TestVerified(t *testing.T) {
	for _, alg := range []string{"ES256", "PS384"} {
		f := newFixture()
		s := newSession(f.clk.now)
		if alg == "PS384" {
			s.dlgHeader["alg"], s.dlgHeader["kid"], s.dlgKey = "PS384", "ps-1", testAgent.ps
		}
		if v, c, why := f.check(meta(s.token())); v != verdictVerified || c.host != "agent.example" || why != reasonVerified {
			t.Fatalf("%s: %v %v %q", alg, v, c, why)
		}
	}
}

// Each broken or forged part of a session is refused, with its reason.
func TestInvalid(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*session, *engine.RequestMeta)
		why  string
	}{
		"session typ":       {func(s *session, _ *engine.RequestMeta) { s.header["typ"] = "JWT" }, whyHeader},
		"session alg":       {func(s *session, _ *engine.RequestMeta) { s.header["alg"] = "PS384" }, whyHeader},
		"crit":              {func(s *session, _ *engine.RequestMeta) { s.header["crit"] = []string{"x"} }, whyHeader},
		"delegation typ":    {func(s *session, _ *engine.RequestMeta) { s.dlgHeader["typ"] = "poppy-session+jwt" }, whyDlgHeader},
		"delegation alg":    {func(s *session, _ *engine.RequestMeta) { s.dlgHeader["alg"] = "RS256" }, whyDlgHeader},
		"unknown key":       {func(s *session, _ *engine.RequestMeta) { s.dlgHeader["kid"] = "es-9" }, whyDlgKey},
		"wrong alg for key": {func(s *session, _ *engine.RequestMeta) { s.dlgHeader["kid"] = "ps-1" }, whyDlgSig},
		"other iss":         {func(s *session, _ *engine.RequestMeta) { s.dlgClaims["iss"] = "https://other.example/c.json" }, whyDlgClaims},
		"over 24h": {func(s *session, _ *engine.RequestMeta) {
			s.dlgClaims["exp"] = s.dlgClaims["iat"].(int64) + 24*3600 + 1
		}, whyDlgClaims},
		"expired": {func(s *session, _ *engine.RequestMeta) {
			s.dlgClaims["iat"], s.dlgClaims["exp"] = s.claims["iat"].(int64)-3600, s.claims["iat"].(int64)-120
		}, whyDlgExpired},
		"private cnf": {func(s *session, _ *engine.RequestMeta) {
			s.dlgClaims["cnf"].(map[string]any)["jwk"].(map[string]any)["d"] = "AAAA"
		}, whyCnf},
		"kid not thumb": {func(s *session, _ *engine.RequestMeta) { s.header["kid"] = thumb(&testAgent.es.PublicKey) }, whyKid},
		"aud":           {func(s *session, _ *engine.RequestMeta) { s.claims["aud"] = "https://shop.example/" }, whyAud},
		"htm":           {func(_ *session, m *engine.RequestMeta) { m.Method = "POST" }, whyHtm},
		"htu path":      {func(s *session, _ *engine.RequestMeta) { s.claims["htu"] = "https://shop.example/orders/8" }, whyHtu},
		"htu query":     {func(s *session, _ *engine.RequestMeta) { s.claims["htu"] = "https://shop.example/orders/7?a=1" }, whyHtu},
		"htu http":      {func(s *session, _ *engine.RequestMeta) { s.claims["htu"] = "http://shop.example/orders/7" }, whyHtu},
		"htu no port": {func(s *session, m *engine.RequestMeta) {
			m.Authority, s.claims["aud"] = "shop.example:8443", "https://shop.example:8443"
		}, whyHtu},
		"htu port": {func(s *session, _ *engine.RequestMeta) { s.claims["htu"] = "https://shop.example:8443/orders/7" }, whyHtu},
		"two Authorization": {func(s *session, m *engine.RequestMeta) {
			h := sha256.Sum256([]byte("tok-1"))
			s.claims["ath"] = b64.EncodeToString(h[:])
			m.Headers["Authorization"] = []string{"Bearer tok-1", "Bearer tok-2"}
		}, whyAth},
		"iat old":       {func(s *session, _ *engine.RequestMeta) { s.claims["iat"] = s.claims["iat"].(int64) - 61 }, whyIat},
		"no sub":        {func(s *session, _ *engine.RequestMeta) { delete(s.claims, "sub") }, whyClaims},
		"ath, no token": {func(s *session, _ *engine.RequestMeta) { s.claims["ath"] = "x" }, whyAth},
		"token, no ath": {func(_ *session, m *engine.RequestMeta) { m.Headers.Set("Authorization", "Bearer tok") }, whyAth},
		"aud array":     {func(s *session, _ *engine.RequestMeta) { s.claims["aud"] = []string{"https://shop.example"} }, whyMalformed},
		"two headers":   {func(_ *session, m *engine.RequestMeta) { m.Headers.Add(Header, "x") }, whyMany},
	} {
		f := newFixture()
		s := newSession(f.clk.now)
		m := meta("")
		m.Headers.Del(Header)
		c.edit(s, &m)
		m.Headers[Header] = append([]string{s.token()}, m.Headers[Header]...)
		if v, _, why := f.check(m); v != verdictInvalid || why != c.why {
			t.Errorf("%s: %v %q, want %q", name, v, why, c.why)
		}
	}
}

// Without a delegation, even a session signed with a published key is refused (§5.2).
func TestNoDelegation(t *testing.T) {
	f := newFixture()
	s := newSession(f.clk.now)
	tok := sign(map[string]any{"typ": "poppy-session+jwt", "alg": "ES256", "kid": "es-1"}, s.claims, testAgent.es)
	for _, tok := range []string{tok, "not.a.jwt", "a.b", ""} {
		if v, _, _ := f.check(meta(tok)); v != verdictInvalid {
			t.Errorf("%q: %v", tok, v)
		}
	}
}

// ath matches the access token (Bearer or DPoP); the same session is not accepted twice, and a
// delegated key signs for one user only.
func TestAthReplayAndOneUser(t *testing.T) {
	f := newFixture()
	s := newSession(f.clk.now)
	h := sha256.Sum256([]byte("tok-1"))
	s.claims["ath"] = b64.EncodeToString(h[:])
	m := meta(s.token())
	m.Headers.Set("Authorization", "DPoP tok-1")
	if v, _, why := f.k.check(&f.p, f.cs, m, m.Headers.Get(Header), true); v != verdictVerified || len(f.k.jtis)+len(f.k.users) != 0 {
		t.Fatalf("dry run: %q, remembered %d jti, %d users", why, len(f.k.jtis), len(f.k.users))
	}
	if v, _, why := f.check(m); v != verdictVerified {
		t.Fatalf("ath: %q", why)
	}
	if _, _, why := f.check(m); why != whyReplay {
		t.Fatalf("replay: %q", why)
	}
	s2 := newSession(f.clk.now)
	s2.claims["jti"], s2.claims["sub"] = "j-2", "u-2"
	if _, _, why := f.check(meta(s2.token())); why != whyOtherUser {
		t.Fatalf("other user: %q", why)
	}
}

// A request on another port verifies when htu names that port.
func TestOtherPort(t *testing.T) {
	f := newFixture()
	s := newSession(f.clk.now)
	s.claims["aud"], s.claims["htu"] = "https://shop.example:8443", "https://shop.example:8443/orders/7"
	m := meta(s.token())
	m.Authority = "shop.example:8443"
	if v, _, why := f.check(m); v != verdictVerified {
		t.Fatalf("%v %q", v, why)
	}
}

// Only allowed agents are checked: another, or one whose keys are not read yet, is unchecked.
func TestAllowedClientsFailClosed(t *testing.T) {
	f := newFixture()
	f.p.allowed = nil
	if v, _, why := f.check(meta(newSession(f.clk.now).token())); v != verdictUnchecked || why != whyNotAllowed {
		t.Fatalf("%v %q", v, why)
	}
	f = newFixture()
	f.cs = clients{}
	if v, _, why := f.check(meta(newSession(f.clk.now).token())); v != verdictUnchecked || why != whyNotReadYet {
		t.Fatalf("%v %q", v, why)
	}
}

// A delegation by a key not read yet asks for the agent's keys again; a verified delegation is
// remembered, until it ends.
func TestUnknownKeyAndCache(t *testing.T) {
	f := newFixture()
	s := newSession(f.clk.now)
	s.dlgHeader["kid"] = "es-new"
	f.check(meta(s.token()))
	if len(f.rekeyed) != 1 || f.rekeyed[0] != agentID {
		t.Fatalf("rekeyed %v", f.rekeyed)
	}
	s = newSession(f.clk.now)
	f.check(meta(s.token()))
	if len(f.k.dlgs) != 1 {
		t.Fatalf("delegations cached: %d", len(f.k.dlgs))
	}
	f.clk.now = f.clk.now.Add(7 * time.Hour)
	s.claims["iat"], s.claims["jti"] = f.clk.now.Unix(), "j-late"
	if _, _, why := f.check(meta(s.token())); why != whyDlgExpired {
		t.Fatalf("after the delegation ended: %q", why)
	}
}

// audience defaults to https://<host>, with a port other than 443.
func TestAudience(t *testing.T) {
	for authority, want := range map[string]string{"shop.example": "https://shop.example", "shop.example:443": "https://shop.example", "shop.example:8443": "https://shop.example:8443"} {
		if got := audience(&policy{}, engine.RequestMeta{Host: "shop.example", Authority: authority}); got != want {
			t.Errorf("%s: %q", authority, got)
		}
	}
	if got := audience(&policy{audience: "https://issuer.example"}, engine.RequestMeta{Host: "shop.example"}); got != "https://issuer.example" {
		t.Errorf("configured: %q", got)
	}
}

// Keys: only public P-256 points, RSA of 2048 bits and up; any private member is refused.
func TestJWK(t *testing.T) {
	good, _ := json.Marshal(ecJWK(&testAgent.es.PublicKey))
	if k, err := parseJWK(good); err != nil || k.thumbprint() != thumb(&testAgent.es.PublicKey) {
		t.Fatalf("EC: %v", err)
	}
	offCurve := ecJWK(&testAgent.es.PublicKey)
	offCurve["y"] = offCurve["x"]
	small := make([]byte, 128) // a 1024-bit modulus
	small[0], small[127] = 0xc1, 1
	for name, raw := range map[string]map[string]any{
		"off curve": offCurve,
		"P-384":     {"kty": "EC", "crv": "P-384", "x": offCurve["x"], "y": offCurve["x"]},
		"rsa 1024":  {"kty": "RSA", "n": b64.EncodeToString(small), "e": b64.EncodeToString(big.NewInt(65537).Bytes())},
		"rsa e=1":   {"kty": "RSA", "n": b64.EncodeToString(testAgent.ps.N.Bytes()), "e": "AQ"},
	} {
		b, _ := json.Marshal(raw)
		k, err := parseJWK(b)
		_, ecErr := k.ecKey()
		_, rsaErr := k.rsaKey()
		if err == nil && (ecErr == nil || rsaErr == nil) {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, m := range privateMembers {
		raw := ecJWK(&testAgent.es.PublicKey)
		raw[m] = "AAAA"
		if b, _ := json.Marshal(raw); func() bool { _, err := parseJWK(b); return err == nil }() {
			t.Errorf("private member %q accepted", m)
		}
	}
}

func FuzzCheck(f *testing.F) {
	fx := newFixture()
	f.Add(newSession(fx.clk.now).token())
	f.Add("a.b.c")
	f.Fuzz(func(_ *testing.T, tok string) {
		fx.check(meta(tok))
	})
}
