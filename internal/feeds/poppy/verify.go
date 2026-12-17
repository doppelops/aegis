// Package poppy verifies the Poppy-Session header that Personal Agent Protocol 1.0 (Poppy) agents
// send for a person (https://personalagentprotocol.org/docs/1.0/spec.md §5.2–5.3): a Session JWT
// signed by a key the agent's operator delegated (poppy_dlg) with a key it publishes in its JWKS.
// Nothing in it is specific to one agent: any agent whose client_id the operator allows is checked
// the same way. Only the standard library's crypto is used.
package poppy

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// Header is the request header carrying the Session JWT (§5.2).
const Header = "Poppy-Session"

// Tags a checked request gets: TagVerified with TagClientPrefix+<client_id host>, or TagInvalid, or
// TagUnchecked for an agent not allowed or whose keys are not read yet.
const (
	TagVerified     = "poppy:verified"
	TagClientPrefix = "poppy:client:"
	TagInvalid      = "poppy:invalid"
	TagUnchecked    = "poppy:unchecked"
)

const (
	maxSession   = 8 << 10
	maxDelegated = 24 * 60 * 60 // seconds a delegation may last (exp - iat)
	skew         = 60           // seconds of clock difference allowed on a delegation
	maxDlgs      = 4096
	maxJTIs      = 1 << 16
	maxUsers     = 1 << 14
)

// Why a session was refused or not checked, for the audit (never the token itself).
const (
	whyLong        = "poppy:invalid: session header too long"
	whyMany        = "poppy:invalid: more than one session header"
	whyMalformed   = "poppy:invalid: not a session JWT"
	whyHeader      = "poppy:invalid: session header must be typ poppy-session+jwt, alg ES256, with kid and poppy_dlg"
	whyDlgHeader   = "poppy:invalid: delegation must be typ poppy-delegation+jwt, alg ES256 or PS384, with kid"
	whyDlgKey      = "poppy:invalid: delegation key not in the agent's JWKS"
	whyDlgSig      = "poppy:invalid: delegation signature"
	whyDlgClaims   = "poppy:invalid: delegation iss, jti, iat or exp (at most 24h)"
	whyDlgExpired  = "poppy:invalid: delegation expired or not yet valid"
	whyCnf         = "poppy:invalid: cnf.jwk must be a public P-256 key"
	whyKid         = "poppy:invalid: kid is not the delegated key's thumbprint"
	whySig         = "poppy:invalid: session signature"
	whyClaims      = "poppy:invalid: sid, sub or jti missing"
	whyAud         = "poppy:invalid: aud is not this site"
	whyHtm         = "poppy:invalid: htm is not the request method"
	whyHtu         = "poppy:invalid: htu is not the request address"
	whyIat         = "poppy:invalid: iat outside the window"
	whyAth         = "poppy:invalid: ath does not match the access token"
	whyReplay      = "poppy:invalid: jti replayed"
	whyOtherUser   = "poppy:invalid: delegated key already signed for another user"
	whyNotAllowed  = "poppy:unchecked: agent not in allowed_clients"
	whyNotReadYet  = "poppy:unchecked: agent's keys not read yet"
	reasonVerified = TagVerified
)

type verdict uint8

const (
	verdictVerified verdict = iota + 1
	verdictInvalid
	verdictUnchecked
)

// policy is what a session must match.
type policy struct {
	allowed  []string      // client_ids whose sessions are checked
	audience string        // the aud required; "" means https://<host>
	maxAge   time.Duration // how far iat may be from now
}

// client is an allowed agent whose keys were read.
type client struct {
	id, host string
	keys     map[string]crypto.PublicKey // by kid: *ecdsa.PublicKey or *rsa.PublicKey
	tags     []string                    // TagVerified, TagClientPrefix+host
}

// clients are the agents whose keys were read, by client_id.
type clients map[string]*client

// sessionClaims are a Session JWT's claims (§5.2).
type sessionClaims struct {
	Iss string  `json:"iss"`
	Aud string  `json:"aud"`
	Sid string  `json:"sid"`
	Sub string  `json:"sub"`
	Jti string  `json:"jti"`
	Htm string  `json:"htm"`
	Htu string  `json:"htu"`
	Iat *int64  `json:"iat"`
	Ath *string `json:"ath"`
}

// delegation is a verified delegation: the key it hands the session, until exp.
type delegation struct {
	iss   string
	key   *ecdsa.PublicKey
	thumb string
	exp   int64
}

// binding is the user a delegated key signed for, until its delegation ends.
type binding struct {
	sub string
	exp int64
}

// checker verifies sessions, remembering verified delegations, used jtis and the user each
// delegated key signed for, all bounded.
type checker struct {
	clock engine.Clock
	rekey func(clientID string) // asks for an agent's keys again (a delegation named an unknown key)

	mu    sync.Mutex
	dlgs  map[[32]byte]*delegation
	jtis  map[string]int64
	users map[string]binding
}

func newChecker(clock engine.Clock, rekey func(string)) *checker {
	return &checker{clock: clock, rekey: rekey, dlgs: map[[32]byte]*delegation{}, jtis: map[string]int64{}, users: map[string]binding{}}
}

// check verifies the session tok sent with meta: the delegation by the agent's published key, the
// Session JWT by the delegated key, then its claims against the request. A dry run (explain) records
// neither the jti nor the key's user.
func (k *checker) check(p *policy, cs clients, meta engine.RequestMeta, tok string, dry bool) (verdict, *client, string) {
	j, h, c, why := parseSession(meta, tok)
	if why != "" {
		return verdictInvalid, nil, why
	}
	cl := cs[c.Iss]
	switch {
	case !slices.Contains(p.allowed, c.Iss):
		return verdictUnchecked, nil, whyNotAllowed
	case cl == nil:
		return verdictUnchecked, nil, whyNotReadYet
	}
	now := k.clock.Now()
	d, why := k.delegation(cl, h.Dlg, now.Unix())
	switch {
	case d == nil:
		return verdictInvalid, nil, why
	case d.thumb != h.Kid:
		return verdictInvalid, nil, whyKid
	case !j.verify("ES256", d.key):
		return verdictInvalid, nil, whySig
	}
	if why := claimsProblem(p, meta, c, now); why != "" {
		return verdictInvalid, nil, why
	}
	if why := k.remember(d, c, now.Unix(), int64(p.maxAge/time.Second), !dry); why != "" {
		return verdictInvalid, nil, why
	}
	return verdictVerified, cl, reasonVerified
}

// parseSession takes the Session JWT tok apart and checks its header; why says what is wrong.
func parseSession(meta engine.RequestMeta, tok string) (j jws, h joseHeader, c sessionClaims, why string) {
	switch {
	case len(tok) > maxSession:
		return j, h, c, whyLong
	case len(meta.Headers.Values(Header)) > 1:
		return j, h, c, whyMany
	}
	j, err := parseJWS(tok)
	if err != nil || json.Unmarshal(j.header, &h) != nil || json.Unmarshal(j.payload, &c) != nil {
		return j, h, c, whyMalformed
	}
	if h.Typ != "poppy-session+jwt" || h.Alg != "ES256" || h.Kid == "" || h.Dlg == "" || h.Crit != nil {
		return j, h, c, whyHeader
	}
	return j, h, c, ""
}

// delegationClaims are a delegation's claims (§5.2, "Delegated keys").
type delegationClaims struct {
	Iss string `json:"iss"`
	Jti string `json:"jti"`
	Iat *int64 `json:"iat"`
	Exp *int64 `json:"exp"`
	Cnf struct {
		JWK json.RawMessage `json:"jwk"`
	} `json:"cnf"`
}

// delegation verifies dlg, a delegation from cl, or finds it verified already.
func (k *checker) delegation(cl *client, dlg string, now int64) (*delegation, string) {
	id := sha256.Sum256([]byte(dlg))
	k.mu.Lock()
	d := k.dlgs[id]
	k.mu.Unlock()
	if d != nil {
		if d.iss != cl.id || now > d.exp+skew {
			return nil, whyDlgExpired
		}
		return d, ""
	}
	d, why := k.verifyDelegation(cl, dlg, now)
	if d == nil {
		return nil, why
	}
	k.mu.Lock()
	if room(k.dlgs, maxDlgs, func(d *delegation) bool { return now > d.exp+skew }) {
		k.dlgs[id] = d
	}
	k.mu.Unlock()
	return d, ""
}

// verifyDelegation checks dlg, a delegation from cl, by cl's published key.
func (k *checker) verifyDelegation(cl *client, dlg string, now int64) (*delegation, string) {
	j, err := parseJWS(dlg)
	if err != nil {
		return nil, whyDlgHeader
	}
	var h joseHeader
	var c delegationClaims
	if json.Unmarshal(j.header, &h) != nil || !delegationHeader(h) {
		return nil, whyDlgHeader
	}
	pub, ok := cl.keys[h.Kid]
	if !ok {
		if k.rekey != nil {
			k.rekey(cl.id)
		}
		return nil, whyDlgKey
	}
	if !j.verify(h.Alg, pub) {
		return nil, whyDlgSig
	}
	if json.Unmarshal(j.payload, &c) != nil {
		return nil, whyDlgClaims
	}
	if why := c.problem(cl.id, now); why != "" {
		return nil, why
	}
	key, err := parseJWK(c.Cnf.JWK)
	if err != nil {
		return nil, whyCnf
	}
	pubKey, err := key.ecKey()
	if err != nil {
		return nil, whyCnf
	}
	return &delegation{iss: cl.id, key: pubKey, thumb: key.thumbprint(), exp: *c.Exp}, ""
}

func delegationHeader(h joseHeader) bool {
	return h.Typ == "poppy-delegation+jwt" && (h.Alg == "ES256" || h.Alg == "PS384") && h.Kid != "" && h.Crit == nil
}

// problem says what is wrong with a delegation's claims for agent iss at now, or "".
func (c delegationClaims) problem(iss string, now int64) string {
	switch {
	case c.Iss != iss || c.Jti == "" || c.Iat == nil || c.Exp == nil || *c.Exp <= *c.Iat || *c.Exp-*c.Iat > maxDelegated:
		return whyDlgClaims
	case now > *c.Exp+skew || *c.Iat > now+skew:
		return whyDlgExpired
	}
	return ""
}

// claimsProblem says which session claim does not fit meta at now, or "".
func claimsProblem(p *policy, meta engine.RequestMeta, c sessionClaims, now time.Time) string {
	switch {
	case c.Sid == "" || c.Sub == "" || c.Jti == "":
		return whyClaims
	case c.Aud != audience(p, meta):
		return whyAud
	case c.Htm != meta.Method:
		return whyHtm
	case !sameTarget(c.Htu, meta):
		return whyHtu
	case c.Iat == nil || time.Duration(max(now.Unix()-*c.Iat, *c.Iat-now.Unix()))*time.Second > p.maxAge:
		return whyIat
	}
	if len(meta.Headers.Values("Authorization")) > 1 {
		return whyAth // which one ath binds would be ambiguous
	}
	tok := accessToken(meta.Headers.Get("Authorization"))
	if tok == "" && c.Ath == nil {
		return ""
	}
	if tok == "" || c.Ath == nil {
		return whyAth // ath without an access token, or an access token without ath
	}
	h := sha256.Sum256([]byte(tok))
	if *c.Ath != b64.EncodeToString(h[:]) {
		return whyAth
	}
	return ""
}

// audience is the aud a session for meta must name: the configured one, else https://<host>, with
// the port when it is not 443.
func audience(p *policy, meta engine.RequestMeta) string {
	if p.audience != "" {
		return p.audience
	}
	return "https://" + strings.TrimSuffix(cmp.Or(meta.Authority, meta.Host), ":443")
}

// sameTarget reports whether htu is meta's address, as RFC 9449 §4.3 compares a DPoP proof's: https,
// the same host and port, the same path, no query or fragment.
func sameTarget(htu string, meta engine.RequestMeta) bool {
	u, err := url.Parse(htu)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(htu, "#") {
		return false
	}
	host, err := engine.NormalizeHost(u.Host)
	if err != nil || host != meta.Host {
		return false
	}
	if cmp.Or(u.Port(), "443") != cmp.Or((&url.URL{Host: meta.Authority}).Port(), "443") {
		return false // both ways: a request on :8443 does not match an htu without a port
	}
	raw := u.RawPath
	if raw == "" {
		raw = u.EscapedPath()
	}
	path, err := engine.CanonicalizePath(raw)
	return err == nil && path == meta.Path
}

// accessToken is the token of an Authorization header with the Bearer or DPoP scheme, or "".
func accessToken(h string) string {
	scheme, tok, ok := strings.Cut(h, " ")
	if !ok || (!strings.EqualFold(scheme, "Bearer") && !strings.EqualFold(scheme, "DPoP")) {
		return ""
	}
	return strings.TrimSpace(tok)
}

// remember refuses a replayed jti, and a delegated key signing for a second user while its
// delegation lasts (§5.2); otherwise, if record, it remembers both. Both are bounded: when full of
// live entries, a new one is not remembered.
func (k *checker) remember(d *delegation, c sessionClaims, now, maxAge int64, record bool) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if b, ok := k.users[d.thumb]; ok && now <= b.exp+skew && b.sub != c.Sub {
		return whyOtherUser
	}
	jti := c.Iss + "\x00" + c.Jti
	if until, ok := k.jtis[jti]; ok && now <= until {
		return whyReplay
	}
	if !record {
		return ""
	}
	if room(k.jtis, maxJTIs, func(until int64) bool { return now > until }) {
		k.jtis[jti] = now + 2*maxAge
	}
	if room(k.users, maxUsers, func(b binding) bool { return now > b.exp+skew }) {
		k.users[d.thumb] = binding{sub: c.Sub, exp: d.exp}
	}
	return ""
}

// room makes room in m for one more entry by dropping the gone ones, when it holds capacity already.
func room[K comparable, V any](m map[K]V, capacity int, gone func(V) bool) bool {
	if len(m) < capacity {
		return true
	}
	maps.DeleteFunc(m, func(_ K, v V) bool { return gone(v) })
	return len(m) < capacity
}
