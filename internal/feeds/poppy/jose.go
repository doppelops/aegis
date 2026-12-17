package poppy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
)

// The JOSE pieces Poppy needs (RFC 7515 compact JWS, RFC 7517 JWK, RFC 7638 thumbprints), with the
// standard library: ES256 (ECDSA P-256 with SHA-256) and PS384 (RSA-PSS with SHA-384) only.

var b64 = base64.RawURLEncoding.Strict()

var (
	errJWS     = errors.New("not a compact JWS")
	errJWK     = errors.New("unusable key")
	errPrivate = errors.New("key carries private members")
)

// jws is a compact JWS taken apart: its decoded header and payload, the signing input and signature.
type jws struct {
	header, payload []byte
	signingInput    string
	sig             []byte
}

func parseJWS(s string) (jws, error) {
	h, rest, ok := strings.Cut(s, ".")
	p, sig, ok2 := strings.Cut(rest, ".")
	if !ok || !ok2 || h == "" || p == "" || sig == "" || strings.Contains(sig, ".") {
		return jws{}, errJWS
	}
	var j jws
	var err1, err2, err3 error
	j.header, err1 = b64.DecodeString(h)
	j.payload, err2 = b64.DecodeString(p)
	j.sig, err3 = b64.DecodeString(sig)
	if err := errors.Join(err1, err2, err3); err != nil {
		return jws{}, errJWS
	}
	j.signingInput = s[:len(h)+1+len(p)]
	return j, nil
}

// joseHeader is the protected header members Poppy reads. Crit is refused when present: no extension
// this verifier understands is ever critical.
type joseHeader struct {
	Typ  string          `json:"typ"`
	Alg  string          `json:"alg"`
	Kid  string          `json:"kid"`
	Dlg  string          `json:"poppy_dlg"`
	Crit json.RawMessage `json:"crit"`
}

// jwk is a public key in JWK form, as a JWKS or a delegation's cnf.jwk holds it.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// privateMembers are the JWK members of private and symmetric keys (RFC 7518 §6).
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// parseJWK reads a public key, refusing one that carries private key members.
func parseJWK(raw json.RawMessage) (jwk, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return jwk{}, errJWK
	}
	for _, m := range privateMembers {
		if _, ok := members[m]; ok {
			return jwk{}, errPrivate
		}
	}
	var k jwk
	if err := json.Unmarshal(raw, &k); err != nil {
		return jwk{}, errJWK
	}
	return k, nil
}

// ecKey is k as a P-256 public key, a point on the curve.
func (k jwk) ecKey() (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, errJWK
	}
	x, err1 := b64.DecodeString(k.X)
	y, err2 := b64.DecodeString(k.Y)
	if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
		return nil, errJWK
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return nil, errJWK
	}
	return pub, nil
}

// rsaKey is k as an RSA public key of 2048 to 8192 bits.
func (k jwk) rsaKey() (*rsa.PublicKey, error) {
	if k.Kty != "RSA" {
		return nil, errJWK
	}
	n, err1 := b64.DecodeString(k.N)
	e, err2 := b64.DecodeString(k.E)
	if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 || len(n) == 0 || n[0] == 0 || e[0] == 0 {
		return nil, errJWK
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	if bits := pub.N.BitLen(); bits < 2048 || bits > 8192 || pub.E < 3 || pub.E%2 == 0 {
		return nil, errJWK
	}
	return pub, nil
}

// thumbprint is the RFC 7638 SHA-256 thumbprint of an EC key: its required members, in order.
func (k jwk) thumbprint() string {
	h := sha256.Sum256([]byte(`{"crv":"` + k.Crv + `","kty":"` + k.Kty + `","x":"` + k.X + `","y":"` + k.Y + `"}`))
	return b64.EncodeToString(h[:])
}

// verify checks j's signature by key (an *ecdsa.PublicKey for ES256, an *rsa.PublicKey for PS384).
func (j jws) verify(alg string, key crypto.PublicKey) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if alg != "ES256" || len(j.sig) != 64 {
			return false
		}
		h := sha256.Sum256([]byte(j.signingInput))
		return ecdsa.Verify(k, h[:], new(big.Int).SetBytes(j.sig[:32]), new(big.Int).SetBytes(j.sig[32:]))
	case *rsa.PublicKey:
		if alg != "PS384" {
			return false
		}
		h := sha512.Sum384([]byte(j.signingInput))
		return rsa.VerifyPSS(k, crypto.SHA384, h[:], j.sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	}
	return false
}
