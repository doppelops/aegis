// Package challenge implements HS256 pass-token signing, client binding, and key rotation.
package challenge

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	algHS256          = "HS256"
	minHS256KeyBytes  = 32
	maxKeysFileBytes  = 64 << 10
	maxTokenBytes     = 2048
	maxClockSkewAllow = 5 * time.Minute
)

var (
	_           engine.TokenCodec = (*HS256Codec)(nil)
	errNoKeyset                   = errors.New("challenge: codec has no loaded keyset")
)

// KeySet holds an active HS256 signing key and optional previous keys for zero-downtime rotation.
type KeySet struct {
	activeKID string
	activeKey []byte
	byKID     map[string][]byte
}

type keysetJSON struct {
	ActiveKID string `json:"active_kid"`
	Keys      []struct {
		KID       string `json:"kid"`
		Alg       string `json:"alg"`
		Secret    string `json:"secret"`
		CreatedAt string `json:"created_at,omitempty"`
	} `json:"keys"`
}

// LoadKeySet reads and strictly validates a keys.json file without echoing key material in errors.
func LoadKeySet(path string) (KeySet, error) {
	raw, err := config.ReadBoundedRegularFile(path, maxKeysFileBytes)
	if err != nil {
		return KeySet{}, fmt.Errorf("challenge: read keys file %q: %w", path, err)
	}
	return ParseKeySet(raw)
}

// ParseKeySet decodes and validates keys.json bytes (strict single JSON object, 256-bit HS256 keys).
func ParseKeySet(raw []byte) (KeySet, error) {
	var doc keysetJSON
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return KeySet{}, errors.New("challenge: invalid keys.json format")
	}
	if extraErr := dec.Decode(new(any)); !errors.Is(extraErr, io.EOF) {
		return KeySet{}, errors.New("challenge: trailing data in keys.json")
	}
	if doc.ActiveKID == "" || len(doc.Keys) == 0 {
		return KeySet{}, errors.New("challenge: keys.json requires non-empty active_kid and keys")
	}
	ks := KeySet{activeKID: doc.ActiveKID, byKID: make(map[string][]byte, len(doc.Keys))}
	for _, rec := range doc.Keys {
		if rec.KID == "" || rec.Alg != algHS256 {
			return KeySet{}, fmt.Errorf("challenge: key %q requires alg %q", rec.KID, algHS256)
		}
		if _, dup := ks.byKID[rec.KID]; dup {
			return KeySet{}, fmt.Errorf("challenge: duplicate kid %q", rec.KID)
		}
		secret, err := base64.RawURLEncoding.DecodeString(rec.Secret)
		if err != nil || len(secret) < minHS256KeyBytes {
			return KeySet{}, fmt.Errorf("challenge: key %q secret must be base64url >= %d bytes", rec.KID, minHS256KeyBytes)
		}
		ks.byKID[rec.KID] = secret
	}
	active, ok := ks.byKID[ks.activeKID]
	if !ok {
		return KeySet{}, fmt.Errorf("challenge: active_kid %q not found in keys", ks.activeKID)
	}
	ks.activeKey = active
	return ks, nil
}

// HS256Codec signs and verifies bound HMAC-SHA256 pass tokens with atomic dual-key rotation.
type HS256Codec struct {
	clock engine.Clock
	keys  atomic.Pointer[KeySet]
}

// NewHS256Codec constructs an HS256Codec using clock (defaulting to SystemClock).
func NewHS256Codec(clock engine.Clock) *HS256Codec {
	if clock == nil {
		clock = engine.SystemClock{}
	}
	return &HS256Codec{clock: clock}
}

// Clear atomically removes any loaded signing keys (used when signing_keys_file is cleared on reload).
func (c *HS256Codec) Clear() { c.keys.Store(nil) }

// PrepareReload validates ks and returns an atomic commit function swapping the active KeySet.
func (c *HS256Codec) PrepareReload(ks KeySet) (func(), error) {
	if ks.activeKID == "" || len(ks.activeKey) < minHS256KeyBytes || len(ks.byKID) == 0 {
		return nil, errors.New("challenge: invalid empty keyset")
	}
	cloned := KeySet{activeKID: ks.activeKID, activeKey: slices.Clone(ks.activeKey), byKID: make(map[string][]byte, len(ks.byKID))}
	for k, v := range ks.byKID {
		cloned.byKID[k] = slices.Clone(v)
	}
	return func() { c.keys.Store(&cloned) }, nil
}

type tokenHeader struct {
	Alg string `json:"alg"`
	KID string `json:"kid"`
}

type tokenPayload struct {
	JTI string `json:"jti"`
	IAT int64  `json:"iat"`
	EXP int64  `json:"exp"`
	BH  string `json:"bh"`
	CT  string `json:"ct,omitempty"`
	D   int    `json:"d,omitempty"` // proof-of-work bits solved
}

// Issue mints a compact HS256 token bound to bindingKey using the current active key.
func (c *HS256Codec) Issue(claims engine.TokenClaims, bindingKey string) (string, error) {
	if claims.IssuedAt.IsZero() {
		claims.IssuedAt = c.clock.Now()
	}
	if claims.ExpiresAt.Unix() <= claims.IssuedAt.Unix() {
		return "", errors.New("challenge: token expires_at must be at least 1s after issued_at")
	}
	if claims.TokenID == "" {
		claims.TokenID = rand.Text()
	}
	return c.seal("", func(key []byte) any {
		return tokenPayload{
			JTI: claims.TokenID, IAT: claims.IssuedAt.Unix(), EXP: claims.ExpiresAt.Unix(),
			BH: bindHash(key, bindingKey), CT: claims.ClearedTier, D: claims.Difficulty,
		}
	})
}

// Verify authenticates token MAC before trusting payload claims, then checks expiry and binding hash.
func (c *HS256Codec) Verify(token string, expectedBindingKey string) (engine.TokenClaims, engine.VerifyStatus, error) {
	payB64, key, status, err := c.open("", token)
	if status != engine.TokenValid {
		return engine.TokenClaims{}, status, err
	}
	return c.verifyPayload(payB64, key, expectedBindingKey)
}

// challengeDomain prefixes challenge-token MAC input so pass and challenge tokens, which share keys,
// can never be substituted for one another.
const challengeDomain = "chal:"

// seal signs build(activeKey)'s JSON under domain; build receives the key to derive keyed binding hashes.
func (c *HS256Codec) seal(domain string, build func(key []byte) any) (string, error) {
	ks := c.keys.Load()
	if ks == nil {
		return "", errNoKeyset
	}
	hdrBytes, _ := json.Marshal(tokenHeader{Alg: algHS256, KID: ks.activeKID})
	var pay bytes.Buffer
	enc := json.NewEncoder(&pay)
	enc.SetEscapeHTML(false) // payloads are only ever base64url-embedded; escaping would bloat signed next paths
	if err := enc.Encode(build(ks.activeKey)); err != nil {
		return "", fmt.Errorf("challenge: encode token: %w", err)
	}
	signingInput := b64Encode(hdrBytes) + "." + b64Encode(bytes.TrimSuffix(pay.Bytes(), []byte("\n")))
	return signingInput + "." + b64Encode(computeHS256(ks.activeKey, domain+signingInput)), nil
}

// open authenticates token under domain and returns its still-encoded payload plus the verifying key.
func (c *HS256Codec) open(domain, token string) (string, []byte, engine.VerifyStatus, error) {
	ks := c.keys.Load()
	if ks == nil {
		return "", nil, engine.TokenInvalidMAC, errNoKeyset
	}
	hdrB64, payB64, hdr, macBytes, ok := parseTokenParts(token)
	if !ok {
		return "", nil, engine.TokenMalformed, nil
	}
	key, ok := ks.byKID[hdr.KID]
	if hdr.Alg != algHS256 || !ok || !hmac.Equal(macBytes, computeHS256(key, domain+hdrB64+"."+payB64)) {
		return "", nil, engine.TokenInvalidMAC, nil
	}
	return payB64, key, engine.TokenValid, nil
}

func parseTokenParts(token string) (string, string, tokenHeader, []byte, bool) {
	if len(token) == 0 || len(token) > maxTokenBytes {
		return "", "", tokenHeader{}, nil, false
	}
	hdrB64, rest, ok := strings.Cut(token, ".")
	payB64, macB64, ok2 := strings.Cut(rest, ".")
	if !ok || !ok2 || strings.Contains(macB64, ".") || hdrB64 == "" || payB64 == "" || macB64 == "" {
		return "", "", tokenHeader{}, nil, false
	}
	hdrRaw, hdrErr := base64.RawURLEncoding.Strict().DecodeString(hdrB64)
	var hdr tokenHeader
	macBytes, macErr := base64.RawURLEncoding.Strict().DecodeString(macB64)
	if hdrErr != nil || macErr != nil || len(macBytes) != sha256.Size || json.Unmarshal(hdrRaw, &hdr) != nil || hdr.Alg == "" || hdr.KID == "" {
		return "", "", tokenHeader{}, nil, false
	}
	return hdrB64, payB64, hdr, macBytes, true
}

func decodeTokenPayload(payB64 string) (tokenPayload, bool) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payB64)
	var p tokenPayload
	if err != nil || json.Unmarshal(raw, &p) != nil || p.JTI == "" || p.EXP <= p.IAT {
		return tokenPayload{}, false
	}
	return p, true
}

func (c *HS256Codec) verifyPayload(payB64 string, key []byte, expectedBindingKey string) (engine.TokenClaims, engine.VerifyStatus, error) {
	p, ok := decodeTokenPayload(payB64)
	if !ok {
		return engine.TokenClaims{}, engine.TokenMalformed, nil
	}
	claims := engine.TokenClaims{
		TokenID: p.JTI, IssuedAt: time.Unix(p.IAT, 0).UTC(), ExpiresAt: time.Unix(p.EXP, 0).UTC(), ClearedTier: p.CT, Difficulty: p.D,
	}
	now := c.clock.Now().Unix()
	if now >= p.EXP || p.IAT > now+int64(maxClockSkewAllow.Seconds()) {
		return claims, engine.TokenExpired, nil
	}
	bhBytes := bindHashBytes(key, expectedBindingKey)
	claims.BindingFingerprint = binary.BigEndian.Uint64(bhBytes[:8])
	if subtle.ConstantTimeCompare([]byte(p.BH), []byte(b64Encode(bhBytes))) != 1 {
		return claims, engine.TokenBindingMismatch, nil
	}
	return claims, engine.TokenValid, nil
}

func b64Encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func bindHashBytes(key []byte, bindingKey string) []byte {
	return computeHS256(key, "bh:"+bindingKey)
}

func bindHash(key []byte, bindingKey string) string {
	return b64Encode(bindHashBytes(key, bindingKey))
}

func computeHS256(key []byte, signingInput string) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(signingInput))
	return m.Sum(nil)
}
