// Package webbotauth verifies RFC 9421 Web Bot Auth Ed25519 HTTP Message Signatures
// against operator-configured trusted JWK directories synced off the hot path.
package webbotauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

const (
	maxDirectoryBytes = 256 << 10
	maxDirectoryKeys  = 256
	maxKeysPerID      = 4
)

// Thumbprint computes the RFC 7638 SHA-256 base64url JWK thumbprint for an Ed25519 public key.
func Thumbprint(pub ed25519.PublicKey) string {
	// Lexicographically ordered required members for OKP JWK per RFC 7638 §3.2.
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + base64.RawURLEncoding.EncodeToString(pub) + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type jwkEntry struct {
	Kty, Crv, X, Kid, Use string
}

// ParseJWKS decodes a bounded Ed25519 JWK directory (RFC 7517 / Web Bot Auth directory) and indexes
// public keys by both their RFC 7638 thumbprint and any explicit non-empty kid.
func ParseJWKS(r io.Reader) (map[string][]ed25519.PublicKey, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxDirectoryBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read jwks: %w", err)
	}
	if len(raw) > maxDirectoryBytes {
		return nil, fmt.Errorf("jwks exceeds %d-byte limit", maxDirectoryBytes)
	}
	if raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})); len(raw) == 0 {
		return nil, errors.New("empty jwks")
	}
	var doc struct{ Keys []jwkEntry }
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Keys == nil || len(doc.Keys) > maxDirectoryKeys {
		return nil, errors.New("invalid jwks or exceeds key limit")
	}
	index := make(map[string][]ed25519.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		key, ok, err := decodeEd25519JWK(k)
		if err != nil {
			return nil, err
		}
		if ok {
			addKey(index, Thumbprint(key), key)
			if k.Kid != "" {
				addKey(index, k.Kid, key)
			}
		}
	}
	return index, nil
}

func decodeEd25519JWK(k jwkEntry) (ed25519.PublicKey, bool, error) {
	if k.Kty != "OKP" || k.Crv != "Ed25519" || (k.Use != "" && k.Use != "sig") {
		return nil, false, nil
	}
	if pub, err := base64.RawURLEncoding.Strict().DecodeString(k.X); err == nil && len(pub) == ed25519.PublicKeySize {
		return ed25519.PublicKey(pub), true, nil
	}
	return nil, false, errors.New("jwks contains invalid Ed25519 key")
}

func addKey(index map[string][]ed25519.PublicKey, id string, key ed25519.PublicKey) {
	if existing := index[id]; len(existing) < maxKeysPerID && !slices.ContainsFunc(existing, func(k ed25519.PublicKey) bool { return bytes.Equal(k, key) }) {
		index[id] = append(existing, key)
	}
}
