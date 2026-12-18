package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/doppelops/aegis/internal/config"
)

const minBearerTokenBytes = 32

// LoadBearerTokens loads one or more newline-separated bearer tokens (>= 32 bytes each per ADR-0006)
// and returns their SHA-256 digests. Raw token values are never retained or included in errors.
func LoadBearerTokens(envName, filePath string) ([][32]byte, error) {
	if envName == "" && filePath == "" {
		return nil, nil
	}
	raw, err := config.ResolveSecret(envName, filePath)
	if err != nil {
		return nil, err
	}
	var digests [][32]byte
	for line := range strings.SplitSeq(raw, "\n") {
		tok := strings.TrimSpace(line)
		if tok == "" {
			continue
		}
		if len(tok) < minBearerTokenBytes {
			return nil, errors.New("admin: bearer token must be at least 32 bytes (256-bit random)")
		}
		digests = append(digests, sha256.Sum256([]byte(tok)))
	}
	if len(digests) == 0 {
		return nil, errors.New("admin: bearer token source contained no tokens")
	}
	return digests, nil
}

func isAllowedAdminHost(rawHost string) bool {
	host := rawHost
	if h, _, err := net.SplitHostPort(rawHost); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "]"), "[")
	host = strings.TrimSuffix(host, ".")
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// authResult classifies a Control API request's authorization outcome.
type authResult int

const (
	authDenied authResult = iota
	authReadOnlyForbidden
	authAllowedReadOnly
	authAllowedFull
)

// authorizeRequest evaluates bearer auth against full-access and read-only token digests.
// Over the 0660 Unix socket the OS authenticates the peer when no bearer header is sent, while a
// presented bearer is still verified (so read-only clients over Unix socket remain read-only).
// Over TCP a bearer is mandatory for writes and whenever any full or read-only token is configured.
func authorizeRequest(authHeader string, writeDigests, readDigests [][32]byte, writeOp, unix bool) authResult {
	if unix && authHeader == "" {
		return authAllowedFull
	}
	if !unix && !writeOp && len(writeDigests) == 0 && len(readDigests) == 0 {
		return authAllowedFull
	}
	if verifyBearerHeader(authHeader, writeDigests) {
		return authAllowedFull
	}
	if verifyBearerHeader(authHeader, readDigests) {
		if writeOp {
			return authReadOnlyForbidden
		}
		return authAllowedReadOnly
	}
	return authDenied
}

func verifyBearerHeader(authHeader string, digests [][32]byte) bool {
	if len(authHeader) <= len("Bearer ") || !strings.EqualFold(authHeader[:7], "Bearer ") || len(digests) == 0 {
		return false
	}
	got := sha256.Sum256([]byte(authHeader[7:]))
	var matched int
	for i := range digests {
		matched |= subtle.ConstantTimeCompare(got[:], digests[i][:])
	}
	return matched == 1
}

func applyCORS(w http.ResponseWriter, r *http.Request, allowed []string) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || !slices.Contains(allowed, origin) {
		return false
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Vary", "Origin")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}
