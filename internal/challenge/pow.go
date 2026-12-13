package challenge

import (
	"crypto/sha256"
	"encoding/binary"
	"strings"

	"golang.org/x/crypto/argon2"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	algSHA256   = engine.KindPoWSHA256 // also what an empty "a" claim means
	algArgon2id = engine.KindPoWArgon2id

	argon2SaltPrefix = "aegis-pow-v1:"
	argon2SaltBytes  = 16
	argon2KeyBytes   = 32

	// challenge.pow.wasm_fallback: what a browser that cannot run the Argon2id solver may send instead.
	fallbackSHA256       = "sha256"
	fallbackSHA256Harder = "sha256_harder"
	fallbackReject       = "reject"

	defaultFallbackBits = 16 // when the decision names no difficulty
	harderFallbackExtra = 2
	harderFallbackCap   = 24
	maxFallbackBits     = 26
)

// fallbackDifficulty is the SHA-256 bits asked of a fallback answer, from the decision's own SHA-256
// difficulty. sha256_harder asks for two more bits (up to 24), never fewer than plain sha256 would.
// It is 0 when the policy allows no fallback.
func fallbackDifficulty(policy string, bits int) int {
	if policy == fallbackReject {
		return 0
	}
	if bits <= 0 {
		bits = defaultFallbackBits
	}
	if policy == fallbackSHA256Harder {
		bits = max(bits, min(bits+harderFallbackExtra, harderFallbackCap))
	}
	return min(bits, maxFallbackBits)
}

// powVerifier checks solutions for one proof-of-work algorithm.
type powVerifier interface {
	// Heavy reports a check that costs milliseconds and megabytes. /verify spends the nonce before
	// running it and limits how many run at once.
	Heavy() bool
	// ParamsOK reports whether the signed parameters are within the bounds this server accepts.
	ParamsOK(p challengePayload) bool
	// Valid reports whether solution solves p.
	Valid(p challengePayload, solution string) bool
}

// algorithms maps a signed "a" claim to its verifier. A new proof-of-work algorithm adds itself here
// (an empty claim is pow-sha256, so tokens from before the claim existed still verify).
var algorithms = map[string]powVerifier{
	"":          sha256PoW{},
	algSHA256:   sha256PoW{},
	algArgon2id: argon2idPoW{},
}

// verifierFor returns the verifier for a signed "a" claim.
func verifierFor(alg string) (powVerifier, bool) {
	v, ok := algorithms[alg]
	return v, ok
}

type sha256PoW struct{}

func (sha256PoW) Heavy() bool                    { return false }
func (sha256PoW) ParamsOK(challengePayload) bool { return true } // powValid bounds the difficulty
func (sha256PoW) Valid(p challengePayload, solution string) bool {
	return powValid(p.Nonce, solution, p.Difficulty)
}

type argon2idPoW struct{}

func (argon2idPoW) Heavy() bool { return true }

func (argon2idPoW) ParamsOK(p challengePayload) bool {
	return p.MemKiB >= config.MinArgon2MemoryKiB && p.MemKiB <= config.MaxArgon2MemoryKiB &&
		p.Time >= 1 && p.Time <= config.MaxArgon2Time &&
		p.Parallelism >= 1 && p.Parallelism <= config.MaxArgon2Parallelism &&
		p.Difficulty >= 1 && p.Difficulty <= config.MaxArgon2Bits
}

func (v argon2idPoW) Valid(p challengePayload, solution string) bool {
	if !v.ParamsOK(p) || !wellFormedSolution(solution) {
		return false
	}
	return hasLeadingZeroBits(argon2Digest(p.Nonce, solution, p.MemKiB, p.Time, p.Parallelism), p.Difficulty)
}

// argon2Digest is the pow-argon2id hash (RFC 9106 Argon2id). A browser solver must match it exactly:
// password = nonce ":" solution, salt = first 16 bytes of SHA-256("aegis-pow-v1:" nonce), 32-byte output.
// Callers keep mKiB, t and p within the config bounds.
func argon2Digest(nonce, solution string, mKiB, t, p int) []byte {
	salt := sha256.Sum256([]byte(argon2SaltPrefix + nonce))
	//nolint:gosec // G115: t, mKiB and p are small positive values checked by ParamsOK
	return argon2.IDKey([]byte(nonce+":"+solution), salt[:argon2SaltBytes], uint32(t), uint32(mKiB), uint8(p), argon2KeyBytes)
}

// wellFormedSolution reports a short string of ASCII digits.
func wellFormedSolution(s string) bool {
	return s != "" && len(s) <= maxSolutionBytes && strings.TrimLeft(s, "0123456789") == ""
}

// hasLeadingZeroBits reports whether digest starts with at least bits zero bits (1 <= bits <= 64).
func hasLeadingZeroBits(digest []byte, bits int) bool {
	return binary.BigEndian.Uint64(digest[:8])>>(64-bits) == 0
}
