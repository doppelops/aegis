package engine

import (
	"errors"
	"net/url"
	"strings"
)

// ErrInvalidPath reports a malformed request path or an encoding/traversal smuggling attempt.
var ErrInvalidPath = errors.New("engine: invalid request path")

// CanonicalizePath decodes an escaped request path into the canonical form used for routing and policy.
// Any `..` segment, control character, backslash, semicolon, encoded slash, or invalid escape is rejected
// rather than resolved, because origins disagree on how to interpret them and silent normalization enables
// rule bypass. So is a segment that a second round of decoding would turn into `..` or a separator.
// Empty and `.` segments are collapsed; a trailing slash is preserved since origins treat it as distinct.
func CanonicalizePath(rawPath string) (string, error) {
	if rawPath == "" {
		return "/", nil
	}
	if rawPath[0] != '/' || strings.ContainsAny(rawPath, "\\\x00") || hasPathControlChar(rawPath) {
		return "", ErrInvalidPath
	}
	var b strings.Builder
	b.Grow(len(rawPath))
	trailingSlash := false
	for seg := range strings.SplitSeq(rawPath[1:], "/") {
		dec, err := url.PathUnescape(seg)
		if err != nil || dec == ".." || strings.ContainsAny(dec, "/\\;\x00") || hasPathControlChar(dec) || hidesTraversal(dec) {
			return "", ErrInvalidPath
		}
		trailingSlash = dec == "" || dec == "."
		if trailingSlash {
			continue
		}
		b.WriteByte('/')
		b.WriteString(dec)
	}
	if b.Len() == 0 {
		return "/", nil
	}
	if trailingSlash {
		b.WriteByte('/')
	}
	return b.String(), nil
}

// hidesTraversal reports an already decoded segment that still holds an encoded `/`, `\`, `;`, NUL or
// `..`, which an origin that decodes twice would act on.
func hidesTraversal(seg string) bool {
	if !strings.Contains(seg, "%") {
		return false
	}
	lower := strings.ToLower(seg)
	for _, encoded := range []string{"%2f", "%5c", "%3b", "%00"} {
		if strings.Contains(lower, encoded) {
			return true
		}
	}
	return strings.ReplaceAll(lower, "%2e", ".") == ".."
}

func hasPathControlChar(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
