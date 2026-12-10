package webbotauth

import (
	"cmp"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/doppelops/aegis/pkg/engine"
)

const (
	maxSigHeaderBytes = 8192
	maxSigLabels      = 8
	maxSigComponents  = 16
	maxSFInt          = 999_999_999_999_999 // RFC 8941 §3.3.1 15-digit integer bound
)

// SigInput holds a parsed RFC 9421 Signature-Input dictionary member.
type SigInput struct {
	label, rawParams, keyID, alg, tag string
	components                        []string
	created, expires                  int64
	hasCreated, hasExpires            bool
}

// ParseSignatureInput parses an RFC 9421 Signature-Input Structured Fields dictionary.
func ParseSignatureInput(raw string) ([]SigInput, error) {
	parts, err := splitBoundedSF(raw)
	if err != nil {
		return nil, err
	}
	out, seen := make([]SigInput, 0, len(parts)), make(map[string]struct{}, len(parts))
	for _, part := range parts {
		in, err := parseOneSigInput(strings.Trim(part, " \t"))
		if err != nil {
			continue
		}
		if _, dup := seen[in.label]; dup {
			return nil, errors.New("duplicate Signature-Input label")
		}
		seen[in.label], out = struct{}{}, append(out, in)
	}
	if len(out) == 0 {
		return nil, errors.New("no valid Signature-Input members")
	}
	return out, nil
}

func parseOneSigInput(member string) (SigInput, error) {
	label, rhs, ok := strings.Cut(member, "=")
	if !ok || !isValidSFKey(label) || !strings.HasPrefix(rhs, "(") || hasUnsafeControl(rhs) {
		return SigInput{}, errors.New("malformed Signature-Input member")
	}
	closeIdx, ok := findUnquoted(rhs, 1, ')', false)
	if !ok || closeIdx >= len(rhs) {
		return SigInput{}, errors.New("unclosed component list")
	}
	comps, err := parseCoveredComponents(rhs[1:closeIdx])
	if err != nil {
		return SigInput{}, err
	}
	in := SigInput{label: label, components: comps, rawParams: strings.Trim(rhs, " \t")}
	return in, parseSigParams(rhs[closeIdx+1:], &in)
}

func parseCoveredComponents(inner string) ([]string, error) {
	var comps []string
	for rest := strings.Trim(inner, " "); rest != ""; {
		if len(comps) >= maxSigComponents || rest[0] != '"' {
			return nil, errors.New("invalid covered component")
		}
		val, tail, ok := consumeSFString(rest)
		if !ok || val == "" || (tail != "" && tail[0] != ' ') || slices.Contains(comps, val) {
			return nil, errors.New("invalid or duplicate covered component")
		}
		comps, rest = append(comps, val), strings.TrimLeft(tail, " ")
	}
	return comps, nil
}

func parseSigParams(params string, in *SigInput) error {
	seen := make(map[string]struct{}, 6)
	for rest := strings.Trim(params, " \t"); rest != ""; {
		if rest[0] != ';' {
			return errors.New("expected parameter delimiter")
		}
		rest = strings.TrimLeft(rest[1:], " \t")
		i := strings.IndexAny(rest, "=;")
		if i < 0 {
			i = len(rest)
		}
		key, after := rest[:i], rest[i:]
		if _, dup := seen[key]; dup || !isValidSFKey(key) {
			return errors.New("invalid or duplicate signature parameter")
		}
		seen[key] = struct{}{}
		tail, err := parseParamValue(key, after, in)
		if err != nil {
			return err
		}
		rest = strings.TrimLeft(tail, " \t")
	}
	return nil
}

func parseParamValue(key, after string, in *SigInput) (string, error) {
	if after == "" || after[0] == ';' {
		if slices.Contains([]string{"created", "expires", "keyid", "alg", "tag", "nonce"}, key) {
			return "", errors.New("missing parameter value")
		}
		return after, nil
	}
	valSrc := after[1:]
	if key == "created" || key == "expires" {
		return assignIntParam(key, valSrc, in)
	}
	if ptr := map[string]*string{"keyid": &in.keyID, "alg": &in.alg, "tag": &in.tag}[key]; ptr != nil || key == "nonce" || strings.HasPrefix(valSrc, "\"") {
		s, tail, ok := consumeSFString(valSrc)
		if !ok {
			return "", errors.New("invalid string parameter")
		}
		if ptr != nil {
			*ptr = s
		}
		return tail, nil
	}
	if _, tail, hasSemi := strings.Cut(valSrc, ";"); hasSemi {
		return ";" + tail, nil
	}
	return "", nil
}

func assignIntParam(key, valSrc string, in *SigInput) (string, error) {
	rawVal, tail, hasSemi := strings.Cut(valSrc, ";")
	if hasSemi {
		tail = ";" + tail
	}
	n, err := strconv.ParseInt(strings.Trim(rawVal, " \t"), 10, 64)
	if err != nil || n < 0 || n > maxSFInt {
		return "", errors.New("invalid integer parameter")
	}
	if key == "created" {
		in.created, in.hasCreated = n, true
	} else {
		in.expires, in.hasExpires = n, true
	}
	return tail, nil
}

// ParseSignature parses an RFC 9421 Signature Structured Fields dictionary into raw Ed25519 bytes.
func ParseSignature(raw string) (map[string][]byte, error) {
	parts, err := splitBoundedSF(raw)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(parts))
	for _, part := range parts {
		label, rhs, ok := strings.Cut(strings.Trim(part, " \t"), "=")
		if !ok || !isValidSFKey(label) || len(rhs) < 2 || rhs[0] != ':' {
			continue
		}
		b64, tail, found := strings.Cut(rhs[1:], ":")
		if !found || tail != "" || strings.ContainsAny(b64, "\r\n") {
			continue
		}
		if _, dup := out[label]; dup {
			return nil, errors.New("duplicate Signature label")
		}
		if sig, err := base64.StdEncoding.Strict().DecodeString(b64); err == nil && len(sig) == ed25519.SignatureSize {
			out[label] = sig
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no valid Ed25519 signatures")
	}
	return out, nil
}

// UnquoteStructuredString unquotes an RFC 8941 String ("...") value.
func UnquoteStructuredString(raw string) (string, bool) {
	s, tail, ok := consumeSFString(strings.Trim(raw, " \t"))
	return s, ok && strings.Trim(tail, " \t") == ""
}

func buildSignatureBase(meta engine.RequestMeta, in SigInput) ([]byte, bool) {
	var b strings.Builder
	for _, comp := range in.components {
		val, ok := resolveComponent(meta, comp)
		if !ok || hasUnsafeControl(val) {
			return nil, false
		}
		b.WriteString(`"` + comp + `": ` + val + "\n")
	}
	return []byte(b.String() + `"@signature-params": ` + in.rawParams), true
}

func resolveComponent(meta engine.RequestMeta, comp string) (string, bool) {
	switch comp {
	case "@authority":
		a := cmp.Or(meta.Authority, meta.Host)
		return strings.ToLower(a), a != ""
	case "@method":
		return meta.Method, meta.Method != ""
	case "@path":
		return meta.Path, meta.Path != ""
	}
	if !isLowerFieldName(comp) || meta.Headers == nil {
		return "", false
	}
	vals := meta.Headers[http.CanonicalHeaderKey(comp)]
	if len(vals) == 0 {
		return "", false
	}
	trimmed := make([]string, len(vals))
	for i, v := range vals {
		trimmed[i] = strings.Trim(v, " \t")
	}
	return strings.Join(trimmed, ", "), true
}

func splitBoundedSF(raw string) ([]string, error) {
	if len(raw) == 0 || len(raw) > maxSigHeaderBytes || hasUnsafeControl(raw) {
		return nil, errors.New("invalid structured field header")
	}
	var parts []string
	for start := 0; ; {
		end, ok := findUnquoted(raw, start, ',', true)
		if !ok {
			return nil, errors.New("unterminated structured field")
		}
		if parts = append(parts, raw[start:end]); end == len(raw) {
			return parts, nil
		}
		if len(parts) >= maxSigLabels {
			return nil, errors.New("too many structured field members")
		}
		start = end + 1
	}
}

func findUnquoted(s string, start int, target byte, trackParens bool) (int, bool) {
	var inQuote, escaped bool
	depth := 0
	for i := start; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
		} else if inQuote {
			escaped, inQuote = c == '\\', c != '"'
		} else if c == '"' {
			inQuote = true
		} else if trackParens && (c == '(' || c == ')') {
			if c == '(' {
				depth++
			} else if depth--; depth < 0 {
				return -1, false
			}
		} else if c == target && depth == 0 {
			return i, true
		}
	}
	return len(s), !inQuote && depth == 0
}

func consumeSFString(s string) (val, tail string, ok bool) {
	if len(s) < 2 || s[0] != '"' {
		return "", "", false
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			return "", "", false
		}
		if c == '"' {
			return b.String(), s[i+1:], true
		}
		if c == '\\' {
			if i++; i >= len(s) || (s[i] != '"' && s[i] != '\\') {
				return "", "", false
			}
			c = s[i]
		}
		b.WriteByte(c)
	}
	return "", "", false
}

func hasUnsafeControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return (r < 0x20 && r != '\t') || r == 0x7f })
}

func isValidSFKey(s string) bool {
	return len(s) > 0 && len(s) <= 64 && ((s[0] >= 'a' && s[0] <= 'z') || s[0] == '*') && !strings.ContainsFunc(s[1:], func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '-' && r != '.' && r != '*'
	})
}

func isLowerFieldName(s string) bool {
	return len(s) > 0 && len(s) <= 64 && !strings.ContainsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' })
}
