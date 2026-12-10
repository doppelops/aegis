package engine

import (
	"errors"
	"strconv"
	"strings"
)

// MaxHostLen bounds a Host header: a 253-byte name, a trailing dot and ":65535".
const MaxHostLen = 260

// ErrInvalidHost reports a Host header that is too long or has a port that is not a number.
var ErrInvalidHost = errors.New("engine: invalid host")

// NormalizeHost returns the name routes and rules compare against: lowercase, without port, brackets
// or trailing dot, so one site cannot be spelled several ways to slip past a rule. An empty host
// (HTTP/1.0) stays empty.
func NormalizeHost(hostPort string) (string, error) {
	if len(hostPort) > MaxHostLen {
		return "", ErrInvalidHost
	}
	host, port := hostPort, ""
	if rest, ok := strings.CutPrefix(hostPort, "["); ok {
		inside, after, closed := strings.Cut(rest, "]")
		if !closed || (after != "" && after[0] != ':') {
			return "", ErrInvalidHost
		}
		host, port = inside, strings.TrimPrefix(after, ":")
	} else if i := strings.IndexByte(hostPort, ':'); i >= 0 && i == strings.LastIndexByte(hostPort, ':') {
		host, port = hostPort[:i], hostPort[i+1:]
	}
	if port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return "", ErrInvalidHost
		}
	}
	return strings.ToLower(strings.TrimRight(host, ".")), nil
}
