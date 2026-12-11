package engine

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// MaxHostLen bounds a Host header: a 253-byte name, a trailing dot and ":65535".
const MaxHostLen = 260

// ErrInvalidHost reports a Host header that is too long, has a port that is not a number, or has
// several colons without being an IPv6 address.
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
	} else if name, after, found := strings.Cut(hostPort, ":"); found {
		switch {
		case !strings.Contains(after, ":"):
			host, port = name, after
		case !isIPv6(hostPort):
			// "name:1:1" must not count as a name of its own: a lenient origin reads it as "name".
			return "", ErrInvalidHost
		}
	}
	if port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return "", ErrInvalidHost
		}
	}
	return strings.ToLower(strings.TrimRight(host, ".")), nil
}

func isIPv6(s string) bool {
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.Is6()
}
