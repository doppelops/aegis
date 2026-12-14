// Package netguard makes outbound HTTP connections that cannot be turned against the network Aegis
// runs in (server-side request forgery). It refuses link-local and cloud metadata addresses, multicast
// and unspecified addresses always, and loopback and private networks unless the policy allows them.
// The check runs when the connection is made, after DNS, so a name that resolves to a refused address
// is refused too.
package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// Policy selects which non-public addresses a connection may reach.
type Policy uint8

const (
	// PublicOnly permits only public global-unicast addresses.
	PublicOnly Policy = iota
	// AllowPrivate also permits private networks (RFC 1918, ULA, CGNAT), still not loopback.
	AllowPrivate
	// AllowLoopback also permits loopback and private networks, for explicit local testing.
	AllowLoopback
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// DialControl returns a net.Dialer.Control hook that refuses addresses policy does not permit.
func DialControl(policy Policy) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return errors.New("outbound dial blocked: invalid destination address")
		}
		return Check(ap.Addr(), policy)
	}
}

// Check reports why policy refuses ip, or nil when it permits it. An IPv4 address written in IPv6
// form (::ffff:a.b.c.d) is judged as the IPv4 address.
func Check(ip netip.Addr, policy Policy) error {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("outbound dial blocked: %s is a restricted address", ip)
	}
	if ip.IsLoopback() && policy != AllowLoopback {
		return fmt.Errorf("outbound dial blocked: %s is a loopback address", ip)
	}
	if policy == PublicOnly && (ip.IsPrivate() || cgnatPrefix.Contains(ip) || !ip.IsGlobalUnicast()) {
		return fmt.Errorf("outbound dial blocked: %s is a private or non-public address", ip)
	}
	return nil
}

// Transport returns a clone of http.DefaultTransport whose dialer enforces policy.
func Transport(policy Policy) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: DialControl(policy)}
	tr.DialContext = d.DialContext
	return tr
}

// NewClient returns a client using Transport(policy) that never follows a redirect: a 3xx answer is
// returned as is, so a redirect can neither carry sign-in headers elsewhere nor reach a refused
// address by another route.
func NewClient(policy Policy, timeout time.Duration) *http.Client {
	return &http.Client{
		Transport:     Transport(policy),
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
