package config

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// DialPolicy selects which non-public IP ranges SafeDialControl permits.
type DialPolicy uint8

const (
	// DialPublicOnly permits only public global-unicast targets (blocks loopback, link-local/metadata, RFC1918/ULA, CGNAT).
	DialPublicOnly DialPolicy = iota
	// DialAllowPrivate permits RFC1918/ULA/CGNAT LAN services while still blocking loopback, unspecified, link-local/metadata, and multicast.
	DialAllowPrivate
	// DialAllowLoopback permits loopback and LAN (for explicit allow_insecure_http testing) while still blocking unspecified, link-local/metadata, and multicast.
	DialAllowLoopback
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// SafeDialControl returns a net.Dialer.Control hook enforcing policy at dial time (closing DNS-rebinding SSRF).
func SafeDialControl(policy DialPolicy) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return errors.New("outbound dial blocked: invalid destination address")
		}
		return checkSafeDialAddr(ap.Addr().Unmap(), policy)
	}
}

func checkSafeDialAddr(ip netip.Addr, policy DialPolicy) error {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("outbound dial blocked: %s is a restricted address", ip)
	}
	if ip.IsLoopback() && policy != DialAllowLoopback {
		return fmt.Errorf("outbound dial blocked: %s is a loopback address", ip)
	}
	if policy == DialPublicOnly && (ip.IsPrivate() || cgnatPrefix.Contains(ip) || !ip.IsGlobalUnicast()) {
		return fmt.Errorf("outbound dial blocked: %s is a private or non-public address", ip)
	}
	return nil
}

// SafeTransport returns a cloned http.DefaultTransport whose dialer enforces SafeDialControl(policy).
func SafeTransport(policy DialPolicy) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	d := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   SafeDialControl(policy),
	}
	tr.DialContext = d.DialContext
	return tr
}
