package config

import "github.com/doppelops/aegis/pkg/netguard"

// DialPolicy selects which non-public IP ranges SafeDialControl permits (pkg/netguard).
type DialPolicy = netguard.Policy

const (
	// DialPublicOnly permits only public global-unicast targets.
	DialPublicOnly = netguard.PublicOnly
	// DialAllowPrivate permits RFC1918/ULA/CGNAT LAN services while still blocking loopback.
	DialAllowPrivate = netguard.AllowPrivate
	// DialAllowLoopback permits loopback and LAN (for explicit allow_insecure_http testing).
	DialAllowLoopback = netguard.AllowLoopback
)

// SafeDialControl returns a net.Dialer.Control hook enforcing policy at dial time (closing DNS-rebinding SSRF).
var SafeDialControl = netguard.DialControl

// SafeTransport returns a cloned http.DefaultTransport whose dialer enforces SafeDialControl(policy).
var SafeTransport = netguard.Transport
