package reputation

import "net/netip"

// specialRanges are not one public client: private, shared (CGNAT), loopback, link-local, multicast,
// documentation, benchmarking, reserved, and IPv6 forms that carry or translate IPv4 addresses
// (NAT64, 6to4, Teredo). Cloudflare's public resolver is shared by many people too.
var specialRanges = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
	"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/8", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16",
	"3fff::/20", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	"1.1.1.1/32", "1.0.0.1/32", "1.1.1.2/32", "1.0.0.2/32", "1.1.1.3/32", "1.0.0.3/32", "2606:4700:4700::/48",
}

// never is the special ranges plus extra (Cloudflare's proxies, trusted proxies, never_report), as
// networks. An entry that does not parse is left out: config has checked the operator's.
func never(extra ...[]string) []netip.Prefix {
	var out []netip.Prefix
	for _, group := range append([][]string{specialRanges}, extra...) {
		for _, s := range group {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p.Masked())
			} else if a, err := netip.ParseAddr(s); err == nil {
				out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			}
		}
	}
	return out
}

// public reports whether key is one public client that touches none of nv.
func public(key netip.Prefix, nv []netip.Prefix) bool {
	a := key.Addr()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, n := range nv {
		if n.Overlaps(key) {
			return false
		}
	}
	return true
}
