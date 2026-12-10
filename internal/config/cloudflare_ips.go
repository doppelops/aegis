package config

import "strings"

// TrustedProxyCloudflare is the identity.trusted_proxies entry that stands for Cloudflare's published edge ranges.
const TrustedProxyCloudflare = "cloudflare"

// cloudflareRanges are Cloudflare's published edge ranges (https://www.cloudflare.com/ips-v4 and ips-v6),
// checked 2026-12-09. Cloudflare changes them rarely and announces changes in advance.
var cloudflareRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
	"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
	"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
	"2a06:98c0::/29", "2c0f:f248::/32",
}

// CloudflareRanges returns a copy of Cloudflare's published edge ranges.
func CloudflareRanges() []string { return append([]string(nil), cloudflareRanges...) }

// ExpandTrustedProxies replaces the "cloudflare" entry with Cloudflare's edge ranges; other entries pass through.
func ExpandTrustedProxies(list []string) []string {
	out := make([]string, 0, len(list))
	for _, raw := range list {
		if strings.EqualFold(strings.TrimSpace(raw), TrustedProxyCloudflare) {
			out = append(out, cloudflareRanges...)
			continue
		}
		out = append(out, raw)
	}
	return out
}
