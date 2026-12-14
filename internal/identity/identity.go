// Package identity derives trust-boundary-aware client attributes and canonical paths from HTTP requests.
package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	// maxForwardedHops bounds X-Forwarded-For walking so hostile headers cannot force unbounded work or allocation.
	maxForwardedHops = 16
	// maxJA4HeaderLen bounds trusted ja4_header values (canonical JA4 is 36 bytes).
	maxJA4HeaderLen = 64
)

var _ engine.IdentityExtractor = (*Extractor)(nil)

type snapshot struct {
	trusted         []netip.Prefix
	secretHeader    string
	secretDigest    [sha256.Size]byte
	clientIPHeaders []string
	countryHeader   string
	asnHeader       string
	ja4Header       string
	v4Bits, v6Bits  int
	mmdb            *mmdbHandle
}

// Extractor implements engine.IdentityExtractor with a lock-free, atomically reloadable snapshot.
type Extractor struct {
	snap        atomic.Pointer[snapshot]
	remote      *remoteGeoIP
	onUntrusted atomic.Pointer[func(peer netip.Addr, header string)]
}

// SetUntrustedHeaderHook registers fn to be called when a peer outside trusted_proxies sends one of
// client_ip_headers. Either the peer is a proxy missing from trusted_proxies, so visitor IPs are
// wrong, or a client is trying to choose its own IP. nil removes the hook.
func (e *Extractor) SetUntrustedHeaderHook(fn func(peer netip.Addr, header string)) {
	if fn == nil {
		e.onUntrusted.Store(nil)
		return
	}
	e.onUntrusted.Store(&fn)
}

// New builds an Extractor, resolving trusted_secret_env/file and failing closed if it is unusable.
func New(cfg config.IdentityConfig) (*Extractor, error) {
	return NewWithOptions(cfg, GeoIPOptions{})
}

// NewWithOptions builds an Extractor with custom HTTP/clock/logging hooks for remote GeoIP MMDB fetching.
func NewWithOptions(cfg config.IdentityConfig, opts GeoIPOptions) (*Extractor, error) {
	e := &Extractor{remote: newRemoteGeoIP(opts)}
	if err := e.Reload(cfg); err != nil {
		return nil, err
	}
	return e, nil
}

// Start launches the background remote GeoIP MMDB refresh loop and returns a stop function.
func (e *Extractor) Start(ctx context.Context) func() {
	if e.remote == nil {
		return func() {}
	}
	return e.remote.start(ctx)
}

// SyncGeoIPOnce fetches any configured remote GeoIP MMDBs immediately (useful for deterministic tests).
func (e *Extractor) SyncGeoIPOnce(ctx context.Context) {
	if e.remote != nil {
		e.remote.syncOnce(ctx)
	}
}

// LookupIP resolves ASN and ISO country code for ip using configured local or auto-fetched MMDBs.
func (e *Extractor) LookupIP(ip netip.Addr) (asn uint32, country string) {
	asn, _, country = e.LookupIPInfo(ip)
	return asn, country
}

// LookupIPInfo is LookupIP plus the name of the organization that runs the network, when the ASN
// database carries one.
func (e *Extractor) LookupIPInfo(ip netip.Addr) (asn uint32, asnOrg, country string) {
	s := e.snap.Load()
	return e.lookupWithSnapshot(s, ip, true, true)
}

func (e *Extractor) lookupWithSnapshot(s *snapshot, ip netip.Addr, needASN, needCountry bool) (asn uint32, asnOrg, country string) {
	if !ip.IsValid() || (!needASN && !needCountry) {
		return 0, "", ""
	}
	if s != nil && s.mmdb != nil {
		asn, asnOrg, country = s.mmdb.lookup(ip, needASN, needCountry)
	}
	if e.remote != nil && ((needASN && asn == 0) || (needCountry && country == "")) {
		rASN, rOrg, rCountry := e.remote.lookup(ip, needASN && asn == 0, needCountry && country == "")
		if asn == 0 {
			asn, asnOrg = rASN, rOrg
		}
		if country == "" {
			country = rCountry
		}
	}
	return asn, asnOrg, country
}

// PrepareReload compiles cfg without touching active state and returns commit and abort functions.
// Callers must invoke either commit (to swap in the new snapshot and close old MMDB handles) or
// abort (to release newly opened MMDB handles if another reload step fails).
func (e *Extractor) PrepareReload(cfg config.IdentityConfig) (commit, abort func(), err error) {
	s, err := compile(cfg)
	if err != nil {
		return nil, nil, err
	}
	slots, err := resolveGeoIPSlots(cfg.GeoIP)
	if err != nil {
		_ = s.mmdb.close()
		return nil, nil, err
	}
	var done atomic.Bool
	commit = func() {
		if done.CompareAndSwap(false, true) {
			if prev := e.snap.Swap(s); prev != nil {
				_ = prev.mmdb.close()
			}
			if e.remote != nil {
				e.remote.applySlots(slots)
			}
		}
	}
	abort = func() {
		if done.CompareAndSwap(false, true) {
			_ = s.mmdb.close()
		}
	}
	return commit, abort, nil
}

// Reload compiles cfg and atomically swaps it in.
func (e *Extractor) Reload(cfg config.IdentityConfig) error {
	commit, _, err := e.PrepareReload(cfg)
	if err != nil {
		return err
	}
	commit()
	return nil
}

// Close releases any open GeoIP MMDB readers.
func (e *Extractor) Close() error {
	if s := e.snap.Load(); s != nil {
		return s.mmdb.close()
	}
	return nil
}

// requestPath returns the client's original escaped path so encoded smuggling (e.g. %2f) stays visible.
func requestPath(u *url.URL) string {
	if u == nil {
		return ""
	}
	if u.RawPath != "" {
		return u.RawPath
	}
	return u.EscapedPath()
}

func compile(cfg config.IdentityConfig) (*snapshot, error) {
	s := &snapshot{
		clientIPHeaders: append([]string(nil), cfg.ClientIPHeaders...),
		countryHeader:   cfg.CountryHeader,
		asnHeader:       cfg.ASNHeader,
		ja4Header:       cfg.JA4Header,
		// Default safely and never aggregate IPv6 finer than /64 (a single host controls a /64).
		v4Bits: clampBits(cfg.IPv4PrefixBits, 24, 8, 32),
		v6Bits: clampBits(cfg.IPv6PrefixBits, 56, 16, 64),
	}
	for _, raw := range config.ExpandTrustedProxies(cfg.TrustedProxies) {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("identity: invalid trusted_proxies CIDR %q", raw)
		}
		s.trusted = append(s.trusted, p.Masked())
	}
	if cfg.TrustedSecretHeader != "" {
		secret, err := config.ResolveSecret(cfg.TrustedSecretEnv, cfg.TrustedSecretFile)
		if err != nil {
			return nil, fmt.Errorf("identity: trusted_secret_header: %w", err)
		}
		s.secretHeader = cfg.TrustedSecretHeader
		// Comparing fixed-size digests keeps ConstantTimeCompare from leaking the secret's length.
		s.secretDigest = sha256.Sum256([]byte(secret))
	}
	mmdb, err := openMMDB(cfg.GeoIPASNMMDB, cfg.GeoIPCountryMMDB)
	if err != nil {
		return nil, err
	}
	s.mmdb = mmdb
	return s, nil
}

// Extract returns the request's canonical path and client identity, honoring forwarding and
// metadata headers only from trusted peers. It returns engine.ErrInvalidPath for smuggling attempts
// and engine.ErrInvalidHost for a Host header no real client sends.
func (e *Extractor) Extract(r *http.Request) (engine.RequestMeta, error) {
	// A request line like "GET x:http://other/admin" leaves the path empty here, while the proxy would
	// forward the rest of it: policy would judge "/" and the origin would serve /admin.
	if r.URL.Opaque != "" {
		return engine.RequestMeta{}, engine.ErrInvalidPath
	}
	host, err := engine.NormalizeHost(r.Host)
	if err != nil {
		return engine.RequestMeta{}, err
	}
	path, err := engine.CanonicalizePath(requestPath(r.URL))
	if err != nil {
		return engine.RequestMeta{}, err
	}
	meta := engine.RequestMeta{
		Host: host, Authority: strings.ToLower(r.Host), Method: r.Method, Path: path, UserAgent: r.UserAgent(),
		Headers: r.Header, IsTLS: r.TLS != nil, HTTPProto: r.Proto, RequestBytes: max(r.ContentLength, 0),
	}
	if r.TLS != nil {
		meta.TLSServerName = r.TLS.ServerName
	}
	if info, ok := engine.TLSInfoFromContext(r.Context()); ok {
		meta.JA4, meta.IsTLS = info.JA4, true
	}
	s := e.snap.Load()
	peer := parsePeer(r.RemoteAddr)
	meta.ClientIP = peer
	trusted := s.trustsPeer(peer, r.Header)
	// Strip trusted_secret_header under the same snapshot that verified it so a reload cannot leak it.
	r.Header.Del(s.secretHeader)
	if trusted {
		s.applyTrusted(&meta, peer, r.Header)
	} else {
		e.reportUntrusted(s, peer, r.Header)
		s.stripUntrusted(r.Header)
	}
	asn, asnOrg, country := e.lookupWithSnapshot(s, meta.ClientIP, true, meta.Country == "")
	if meta.ASN == 0 {
		meta.ASN = asn
	}
	if meta.ASN == asn { // a trusted header's number wins; never attach another network's name to it
		meta.ASNOrg = asnOrg
	}
	if meta.Country == "" {
		meta.Country = country
	}
	bits := s.v6Bits
	if meta.ClientIP.Is4() {
		bits = s.v4Bits
	}
	meta.Prefix, _ = meta.ClientIP.Prefix(bits)
	return meta, nil
}

func (s *snapshot) isTrusted(ip netip.Addr) bool {
	return slices.ContainsFunc(s.trusted, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func (s *snapshot) trustsPeer(peer netip.Addr, h http.Header) bool {
	if !peer.IsValid() || !s.isTrusted(peer) {
		return false
	}
	if s.secretHeader == "" {
		return true
	}
	got, ok := single(h, s.secretHeader)
	if !ok {
		return false
	}
	digest := sha256.Sum256([]byte(got))
	return subtle.ConstantTimeCompare(digest[:], s.secretDigest[:]) == 1
}

func clampBits(v, def, lo, hi int) int {
	if v <= 0 {
		return def
	}
	return min(max(v, lo), hi)
}

func (s *snapshot) applyTrusted(meta *engine.RequestMeta, peer netip.Addr, h http.Header) {
	meta.TrustedProxyChain = []netip.Addr{peer}
	if ip, matched, present := s.clientIPFromHeaders(h); matched {
		meta.ClientIP = ip
	} else if !present {
		// Fall back to X-Forwarded-For only when no configured client_ip_headers were present.
		meta.ClientIP, meta.TrustedProxyChain = s.walkForwardedFor(h.Values("X-Forwarded-For"), peer)
	}
	if v, ok := single(h, s.countryHeader); ok {
		meta.Country = parseCountry(v)
	}
	if v, ok := single(h, s.asnHeader); ok {
		meta.ASN = parseASN(v)
	}
	// Native direct-TLS JA4 is first-hand evidence; never fall back to a header on TLS connections.
	if v, ok := single(h, s.ja4Header); ok && !meta.IsTLS && meta.JA4 == "" {
		meta.JA4 = parseJA4(v)
	}
}

// reportUntrusted calls the untrusted-header hook when an untrusted peer sent a client_ip_headers header.
func (e *Extractor) reportUntrusted(s *snapshot, peer netip.Addr, h http.Header) {
	if hook := e.onUntrusted.Load(); hook != nil {
		if name := s.presentClientIPHeader(h); name != "" {
			(*hook)(peer, name)
		}
	}
}

// presentClientIPHeader returns the first configured client_ip_headers name present in h.
func (s *snapshot) presentClientIPHeader(h http.Header) string {
	for _, name := range s.clientIPHeaders {
		if len(h.Values(name)) > 0 {
			return name
		}
	}
	return ""
}

func (s *snapshot) stripUntrusted(h http.Header) {
	for _, name := range s.clientIPHeaders {
		h.Del(name)
	}
	h.Del(s.countryHeader)
	h.Del(s.asnHeader)
	h.Del(s.ja4Header)
}

func (s *snapshot) clientIPFromHeaders(h http.Header) (ip netip.Addr, matched, present bool) {
	for _, name := range s.clientIPHeaders {
		if len(h.Values(name)) == 0 {
			continue
		}
		// The first header present decides. If it is unusable, a lower-priority one may be
		// whatever the visitor sent.
		if v, ok := single(h, name); ok {
			if parsed, ok := parseIP(v); ok {
				return parsed, true, true
			}
		}
		return netip.Addr{}, false, true
	}
	return netip.Addr{}, false, false
}

// walkForwardedFor scans X-Forwarded-For right-to-left, skipping trusted hops. A malformed hop or
// excessive chain stops the walk at the last valid address rather than trusting anything further left.
func (s *snapshot) walkForwardedFor(values []string, peer netip.Addr) (netip.Addr, []netip.Addr) {
	client, chain := peer, []netip.Addr{peer}
	hops := 0
	for _, value := range slices.Backward(values) {
		rest, more := value, true
		for more {
			var hop string
			if j := strings.LastIndexByte(rest, ','); j >= 0 {
				hop, rest = rest[j+1:], rest[:j]
			} else {
				hop, more = rest, false
			}
			hops++
			ip, ok := parseIP(hop)
			if !ok || hops > maxForwardedHops {
				return client, chain
			}
			if !s.isTrusted(ip) {
				return ip, chain
			}
			client, chain = ip, append(chain, ip)
		}
	}
	return client, chain
}

func single(h http.Header, name string) (string, bool) {
	if name == "" {
		return "", false
	}
	if vals := h.Values(name); len(vals) == 1 {
		return vals[0], true
	}
	return "", false
}

func parsePeer(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().WithZone("")
	}
	return netip.Addr{}
}

func parseIP(v string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(v))
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func parseCountry(v string) string {
	v = strings.TrimSpace(v)
	if len(v) != 2 || !isASCIILetter(v[0]) || !isASCIILetter(v[1]) {
		return ""
	}
	return strings.ToUpper(v)
}

func isASCIILetter(c byte) bool { c |= 0x20; return c >= 'a' && c <= 'z' }

func parseASN(v string) uint32 {
	v = strings.TrimSpace(v)
	if len(v) > 2 && strings.EqualFold(v[:2], "AS") {
		v = v[2:]
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

func parseJA4(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > maxJA4HeaderLen {
		return ""
	}
	for i := range len(v) {
		c := v[i]
		if c != '_' && (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return ""
		}
	}
	return v
}
