package ingress

import (
	"cmp"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// Site-check limits. Only nonces the admin API registered are recorded, so random public requests to the
// check address cannot fill or flush the store.
const (
	maxPendingChecks  = 32
	checkTTL          = 2 * time.Minute
	maxUnmatchedHosts = 16
	maxHostLen        = 253
	minNonceLen       = 16
	maxNonceLen       = 64
)

// RouteActivity is the request count and last request time a SiteMonitor holds for one route name.
type RouteActivity struct {
	Requests      uint64    `json:"requests"`
	LastRequestAt time.Time `json:"last_request_at,omitzero"`
}

// UnmatchedHost is a Host header that reached Aegis without matching any route.
type UnmatchedHost struct {
	Host          string    `json:"host"`
	Requests      uint64    `json:"requests"`
	LastRequestAt time.Time `json:"last_request_at"`
}

// CheckRecord is what the check address saw for one registered nonce.
type CheckRecord struct {
	Host        string     `json:"host"`
	Route       string     `json:"route"`
	Profile     string     `json:"profile"`
	Peer        netip.Addr `json:"peer"`
	TrustedPeer bool       `json:"trusted_peer"`
	ClientIP    netip.Addr `json:"client_ip"`
	At          time.Time  `json:"at"`
}

// RouteCounter counts requests for one route; the proxy holds it on its compiled route so the hot
// path costs two atomic operations.
type RouteCounter struct {
	requests atomic.Uint64
	lastNano atomic.Int64
}

// Hit records one request at now.
func (c *RouteCounter) Hit(now time.Time) {
	if c == nil {
		return
	}
	c.requests.Add(1)
	c.lastNano.Store(now.UnixNano())
}

func (c *RouteCounter) snapshot() RouteActivity {
	a := RouteActivity{Requests: c.requests.Load()}
	if n := c.lastNano.Load(); n != 0 {
		a.LastRequestAt = time.Unix(0, n).UTC()
	}
	return a
}

type pendingCheck struct {
	expires time.Time
	rec     *CheckRecord
}

// SiteMonitor tracks per-route traffic, hosts that matched no route, and answers to the check address.
// A nil *SiteMonitor is valid and records nothing.
type SiteMonitor struct {
	clock  engine.Clock
	agents *AgentMonitor

	routesMu sync.Mutex
	routes   map[string]*RouteCounter

	unmatchedTotal atomic.Uint64
	unmatchedMu    sync.Mutex
	unmatched      map[string]*UnmatchedHost

	checksMu sync.Mutex
	checks   map[string]*pendingCheck
}

// NewSiteMonitor returns an empty SiteMonitor using clock (engine.SystemClock when nil).
func NewSiteMonitor(clock engine.Clock) *SiteMonitor {
	if clock == nil {
		clock = engine.SystemClock{}
	}
	return &SiteMonitor{clock: clock, agents: NewAgentMonitor(clock), routes: map[string]*RouteCounter{}, unmatched: map[string]*UnmatchedHost{}, checks: map[string]*pendingCheck{}}
}

// Agents returns the MCP, A2A and agent traffic monitor that goes with this site monitor (nil for a nil monitor).
func (m *SiteMonitor) Agents() *AgentMonitor {
	if m == nil {
		return nil
	}
	return m.agents
}

// Now returns the monitor clock's time.
func (m *SiteMonitor) Now() time.Time {
	if m == nil {
		return time.Now()
	}
	return m.clock.Now()
}

// Route returns the counter for a route name, creating it on first use. Counters are kept by name so
// activity survives config reloads.
func (m *SiteMonitor) Route(name string) *RouteCounter {
	if m == nil {
		return nil
	}
	m.routesMu.Lock()
	defer m.routesMu.Unlock()
	c, ok := m.routes[name]
	if !ok {
		c = &RouteCounter{}
		m.routes[name] = c
	}
	return c
}

// RouteActivity returns the activity recorded for each named route (zero values for unseen names).
func (m *SiteMonitor) RouteActivity(names []string) map[string]RouteActivity {
	out := make(map[string]RouteActivity, len(names))
	for _, n := range names {
		var a RouteActivity
		if m != nil {
			m.routesMu.Lock()
			c := m.routes[n]
			m.routesMu.Unlock()
			if c != nil {
				a = c.snapshot()
			}
		}
		out[n] = a
	}
	return out
}

// Unmatched records a request whose Host matched no route. Only the most recently seen hosts are kept.
func (m *SiteMonitor) Unmatched(host string) {
	if m == nil {
		return
	}
	m.unmatchedTotal.Add(1)
	if len(host) > maxHostLen {
		host = host[:maxHostLen]
	}
	now := m.clock.Now().UTC()
	m.unmatchedMu.Lock()
	defer m.unmatchedMu.Unlock()
	if u, ok := m.unmatched[host]; ok {
		u.Requests++
		u.LastRequestAt = now
		return
	}
	if len(m.unmatched) >= maxUnmatchedHosts {
		oldest := ""
		for h, u := range m.unmatched {
			if oldest == "" || u.LastRequestAt.Before(m.unmatched[oldest].LastRequestAt) {
				oldest = h
			}
		}
		delete(m.unmatched, oldest)
	}
	m.unmatched[host] = &UnmatchedHost{Host: host, Requests: 1, LastRequestAt: now}
}

// UnmatchedHosts returns the total unmatched request count and the remembered hosts, newest first.
func (m *SiteMonitor) UnmatchedHosts() (uint64, []UnmatchedHost) {
	if m == nil {
		return 0, []UnmatchedHost{}
	}
	m.unmatchedMu.Lock()
	out := make([]UnmatchedHost, 0, len(m.unmatched))
	for _, u := range m.unmatched {
		out = append(out, *u)
	}
	m.unmatchedMu.Unlock()
	slices.SortFunc(out, func(a, b UnmatchedHost) int {
		return cmp.Or(b.LastRequestAt.Compare(a.LastRequestAt), cmp.Compare(a.Host, b.Host))
	})
	return m.unmatchedTotal.Load(), out
}

// ExpectCheck registers a nonce so the check address will record what it sees for it. It reports false
// when too many checks are already pending.
func (m *SiteMonitor) ExpectCheck(nonce string) bool {
	if m == nil || !ValidCheckNonce(nonce) {
		return false
	}
	now := m.clock.Now()
	m.checksMu.Lock()
	defer m.checksMu.Unlock()
	m.pruneChecksLocked(now)
	if len(m.checks) >= maxPendingChecks {
		return false
	}
	m.checks[nonce] = &pendingCheck{expires: now.Add(checkTTL)}
	return true
}

// ObserveCheck stores rec for a registered nonce. Unregistered or expired nonces are ignored.
func (m *SiteMonitor) ObserveCheck(nonce string, rec CheckRecord) {
	if m == nil || nonce == "" {
		return
	}
	now := m.clock.Now()
	m.checksMu.Lock()
	defer m.checksMu.Unlock()
	p, ok := m.checks[nonce]
	if !ok || now.After(p.expires) || p.rec != nil {
		return
	}
	rec.At = now.UTC()
	p.rec = &rec
}

// TakeCheck returns and forgets the record for nonce, if the check address saw it.
func (m *SiteMonitor) TakeCheck(nonce string) (CheckRecord, bool) {
	if m == nil {
		return CheckRecord{}, false
	}
	m.checksMu.Lock()
	defer m.checksMu.Unlock()
	p, ok := m.checks[nonce]
	delete(m.checks, nonce)
	if !ok || p.rec == nil {
		return CheckRecord{}, false
	}
	return *p.rec, true
}

func (m *SiteMonitor) pruneChecksLocked(now time.Time) {
	for n, p := range m.checks {
		if now.After(p.expires) {
			delete(m.checks, n)
		}
	}
}

// ValidCheckNonce reports whether s is a nonce the check address accepts: 16-64 URL-safe characters.
func ValidCheckNonce(s string) bool {
	if len(s) < minNonceLen || len(s) > maxNonceLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// CheckResponse is the public body of the check address. It says only that Aegis answered.
type CheckResponse struct {
	Aegis bool   `json:"aegis"`
	Nonce string `json:"nonce,omitempty"`
}

// ServeCheck answers the check address and records what it saw for a registered nonce.
func ServeCheck(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, route, profile string, mon *SiteMonitor, metrics *telemetry.Metrics) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("X-Robots-Tag", "noindex")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		metrics.ObserveRequest("check", http.StatusMethodNotAllowed)
		return
	}
	resp := CheckResponse{Aegis: true}
	if n := r.URL.Query().Get("n"); ValidCheckNonce(n) {
		resp.Nonce = n
		peer, _ := PeerAddr(r.RemoteAddr)
		mon.ObserveCheck(n, CheckRecord{
			Host: meta.Host, Route: route, Profile: profile, Peer: peer,
			TrustedPeer: len(meta.TrustedProxyChain) > 0, ClientIP: meta.ClientIP,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(resp)
	}
	metrics.ObserveRequest("check", http.StatusOK)
}

// PeerAddr parses the address of the directly connected peer from r.RemoteAddr.
func PeerAddr(remote string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		a, aerr := netip.ParseAddr(remote)
		return a.Unmap(), aerr == nil
	}
	return ap.Addr().Unmap(), true
}

// CheckPath returns the site-check address, <challenge.path_prefix>/check, derived from the verify path.
func CheckPath(chal engine.Challenger) string {
	return strings.TrimSuffix(chal.VerifyPath(), "/verify") + "/check"
}
