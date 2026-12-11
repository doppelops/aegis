package ingress

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// Limits that keep the agent summary small however hostile the traffic is.
const (
	maxAgentMethods    = 256
	maxAgentCallers    = 256
	maxSignatureAgents = 64
	// AgentNameLen and AgentCallerLen are the limits for method and tool names and for caller names.
	AgentNameLen        = 64
	AgentCallerLen      = 80
	maxSignatureAgentLn = 256
	agentOverflow       = "(other)"
	// A signature agent slot is only given up for a new one after this long without being seen.
	sightingRetention = time.Hour
	topAgentRows      = 50
)

// AgentProtocolDiscovery is the protocol recorded for requests for agent discovery files.
const AgentProtocolDiscovery = "discovery"

// agentMethodLabels is every method name that may become a Prometheus label value. Anything else is
// "other", so untrusted input can never grow the number of metric series.
var agentMethodLabels = map[string]struct{}{
	"initialize": {}, "tools/list": {}, "tools/call": {}, "resources/list": {}, "resources/read": {},
	"prompts/list": {}, "prompts/get": {}, "message/send": {}, "tasks/get": {}, AgentProtocolDiscovery: {},
}

// AgentMethodLabel maps a JSON-RPC method to its bounded metric label.
func AgentMethodLabel(method string) string {
	if _, ok := agentMethodLabels[method]; ok {
		return method
	}
	return "other"
}

// AgentObservation is one finished request the monitor is told about.
type AgentObservation struct {
	Protocol       string // mcp, a2a, agent or discovery; empty for a request that is only a caller or a signature agent sighting
	Method         string // already cleaned with CleanAgentText
	Tool           string // already cleaned; only kept for tools/call and prompts/get
	Status         int
	Duration       time.Duration
	Caller         string // verified bot name, else the cleaned User-Agent; empty records no caller
	Verified       bool
	SignatureAgent string // origin from ParseSignatureAgent; empty when none
	ASN            uint32
	ASNOrg         string
}

type agentMethodKey struct{ protocol, method, tool string }

type agentMethodStat struct {
	requests, errors, denied uint64
	totalMS                  int64
	last                     time.Time
}

type agentCallerKey struct {
	name string
	asn  uint32
}

type agentCallerStat struct {
	sigAgent         string
	verified         bool
	asnOrg           string
	requests, denied uint64
	last             time.Time
}

type signatureSighting struct {
	verified, unverified uint64
	first, last          time.Time
}

// AgentMonitor keeps bounded, in-memory counts of MCP, A2A and agent traffic, who sends it, and the
// Signature-Agent values seen (never fetched). A nil *AgentMonitor is valid and records nothing.
type AgentMonitor struct {
	clock engine.Clock
	since time.Time

	mu        sync.Mutex
	protocols map[string]uint64
	methods   map[agentMethodKey]*agentMethodStat
	callers   map[agentCallerKey]*agentCallerStat
	sigs      map[string]*signatureSighting

	traffic trafficCounts
}

// NewAgentMonitor returns an empty monitor using clock (engine.SystemClock when nil).
func NewAgentMonitor(clock engine.Clock) *AgentMonitor {
	if clock == nil {
		clock = engine.SystemClock{}
	}
	return &AgentMonitor{
		clock: clock, since: clock.Now().UTC(), protocols: map[string]uint64{},
		methods: map[agentMethodKey]*agentMethodStat{}, callers: map[agentCallerKey]*agentCallerStat{}, sigs: map[string]*signatureSighting{},
	}
}

// Observe records one finished request.
func (m *AgentMonitor) Observe(o AgentObservation) {
	if m == nil {
		return
	}
	now := m.clock.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	if o.Protocol != "" {
		m.protocols[o.Protocol]++
		m.observeMethod(o, now)
	}
	if o.Caller != "" {
		m.observeCaller(o, now)
	}
	if o.SignatureAgent != "" {
		m.observeSighting(o, now)
	}
}

// slot returns the entry for k, creating it; once the table is full new keys share the overflow entry.
func slot[K comparable, V any](table map[K]*V, k, overflow K, limit int) *V {
	if len(table) >= limit && table[k] == nil {
		k = overflow
	}
	if table[k] == nil {
		table[k] = new(V)
	}
	return table[k]
}

func (m *AgentMonitor) observeMethod(o AgentObservation, now time.Time) {
	st := slot(m.methods, agentMethodKey{o.Protocol, o.Method, o.Tool}, agentMethodKey{o.Protocol, agentOverflow, ""}, maxAgentMethods)
	st.requests++
	st.totalMS += o.Duration.Milliseconds()
	st.last = now
	switch {
	case o.Status >= 500:
		st.errors++
	case o.Status == 403 || o.Status == 429:
		st.denied++
	}
}

func (m *AgentMonitor) observeCaller(o AgentObservation, now time.Time) {
	st := slot(m.callers, agentCallerKey{o.Caller, o.ASN}, agentCallerKey{agentOverflow, 0}, maxAgentCallers)
	if st.asnOrg == "" {
		st.asnOrg = o.ASNOrg
	}
	st.requests++
	st.last = now
	st.verified = st.verified || o.Verified
	if o.SignatureAgent != "" {
		st.sigAgent = o.SignatureAgent
	}
	if o.Status == 403 || o.Status == 429 {
		st.denied++
	}
}

func (m *AgentMonitor) observeSighting(o AgentObservation, now time.Time) {
	st := m.sigs[o.SignatureAgent]
	if st == nil {
		if len(m.sigs) >= maxSignatureAgents && !m.evictStaleSighting(now) {
			return // full of recent ones: drop this one rather than let a flood push real agents out
		}
		st = &signatureSighting{first: now}
		m.sigs[o.SignatureAgent] = st
	}
	st.last = now
	if o.Verified {
		st.verified++
	} else {
		st.unverified++
	}
}

func (m *AgentMonitor) evictStaleSighting(now time.Time) bool {
	var oldest string
	var oldestAt time.Time
	for k, st := range m.sigs {
		if oldest == "" || st.last.Before(oldestAt) {
			oldest, oldestAt = k, st.last
		}
	}
	if oldest == "" || now.Sub(oldestAt) < sightingRetention {
		return false
	}
	delete(m.sigs, oldest)
	return true
}

// AgentMethodRow is one row of the methods table in AgentSummary.
type AgentMethodRow struct {
	Protocol string    `json:"protocol"`
	Method   string    `json:"method"`
	Tool     string    `json:"tool,omitempty"`
	Requests uint64    `json:"requests"`
	Errors   uint64    `json:"errors"`
	Denied   uint64    `json:"denied"`
	AvgMS    int64     `json:"avg_ms"`
	LastSeen time.Time `json:"last_seen"`
}

// AgentCallerRow is one row of the callers table in AgentSummary.
type AgentCallerRow struct {
	Name           string    `json:"name"`
	SignatureAgent string    `json:"signature_agent"`
	Verified       bool      `json:"verified"`
	ASN            uint32    `json:"asn"`
	ASNOrg         string    `json:"asn_org"`
	Requests       uint64    `json:"requests"`
	Denied         uint64    `json:"denied"`
	LastSeen       time.Time `json:"last_seen"`
}

// SignatureAgentRow is one Signature-Agent origin that was seen.
type SignatureAgentRow struct {
	Agent      string    `json:"agent"`
	Trusted    bool      `json:"trusted"`
	Verified   uint64    `json:"verified"`
	Unverified uint64    `json:"unverified"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

// AgentSummary is the body of GET /api/v1/agents/summary.
type AgentSummary struct {
	Since           time.Time           `json:"since"`
	Protocols       map[string]uint64   `json:"protocols"`
	Methods         []AgentMethodRow    `json:"methods"`
	Callers         []AgentCallerRow    `json:"callers"`
	SignatureAgents []SignatureAgentRow `json:"signature_agents"`
	Traffic         []TrafficRow        `json:"traffic"` // every request since start, by what kind of client it looked like
}

// Summary returns the counts so far. trusted says whether a Signature-Agent origin matches a
// configured web_bot_auth directory.
func (m *AgentMonitor) Summary(trusted func(origin string) bool) AgentSummary {
	out := AgentSummary{Protocols: map[string]uint64{"mcp": 0, "a2a": 0, "agent": 0, AgentProtocolDiscovery: 0}, Methods: []AgentMethodRow{}, Callers: []AgentCallerRow{}, SignatureAgents: []SignatureAgentRow{}, Traffic: m.trafficRows()}
	if m == nil {
		return out
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out.Since = m.since
	for p, n := range m.protocols {
		out.Protocols[p] = n
	}
	for k, st := range m.methods {
		row := AgentMethodRow{Protocol: k.protocol, Method: k.method, Tool: k.tool, Requests: st.requests, Errors: st.errors, Denied: st.denied, LastSeen: st.last}
		if st.requests > 0 {
			row.AvgMS = st.totalMS / int64(st.requests) //nolint:gosec // G115: a request count fits int64
		}
		out.Methods = append(out.Methods, row)
	}
	for k, st := range m.callers {
		out.Callers = append(out.Callers, AgentCallerRow{Name: k.name, SignatureAgent: st.sigAgent, Verified: st.verified, ASN: k.asn, ASNOrg: st.asnOrg, Requests: st.requests, Denied: st.denied, LastSeen: st.last})
	}
	for origin, st := range m.sigs {
		out.SignatureAgents = append(out.SignatureAgents, SignatureAgentRow{Agent: origin, Trusted: trusted != nil && trusted(origin), Verified: st.verified, Unverified: st.unverified, FirstSeen: st.first, LastSeen: st.last})
	}
	slices.SortFunc(out.Methods, func(a, b AgentMethodRow) int {
		return cmpDesc(a.Requests, b.Requests, a.Method+a.Tool, b.Method+b.Tool)
	})
	slices.SortFunc(out.Callers, func(a, b AgentCallerRow) int { return cmpDesc(a.Requests, b.Requests, a.Name, b.Name) })
	slices.SortFunc(out.SignatureAgents, func(a, b SignatureAgentRow) int { return b.LastSeen.Compare(a.LastSeen) })
	out.Methods = out.Methods[:min(len(out.Methods), topAgentRows)]
	out.Callers = out.Callers[:min(len(out.Callers), topAgentRows)]
	return out
}

// cmpDesc orders by count, highest first, then by name so the order is stable.
func cmpDesc(a, b uint64, nameA, nameB string) int {
	switch {
	case a > b:
		return -1
	case a < b:
		return 1
	}
	return strings.Compare(nameA, nameB)
}

// CleanAgentText keeps only printable ASCII from s and cuts it at limit bytes, so attacker-chosen
// text is safe to store and show. The result is a copy.
func CleanAgentText(s string, limit int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < limit; i++ {
		if c := s[i]; c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// ParseSignatureAgent reads a Signature-Agent header value (a quoted https address, optionally
// after a dictionary key as in `sig1="https://bot.example"`) and returns its origin. It never
// fetches anything. Values that are not https, name an IP address or a local host, carry
// credentials, or are malformed are refused.
func ParseSignatureAgent(raw string) (string, bool) {
	inner, ok := quotedSignatureAgent(raw)
	if !ok {
		return "", false
	}
	u, err := url.Parse(inner)
	if err != nil || u.Scheme != "https" || u.User != nil || !publicHostName(u.Hostname()) {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	return "https://" + host, true
}

// quotedSignatureAgent returns the text inside the quotes of a Signature-Agent value, after an
// optional dictionary key, and refuses anything that is not plain printable ASCII.
func quotedSignatureAgent(raw string) (string, bool) {
	if len(raw) == 0 || len(raw) > maxSignatureAgentLn {
		return "", false
	}
	if i := strings.IndexByte(raw, '='); i > 0 && raw[0] != '"' {
		raw = raw[i+1:]
	}
	if len(raw) < 3 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", false
	}
	inner := raw[1 : len(raw)-1]
	for i := 0; i < len(inner); i++ {
		if c := inner[i]; c < 0x21 || c >= 0x7f || c == '"' || c == '\\' {
			return "", false
		}
	}
	return inner, true
}

// publicHostName reports whether host looks like a public DNS name: not an IP address, not a single
// label, and not a local or internal suffix.
func publicHostName(host string) bool {
	host = strings.ToLower(host)
	if _, err := netip.ParseAddr(host); err == nil || !strings.Contains(host, ".") || host == "localhost" {
		return false
	}
	return !slices.ContainsFunc([]string{".local", ".internal", ".localhost"}, func(suffix string) bool { return strings.HasSuffix(host, suffix) })
}

// IsAgentDiscoveryPath reports whether path is a standard place where agents look for what a site
// offers (MCP and A2A cards, llms.txt, an OpenAPI document, agent skills), and returns a bounded
// label for it.
func IsAgentDiscoveryPath(path string) (string, bool) {
	switch path {
	case "/.well-known/mcp.json", "/.well-known/mcp/server-card.json", "/.well-known/agent.json",
		"/.well-known/agent-card.json", "/llms.txt", "/openapi.json":
		return path, true
	}
	if path == "/agent-skills" || strings.HasPrefix(path, "/agent-skills/") {
		return "/agent-skills/*", true
	}
	return "", false
}
