package engine

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// EventKind is a canonical lifecycle event name (stable wire contract from v0.1.0).
type EventKind string

// Canonical event kinds emitted by ingress adapters and challenge flows.
const (
	EventRequestAllowed       EventKind = "request.allowed"
	EventRequestDenied        EventKind = "request.denied"
	EventChallengeIssued      EventKind = "challenge.issued"
	EventChallengeSolved      EventKind = "challenge.solved"
	EventChallengeFailed      EventKind = "challenge.failed"
	EventTokenBindingMismatch EventKind = "token.binding_mismatch"
	EventTokenReplayed        EventKind = "token.replayed"
	// EventVerifyProbe is a GET or HEAD of the verify address with no token. Browsers never send one (the
	// challenge pages always carry a token), so it comes from link scanners and crawlers: a weak bot
	// signal that behavior buckets may count, never a challenge failure.
	EventVerifyProbe EventKind = "verify.probe"
	// EventFirewallDrop records a firewall/router drop ingested via POST /api/v1/events (e.g. from a
	// syslog sidecar) so scanner activity appears alongside HTTP decisions in the console and history.
	EventFirewallDrop EventKind = "firewall.drop"
)

// DefaultEventBusCapacity is the queue size used when NewEventBus receives capacity <= 0.
const DefaultEventBusCapacity = 1024

// Event is a privacy-minimized lifecycle record: it must never carry cookies, headers, URLs, or secrets.
type Event struct {
	Kind      EventKind    `json:"kind"`
	Timestamp time.Time    `json:"timestamp"`
	ClientIP  netip.Addr   `json:"client_ip,omitzero"`
	Prefix    netip.Prefix `json:"prefix,omitzero"`
	ASN       uint32       `json:"asn,omitempty"`
	ASNOrg    string       `json:"asn_org,omitempty"`
	Country   string       `json:"country,omitempty"`
	JA4       string       `json:"ja4,omitempty"`
	HeaderFP  string       `json:"header_fp,omitempty"`
	Route     string       `json:"route,omitempty"`
	Host      string       `json:"host,omitempty"`
	Method    string       `json:"method,omitempty"` // HTTP method, at most MaxEventMethodLen bytes
	// Path is the canonical request path, never the query string (so tokens passed as query
	// parameters are not stored), cut at MaxEventPathLen bytes.
	Path string `json:"path,omitempty"`
	// UserAgent is the request's User-Agent with control characters removed, cut at MaxEventUserAgentLen
	// bytes. Kept only when events.record_requests is on, like Method and Path.
	UserAgent string `json:"user_agent,omitempty"`
	// Referer is the page that linked to the request: scheme, host and path only (no credentials, query
	// string or fragment), cut at MaxEventRefererLen bytes. Kept only when events.record_requests is on.
	Referer string `json:"referer,omitempty"`
	// What was sent back, kept only when events.record_requests is on (like Method and Path).
	// StatusCode is the HTTP status. LatencyMs is the time from the request arriving to the response
	// starting (for a proxied request that includes the upstream's wait). ResponseBytes is the body
	// size Aegis passed on; 0 (omitted) for streams and upgraded connections. ContentType is the base
	// MIME type only, cut at MaxEventContentTypeLen, without parameters such as the charset.
	StatusCode    int    `json:"status_code,omitempty"`
	LatencyMs     int64  `json:"latency_ms,omitempty"`
	ResponseBytes int64  `json:"response_bytes,omitempty"`
	ContentType   string `json:"content_type,omitempty"`
	Action        Action `json:"action,omitempty"`
	Mode          Mode   `json:"mode,omitempty"`
	Score         int    `json:"score"`
	Reason        string `json:"reason,omitempty"`
	TokenID       string `json:"token_id,omitempty"` // pass-token jti, never the token itself
	// Datacenter reports that a datacenter feed lists ClientIP (a hosting or cloud network).
	Datacenter bool `json:"datacenter,omitempty"`
	// Traffic is what kind of client the request looked like (browser, search-crawler, ai-assistant, ...).
	// A label for reading events: the User-Agent can be claimed by anyone.
	Traffic string `json:"traffic,omitempty"`

	// How the request was judged and routed. None of this identifies a visitor, so it is always kept.
	// Profile and Protocol name the matched route's policy profile and protocol (web, mcp, a2a, agent).
	// Verified says the request proved what it is (a crawler's published address, or a verified Web Bot
	// Auth signature); VerifiedCaller names it. Tags are the distinct signal tags that fired (feed:...,
	// web_bot_auth:..., behavior:...), at most MaxEventTags. PassTier is the challenge tier a valid pass
	// cookie had already cleared.
	Profile        string   `json:"profile,omitempty"`
	Protocol       string   `json:"protocol,omitempty"`
	Verified       bool     `json:"verified,omitempty"`
	VerifiedCaller string   `json:"verified_caller,omitempty"`
	Tags           []string `json:"tags,omitempty"`
	PassTier       Action   `json:"pass_tier,omitempty"`

	// More request details, kept only when events.record_requests is on (like Method and Path). HTTPProto
	// is the protocol version (HTTP/1.1, HTTP/2.0, HTTP/3.0). MCPMethod and MCPTool are the JSON-RPC method
	// and tool of an agent route request. AcceptLanguage is the primary language only (en-US), never the
	// full list, which fingerprints a visitor. SecFetchSite and SecFetchMode are the browser's own
	// Sec-Fetch-* hints. RequestBytes is the declared request body size (omitted when unknown) and TLSSNI
	// the server name a direct TLS client asked for. Never cookies, credentials, query strings or bodies.
	HTTPProto      string `json:"http_proto,omitempty"`
	MCPMethod      string `json:"mcp_method,omitempty"`
	MCPTool        string `json:"mcp_tool,omitempty"`
	AcceptLanguage string `json:"accept_language,omitempty"`
	SecFetchSite   string `json:"sec_fetch_site,omitempty"`
	SecFetchMode   string `json:"sec_fetch_mode,omitempty"`
	RequestBytes   int64  `json:"request_bytes,omitempty"`
	TLSSNI         string `json:"tls_sni,omitempty"`

	// Who the request came from, so events can be grouped and acted on by visitor rather than by row:
	// EntityID is "<kind>:<name>" (crawler:applebot, visitor:203.0.113.9, visitor:2001:db8::/56,
	// cluster:<fingerprint>), EntityKind its kind and EntityLabel a name for people. See Entity.
	EntityID    string     `json:"entity_id,omitempty"`
	EntityKind  EntityKind `json:"entity_kind,omitempty"`
	EntityLabel string     `json:"entity_label,omitempty"`
}

// EntityKind says what sort of client an Entity is.
type EntityKind string

// The entity kinds.
const (
	EntityCrawler EntityKind = "crawler" // a search, AI or preview crawler, named by its User-Agent or verified address
	EntityAgent   EntityKind = "agent"   // an AI assistant fetching for a person, or a signed bot
	EntityCluster EntityKind = "cluster" // many addresses acting as one (named by a plugin EntityResolver)
	EntityVisitor EntityKind = "visitor" // one client: an IPv4 address or an IPv6 prefix
)

// Valid reports whether k is one of the entity kinds.
func (k EntityKind) Valid() bool {
	return k == EntityCrawler || k == EntityAgent || k == EntityCluster || k == EntityVisitor
}

// Entity names who a request came from (Event.EntityID, EntityKind, EntityLabel).
type Entity struct {
	ID    string
	Kind  EntityKind
	Label string
}

// Entity returns who ev came from (its EntityID, EntityKind and EntityLabel).
func (ev Event) Entity() Entity {
	return Entity{ID: ev.EntityID, Kind: ev.EntityKind, Label: ev.EntityLabel}
}

// EntityResolver is an optional plugin hook that names the entity behind a request when it knows
// better than the built-in rules (verified or named crawlers, else the visitor's address), for example
// a campaign of many addresses sharing one fingerprint. It runs when an event is built, off the
// decision path. It must never merge ordinary browsers by a shared fingerprint alone. An ID it
// returns must start with its kind and a colon; anything else is ignored.
type EntityResolver interface {
	ResolveEntity(meta RequestMeta, dec Decision) (Entity, bool)
}

// Bounds on the request details an event keeps.
const (
	MaxEventMethodLen = 16
	MaxEventPathLen   = 256

	MaxEventUserAgentLen   = 256
	MaxEventRefererLen     = 256
	MaxEventContentTypeLen = 64

	MaxEventTags           = 16 // distinct signal tags per event, so a noisy request cannot bloat it
	MaxEventTagLen         = 64
	MaxEventHeaderFPLen    = 64
	MaxEventCallerLen      = 64
	MaxEventMCPLen         = 64
	MaxEventLanguageLen    = 32
	MaxEventSNILen         = 253 // the longest DNS name
	MaxEventProfileNameLen = 64
	MaxEventEntityIDLen    = 96
	MaxEventEntityLabelLen = 64
)

// EventSink consumes asynchronous lifecycle events off the request hot path.
type EventSink interface {
	Name() string
	Handle(ctx context.Context, ev Event) error
}

// EventBus is a bounded, non-blocking fan-out queue: under saturation it drops the newest event
// rather than stalling HTTP workers (ADR-0001). Sink errors are the sink's own concern.
type EventBus struct {
	queue   chan Event // never closed, so a Publish racing Stop cannot panic
	done    chan struct{}
	onDrop  func()
	sinks   []EventSink
	stopped atomic.Bool
	// keepRequest keeps Method and Path on published events; off, they are dropped (privacy default).
	keepRequest atomic.Bool
	start       sync.Once
	stop        sync.Once
	wg          sync.WaitGroup
}

// NewEventBus constructs an EventBus; onDrop (optional) is invoked once per dropped event.
// Nil sinks are discarded and the slice is cloned so caller mutation cannot race dispatch.
func NewEventBus(capacity int, onDrop func(), sinks ...EventSink) *EventBus {
	if capacity <= 0 {
		capacity = DefaultEventBusCapacity
	}
	if onDrop == nil {
		onDrop = func() {}
	}
	sinks = slices.DeleteFunc(slices.Clone(sinks), func(s EventSink) bool { return s == nil })
	return &EventBus{queue: make(chan Event, capacity), done: make(chan struct{}), onDrop: onDrop, sinks: sinks}
}

// RecordRequests chooses whether published events keep the request details (method, path, User-Agent, Referer, protocol, language, Sec-Fetch hints, MCP call, size, server name) and what was sent back. It is safe to
// call while the bus is in use (a config reload does).
func (b *EventBus) RecordRequests(on bool) *EventBus {
	if b != nil {
		b.keepRequest.Store(on)
	}
	return b
}

// RecordsRequests reports whether events keep request details (and so the response details too).
func (b *EventBus) RecordsRequests() bool { return b != nil && b.keepRequest.Load() }

// Publish enqueues ev without blocking and reports whether it was accepted. A nil bus is a no-op.
func (b *EventBus) Publish(ev Event) bool {
	if b == nil {
		return false
	}
	if !b.keepRequest.Load() {
		ev.Method, ev.Path, ev.UserAgent, ev.Referer = "", "", "", ""
		ev.StatusCode, ev.LatencyMs, ev.ResponseBytes, ev.ContentType = 0, 0, 0, ""
		ev.HTTPProto, ev.MCPMethod, ev.MCPTool, ev.AcceptLanguage = "", "", "", ""
		ev.SecFetchSite, ev.SecFetchMode, ev.RequestBytes, ev.TLSSNI = "", "", 0, ""
	}
	if !b.stopped.Load() {
		select {
		case b.queue <- ev:
			return true
		default:
		}
	}
	b.onDrop()
	return false
}

// Start launches the dispatch worker once and returns Stop. Cancelling ctx abandons queued events.
func (b *EventBus) Start(ctx context.Context) func() {
	if b == nil {
		return func() {}
	}
	b.start.Do(func() {
		b.wg.Add(1)
		go b.run(ctx)
	})
	return b.Stop
}

// Stop rejects further publishes, delivers already-queued events, and waits for the worker to exit.
// A Publish racing Stop may be accepted yet never delivered; the queue bounds that loss.
func (b *EventBus) Stop() {
	if b == nil {
		return
	}
	b.stop.Do(func() {
		b.stopped.Store(true)
		close(b.done)
	})
	b.wg.Wait()
}

func (b *EventBus) run(ctx context.Context) {
	defer b.wg.Done()
	// Once the worker is gone nothing drains the queue, so later publishes must count as drops.
	defer b.stopped.Store(true)
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.done:
			for {
				select {
				case ev := <-b.queue:
					b.dispatch(ctx, ev)
				default:
					return
				}
			}
		case ev := <-b.queue:
			b.dispatch(ctx, ev)
		}
	}
}

func (b *EventBus) dispatch(ctx context.Context, ev Event) {
	for _, s := range b.sinks {
		_ = s.Handle(ctx, ev)
	}
}

// OutcomeRecorder receives security-critical request outcomes inline, never via the lossy EventBus,
// so floods that saturate telemetry cannot blind behavioral detection (ADR-0001).
type OutcomeRecorder interface {
	RecordStatus(meta RequestMeta, status int)
	RecordEvent(ev Event)
	// RecordTokenBinding tracks distinct bindings presenting a valid-MAC pass token jti and
	// reports whether the replay threshold was reached (triggering token.replayed).
	RecordTokenBinding(meta RequestMeta, tokenID string, bindingFP uint64) (replayed bool)
	// AllowVerify reports whether a /verify submission should proceed (false rate-limits floods).
	AllowVerify(meta RequestMeta) bool
}

type dryRunKey struct{}

// WithDryRun marks ctx so stateful SignalProviders score a request without recording it (e.g. admin explain).
func WithDryRun(ctx context.Context) context.Context {
	return context.WithValue(ctx, dryRunKey{}, true)
}

// IsDryRun reports whether ctx was marked by WithDryRun.
func IsDryRun(ctx context.Context) bool { v, _ := ctx.Value(dryRunKey{}).(bool); return v }

// AlwaysRecordAllowed reports whether an allowed request event should bypass
// allowed_sample_percent and always be stored in event history.
//
// Routine zero-score web requests remain sampled to bound disk use, while
// allowed events with operator-relevant activity are always kept:
//   - agent-protocol traffic (MCP, A2A, agent, or recorded MCP method/tool)
//   - shadow/observe-mode evaluations or non-allow trial actions
//   - requests that accumulated a positive risk score
//   - requests carrying notable signal tags (anything beyond routine feed:* or
//     crawler_verified:* classification tags)
func AlwaysRecordAllowed(ev Event) bool {
	if ProtocolIsAgent(ev.Protocol) || ev.MCPMethod != "" || ev.MCPTool != "" {
		return true
	}
	if ev.Mode == ModeShadow || (ev.Action != "" && ev.Action != ActionAllow) {
		return true
	}
	if ev.Score > 0 {
		return true
	}
	return slices.ContainsFunc(ev.Tags, isNotableAllowedTag)
}

func isNotableAllowedTag(tag string) bool {
	if tag == "" {
		return false
	}
	return !strings.HasPrefix(tag, "feed:") && !strings.HasPrefix(tag, CrawlerVerifiedTagPrefix)
}
