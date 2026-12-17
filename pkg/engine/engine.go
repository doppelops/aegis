// Package engine provides Aegis's stdlib-only decision engine and core contracts.
package engine

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"
)

// Clock abstracts wall time so callers and tests remain deterministic without time.Sleep.
type Clock interface {
	Now() time.Time
}

// SystemClock implements Clock using the OS wall clock.
type SystemClock struct{}

// Now returns the current system time.
func (SystemClock) Now() time.Time { return time.Now() }

// Action represents the enforcement outcome returned by Engine.Evaluate.
type Action string

// Supported enforcement actions produced by Engine.Evaluate.
const (
	ActionAllow       Action = "allow"
	ActionMetaRefresh Action = "metarefresh"
	ActionPoW         Action = "pow"
	ActionDeny        Action = "deny"
)

// Mode controls whether policy enforcement actively mitigates or logs shadow decisions.
type Mode string

const (
	// ModeEnforce applies mitigation actions normally.
	ModeEnforce Mode = "enforce"
	// ModeShadow evaluates and records would-be actions while allowing traffic through.
	ModeShadow Mode = "shadow"
)

// TLSInfo holds connection-scoped TLS attributes captured during direct TLS handshakes.
type TLSInfo struct {
	JA4        string
	ServerName string
}

type tlsInfoCtxKey struct{}

// WithTLSInfoSlot attaches a connection-scoped atomic TLSInfo slot to ctx (used by http.Server.ConnContext).
func WithTLSInfoSlot(ctx context.Context, slot *atomic.Pointer[TLSInfo]) context.Context {
	if slot == nil {
		return ctx
	}
	return context.WithValue(ctx, tlsInfoCtxKey{}, slot)
}

// TLSInfoFromContext returns the connection's captured TLSInfo, if direct TLS populated it.
func TLSInfoFromContext(ctx context.Context) (TLSInfo, bool) {
	slot, ok := ctx.Value(tlsInfoCtxKey{}).(*atomic.Pointer[TLSInfo])
	if !ok || slot == nil {
		return TLSInfo{}, false
	}
	info := slot.Load()
	if info == nil {
		return TLSInfo{}, false
	}
	return *info, true
}

// RequestMeta is a per-request attribute snapshot for evaluation; Path is canonicalized.
// Headers aliases the inbound request headers (not cloned) to keep the hot path allocation-free.
type RequestMeta struct {
	Host              string // lowercase name without port or trailing dot (see NormalizeHost)
	Authority         string // the Host header lowercased, port included, for signature checks
	Method            string
	Path              string
	UserAgent         string
	JA4               string
	HeaderFP          string // optional HTTP header-shape fingerprint populated by a registered enricher
	IsTLS             bool
	TLSServerName     string
	ClientIP          netip.Addr
	Prefix            netip.Prefix
	ASN               uint32
	ASNOrg            string // organization running the network, when the ASN database names it
	Country           string
	Headers           http.Header
	TrustedProxyChain []netip.Addr
	Route, Profile    string // matched route name and its policy profile ("" selects "default")
	PassTier          Action // challenge tier cleared by a valid, binding-matched pass token ("" if none)
	PassDifficulty    int    // proof-of-work bits that pass was earned with; 0 if it does not say
	Protocol          string // route protocol: web (or empty), mcp, a2a or agent
	MCPMethod         string // JSON-RPC method of an agent route request, when known before the policy runs
	MCPTool           string // tool or prompt name of a tools/call or prompts/get request
	MCPSessionHash    string // salted hash of Mcp-Session-Id; never the raw value
	HTTPProto         string // protocol version of the request (HTTP/1.1, HTTP/2.0, HTTP/3.0)
	RequestBytes      int64  // declared request body size (Content-Length); 0 when unknown or empty
}

// IdentityExtractor derives normalized, trust-boundary-aware client attributes from a request.
// Implementations must strip configured shared-secret headers (e.g. trusted_secret_header) from
// r.Header atomically after verification so secrets never reach policy evaluation or upstream origins.
// A non-nil error means the request is malformed (e.g. path smuggling) and must be rejected.
type IdentityExtractor interface {
	Extract(r *http.Request) (RequestMeta, error)
}

// RequestEnricher is an optional hook that populates derived per-request metadata (such as HeaderFP)
// on RequestMeta immediately after identity extraction, before signal providers, policy rules, and
// challenge verification run. Implementations must be fast, concurrency-safe, and must not mutate
// meta.Headers.
type RequestEnricher interface {
	Enrich(meta *RequestMeta)
}

// DecisionObserver is an optional read-only hook invoked once at the end of Engine.Evaluate with the
// request metadata and final Decision. Implementations must be fast, concurrency-safe, and must not
// mutate meta.Headers or dec; dry runs can be skipped via IsDryRun(ctx).
type DecisionObserver interface {
	Observe(ctx context.Context, meta RequestMeta, dec Decision)
}

// Audit reasons recorded when a pipeline stage fails open.
const (
	ReasonProviderError = "provider-error"
	ReasonPolicyError   = "policy-error"
)

// EvalSnapshot carries per-request metadata, read-only accumulated tags, and score through the pipeline.
type EvalSnapshot struct {
	Meta        RequestMeta
	Tags        []string // read-only; providers must not mutate or sort in place
	Score       int
	Enforcement Mode // active global enforcement mode (ModeEnforce or ModeShadow)
	// Allowed reports that an earlier provider already short-circuited ActionAllow. Only providers
	// that implement PostAllowProvider run after that, so only they ever see it set.
	Allowed bool

	powFloor string // reason of the first provider that asked for at least a proof of work
}

// CrawlerVerifiedTagPrefix starts the tag a request gets when it claims a built-in crawler's User-Agent
// from an address that crawler publishes (for example "crawler_verified:applebot"). Feed tags name only
// the kind ("feed:safelist"), so this is how the console knows which crawler it was.
const CrawlerVerifiedTagPrefix = "crawler_verified:"

// SignalResult is a single SignalProvider's contribution to request evaluation.
type SignalResult struct {
	Tags       []string // read-only; may point to static slices shared across requests
	ScoreDelta int
	// ShortCircuit ActionAllow or ActionDeny ends the pipeline. ActionPoW does not: the request then
	// needs at least a proof-of-work pass, whatever its score or a safelist allow, unless it is denied
	// or a policy rule allows it.
	ShortCircuit Action
	BypassPass   bool // when true, a valid pass cookie does not clear challenge tiers (e.g. severe behavioral burst)
	Reason       string
	// ExtraBits asks for a harder proof of work on this request: bits added to the difficulty the
	// score sets, for both algorithms, within their configured maximums. Below zero counts as zero, so
	// a provider can only make the work harder.
	ExtraBits int
	// RetryAfter, with ShortCircuit ActionDeny, asks the client to come back later instead of refusing
	// it: the request is answered 429 Too Many Requests with a Retry-After header in place of 403. It
	// is clamped to [0, MaxRetryAfter] and ignored with any other outcome.
	RetryAfter time.Duration
}

// MaxRetryAfter bounds how long a deny may ask a client to wait (SignalResult.RetryAfter).
const MaxRetryAfter = time.Hour

// MaxExtraBits bounds the extra proof-of-work bits all providers together can ask for.
const MaxExtraBits = 8

// SignalProvider inspects a request snapshot and emits tags, score deltas, or short-circuit actions.
type SignalProvider interface {
	Name() string
	Evaluate(ctx context.Context, snap *EvalSnapshot) (SignalResult, error)
}

// PostAllowProvider is an optional interface a SignalProvider may implement so the Engine still runs
// it after an earlier provider short-circuits ActionAllow (never after ActionDeny). Such a provider
// sees EvalSnapshot.Allowed set; it may add tags, or short-circuit ActionDeny to override the allow.
// Any other short-circuit it returns then is ignored, and the policy still does not run.
type PostAllowProvider interface {
	RunAfterAllow() bool
}

// PostPolicyProvider is an optional interface a SignalProvider may implement so the Engine runs it
// after the PolicyEvaluator instead of with the other providers: it then sees the score and tags
// the policy rules added. It runs only when neither a provider nor the policy decided the request
// (ActionAllow or ActionDeny), so also after a policy challenge and with no policy at all, and
// before the score is mapped to an action. Such a provider may add tags, score and ExtraBits, or
// short-circuit ActionDeny; an ActionAllow it returns is ignored, so it cannot undo a policy
// challenge. A provider that also implements PostAllowProvider runs after an earlier provider's
// ActionAllow short-circuit instead (once, never also after policy), and never after ActionDeny.
type PostPolicyProvider interface {
	RunAfterPolicy() bool
}

// PolicyOutcome is a PolicyEvaluator's verdict; Audit entries are appended to the Decision verbatim.
type PolicyOutcome struct {
	Action        Action // Allow, Deny, MetaRefresh, or PoW (terminal within policy)
	Difficulty    int    // optional PoW leading-zero bits override when Action is ActionPoW
	SkipChallenge bool   // collapses MetaRefresh/PoW to Allow; never overrides Deny
	ScoreDelta    int
	Tags          []string // read-only tags emitted by matched policy rules
	Mode          Mode     // overrides global enforcement when non-empty
	ProfileMode   Mode     // the profile's own mode, whatever the matched rule says
	RuleMode      bool     // Mode is the matched rule's own mode, not its profile's
	Reason        string
	Audit         []AuditEntry
	// Trial and TrialReason are the first matched rule on trial (mode: shadow). It is reported when
	// the request would be allowed anyway and never changes what the other rules and the score give.
	Trial       Action
	TrialReason string
}

// PolicyEvaluator applies route-profile rules after SignalProviders; it must not mutate snap.
type PolicyEvaluator interface {
	Name() string
	Evaluate(ctx context.Context, snap *EvalSnapshot) (PolicyOutcome, error)
}

// AuditEntry records one provider or policy rule contribution in a Decision's audit trail.
type AuditEntry struct {
	Provider string   `json:"provider"`
	RuleID   string   `json:"rule_id,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Err      string   `json:"error,omitempty"` // set for ReasonProviderError / ReasonPolicyError
	Tags     []string `json:"tags,omitempty"`  // read-only; may alias static provider slices — do not mutate or sort in place
	Delta    int      `json:"delta"`
	Action   Action   `json:"action,omitempty"`
}

// Decision captures the action, mode, score, audit trail, and timestamp from Engine.Evaluate.
type Decision struct {
	Action      Action       `json:"action"`
	Mode        Mode         `json:"mode"`
	Score       int          `json:"score"`
	Reason      string       `json:"reason"`
	Audit       []AuditEntry `json:"audit"`
	EvaluatedAt time.Time    `json:"evaluated_at"`
	Difficulty  int          `json:"difficulty"` // PoW leading-zero bits; set only for ActionPoW
	// ExtraBits is what the providers asked to add to the proof of work (SignalResult.ExtraBits),
	// at most MaxExtraBits. Difficulty already includes it; a pow-argon2id challenge adds it too.
	ExtraBits int `json:"extra_bits,omitempty"`
	// RetryAfter is the wait a provider's deny asked for (SignalResult.RetryAfter), within
	// [0, MaxRetryAfter]; set only for ActionDeny. See RetryAfterSeconds.
	RetryAfter time.Duration `json:"retry_after,omitempty"`
	// ScopeShadow reports that the server, route or profile is watch-only. A single rule on trial
	// (mode: shadow) does not set it, so traps and the firewall keep working for what it matches.
	ScopeShadow bool `json:"-"`
	// SelfTest marks a challenge issued by the self-test address; its pass works only there.
	SelfTest bool `json:"-"`
	// SelfTestStep (self-test only) sends the answer on to this step of the challenge ladder ("hold")
	// whatever the checks see, so an operator can try the step.
	SelfTestStep string `json:"-"`
}

// RetryAfterSeconds is the Retry-After header value of a deny that asked the client to wait: whole
// seconds, rounded up, within [1, MaxRetryAfter]. It is 0 for any other decision, which keeps its
// usual answer.
func (d Decision) RetryAfterSeconds() int {
	if d.Action != ActionDeny || d.RetryAfter <= 0 {
		return 0
	}
	if d.RetryAfter >= MaxRetryAfter { // before rounding up, which could overflow
		return int(MaxRetryAfter / time.Second)
	}
	return int((d.RetryAfter + time.Second - 1) / time.Second)
}

// ScoringPolicy sets action score thresholds and PoW difficulty bounds.
type ScoringPolicy struct {
	MetaRefresh, PoW, Deny, PowMin, PowMax int
}

// Validate checks that thresholds and PoW difficulty bounds are ordered and within valid ranges.
func (sp ScoringPolicy) Validate() error {
	if sp.MetaRefresh < 1 || sp.MetaRefresh > sp.PoW || sp.PoW > sp.Deny {
		return fmt.Errorf("scoring.thresholds must satisfy 1 <= metarefresh <= pow <= deny (got %d, %d, %d)", sp.MetaRefresh, sp.PoW, sp.Deny)
	}
	if sp.PowMin < 1 || sp.PowMin > sp.PowMax || sp.PowMax > 32 {
		return fmt.Errorf("scoring.pow_difficulty must satisfy 1 <= min <= max <= 32 (got %d, %d)", sp.PowMin, sp.PowMax)
	}
	return nil
}

// DefaultScoringPolicy returns Aegis v0.1 default scoring thresholds and PoW difficulty bounds.
func DefaultScoringPolicy() ScoringPolicy {
	return ScoringPolicy{MetaRefresh: 20, PoW: 40, Deny: 90, PowMin: 14, PowMax: 22}
}

// Route defines a reverse-proxy routing rule.
type Route struct {
	Name        string
	Hosts       []string
	Paths       []string
	Upstream    string
	Profile     string
	RewriteHost bool
	// StripRequestHeaders lists request header names removed before proxying upstream.
	StripRequestHeaders []string
	// Enforcement, when set, is the route's mode. ModeShadow makes every decision on the route
	// shadow-only (a site being watched never blocks); ModeEnforce overrides global and profile shadow,
	// while a rule's own mode still applies. Empty inherits.
	Enforcement Mode
	// Protocol is what the route serves: "" or "web", "mcp", "a2a" or "agent" (see ProtocolIsAgent).
	Protocol string
}

// ProtocolIsAgent reports whether a route protocol is machine-to-machine (mcp, a2a or agent), where
// answers must be JSON and never an HTML challenge page.
func ProtocolIsAgent(p string) bool { return p == "mcp" || p == "a2a" || p == "agent" }

// RuntimeSnapshot carries reloadable routing, scoring, enforcement, and forward-auth state.
type RuntimeSnapshot struct {
	Enforcement          Mode
	Routes               []Route
	Scoring              ScoringPolicy
	AuthPath             string
	ChallengeBaseURL     string
	AllowedRedirectHosts []string
	SelfTest             bool // serve the always-challenge test address (<path_prefix>/test)

	routeModes map[string]Mode // route name -> Enforcement for routes that set one (built by PrepareReload)
}

// IngressAdapter binds the decision engine to an HTTP deployment topology.
type IngressAdapter interface {
	http.Handler
	Reload(snap RuntimeSnapshot) error
}

// Engine evaluates incoming requests and produces deterministic Decisions.
type Engine struct {
	clock      Clock
	policy     PolicyEvaluator
	providers  []SignalProvider
	postAllow  []bool // postAllow[i]: providers[i] runs after an ActionAllow short-circuit
	postPolicy []bool // postPolicy[i]: providers[i] runs after the policy, not with the others
	observers  []DecisionObserver
	snap       atomic.Pointer[RuntimeSnapshot]
}

// AddDecisionObserver attaches read-only observers invoked at the end of Evaluate. Call during
// startup before serving traffic.
func (e *Engine) AddDecisionObserver(obs ...DecisionObserver) {
	for _, o := range obs {
		if o != nil {
			e.observers = append(e.observers, o)
		}
	}
}

// New constructs an Engine using clock (defaulting to SystemClock), an optional (nil) PolicyEvaluator,
// and ordered SignalProviders.
func New(clock Clock, policy PolicyEvaluator, providers ...SignalProvider) *Engine {
	if clock == nil {
		clock = SystemClock{}
	}
	e := &Engine{clock: clock, policy: policy, providers: slices.DeleteFunc(slices.Clone(providers), func(p SignalProvider) bool { return p == nil })}
	e.postAllow = make([]bool, len(e.providers))
	e.postPolicy = make([]bool, len(e.providers))
	for i, p := range e.providers {
		pp, ok := p.(PostPolicyProvider)
		e.postPolicy[i] = ok && pp.RunAfterPolicy()
		pa, ok := p.(PostAllowProvider)
		e.postAllow[i] = ok && pa.RunAfterAllow()
	}
	e.snap.Store(&RuntimeSnapshot{Enforcement: ModeEnforce, Scoring: DefaultScoringPolicy()})
	return e
}

// PrepareReload validates snap without mutating active state and returns an infallible commit function.
func (e *Engine) PrepareReload(snap RuntimeSnapshot) (func(), error) {
	if snap.Enforcement == "" {
		snap.Enforcement = ModeEnforce
	}
	if snap.Enforcement != ModeEnforce && snap.Enforcement != ModeShadow {
		return nil, fmt.Errorf("engine: invalid enforcement mode %q", snap.Enforcement)
	}
	if snap.Scoring == (ScoringPolicy{}) {
		snap.Scoring = DefaultScoringPolicy()
	}
	if err := snap.Scoring.Validate(); err != nil {
		return nil, fmt.Errorf("engine: %w", err)
	}
	snap.routeModes = nil
	for _, rt := range snap.Routes {
		switch rt.Enforcement {
		case "":
		case ModeEnforce, ModeShadow:
			if snap.routeModes == nil {
				snap.routeModes = map[string]Mode{}
			}
			snap.routeModes[rt.Name] = rt.Enforcement
		default:
			return nil, fmt.Errorf("engine: route %q: invalid enforcement mode %q", rt.Name, rt.Enforcement)
		}
	}
	return func() { e.snap.Store(&snap) }, nil
}

// Reload validates and atomically swaps the Engine's runtime snapshot.
func (e *Engine) Reload(snap RuntimeSnapshot) error {
	commit, err := e.PrepareReload(snap)
	if err != nil {
		return err
	}
	commit()
	return nil
}

// Enforcement returns the active enforcement mode (ModeEnforce or ModeShadow).
func (e *Engine) Enforcement() Mode { return e.snap.Load().Enforcement }

// Scoring returns the active scoring thresholds and PoW difficulty bounds.
func (e *Engine) Scoring() ScoringPolicy { return e.snap.Load().Scoring }

// Evaluate runs SignalProviders, then the PolicyEvaluator, then the PostPolicyProviders, and maps the
// final score to a Decision.
func (e *Engine) Evaluate(ctx context.Context, meta RequestMeta) Decision {
	cfg := e.snap.Load()
	routeMode := cfg.routeModes[meta.Route]
	base := cmp.Or(routeMode, cfg.Enforcement)
	snap := EvalSnapshot{Meta: meta, Enforcement: base}
	dec := Decision{Mode: base, ScopeShadow: base == ModeShadow}
	bypassPass := e.runProviders(ctx, &snap, &dec)
	var out PolicyOutcome
	if dec.Action == "" && e.policy != nil {
		out = e.runPolicy(ctx, &snap, &dec, routeMode)
	}
	if dec.Action != ActionAllow && dec.Action != ActionDeny {
		e.runAfterPolicy(ctx, &snap, &dec, &bypassPass)
	}
	if routeMode == ModeShadow {
		dec.Mode = ModeShadow
	}
	dec.Score, dec.EvaluatedAt = snap.Score, e.clock.Now()
	switch {
	case dec.Action == "":
		dec.Action, dec.Reason = mapScore(snap.Score, cfg.Scoring)
	case (dec.Action == ActionMetaRefresh || dec.Action == ActionPoW) && snap.Score >= cfg.Scoring.Deny:
		// A policy challenge rule must never downgrade a deny-tier score.
		dec.Action, dec.Reason, dec.Difficulty = ActionDeny, "score-deny", 0
	case dec.Action == ActionMetaRefresh && snap.Score >= cfg.Scoring.PoW:
		// A metarefresh rule must never downgrade a PoW-tier score or let a metarefresh pass bypass PoW.
		dec.Action, dec.Reason, dec.Difficulty = ActionPoW, "score-pow", 0
	}
	if dec.Action == ActionMetaRefresh || dec.Action == ActionPoW {
		gateChallenge(&dec, held(meta, bypassPass), out.SkipChallenge, cfg.Scoring)
	}
	applyPoWFloor(&dec, snap.powFloor, held(meta, bypassPass), out, cfg.Scoring)
	reportTrial(&dec, out)
	e.observe(ctx, meta, dec)
	return dec
}

func held(meta RequestMeta, bypassPass bool) heldPass {
	if bypassPass {
		return heldPass{}
	}
	return heldPass{meta.PassTier, meta.PassDifficulty}
}

// applyPoWFloor raises an outcome below a proof of work to one when a provider asked for it
// (SignalResult.ShortCircuit ActionPoW). A policy allow rule still allows (webhooks, health checks
// and beacons cannot solve a challenge), and a client holding a good enough pass still goes through.
func applyPoWFloor(dec *Decision, reason string, h heldPass, out PolicyOutcome, sp ScoringPolicy) {
	if reason == "" || dec.Action == ActionDeny || dec.Action == ActionPoW || out.Action == ActionAllow {
		return
	}
	dec.Action, dec.Reason, dec.Difficulty = ActionPoW, reason, 0
	gateChallenge(dec, h, out.SkipChallenge, sp)
}

func (e *Engine) observe(ctx context.Context, meta RequestMeta, dec Decision) {
	for _, obs := range e.observers {
		obs.Observe(ctx, meta, dec)
	}
}

// reportTrial shows a rule on trial in place of an allow. Any other real outcome is reported as is,
// also on a watch-only site, where operators read it to see what enforcing would do.
func reportTrial(dec *Decision, out PolicyOutcome) {
	if out.Trial != "" && dec.Action == ActionAllow {
		dec.Action, dec.Reason, dec.Difficulty, dec.Mode = out.Trial, out.TrialReason, 0, ModeShadow
	}
}

// heldPass is what the visitor's pass token cleared.
type heldPass struct {
	tier Action
	bits int // proof-of-work difficulty, for a pow tier
}

// passLeeway is how many bits harder than the one a pass was earned with a demand may be before the
// pass stops clearing it, so a score that drifts while someone browses does not challenge them again.
const passLeeway = 2

// gateChallenge collapses challenges already cleared (skip_challenge or a pass token strong enough
// for them) and otherwise sets/clamps PoW difficulty (preserving score-based escalation); deny is never affected.
func gateChallenge(dec *Decision, held heldPass, skip bool, sp ScoringPolicy) {
	switch {
	case dec.Action != ActionMetaRefresh && dec.Action != ActionPoW:
	case skip:
		dec.Action, dec.Reason, dec.Difficulty = ActionAllow, "skip-challenge", 0
	case dec.Action == ActionMetaRefresh:
		if held.tier == ActionPoW || held.tier == ActionMetaRefresh {
			dec.Action, dec.Reason, dec.Difficulty = ActionAllow, "pass-token", 0
		}
	default:
		need := powDifficulty(*dec, sp)
		if held.tier == ActionPoW && max(held.bits, sp.PowMin)+passLeeway >= need {
			dec.Action, dec.Reason, dec.Difficulty = ActionAllow, "pass-token", 0
			return
		}
		dec.Difficulty = need
	}
}

// powDifficulty is the harder of the rule's difficulty and the score's, within the configured bounds.
func powDifficulty(dec Decision, sp ScoringPolicy) int {
	d := dec.Difficulty
	if sp.Deny > sp.PoW && dec.Score > sp.PoW {
		d = max(d, sp.PowMin+(dec.Score-sp.PoW)*(sp.PowMax-sp.PowMin)/(sp.Deny-sp.PoW))
	}
	return min(max(d, sp.PowMin)+dec.ExtraBits, sp.PowMax)
}

// runProviders runs the providers in order, except the post-policy ones, until one short-circuits.
// After ActionDeny nothing else runs; after ActionAllow only the later providers that implement
// PostAllowProvider do.
func (e *Engine) runProviders(ctx context.Context, snap *EvalSnapshot, dec *Decision) bool {
	var bypassPass bool
	for i, p := range e.providers {
		if e.postPolicy[i] {
			continue
		}
		res, sc := runProvider(ctx, p, snap, dec, &bypassPass)
		if sc == ActionDeny {
			setDeny(dec, res)
			return bypassPass
		}
		if sc == ActionAllow {
			dec.Action, dec.Reason = ActionAllow, res.Reason
			snap.Allowed = true
			e.runAfterAllow(ctx, i+1, snap, dec, &bypassPass)
			return bypassPass
		}
	}
	return bypassPass
}

// runAfterAllow runs the post-allow providers that have not already run (later providers, plus any
// post-policy provider that also opted into PostAllowProvider); the first ActionDeny overrides the allow.
func (e *Engine) runAfterAllow(ctx context.Context, from int, snap *EvalSnapshot, dec *Decision, bypassPass *bool) {
	for j, p := range e.providers {
		if !e.postAllow[j] || (j < from && !e.postPolicy[j]) {
			continue
		}
		if res, sc := runProvider(ctx, p, snap, dec, bypassPass); sc == ActionDeny {
			setDeny(dec, res)
			return
		}
	}
}

// runAfterPolicy runs the post-policy providers in order; the first ActionDeny decides the request
// and an ActionAllow is ignored.
func (e *Engine) runAfterPolicy(ctx context.Context, snap *EvalSnapshot, dec *Decision, bypassPass *bool) {
	for i, p := range e.providers {
		if !e.postPolicy[i] {
			continue
		}
		if res, sc := runProvider(ctx, p, snap, dec, bypassPass); sc == ActionDeny {
			setDeny(dec, res)
			return
		}
	}
}

// runProvider applies one provider's result to snap and dec and returns it with its short-circuit
// action: ActionAllow, ActionDeny, or "" for none (also when the provider failed).
func runProvider(ctx context.Context, p SignalProvider, snap *EvalSnapshot, dec *Decision, bypassPass *bool) (SignalResult, Action) {
	res, err := p.Evaluate(ctx, snap)
	if err != nil {
		dec.Audit = append(dec.Audit, AuditEntry{Provider: p.Name(), Reason: ReasonProviderError, Err: err.Error()})
		return SignalResult{}, ""
	}
	appendReadOnlyTags(&snap.Tags, res.Tags)
	snap.Score += res.ScoreDelta
	*bypassPass = *bypassPass || res.BypassPass
	dec.ExtraBits = min(dec.ExtraBits+min(max(res.ExtraBits, 0), MaxExtraBits), MaxExtraBits)
	var sc, audited Action
	switch res.ShortCircuit {
	case ActionAllow, ActionDeny:
		sc, audited = res.ShortCircuit, res.ShortCircuit
	case ActionPoW:
		audited = ActionPoW
		snap.powFloor = cmp.Or(snap.powFloor, res.Reason, p.Name())
	case ActionMetaRefresh: // not a short-circuit action: ignored
	}
	if len(res.Tags) > 0 || res.ScoreDelta != 0 || audited != "" {
		dec.Audit = append(dec.Audit, AuditEntry{Provider: p.Name(), Tags: res.Tags, Delta: res.ScoreDelta, Action: audited, Reason: res.Reason})
	}
	return res, sc
}

// setDeny records a provider's ActionDeny short-circuit, with the wait it asked for.
func setDeny(dec *Decision, res SignalResult) {
	dec.Action, dec.Reason = ActionDeny, res.Reason
	dec.RetryAfter = min(max(res.RetryAfter, 0), MaxRetryAfter)
}

// runPolicy applies the evaluator's outcome to dec and returns it, failing open on evaluator errors.
// A route that sets its own mode outranks its profile's mode, but not a rule's.
func (e *Engine) runPolicy(ctx context.Context, snap *EvalSnapshot, dec *Decision, routeMode Mode) PolicyOutcome {
	out, err := e.policy.Evaluate(ctx, snap)
	if err != nil {
		dec.Audit = append(dec.Audit, AuditEntry{Provider: e.policy.Name(), Reason: ReasonPolicyError, Err: err.Error()})
		return PolicyOutcome{}
	}
	dec.Audit = append(dec.Audit, out.Audit...)
	appendReadOnlyTags(&snap.Tags, out.Tags)
	snap.Score += out.ScoreDelta
	dec.ScopeShadow = dec.ScopeShadow || (routeMode == "" && out.ProfileMode == ModeShadow)
	if out.Mode != "" && (routeMode == "" || out.RuleMode) {
		dec.Mode = out.Mode
	}
	switch out.Action {
	case ActionAllow, ActionDeny, ActionMetaRefresh, ActionPoW:
		dec.Action, dec.Reason = out.Action, out.Reason
		if out.Action == ActionPoW {
			dec.Difficulty = out.Difficulty
		}
	}
	return out
}

func appendReadOnlyTags(dst *[]string, src []string) {
	if len(src) == 0 {
		return
	}
	if len(*dst) == 0 {
		*dst = slices.Clip(src) // force alloc on later append
		return
	}
	*dst = append(*dst, src...)
}

func mapScore(score int, sp ScoringPolicy) (Action, string) {
	switch {
	case score >= sp.Deny:
		return ActionDeny, "score-deny"
	case score >= sp.PoW:
		return ActionPoW, "score-pow"
	case score >= sp.MetaRefresh:
		return ActionMetaRefresh, "score-metarefresh"
	default:
		return ActionAllow, "default-allow"
	}
}
