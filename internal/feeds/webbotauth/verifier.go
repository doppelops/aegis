package webbotauth

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

var _ engine.SignalProvider = (*Verifier)(nil)

// Options configures clock injection, HTTP client, and observability callbacks for Verifier.
type Options struct {
	Clock        engine.Clock
	HTTPClient   *http.Client
	OnVerify     func(result string)
	OnRefreshErr func(directory string, err error)
}

type activeDir struct {
	name, agent, origin string
	result              engine.SignalResult
	keys                map[string][]Key
}

type snapshot struct {
	enabled                       bool
	maxClockSkew, maxSignatureAge time.Duration
	hosts                         map[string]bool // hostnames a signature may be made for
	dirs                          []activeDir
}

// Verifier verifies RFC 9421 Web Bot Auth signatures against trusted Ed25519 JWK directories.
type Verifier struct {
	snap         atomic.Pointer[snapshot]
	mu           sync.Mutex
	syncMu       sync.Mutex
	clock        engine.Clock
	httpClient   *http.Client
	onVerify     func(string)
	onRefreshErr func(string, error)
	cfg          config.WebBotAuthConfig
	localKeys    map[string]map[string][]Key
	remotes      map[string]*remoteDir
	wakeCh       chan struct{}
	loopCancel   context.CancelFunc
	startOnce    sync.Once
	stopOnce     sync.Once
	wg           sync.WaitGroup
}

// New constructs a Verifier by loading local JWK files and staging remote HTTPS JWK directories without blocking.
func New(cfg config.WebBotAuthConfig, opts Options) (*Verifier, error) {
	if opts.Clock == nil {
		opts.Clock = engine.SystemClock{}
	}
	v := &Verifier{
		clock: opts.Clock, httpClient: opts.HTTPClient, onVerify: opts.OnVerify, onRefreshErr: opts.OnRefreshErr,
		localKeys: make(map[string]map[string][]Key), remotes: make(map[string]*remoteDir), wakeCh: make(chan struct{}, 1),
	}
	commit, err := v.PrepareReload(cfg)
	if err != nil {
		return nil, err
	}
	commit()
	return v, nil
}

// Name returns the SignalProvider name recorded in decision audit trails.
func (*Verifier) Name() string { return "web_bot_auth" }

// outcome is what became of a Web Bot Auth attempt.
type outcome uint8

// Ordered worst-to-best-known so that, with several signatures on one request, the most specific wins.
const (
	outcomeNone     outcome = iota // not a Web Bot Auth attempt: no tags, no metrics
	outcomeUnknown                 // well-formed, but no trusted directory matches its Signature-Agent / keyid
	outcomeInvalid                 // aimed at a trusted directory, or for another host, but malformed or forged
	outcomeExpired                 // a genuine signature, outside its own or its key's validity window
	outcomeVerified                // genuine and in its window
)

func (o outcome) String() string {
	return [...]string{"", "unknown", "invalid", "expired", "verified"}[o]
}

// failureResults are shared and read-only: a failure adds no score and never short-circuits, so the
// operator chooses in Rules what to do with each label, and labelling costs no allocation.
var failureResults = [...]engine.SignalResult{
	outcomeUnknown: {Tags: []string{"web_bot_auth:unknown"}, Reason: "web_bot_auth:unknown"},
	outcomeInvalid: {Tags: []string{"web_bot_auth:invalid"}, Reason: "web_bot_auth:invalid"},
	outcomeExpired: {Tags: []string{"web_bot_auth:expired"}, Reason: "web_bot_auth:expired"},
}

// Evaluate classifies Web Bot Auth attempts (RFC 9421 signatures with tag="web-bot-auth") and costs
// nothing when the request has no signature headers. A signature with another tag, such as an API or
// webhook signature, is not ours and is left alone.
func (v *Verifier) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	s := v.snap.Load()
	if s == nil || !s.enabled || snap == nil || snap.Meta.Headers == nil || len(s.dirs) == 0 {
		return engine.SignalResult{}, nil
	}
	sigInVals, sigVals := snap.Meta.Headers["Signature-Input"], snap.Meta.Headers["Signature"]
	if len(sigInVals) == 0 || len(sigVals) == 0 {
		return engine.SignalResult{}, nil
	}
	res, o := v.verifyRequest(s, snap.Meta, sigInVals, sigVals)
	if o != outcomeNone && v.onVerify != nil {
		v.onVerify(o.String())
	}
	return res, nil
}

func joinBoundedHeader(vals []string) (string, bool) {
	if len(vals) == 1 {
		return vals[0], len(vals[0]) <= maxSigHeaderBytes
	}
	total := (len(vals) - 1) * 2
	for _, v := range vals {
		if total += len(v); total > maxSigHeaderBytes {
			return "", false
		}
	}
	return strings.Join(vals, ", "), true
}

func parseAgentHeader(h http.Header) (agentURL string, hasAgent, ok bool) {
	vals := h["Signature-Agent"]
	if len(vals) != 1 {
		return "", len(vals) > 0, len(vals) == 0
	}
	u, valid := UnquoteStructuredString(vals[0])
	return u, true, valid && u != ""
}

// verifyRequest decides the outcome of the request's Web Bot Auth attempt, if it has one. A malformed
// Signature-Agent, or unreadable signature headers beside a Signature-Agent, count as an invalid attempt;
// unreadable headers alone could be any signature scheme, so they are left alone. With several
// signatures on a request the best one wins: verified, then expired, invalid, unknown.
func (v *Verifier) verifyRequest(s *snapshot, meta engine.RequestMeta, sigInVals, sigVals []string) (engine.SignalResult, outcome) {
	sigInRaw, ok1 := joinBoundedHeader(sigInVals)
	sigRaw, ok2 := joinBoundedHeader(sigVals)
	agentURL, hasAgent, ok3 := parseAgentHeader(meta.Headers)
	if !ok3 {
		return failureResults[outcomeInvalid], outcomeInvalid
	}
	var inputs []SigInput
	var sigs map[string][]byte
	if ok1 && ok2 {
		var err1, err2 error
		inputs, err1 = ParseSignatureInput(sigInRaw)
		sigs, err2 = ParseSignature(sigRaw)
		ok1 = err1 == nil && err2 == nil
	}
	if !ok1 || !ok2 {
		if hasAgent {
			return failureResults[outcomeInvalid], outcomeInvalid
		}
		return engine.SignalResult{}, outcomeNone
	}
	// A signature made for another site verifies against that site's Host header, so only our own
	// hostnames count.
	ours := s.hosts[config.AuthorityHost(cmp.Or(meta.Authority, meta.Host))]
	now, best := v.clock.Now().Unix(), outcomeNone
	for _, in := range inputs {
		if in.tag != "web-bot-auth" {
			continue
		}
		res, o := classify(s, meta, in, sigs[in.label], agentURL, hasAgent, ours, now)
		if o == outcomeVerified {
			return res, o
		}
		best = max(best, o)
	}
	return failureResults[best], best
}

// classify applies, in this order: wrong host, no keyid (invalid); no trusted directory claimed by the
// Signature-Agent or keyid (unknown); bad shape, bad Ed25519 signature (invalid); a genuine signature
// outside its window or its key's window (expired). Cryptography comes before the clock, so a forged
// stale signature is invalid, never expired.
func classify(s *snapshot, meta engine.RequestMeta, in SigInput, sigBytes []byte, agentURL string, hasAgent, ours bool, now int64) (engine.SignalResult, outcome) {
	if !ours || in.keyID == "" {
		return engine.SignalResult{}, outcomeInvalid
	}
	normAgent, agentOrigin := normalizeAgentURL(agentURL)
	if !anyTargeted(s.dirs, normAgent, agentOrigin, in.keyID) {
		return engine.SignalResult{}, outcomeUnknown
	}
	if len(sigBytes) != ed25519.SignatureSize || !validShape(s, in, hasAgent) {
		return engine.SignalResult{}, outcomeInvalid
	}
	sigBase, ok := buildSignatureBase(meta, in)
	if !ok {
		return engine.SignalResult{}, outcomeInvalid
	}
	res, o := matchDirectory(s, normAgent, agentOrigin, in.keyID, sigBase, sigBytes, now)
	if o == outcomeVerified && !inWindow(s, in, now) {
		return engine.SignalResult{}, outcomeExpired
	}
	return res, o
}

// validShape holds the structural rules of a Web Bot Auth signature, apart from the clock.
func validShape(s *snapshot, in SigInput, hasAgent bool) bool {
	if in.keyID == "" || !in.hasCreated || !in.hasExpires || (in.alg != "" && in.alg != "ed25519") {
		return false
	}
	if !slices.Contains(in.components, "@authority") || (hasAgent && !slices.Contains(in.components, "signature-agent")) {
		return false
	}
	return in.created >= 0 && in.expires > in.created && in.expires <= maxSFInt && in.expires-in.created <= int64(s.maxSignatureAge.Seconds())
}

func inWindow(s *snapshot, in SigInput, now int64) bool {
	skew := int64(s.maxClockSkew.Seconds())
	return now >= in.created-skew && now <= in.expires+skew
}

// targets reports whether a trusted directory is the one the signature claims: its pinned agent matches
// the Signature-Agent or, with no pinned agent, it holds the keyid.
func (d *activeDir) targets(normAgent, agentOrigin, keyID string) bool {
	if d.agent == "" {
		return len(d.keys[keyID]) > 0
	}
	return normAgent != "" && (normAgent == d.agent || (d.origin != "" && agentOrigin != "" && normAgent == d.origin))
}

func anyTargeted(dirs []activeDir, normAgent, agentOrigin, keyID string) bool {
	for i := range dirs {
		if dirs[i].targets(normAgent, agentOrigin, keyID) {
			return true
		}
	}
	return false
}

// matchDirectory checks the signature against the keys of every directory it targets: verified when a
// key in its own validity window accepts it, expired when only keys past their window do, else invalid.
func matchDirectory(s *snapshot, normAgent, agentOrigin, keyID string, sigBase, sigBytes []byte, now int64) (engine.SignalResult, outcome) {
	skew := int64(s.maxClockSkew.Seconds())
	out := outcomeInvalid
	for i := range s.dirs {
		d := &s.dirs[i]
		if !d.targets(normAgent, agentOrigin, keyID) {
			continue
		}
		for _, key := range d.keys[keyID] {
			if !ed25519.Verify(key.Public, sigBase, sigBytes) {
				continue
			}
			if key.validAt(now, skew) {
				return d.result, outcomeVerified
			}
			out = outcomeExpired
		}
	}
	return engine.SignalResult{}, out
}

// PrepareReload validates cfg, loads local JWK directory files off-thread, and stages remote HTTPS directories.
func (v *Verifier) PrepareReload(cfg config.WebBotAuthConfig) (func(), error) {
	if cfg.MaxClockSkew == 0 && cfg.MaxSignatureAge == 0 && !cfg.Enabled && len(cfg.Directories) == 0 {
		cfg.MaxClockSkew, cfg.MaxSignatureAge = config.Duration(time.Minute), config.Duration(10*time.Minute)
	}
	if err := config.ValidateWebBotAuth(cfg); err != nil {
		return nil, err
	}
	localKeys, err := loadLocalDirectoryKeys(cfg.Directories)
	if err != nil {
		return nil, err
	}
	return func() { v.commitReload(cfg, localKeys) }, nil
}

func loadLocalDirectoryKeys(cfgs []config.WebBotAuthDirectoryConfig) (map[string]map[string][]Key, error) {
	localKeys := make(map[string]map[string][]Key)
	for _, d := range cfgs {
		if d.Path == "" {
			continue
		}
		raw, err := config.ReadBoundedRegularFile(d.Path, maxDirectoryBytes)
		var keys map[string][]Key
		if err == nil {
			keys, err = ParseJWKS(bytes.NewReader(raw))
		}
		if err != nil {
			return nil, fmt.Errorf("web_bot_auth directory %q: %w", d.Name, err)
		}
		localKeys[d.Name] = keys
	}
	return localKeys, nil
}

func (v *Verifier) commitReload(cfg config.WebBotAuthConfig, localKeys map[string]map[string][]Key) {
	v.mu.Lock()
	wasEnabled := v.cfg.Enabled
	v.cfg, v.localKeys = cfg, localKeys
	needWake := v.reconcileRemotesLocked(cfg.Directories) || (!wasEnabled && cfg.Enabled && len(v.remotes) > 0)
	v.snap.Store(v.buildSnapshotLocked())
	v.mu.Unlock()
	if needWake && cfg.Enabled {
		select {
		case v.wakeCh <- struct{}{}:
		default:
		}
	}
}

func (v *Verifier) buildSnapshotLocked() *snapshot {
	dirs := make([]activeDir, 0, len(v.cfg.Directories))
	for _, d := range v.cfg.Directories {
		res := engine.SignalResult{Tags: []string{"web_bot_auth:verified", "web_bot_auth:" + d.Name}}
		if v.cfg.SkipDatacenterChallenge {
			res.Tags = append(res.Tags, "web_bot_auth:skip_datacenter")
		}
		if d.Action == "" || d.Action == "allow" {
			res.ShortCircuit, res.Reason = engine.ActionAllow, "web_bot_auth:"+d.Name
		}
		agentSpec := d.Agent
		if agentSpec == "" {
			agentSpec = stripURLQueryAndFragment(d.URL)
		}
		normAgent, origin := normalizeAgentURL(agentSpec)
		keys := v.localKeys[d.Name]
		if rd := v.remotes[d.Name]; rd != nil {
			keys = rd.keys
		}
		dirs = append(dirs, activeDir{name: d.Name, agent: normAgent, origin: origin, result: res, keys: keys})
	}
	hosts := make(map[string]bool, len(v.cfg.Hosts))
	for _, h := range v.cfg.Hosts {
		hosts[config.AuthorityHost(h)] = true
	}
	return &snapshot{enabled: v.cfg.Enabled, maxClockSkew: v.cfg.MaxClockSkew.Duration(), maxSignatureAge: v.cfg.MaxSignatureAge.Duration(), hosts: hosts, dirs: dirs}
}

func stripURLQueryAndFragment(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.RawQuery, u.Fragment = "", ""
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String()
}

func normalizeAgentURL(raw string) (norm, origin string) {
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
		u.Scheme, u.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Host)
		u.Path = strings.TrimRight(u.Path, "/")
		return u.String(), u.Scheme + "://" + u.Host
	}
	return "", ""
}
